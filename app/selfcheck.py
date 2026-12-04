"""UDP self-check probes for the receiver path.

A self-check verifies that the *original* UDP receiver thread can pick a probe
datagram off the listening socket and hand it to the point where the slot pool
would allocate a body.  The probe is **not** business telemetry: it is never
stored in the pool, never enters the rolling window, never becomes part of a
capture and never contributes to the telemetry counters.

Stages, with one configured wait budget per stage
-------------------------------------------------
1. ``waiting_send``  – admitted, waiting for the shared send quota.  Every
   probe actually emitted by the process shares one quota: two real sends are
   kept at least ``send_gap`` (1 s) apart.  Concurrent checks queue FIFO.
2. ``waiting_read``  – the probe was sent (``sent_at`` recorded) and now waits
   for the UDP receiver thread to return from ``recvmsg``/``recvfrom``.
3. ``waiting_pool``  – the receiver has read it (``read_at``) and now waits for
   ``CaptureManager.ingest`` to acquire the pool lock and reach the body
   allocation point (``mark_pool``).
4. ``passed`` – all three stages completed inside their deadlines.

Every stage gets its own ``wait_ms`` budget.  A probe is only adopted when it
was emitted after admission and reached each stage before that stage's
deadline.  Probes arriving late are recorded for diagnosis but never turn a
timed-out check into a pass.
"""
from __future__ import annotations

import collections
import secrets
import socket
import struct
import threading
import time
import uuid

PROBE_MAGIC = b"TLMP"
PROBE_HEADER = struct.Struct(">4sI")   # magic + 32-bit nonce
PROBE_SIZE = PROBE_HEADER.size          # 8-byte probe payload

MIN_SEND_GAP_S = 1.0
MAX_WAIT_MS = 60_000.0
MAX_CHECKS = 50

STATUS_WAITING_SEND = "waiting_send"
STATUS_WAITING_READ = "waiting_read"
STATUS_WAITING_POOL = "waiting_pool"
STATUS_PASSED = "passed"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"

TERMINAL = {STATUS_PASSED, STATUS_TIMEOUT, STATUS_ERROR}
STAGE_LABELS = {
    "send": "等待发包",
    "read": "等待 UDP 读取",
    "pool": "等待入池",
}


def is_probe_payload(data: bytes) -> bool:
    """True for any datagram carrying the self-check probe magic.

    This is the single classification point shared by the receiver and the
    manager: probe traffic is non-business traffic, matched or not.
    """
    return len(data) >= PROBE_HEADER.size and data[:4] == PROBE_MAGIC


def parse_probe_nonce(data: bytes) -> int | None:
    if not is_probe_payload(data):
        return None
    try:
        return PROBE_HEADER.unpack(data[:PROBE_HEADER.size])[1]
    except struct.error:
        return None


def build_probe(nonce: int) -> bytes:
    return PROBE_HEADER.pack(PROBE_MAGIC, nonce & 0xFFFFFFFF)


class SelfCheckManager:
    """Queue, rate-limit and track UDP self-check probes."""

    def __init__(self, cfg, send_gap_s: float = MIN_SEND_GAP_S,
                 target_host: str | None = None):
        self.cfg = cfg
        self.port = int(cfg.udp_port)
        self.target_host = target_host or getattr(
            cfg, "selfcheck_target_host", "127.0.0.1")
        self.send_gap_s = max(MIN_SEND_GAP_S, float(send_gap_s))

        self._lock = threading.RLock()
        self._cv = threading.Condition(self._lock)
        self._checks: dict[str, dict] = {}
        self._nonces: dict[int, str] = {}
        self._queue: collections.deque[str] = collections.deque()
        self._next_send_at = 0.0
        self._counter = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._thread = threading.Thread(
            target=self._loop, name="selfcheck-dispatcher", daemon=True)
        self._thread.start()

    # ------------------------------------------------------------- lifecycle
    def stop(self) -> None:
        self._stop.set()
        with self._cv:
            self._cv.notify_all()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    # ----------------------------------------------------------------- submit
    def submit(self, wait_ms: float | int | None = None) -> dict:
        """Admit one check and queue its probe for the shared send quota."""
        if wait_ms in (None, ""):
            wait_ms = getattr(self.cfg, "selfcheck_wait_ms", 1000)
        try:
            wait_ms = float(wait_ms)
        except (TypeError, ValueError):
            wait_ms = float(getattr(self.cfg, "selfcheck_wait_ms", 1000))
        if wait_ms != wait_ms:  # NaN
            wait_ms = float(getattr(self.cfg, "selfcheck_wait_ms", 1000))
        wait_ms = max(1.0, min(wait_ms, MAX_WAIT_MS))
        wait_s = wait_ms / 1000.0

        now = time.time()
        with self._cv:
            nonce = secrets.randbits(32)
            while nonce in self._nonces:
                nonce = secrets.randbits(32)
            self._counter += 1
            cid = uuid.uuid4().hex[:10]
            check = {
                "id": cid,
                "number": self._counter,
                "nonce": nonce,
                "wait_ms": wait_ms,
                "admitted_at": now,
                "send_deadline": now + wait_s,
                "status": STATUS_WAITING_SEND,
                "timeout_stage": None,
                "sent_at": None,
                "read_at": None,
                "pool_at": None,
                "read_deadline": None,
                "pool_deadline": None,
                "finished_at": None,
                "error": None,
                "late_read_at": None,
                "late_pool_at": None,
                "target": f"{self.target_host}:{self.port}",
            }
            self._checks[cid] = check
            self._nonces[nonce] = cid
            self._queue.append(cid)
            self._trim_locked()
            self._cv.notify_all()
            return self._summary_locked(check, now)

    # ------------------------------------------------------- receiver signals
    def observe_read(self, data: bytes, ts: float | None = None) -> bool:
        """Called by the UDP receiver right after a datagram is read.

        Returns True when the datagram is probe traffic (matched or not), so
        callers know it was classified before the pool stage.
        """
        if not is_probe_payload(data):
            return False
        if ts is None:
            ts = time.time()
        nonce = parse_probe_nonce(data)
        with self._cv:
            cid = self._nonces.get(nonce)
            if cid is not None:
                self._mark_read_locked(self._checks[cid], ts)
            return True

    def observe_pool(self, data: bytes, ts: float | None = None) -> bool:
        """Called inside ``CaptureManager.ingest`` at body allocation point."""
        if not is_probe_payload(data):
            return False
        if ts is None:
            ts = time.time()
        nonce = parse_probe_nonce(data)
        with self._cv:
            cid = self._nonces.get(nonce)
            if cid is not None:
                self._mark_pool_locked(self._checks[cid], ts)
            return True

    def _mark_read_locked(self, check: dict, ts: float) -> None:
        if check["status"] == STATUS_PASSED or check["status"] in (
                STATUS_TIMEOUT, STATUS_ERROR) or check["sent_at"] is None:
            check["late_read_at"] = ts
            return
        if check["status"] != STATUS_WAITING_READ:
            return
        check["read_at"] = ts
        deadline = check["read_deadline"]
        if ts > deadline:
            self._finish_locked(check, STATUS_TIMEOUT, "read", deadline)
            check["late_read_at"] = ts
            return
        check["status"] = STATUS_WAITING_POOL
        check["pool_deadline"] = ts + check["wait_ms"] / 1000.0

    def _mark_pool_locked(self, check: dict, ts: float) -> None:
        if check["status"] == STATUS_PASSED or check["status"] in (
                STATUS_TIMEOUT, STATUS_ERROR):
            check["late_pool_at"] = ts
            return
        if check["read_at"] is None or check["status"] != STATUS_WAITING_POOL:
            # Defensive: a pool signal without a previous read signal means
            # the read point happened at (or before) this timestamp.
            self._mark_read_locked(check, ts)
            if check["status"] != STATUS_WAITING_POOL:
                check["late_pool_at"] = ts
                return
        deadline = check["pool_deadline"]
        if ts > deadline:
            check["late_pool_at"] = ts
            self._finish_locked(check, STATUS_TIMEOUT, "pool", deadline)
            return
        check["pool_at"] = ts
        self._finish_locked(check, STATUS_PASSED, None, ts)

    def _finish_locked(self, check: dict, status: str,
                       timeout_stage: str | None, at: float) -> None:
        check["status"] = status
        check["timeout_stage"] = timeout_stage
        check["finished_at"] = at
        if status in TERMINAL:
            try:
                self._queue.remove(check["id"])
            except ValueError:
                pass

    # ------------------------------------------------------------ dispatcher
    def _loop(self) -> None:
        while not self._stop.is_set():
            job = None
            with self._cv:
                now = time.time()
                self._expire_locked(now)
                while self._queue and \
                        self._checks[self._queue[0]]["status"] != STATUS_WAITING_SEND:
                    self._queue.popleft()
                if self._queue and now >= self._next_send_at:
                    cid = self._queue.popleft()
                    check = self._checks[cid]
                    sent_at = time.time()
                    check["sent_at"] = sent_at
                    check["status"] = STATUS_WAITING_READ
                    check["read_deadline"] = sent_at + check["wait_ms"] / 1000.0
                    job = (cid, build_probe(check["nonce"]))
                wait_for = 1.0
                if self._queue and now < self._next_send_at:
                    wait_for = min(wait_for, self._next_send_at - now)
                for check in self._checks.values():
                    deadline = self._current_deadline(check)
                    if deadline is not None:
                        wait_for = min(wait_for, max(0.0, deadline - now))
                if job is None:
                    self._cv.wait(timeout=max(0.001, wait_for))
            if job is not None:
                self._send(job[0], job[1])

        try:
            self._sock.close()
        except OSError:
            pass

    def _send(self, cid: str, payload: bytes) -> None:
        error = None
        try:
            self._sock.sendto(payload, (self.target_host, self.port))
        except OSError as exc:
            error = str(exc)
        with self._cv:
            after = time.time()
            # The next real emission is paced from *this* completion, so two
            # probes are never actually emitted less than the shared gap apart.
            self._next_send_at = after + self.send_gap_s
            check = self._checks.get(cid)
            if check is not None and error is not None and \
                    check["status"] not in TERMINAL:
                check["error"] = error
                self._finish_locked(check, STATUS_ERROR, "send", after)
            self._cv.notify_all()

    def _current_deadline(self, check: dict) -> float | None:
        status = check["status"]
        if status == STATUS_WAITING_SEND:
            return check["send_deadline"]
        if status == STATUS_WAITING_READ:
            return check["read_deadline"]
        if status == STATUS_WAITING_POOL:
            return check["pool_deadline"]
        return None

    def _expire_locked(self, now: float) -> None:
        for check in self._checks.values():
            deadline = self._current_deadline(check)
            if deadline is None or now < deadline:
                continue
            stage = {
                STATUS_WAITING_SEND: "send",
                STATUS_WAITING_READ: "read",
                STATUS_WAITING_POOL: "pool",
            }[check["status"]]
            self._finish_locked(check, STATUS_TIMEOUT, stage, deadline)
        self._trim_locked()

    def _trim_locked(self) -> None:
        if len(self._checks) <= MAX_CHECKS:
            return
        # Only terminal checks are evicted; live checks keep their nonces.
        terminal_ids = [cid for cid, c in self._checks.items()
                        if c["status"] in TERMINAL]
        terminal_ids.sort(key=lambda cid: self._checks[cid]["admitted_at"])
        for cid in terminal_ids[:len(self._checks) - MAX_CHECKS]:
            check = self._checks.pop(cid, None)
            if check is not None:
                self._nonces.pop(check["nonce"], None)
            try:
                self._queue.remove(cid)
            except ValueError:
                pass

    # --------------------------------------------------------------- summaries
    def _summary_locked(self, check: dict, now: float) -> dict:
        status = check["status"]
        terminal = status in TERMINAL
        end = check["finished_at"] if terminal else now
        sent_at = check["sent_at"]
        read_at = check["read_at"]
        pool_at = check["pool_at"]

        def ms(delta: float | None) -> float | None:
            if delta is None:
                return None
            return round(max(0.0, delta) * 1000.0, 2)

        send_end = sent_at if sent_at is not None else end
        send_wait = ms(send_end - check["admitted_at"])
        read_wait = (ms((read_at if read_at is not None else end) - sent_at)
                     if sent_at is not None else None)
        pool_wait = (ms((pool_at if pool_at is not None else end) - read_at)
                     if read_at is not None else None)

        if status == STATUS_PASSED:
            adopted_sent_at = sent_at
        elif status == STATUS_TIMEOUT and sent_at is not None:
            # The probe really went out but arrived at a stage too late: it is
            # reported for diagnosis, never as the adopted probe.
            adopted_sent_at = None
        else:
            adopted_sent_at = None
        if status == STATUS_WAITING_SEND:
            stage = "send"
            stage_label = STAGE_LABELS["send"]
        elif status == STATUS_WAITING_READ:
            stage = "read"
            stage_label = STAGE_LABELS["read"]
        elif status == STATUS_WAITING_POOL:
            stage = "pool"
            stage_label = STAGE_LABELS["pool"]
        elif status == STATUS_TIMEOUT:
            stage = check["timeout_stage"]
            stage_label = f"超时 · {STAGE_LABELS.get(stage, stage)}"
        elif status == STATUS_ERROR:
            stage = "send"
            stage_label = "发送失败"
        else:
            stage = None
            stage_label = "通过"

        return {
            "id": check["id"],
            "number": check["number"],
            "wait_ms": check["wait_ms"],
            "status": status,
            "stage": stage,
            "stage_label": stage_label,
            "timeout_stage": check["timeout_stage"],
            "admitted_at": check["admitted_at"],
            "sent_at": sent_at,
            "read_at": read_at,
            "pool_at": pool_at,
            "finished_at": check["finished_at"],
            "send_wait_ms": send_wait,
            "read_wait_ms": read_wait,
            "pool_wait_ms": pool_wait,
            "total_ms": ms(end - check["admitted_at"]),
            "adopted": status == STATUS_PASSED,
            "adopted_probe_sent_at": adopted_sent_at,
            "late_read_at": check["late_read_at"],
            "late_pool_at": check["late_pool_at"],
            "error": check["error"],
            "target": check["target"],
        }

    def stats(self) -> dict:
        with self._cv:
            now = time.time()
            self._expire_locked(now)
            checks = sorted(self._checks.values(),
                            key=lambda c: c["number"], reverse=True)
            return {
                "target": f"{self.target_host}:{self.port}",
                "min_send_gap_ms": int(round(self.send_gap_s * 1000)),
                "next_send_at": self._next_send_at,
                "queued": len(self._queue),
                "checks": [self._summary_locked(c, now) for c in checks],
            }

    def get(self, check_id: str) -> dict | None:
        with self._cv:
            check = self._checks.get(check_id)
            if check is None:
                return None
            return self._summary_locked(check, time.time())
