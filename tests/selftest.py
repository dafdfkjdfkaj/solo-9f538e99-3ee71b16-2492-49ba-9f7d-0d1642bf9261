#!/usr/bin/env python3
"""Self-test for the telemetry capture bench.

Two layers:
  1. Direct CaptureManager tests: history rejection, overlapping captures,
     body sharing (one body -> one slot), SLOTS_FULL rejection, PCAP order.
  2. End-to-end tests against a real `python -m app.main` subprocess with
     Flask + UDP receiver on random ports, driven over HTTP and real UDP.

Run with the project venv (Flask installed):
    /tmp/pcapvenv/bin/python tests/selftest.py
or:
    bash tests/run_selftest.sh
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Config  # noqa: E402
from app.pcap import extract_udp_payload, read_pcap  # noqa: E402
from app.pool import CaptureRejected, CaptureManager  # noqa: E402
from app.selfcheck import SelfCheckManager, build_probe, is_probe_payload  # noqa: E402
from app.sender import build_packet, send_burst  # noqa: E402
from app.udp_receiver import UdpReceiver  # noqa: E402

FAILURES: list[str] = []
PASSES = 0


def check(cond: bool, msg: str) -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {msg}")
    else:
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}")


def make_config(n=4, m=4, s=16, port=1):
    return Config(
        n_history=n, m_post=m, slot_total=s, packet_size=128,
        udp_host="127.0.0.1", udp_port=port, web_host="127.0.0.1",
        web_port=port + 1, sample_target_host="127.0.0.1",
    )


def feed(mgr: CaptureManager, count: int, seq_start: int = 1, ts0: float = 1000.0,
         src_base: int = 5000) -> None:
    for i in range(count):
        pkt = build_packet(seq_start + i, size=128)
        mgr.ingest(
            pkt, recv_ts=ts0 + i * 0.01,
            src=("127.0.0.1", src_base + i), dst=("127.0.0.1", 9999),
        )


def pcap_seqs(blob: bytes) -> list[int]:
    seqs = []
    for rec in read_pcap(blob):
        payload = extract_udp_payload(rec.frame)
        if payload[:4] == b"TLM1" and len(payload) >= 8:
            seqs.append(int.from_bytes(payload[4:8], "big"))
    return seqs


# --------------------------------------------------------------------- unit
def run_unit_tests() -> None:
    print("\n=== Part 1: CaptureManager / slot pool (in-process) ===")

    # --- scenario U1: history insufficient -> reject, then accept + order
    cfg = make_config(n=4, m=4, s=8)
    mgr = CaptureManager(cfg)
    feed(mgr, 2)
    try:
        mgr.create_capture()
        check(False, "U1 history<N must be rejected")
    except CaptureRejected as exc:
        check(exc.reason == "HISTORY_INSUFFICIENT", f"U1 history rejection reason={exc.reason}")
    check(mgr.stats()["used_slots"] == 2, "U1 two rolling bodies occupy 2 slots")

    feed(mgr, 2, seq_start=3)
    check(mgr.stats()["rolling_count"] == 4, "U1 rolling reaches N=4")
    cap = mgr.create_capture()
    check(cap is not None, "U1 capture accepted once history is complete")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 4,
          f"U1 ledger after accept: used={st['used_slots']} reserved={st['reserved_slots']}")

    feed(mgr, 4, seq_start=5, ts0=2000.0)
    check(cap.status == "completed", "U1 capture completes after M=4 post packets")
    blob = mgr.pcap_bytes(cap.id)
    recs = read_pcap(blob)
    check(len(recs) == 8, f"U1 PCAP has N+M=8 records (got {len(recs)})")
    check(pcap_seqs(blob) == list(range(1, 9)), f"U1 PCAP order is reception order seqs 1..8 (got {pcap_seqs(blob)})")
    check(blob[:4] == b"\xd4\xc3\xb2\xa1", "U1 PCAP has little-endian pcap magic")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U1 after seal: only rolling N bodies remain counted (used={st['used_slots']})")
    mgr.delete_capture(cap.id)
    check(mgr.list_captures() == [], "U1 completed capture deleted")

    # --- scenario U2: overlapping captures share one body -> one slot
    cfg2 = make_config(n=4, m=4, s=16)
    m2 = CaptureManager(cfg2)
    feed(m2, 4)
    a = m2.create_capture()
    b = m2.create_capture()  # same frozen history, fully overlapping
    check(a.history_pids == b.history_pids, "U2 overlapping captures freeze the same N packets")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
          f"U2 two accepts: used=4 (shared history) reserved=8 (2xM) got {st['used_slots']}/{st['reserved_slots']}")

    feed(m2, 2, seq_start=5, ts0=2000.0)
    st = m2.stats()
    check(st["used_slots"] == 6,
          f"U2 after 2 shared post packets unique bodies=6 (two captures share them) got {st['used_slots']}")
    check(st["reserved_slots"] == 4, f"U2 remaining quotas 2+2=4 got {st['reserved_slots']}")
    # Each capture references 6 packet occurrences already, but only 6 bodies exist.
    total_refs = len(a.history_pids) + len(a.post_pids) + len(b.history_pids) + len(b.post_pids)
    check(total_refs == 12 and len(m2._bodies) == 6,
          f"U2 12 capture/rolling? capture refs=12 map to 6 unique bodies (bodies={len(m2._bodies)})")

    feed(m2, 2, seq_start=7, ts0=3000.0)
    check(a.status == "completed" and b.status == "completed", "U2 both overlapped captures complete")
    pa, pb = m2.pcap_bytes(a.id), m2.pcap_bytes(b.id)
    check(pcap_seqs(pa) == list(range(1, 9)), "U2 capture A PCAP order 1..8")
    check(pcap_seqs(pb) == list(range(1, 9)), "U2 capture B PCAP order 1..8")
    check(pa == pb, "U2 shared identical bodies produce byte-identical PCAPs")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U2 post-completion pool back to rolling N=4 (used={st['used_slots']})")

    # --- scenario U3: full-segment rejection, accepted captures keep going
    cfg3 = make_config(n=4, m=4, s=12)
    m3 = CaptureManager(cfg3)
    feed(m3, 4)
    ca = m3.create_capture()   # 4 + 0 + 4 = 8 <= 12
    cb = m3.create_capture()   # 4 + 4 + 4 = 12 <= 12
    rejected = None
    try:
        m3.create_capture()    # 4 + 8 + 4 = 16 > 12
    except CaptureRejected as exc:
        rejected = exc
    check(rejected is not None and rejected.reason == "SLOTS_FULL",
          f"U3 third overlapping capture rejected SLOTS_FULL (got {getattr(rejected, 'reason', None)})")
    if rejected:
        d = rejected.details
        check(d["used_slots"] == 4 and d["reserved_slots"] == 8 and d["slot_total"] == 12,
              f"U3 rejection details carry ledger: {d}")
    check(len(m3.list_captures()) == 2 and m3.rejected_count == 1,
          "U3 rejected capture not recorded; accepted two remain")

    feed(m3, 4, seq_start=5, ts0=2000.0)
    check(ca.status == "completed" and cb.status == "completed",
          "U3 accepted captures complete normally after the rejection")
    check(len(read_pcap(m3.pcap_bytes(ca.id))) == 8, "U3 accepted capture A PCAP intact")
    check(m3.total_received == 8, "U3 rolling reception counted all 8 packets")

    feed(m3, 3, seq_start=9, ts0=4000.0)
    st = m3.stats()
    rolling_seqs = [p["seq"] for p in st["rolling"]]
    check(rolling_seqs == [8, 9, 10, 11],
          f"U3 rolling keeps sliding to latest N after completion/rejection (got {rolling_seqs})")
    check(st["used_slots"] + st["reserved_slots"] <= cfg3.slot_total,
          "U3 invariant used+reserved <= S holds")


# ---------------------------------------------------------------- selfcheck unit
class _FakeObserver:
    """Records probe classification calls, simulating the manager hook."""

    def __init__(self):
        self.pool_calls = 0
        self.read_calls = 0

    def observe_pool(self, data, ts=None):
        if is_probe_payload(data):
            self.pool_calls += 1
            return True
        return False

    def observe_read(self, data, ts=None):
        if is_probe_payload(data):
            self.read_calls += 1
            return True
        return False


class _FakeConfig:
    def __init__(self, n, m, s):
        self.n_history, self.m_post, self.slot_total = n, m, s

    def public(self):
        return {"n_history": self.n_history, "m_post": self.m_post,
                "slot_total": self.slot_total}


def run_selfcheck_unit_tests() -> None:
    print("\n=== Part 1b: self-check probe isolation (in-process) ===")

    # S1: a probe datagram is classified at the pool point and never stored.
    cfg = _FakeConfig(n=4, m=4, s=16)
    mgr = CaptureManager(cfg)
    obs = _FakeObserver()
    mgr.selfcheck = obs
    for i in range(4):
        mgr.ingest(build_packet(1 + i, size=128), recv_ts=1000 + i,
                  src=("127.0.0.1", 5000), dst=("127.0.0.1", 9999))
    before = mgr.stats()
    result = mgr.ingest(build_probe(0x1234), recv_ts=1010,
                        src=("127.0.0.1", 5001), dst=("127.0.0.1", 9999))
    after = mgr.stats()
    check(result is None, "S1 ingest returns None for a probe datagram")
    check(obs.pool_calls == 1 and obs.read_calls == 0,
          f"S1 probe reaches exactly the pool hook (pool={obs.pool_calls})")
    check(after["total_received"] == before["total_received"] == 4,
          f"S1 probe is not counted as telemetry (total={after['total_received']})")
    check(after["probe_received"] == 1, "S1 probe is counted separately as probe_received")
    check(after["rolling_count"] == 4 and
          [p["seq"] for p in after["rolling"]] == [1, 2, 3, 4],
          f"S1 probe does not enter the rolling window ({[p['seq'] for p in after['rolling']]})")
    check(after["used_slots"] == before["used_slots"] == 4,
          "S1 probe allocates no slot body")

    # S2: a probe sent during a collecting capture does not advance it or
    #     appear in its PCAP.
    cap = mgr.create_capture()
    mgr.ingest(build_packet(5, size=128), recv_ts=2000,
               src=("127.0.0.1", 5000), dst=("127.0.0.1", 9999))
    mgr.ingest(build_probe(0xBEEF), recv_ts=2001,
               src=("127.0.0.1", 5000), dst=("127.0.0.1", 9999))
    check(len(cap.post_pids) == 1,
          f"S2 probe between post packets does not fill the capture quota (got {len(cap.post_pids)})")
    feed(mgr, 3, seq_start=6, ts0=3000.0)
    check(cap.status == "completed", "S2 capture completes with exactly M business packets")
    seqs = pcap_seqs(mgr.pcap_bytes(cap.id))
    check(seqs == [1, 2, 3, 4, 5, 6, 7, 8],
          f"S2 PCAP contains only business packets in order (got {seqs})")

    # S3: non-probe traffic with the sample magic still counts as business.
    mgr.ingest(build_packet(9, size=128), recv_ts=4000,
               src=("127.0.0.1", 5000), dst=("127.0.0.1", 9999))
    check(mgr.stats()["probe_received"] == 2 and mgr.total_received == 9,
          "S3 only TLMP-magic payloads are treated as probes")


def run_selfcheck_stage_unit_tests() -> None:
    print("\n=== Part 1c: self-check stage clocks (in-process) ===")

    # S4: a probe whose pool point happens after the deadline is a pool-stage
    #     timeout even though the read point was in time.
    port = free_port()
    cfg = make_config(n=4, m=4, s=16, port=port)
    mgr = CaptureManager(cfg)
    sc = SelfCheckManager(cfg)
    rx = UdpReceiver(mgr, "127.0.0.1", port).start()
    mgr.selfcheck = sc
    held = threading.Event()
    release = threading.Event()

    def hold_lock():
        with mgr.lock:
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold_lock, daemon=True)
    t.start()
    held.wait(2)
    cid = sc.submit(wait_ms=300)["id"]
    time.sleep(0.75)
    mid = sc.get(cid)
    check(mid["status"] == "timeout" and mid["timeout_stage"] == "pool",
          f"S4 blocked pool point times out at the pool stage (got {mid['status']}/{mid['timeout_stage']})")
    check(mid["sent_at"] is not None and mid["read_at"] is not None,
          "S4 probe was really emitted and really read before the pool delay")
    check(mid["adopted"] is False and mid["adopted_probe_sent_at"] is None,
          "S4 timed-out probe is not adopted even though it was sent")
    check(mid["sent_at"] is not None,
          "S4 the actually sent probe timestamp is still shown for diagnosis")
    release.set()
    t.join()
    time.sleep(0.2)
    late = sc.get(cid)
    check(late["late_pool_at"] is not None and late["status"] == "timeout",
          f"S4 late pool arrival is recorded for diagnosis but stays a failure "
          f"(late_pool_at={late['late_pool_at']})")
    late_stats = mgr.stats()
    check(late_stats["total_received"] == 0 and late_stats["probe_received"] == 1,
          f"S4 late probe never becomes a business packet "
          f"(total={late_stats['total_received']} probe={late_stats['probe_received']})")
    rx.stop()
    sc.stop()

    # S5: a probe with no listener times out at the read stage.
    dead = make_config(n=4, m=4, s=16, port=1)
    sc5 = SelfCheckManager(dead)
    cid5 = sc5.submit(wait_ms=250)["id"]
    time.sleep(0.6)
    got = sc5.get(cid5)
    check(got["status"] == "timeout" and got["timeout_stage"] == "read",
          f"S5 unread probe times out at the read stage (got {got['status']}/{got['timeout_stage']})")
    check(got["sent_at"] is not None and got["read_at"] is None,
          "S5 read stage timeout distinguishes sent-but-never-read")
    sc5.stop()


# --------------------------------------------------------------------- e2e
def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method: str, url: str, body=None, timeout: float = 10.0):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def run_e2e_tests() -> None:
    print("\n=== Part 2: real Flask + UDP subprocess (HTTP & wire) ===")
    try:
        import flask  # noqa: F401
    except ImportError:
        print("  [SKIP] flask not importable in this interpreter; e2e skipped")
        return

    web_port = free_port()
    udp_port = free_port()
    base = f"http://127.0.0.1:{web_port}"
    log_path = Path(tempfile.gettempdir()) / "pcap-selftest-server.log"
    env = dict(os.environ)
    env.update({
        "N_HISTORY": "4", "M_POST": "4", "SLOT_TOTAL": "12",
        "PACKET_SIZE": "128",
        "WEB_HOST": "127.0.0.1", "WEB_PORT": str(web_port),
        "UDP_HOST": "127.0.0.1", "UDP_PORT": str(udp_port),
        "PYTHONPATH": str(ROOT) + os.pathsep + env.get("PYTHONPATH", ""),
        "PYTHONUNBUFFERED": "1",
    })

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"], cwd=str(ROOT), env=env,
        stdout=log_f, stderr=subprocess.STDOUT,
    )
    try:
        # wait for HTTP
        up = False
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                status, raw = http("GET", f"{base}/api/config")
                if status == 200:
                    cfg = json.loads(raw)["config"]
                    up = True
                    break
            except OSError:
                pass
            time.sleep(0.3)
        if not up:
            log_f.flush()
            print(log_path.read_text(errors="replace")[-4000:])
            check(False, "e2e server became ready")
            return
        check(cfg["n_history"] == 4 and cfg["m_post"] == 4 and cfg["slot_total"] == 12
              and cfg["udp_port"] == udp_port,
              f"e2e /api/config reflects startup env N=4 M=4 S=12 udp={udp_port}")

        def stats():
            status, raw = http("GET", f"{base}/api/stats")
            assert status == 200, raw
            return json.loads(raw)["stats"]

        def wait_stats(pred, timeout=20.0, label="condition"):
            end = time.time() + timeout
            last = None
            while time.time() < end:
                last = stats()
                if pred(last):
                    return last
                time.sleep(0.15)
            raise AssertionError(f"timed out waiting for {label}; last={json.dumps(last, ensure_ascii=False)[:800]}")

        def post_capture():
            status, raw = http("POST", f"{base}/api/captures", {})
            return status, json.loads(raw)

        # E1: history insufficient via HTTP
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E1 empty-history capture -> 409 HISTORY_INSUFFICIENT (status={status})")

        # E2: feed 2 -> still insufficient
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=1, size=128)
        wait_stats(lambda s: s["rolling_count"] == 2, label="rolling=2")
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E2 rolling=2<N=4 capture rejected (status={status}, reason={body.get('reason')})")

        # E3: feed 2 more -> accept two overlapping captures
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=3, size=128)
        wait_stats(lambda s: s["rolling_count"] == 4 and s["total_received"] == 4,
                   label="rolling=4")
        status_a, body_a = post_capture()
        check(status_a == 201 and body_a["ok"], f"E3 capture A accepted (status={status_a})")
        id_a = body_a["capture"]["id"]
        status_b, body_b = post_capture()
        check(status_b == 201 and body_b["ok"], f"E3 overlapping capture B accepted (status={status_b})")
        id_b = body_b["capture"]["id"]
        st = stats()
        check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
              f"E3 live ledger used=4 reserved=8 after two overlaps (got {st['used_slots']}/{st['reserved_slots']})")

        # E4: third capture -> full segment rejection
        status_c, body_c = post_capture()
        check(status_c == 409 and body_c.get("reason") == "SLOTS_FULL",
              f"E4 third overlap -> 409 SLOTS_FULL (status={status_c} reason={body_c.get('reason')})")
        check(body_c.get("details", {}).get("slot_total") == 12,
              f"E4 rejection details include slot ledger: {body_c.get('details')}")
        st = stats()
        check(st["rejected_count"] >= 2 and st["last_rejection"]["reason"] == "SLOTS_FULL",
              "E4 rejection counted and exposed in stats")

        # E5: send the M=4 post packets -> A and B complete, PCAP order verified
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=5, size=128)
        done = wait_stats(
            lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_a) == "completed"
            and {c["id"]: c["status"] for c in s["captures"]}.get(id_b) == "completed",
            label="A and B completed",
        )
        check(done["used_slots"] + done["reserved_slots"] <= 12,
              f"E5 invariant used+reserved<=S after completion ({done['used_slots']}+{done['reserved_slots']})")
        check(done["used_slots"] == 4 and done["reserved_slots"] == 0,
              f"E5 sealed captures release body refs; rolling N=4 remains (used={done['used_slots']})")

        st_a, raw_a = http("GET", f"{base}/api/captures/{id_a}/pcap")
        st_b, raw_b = http("GET", f"{base}/api/captures/{id_b}/pcap")
        check(st_a == 200 and raw_a[:4] == b"\xd4\xc3\xb2\xa1", "E6 download A PCAP 200 with pcap magic")
        check(st_b == 200, "E6 download B PCAP 200")
        seqs_a = pcap_seqs(raw_a)
        seqs_b = pcap_seqs(raw_b)
        check(seqs_a == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 A PCAP seqs in real order 1..8 (got {seqs_a})")
        check(seqs_b == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 B PCAP seqs in real order 1..8 (got {seqs_b})")
        check(raw_a == raw_b, "E6 overlapping captures sharing bodies yield identical PCAP bytes")
        recs = read_pcap(raw_a)
        check(all(len(r.frame) == 14 + 20 + 8 + 128 for r in recs),
              "E6 every PCAP record is Ethernet+IPv4+UDP+128B payload")

        # E7: delete flow
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 200, f"E7 delete completed A -> 200 (got {status})")
        status, _ = http("GET", f"{base}/api/captures/{id_a}/pcap")
        check(status == 404, f"E7 deleted A PCAP -> 404 (got {status})")
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 404, f"E7 delete again -> 404 (got {status})")

        # E8: new capture after deletion; deleting a collecting capture is refused
        status_d, body_d = post_capture()
        check(status_d == 201, f"E8 new capture D admitted after A deleted (status={status_d})")
        id_d = body_d["capture"]["id"]
        status, raw_del = http("DELETE", f"{base}/api/captures/{id_d}")
        body_del = json.loads(raw_del)
        check(status == 409 and body_del.get("reason") == "IN_PROGRESS",
              f"E8 deleting collecting D -> 409 IN_PROGRESS (got {status}/{body_del.get('reason')})")

        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=9, size=128)
        wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_d) == "completed",
                   label="D completed")
        _, raw_d = http("GET", f"{base}/api/captures/{id_d}/pcap")
        seqs_d = pcap_seqs(raw_d)
        check(seqs_d == [5, 6, 7, 8, 9, 10, 11, 12],
              f"E8 D freezes current rolling [5..8] then post [9..12] (got {seqs_d})")

        status, _ = http("DELETE", f"{base}/api/captures/{id_b}")
        check(status == 200, "E8 delete B -> 200")
        status, _ = http("DELETE", f"{base}/api/captures/{id_d}")
        check(status == 200, "E8 delete D -> 200")

        # E9: in-page sample sender endpoint
        status, raw_sample = http("POST", f"{base}/api/sample/send",
                                  {"count": 3, "interval_ms": 5, "size": 128})
        body = json.loads(raw_sample)
        check(status == 202 and body.get("ok"), f"E9 web sample burst accepted (status={status})")
        job_id = body["job"]["id"]

        def job_done():
            st, raw_jobs = http("GET", f"{base}/api/sample/jobs")
            jobs = {j["id"]: j for j in json.loads(raw_jobs)["jobs"]}
            return jobs.get(job_id, {}).get("status") == "done"

        wait_stats(lambda s: True, timeout=1)  # small flush
        end = time.time() + 10
        while time.time() < end and not job_done():
            time.sleep(0.2)
        check(job_done(), "E9 web-triggered sample job finished")
        final = wait_stats(lambda s: s["total_received"] == 15, timeout=10,
                           label="all 15 datagrams ingested")
        check(final["total_received"] == 15, f"E9 total received 15 datagrams (got {final['total_received']})")
        check(final["rolling_count"] == 4, "E9 rolling window still exactly N=4")
        check(final["used_slots"] + final["reserved_slots"] <= 12,
              f"E9 final slot invariant holds (used={final['used_slots']} reserved={final['reserved_slots']})")

        # E10: 404 for unknown capture
        status, _ = http("GET", f"{base}/api/captures/deadbeef/pcap")
        check(status == 404, f"E10 unknown capture download -> 404 (got {status})")

        # E11: two near-concurrent self-checks share the send quota (>=1 s apart)
        sc_before = stats()

        def sc_stats():
            st, raw_sc = http("GET", f"{base}/api/selfcheck")
            assert st == 200, raw_sc
            return json.loads(raw_sc)["selfcheck"]

        def wait_check(check_id, timeout=15.0):
            end = time.time() + timeout
            while time.time() < end:
                got = sc_stats()
                for c in got["checks"]:
                    if c["id"] == check_id and c["status"] in (
                            "passed", "timeout", "error"):
                        return c
                time.sleep(0.1)
            raise AssertionError(f"self-check {check_id} did not finish")

        st1, raw1 = http("POST", f"{base}/api/selfcheck", {"wait_ms": 1500})
        st2, raw2 = http("POST", f"{base}/api/selfcheck", {"wait_ms": 1500})
        check(st1 == 202 and st2 == 202, f"E11 two concurrent checks accepted (202,202)")
        c1 = json.loads(raw1)["check"]
        c2 = json.loads(raw2)["check"]
        check(c1["status"] == "waiting_send" and c2["status"] == "waiting_send",
              f"E11 both admitted into the send queue (got {c1['status']}/{c2['status']})")
        done1 = wait_check(c1["id"])
        done2 = wait_check(c2["id"])
        check(done1["status"] == "passed" and done2["status"] == "passed",
              f"E11 both probes reached the pool point (got {done1['status']}/{done2['status']})")
        check(done2["sent_at"] - done1["sent_at"] >= 1.0,
              f"E11 adjacent real sends >= 1 s apart (gap={done2['sent_at'] - done1['sent_at']:.4f}s)")
        check(done2["send_wait_ms"] >= 900,
              f"E11 second check reports waiting for the send quota ({done2['send_wait_ms']} ms)")
        check(done1["adopted_probe_sent_at"] == done1["sent_at"] and
              done2["adopted_probe_sent_at"] == done2["sent_at"],
              "E11 adopted checks expose the probe send timestamp that was actually used")
        check(done1["send_wait_ms"] is not None and done1["read_wait_ms"] is not None
              and done1["pool_wait_ms"] is not None,
              f"E11 per-stage elapsed times exposed: send={done1['send_wait_ms']} "
              f"read={done1['read_wait_ms']} pool={done1['pool_wait_ms']}")

        # Probes must not perturb business accounting.
        after_sc = stats()
        check(after_sc["total_received"] == sc_before["total_received"],
              f"E11 probes not counted as telemetry ({sc_before['total_received']} -> {after_sc['total_received']})")
        check(after_sc["probe_received"] == 2,
              f"E11 two probes counted separately (probe_received={after_sc['probe_received']})")
        check(after_sc["rolling_count"] == sc_before["rolling_count"],
              "E11 probes do not enter the rolling window")
        check(after_sc["used_slots"] == sc_before["used_slots"] and
              after_sc["reserved_slots"] == sc_before["reserved_slots"],
              f"E11 probes allocate no slots (used={after_sc['used_slots']}/reserved={after_sc['reserved_slots']})")

        # E12: short wait budget expires while queued behind the send quota.
        st3, raw3 = http("POST", f"{base}/api/selfcheck", {"wait_ms": 100})
        check(st3 == 202, "E12 short-budget check admitted")
        c3 = json.loads(raw3)["check"]
        done3 = wait_check(c3["id"], timeout=5)
        check(done3["status"] == "timeout" and done3["timeout_stage"] == "send",
              f"E12 short check times out at the send stage (got {done3['status']}/{done3['timeout_stage']})")
        check(done3["sent_at"] is None and done3["adopted"] is False,
              "E12 a check that never actually sent is not adopted")
        st4, raw4 = http("POST", f"{base}/api/selfcheck", {"wait_ms": 1500})
        c4 = json.loads(raw4)["check"]
        done4 = wait_check(c4["id"], timeout=15)
        check(done4["status"] == "passed",
              f"E12 following check still passes after an expired one (got {done4['status']})")
        check(done4["sent_at"] - done2["sent_at"] <= 1.8,
              f"E12 expired check did not consume a send slot "
              f"(gap from last real send={done4['sent_at'] - done2['sent_at']:.4f}s, expected ~1s)")

        # E13: capture frame order is unaffected by probes sent during collection.
        feed_before = stats()
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=13, size=128)
        wait_stats(lambda s: s["total_received"] == feed_before["total_received"] + 4,
                   label="4 business packets before an interleaved probe")
        status_cap, body_cap = post_capture()
        check(status_cap == 201, f"E13 capture admitted (status={status_cap})")
        id_cap = body_cap["capture"]["id"]
        st5, raw5 = http("POST", f"{base}/api/selfcheck", {"wait_ms": 2000})
        c5 = json.loads(raw5)["check"]
        done5 = wait_check(c5["id"], timeout=25)
        check(done5["status"] == "passed",
              f"E13 probe passes while a capture is collecting (got {done5['status']})")
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=17, size=128)

        def cap_status():
            s = stats()
            return {c["id"]: c["status"] for c in s["captures"]}.get(id_cap)

        end = time.time() + 15
        while time.time() < end and cap_status() != "completed":
            time.sleep(0.15)
        check(cap_status() == "completed", "E13 capture completes with M business packets only")
        _, raw_cap = http("GET", f"{base}/api/captures/{id_cap}/pcap")
        seqs_cap = pcap_seqs(raw_cap)
        check(seqs_cap == [13, 14, 15, 16, 17, 18, 19, 20],
              f"E13 PCAP frame order is business-only, no probe frames (got {seqs_cap})")
        payloads = [extract_udp_payload(r.frame) for r in read_pcap(raw_cap)]
        check(all(p[:4] == b"TLM1" for p in payloads),
              "E13 every captured frame carries business TLM1 payload")
        final_sc = stats()
        check(final_sc["probe_received"] == 4,
              f"E13 four emitted probes tracked separately; the send-expired one never "
              f"hit the wire (probe_received={final_sc['probe_received']})")
        check(final_sc["total_received"] == feed_before["total_received"] + 8,
              f"E13 business counter advanced by exactly 8 (got {final_sc['total_received']})")

        http("DELETE", f"{base}/api/captures/{id_cap}")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_f.close()
        if FAILURES:
            print(f"\n  server log tail ({log_path}):")
            try:
                print("\n".join(log_path.read_text(errors="replace").splitlines()[-25:]))
            except OSError:
                pass


def main() -> int:
    print("=" * 72)
    print("Telemetry capture bench — self-test")
    print(f"python: {sys.executable}")
    print("=" * 72)
    run_unit_tests()
    run_selfcheck_unit_tests()
    run_selfcheck_stage_unit_tests()
    run_e2e_tests()
    print("\n" + "=" * 72)
    print(f"RESULT: {PASSES} checks passed, {len(FAILURES)} failed")
    for f in FAILURES:
        print(f"  FAILED: {f}")
    print("=" * 72)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
