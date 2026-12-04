/* Telemetry capture bench - vanilla JS dashboard */
"use strict";

const $ = (id) => document.getElementById(id);

const els = {
  liveDot: $("live-dot"), udpStatus: $("udp-status"), clock: $("clock"),
  cfgN: $("cfg-n"), cfgM: $("cfg-m"), cfgS: $("cfg-s"), cfgSize: $("cfg-size"), cfgUdp: $("cfg-udp"),
  helpN: $("help-n"), helpM: $("help-m"),
  banner: $("banner"),
  statTotal: $("stat-total"), statRolling: $("stat-rolling"), statRollingN: $("stat-rolling-n"),
  statUsed: $("stat-used"), statReserved: $("stat-reserved"), statHeadroom: $("stat-headroom"),
  slotText: $("slot-text"), segUsed: $("seg-used"), segReserved: $("seg-reserved"),
  legendUsed: $("legend-used"), legendReserved: $("legend-reserved"), legendFree: $("legend-free"),
  rejectionNote: $("rejection-note"),
  btnCapture: $("btn-capture"), captureHint: $("capture-hint"),
  senderForm: $("sender-form"), sendCount: $("send-count"), sendInterval: $("send-interval"),
  sendSize: $("send-size"), sendJump: $("send-jump"), btnSend: $("btn-send-sample"),
  sampleStatus: $("sample-status"),
  selfcheckForm: $("selfcheck-form"), selfcheckWait: $("selfcheck-wait"),
  btnSelfcheck: $("btn-selfcheck"), selfcheckStatus: $("selfcheck-status"),
  selfcheckMeta: $("selfcheck-meta"), selfcheckTbody: $("selfcheck-tbody"),
  rollingTbody: $("rolling-tbody"), rollingMeta: $("rolling-meta"),
  capturesTbody: $("captures-tbody"),
};

let bannerTimer = null;
function showBanner(kind, text, stickyMs = 6000) {
  els.banner.className = `banner banner-${kind}`;
  els.banner.textContent = text;
  if (bannerTimer) clearTimeout(bannerTimer);
  if (stickyMs > 0) {
    bannerTimer = setTimeout(() => els.banner.classList.add("hidden"), stickyMs);
  }
}
function hideBanner() { els.banner.classList.add("hidden"); }

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function fmtTime(ts) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  const p = (n, l = 2) => String(n).padStart(l, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function fmtBytes(n) {
  if (n == null) return "–";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

async function api(path, options = {}) {
  const resp = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let body = null;
  try { body = await resp.json(); } catch (_) { /* non-json */ }
  return { ok: resp.ok, status: resp.status, body };
}

function renderConfig(cfg) {
  els.cfgN.textContent = cfg.n_history;
  els.cfgM.textContent = cfg.m_post;
  els.cfgS.textContent = cfg.slot_total;
  els.cfgSize.textContent = cfg.packet_size;
  els.cfgUdp.textContent = `${cfg.udp_port}`;
  els.helpN.textContent = cfg.n_history;
  els.helpM.textContent = cfg.m_post;
  if (!els.sendSize.value) els.sendSize.value = cfg.packet_size;
}

function renderStats(stats) {
  const cfg = stats.config;
  renderConfig(cfg);

  els.statTotal.textContent = stats.total_received;
  if (stats.probe_received != null) lastProbeReceived = stats.probe_received;
  els.statRolling.textContent = stats.rolling_count;
  els.statRollingN.textContent = `/ ${cfg.n_history}`;
  els.statUsed.textContent = stats.used_slots;
  els.statReserved.textContent = stats.reserved_slots;
  els.statHeadroom.textContent = stats.admission_headroom;

  const S = cfg.slot_total;
  const usedPct = Math.min(100, (stats.used_slots / S) * 100);
  const reservedPct = Math.min(100 - usedPct, (stats.reserved_slots / S) * 100);
  els.segUsed.style.width = `${usedPct}%`;
  els.segReserved.style.width = `${reservedPct}%`;
  els.slotText.textContent = `已用 ${stats.used_slots} / 预留 ${stats.reserved_slots} / 总槽 ${S}`;
  els.legendUsed.textContent = stats.used_slots;
  els.legendReserved.textContent = stats.reserved_slots;
  els.legendFree.textContent = stats.free_slots;

  if (stats.last_rejection) {
    const r = stats.last_rejection;
    els.rejectionNote.textContent =
      `最近拒绝 #${stats.rejected_count}：${r.reason} @ ${fmtTime(r.at)}`;
  } else {
    els.rejectionNote.textContent = stats.rejected_count ? `累计拒绝 ${stats.rejected_count} 次` : "";
  }

  // rolling table (newest first)
  const rows = [...stats.rolling].reverse();
  els.rollingMeta.textContent = `当前 ${stats.rolling_count}/${cfg.n_history}，最新在上`;
  if (!rows.length) {
    els.rollingTbody.innerHTML = `<tr><td colspan="5" class="empty">尚无报文，先用左侧样例发送器发一批。</td></tr>`;
  } else {
    els.rollingTbody.innerHTML = rows.map((p, i) => `
      <tr>
        <td class="mono" style="color:#7488a8">${i + 1}</td>
        <td class="seq-cell">${p.seq ? "#" + p.seq : "（非样例）"}</td>
        <td class="mono">${p.size} B</td>
        <td class="mono" style="font-size:12px">${escapeHtml(p.src)}</td>
        <td class="mono" style="font-size:12px">${fmtTime(p.ts)}</td>
      </tr>`).join("");
  }

  renderCaptures(stats.captures);

  // capture button hint
  if (stats.rolling_count < cfg.n_history) {
    els.captureHint.textContent =
      `历史不足：滚动窗口 ${stats.rolling_count}/${cfg.n_history}，再收 ${cfg.n_history - stats.rolling_count} 包即可抓包。`;
    els.captureHint.className = "action-hint flash-err";
  } else if (stats.admission_headroom < cfg.m_post) {
    els.captureHint.textContent =
      `历史已齐，但槽位余量不足：准入余量 ${stats.admission_headroom} < 本次 M=${cfg.m_post}，点击将被拒绝（可删除已完成抓包或调大 S 后重启）。`;
    els.captureHint.className = "action-hint flash-err";
  } else {
    const active = stats.captures.filter((c) => c.status === "collecting").length;
    els.captureHint.textContent = active
      ? `历史已齐，可再次点击发起重叠抓包；当前有 ${active} 个抓包进行中。`
      : "准备就绪：点击即冻结最近 N 包并续收 M 包。";
    els.captureHint.className = "action-hint";
  }
}

function renderCaptures(captures) {
  if (!captures.length) {
    els.capturesTbody.innerHTML = `<tr><td colspan="7" class="empty">还没有抓包记录。</td></tr>`;
    return;
  }
  els.capturesTbody.innerHTML = captures.map((c) => {
    const status = c.status === "completed"
      ? `<span class="badge badge-completed">已完成</span>`
      : `<span class="badge badge-collecting">收集中</span>`;
    const progress = c.status === "completed"
      ? `<span class="progress-text">${c.n_history}+${c.m_post}=${c.total_packets} 包</span>`
      : `<span class="mini-progress"><i style="width:${Math.round(c.progress * 100)}%"></i></span>
         <span class="progress-text">${c.collected}/${c.m_post}</span>`;
    const actions = c.can_download
      ? `<div class="row-actions">
           <a class="btn btn-sm btn-download" href="${c.download_url}" download="${escapeHtml(c.pcap_name)}">⬇ 下载 PCAP</a>
           <button class="btn btn-sm btn-delete" data-delete="${c.id}">删除</button>
         </div>`
      : `<div class="row-actions">
           <button class="btn btn-sm btn-delete" data-delete="${c.id}" disabled title="收集中，完成后可删除">删除</button>
         </div>`;
    return `
      <tr>
        <td class="mono">#${String(c.number).padStart(3, "0")}<br><span style="color:#64789c;font-size:11px">${c.id.slice(0, 8)}</span></td>
        <td>${status}</td>
        <td class="mono">N=${c.n_history} + M=${c.m_post}</td>
        <td>${progress}</td>
        <td class="mono" style="font-size:12px">${fmtTime(c.created_at)}</td>
        <td class="mono">${c.status === "completed" ? fmtBytes(c.pcap_size) : "–"}</td>
        <td>${actions}</td>
      </tr>`;
  }).join("");

  els.capturesTbody.querySelectorAll("[data-delete]").forEach((btn) => {
    btn.addEventListener("click", () => deleteCapture(btn.dataset.delete, btn));
  });
}

async function refresh() {
  try {
    const r = await api("/api/stats");
    if (r.ok && r.body && r.body.ok) {
      renderStats(r.body.stats);
      els.liveDot.classList.remove("off");
      els.udpStatus.textContent = `UDP 接收中 · 端口 ${r.body.stats.config.udp_port}`;
    } else {
      els.liveDot.classList.add("off");
      els.udpStatus.textContent = "状态获取失败";
    }
  } catch (_) {
    els.liveDot.classList.add("off");
    els.udpStatus.textContent = "无法连接网页服务";
  }
}

async function createCapture() {
  els.btnCapture.disabled = true;
  try {
    const r = await api("/api/captures", { method: "POST", body: JSON.stringify({}) });
    if (r.ok && r.body && r.body.ok) {
      const c = r.body.capture;
      showBanner("ok",
        `已受理抓包 #${String(c.number).padStart(3, "0")}：冻结最近 ${c.n_history} 包历史，继续接收 ${c.m_post} 包后生成 PCAP。`, 4000);
    } else {
      const b = r.body || {};
      const reasonText = b.reason === "HISTORY_INSUFFICIENT" ? "历史不足，已拒绝"
        : b.reason === "SLOTS_FULL" ? "槽位不足，已拒绝" : "抓包被拒绝";
      showBanner("error", `【${reasonText}】${b.error || r.status}\n${b.details ? JSON.stringify(b.details, null, 0) : ""}`, 12000);
    }
  } catch (e) {
    showBanner("error", `请求失败：${e}`, 8000);
  } finally {
    els.btnCapture.disabled = false;
    await refresh();
  }
}

async function deleteCapture(id, btn) {
  if (!window.confirm("确定删除该已完成抓包及其 PCAP？此操作不可恢复。")) return;
  if (btn) btn.disabled = true;
  try {
    const r = await api(`/api/captures/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (r.ok && r.body && r.body.ok) {
      showBanner("ok", "抓包记录已删除。", 3500);
      if (r.body.stats) renderStats(r.body.stats);
    } else {
      showBanner("error", `删除失败：${(r.body || {}).error || r.status}`, 8000);
      if (btn) btn.disabled = false;
    }
  } catch (e) {
    showBanner("error", `删除请求失败：${e}`, 8000);
  }
}

async function sendSample(ev) {
  ev.preventDefault();
  const payload = {
    count: Number(els.sendCount.value) || 60,
    interval_ms: Number(els.sendInterval.value) || 0,
    size: Number(els.sendSize.value) || 128,
    jump_at: els.sendJump.value ? Number(els.sendJump.value) : null,
  };
  els.btnSend.disabled = true;
  els.sampleStatus.className = "action-hint";
  els.sampleStatus.textContent = "样例发送任务已提交…";
  try {
    const r = await api("/api/sample/send", { method: "POST", body: JSON.stringify(payload) });
    if (r.ok && r.body && r.body.ok) {
      const j = r.body.job;
      els.sampleStatus.textContent =
        `发送任务 ${j.id}：→ ${j.host}:${j.port}，${j.count} 包 × ${j.size}B，间隔 ${j.interval_ms}ms${j.jump_at ? `，第 ${j.jump_at} 包跳变` : ""}。`;
    } else {
      els.sampleStatus.className = "action-hint flash-err";
      els.sampleStatus.textContent = `发送失败：${(r.body || {}).error || r.status}`;
    }
  } catch (e) {
    els.sampleStatus.className = "action-hint flash-err";
    els.sampleStatus.textContent = `发送请求失败：${e}`;
  } finally {
    els.btnSend.disabled = false;
    refresh();
  }
}

function fmtMs(v) {
  if (v == null) return "–";
  return v < 1 ? "<1 ms" : `${v.toFixed(v < 100 ? 1 : 0)} ms`;
}

const SC_STATUS = {
  passed: "通过",
  timeout: "超时",
  error: "发送失败",
  waiting_send: "进行中",
  waiting_read: "进行中",
  waiting_pool: "进行中",
};

let lastProbeReceived = null;

function renderSelfcheck(sc) {
  if (!sc) return;
  els.selfcheckMeta.textContent =
    `→ ${sc.target} · 发包最小间隔 ${sc.min_send_gap_ms} ms · 排队 ${sc.queued}` +
    (lastProbeReceived == null ? "" : ` · 已收探测 ${lastProbeReceived}（不计业务）`);
  const checks = sc.checks || [];
  if (!checks.length) {
    els.selfcheckTbody.innerHTML =
      `<tr><td colspan="8" class="empty">尚未执行自检。</td></tr>`;
    return;
  }
  els.selfcheckTbody.innerHTML = checks.map((c) => {
    let badge;
    if (c.status === "passed") badge = `<span class="badge badge-completed">通过</span>`;
    else if (c.status === "timeout") badge = `<span class="badge badge-timeout">${escapeHtml(c.stage_label)}</span>`;
    else if (c.status === "error") badge = `<span class="badge badge-timeout">发送失败</span>`;
    else badge = `<span class="badge badge-collecting">${escapeHtml(c.stage_label)}</span>`;

    const sent = c.sent_at
      ? `${fmtTime(c.sent_at)}<br><span style="color:#64789c;font-size:11px">${c.adopted ? "已采信" : "发出 · 未采信"}</span>`
      : "尚未发出";

    const timeoutStage = c.status === "timeout" ? c.timeout_stage : null;
    const cell = (stage, v) => {
      const hot = timeoutStage === stage ? ` style="color:var(--err);font-weight:600"` : "";
      return `<span class="mono"${hot}>${fmtMs(v)}</span>`;
    };
    return `
      <tr>
        <td class="mono">#${c.number}</td>
        <td>${badge}</td>
        <td class="mono" style="font-size:12px">${sent}</td>
        <td>${cell("send", c.send_wait_ms)}</td>
        <td>${cell("read", c.read_wait_ms)}</td>
        <td>${cell("pool", c.pool_wait_ms)}</td>
        <td class="mono">${c.status === "passed" || c.status === "timeout" ? fmtMs(c.total_ms) : "–"}</td>
        <td class="mono">${c.wait_ms} ms</td>
      </tr>`;
  }).join("");
}

async function refreshSelfcheck() {
  try {
    const r = await api("/api/selfcheck");
    if (r.ok && r.body && r.body.ok) renderSelfcheck(r.body.selfcheck);
  } catch (_) { /* page-level banner handles connectivity */ }
}

async function startSelfcheck(ev) {
  ev.preventDefault();
  const waitMs = Number(els.selfcheckWait.value) || 1000;
  els.btnSelfcheck.disabled = true;
  els.selfcheckStatus.className = "action-hint";
  els.selfcheckStatus.textContent = `自检已提交（每次等待 ${waitMs} ms），等待发包额度…`;
  try {
    const r = await api("/api/selfcheck", {
      method: "POST",
      body: JSON.stringify({ wait_ms: waitMs }),
    });
    if (r.ok && r.body && r.body.ok) {
      const c = r.body.check;
      els.selfcheckStatus.textContent =
        `自检 #${c.number} 已受理 → ${c.target}；每次等待 ${c.wait_ms} ms。` +
        `相邻实发至少间隔 1 秒，若前面有自检请等待其额度。`;
    } else {
      els.selfcheckStatus.className = "action-hint flash-err";
      els.selfcheckStatus.textContent = `自检被拒绝：${(r.body || {}).error || r.status}`;
    }
  } catch (e) {
    els.selfcheckStatus.className = "action-hint flash-err";
    els.selfcheckStatus.textContent = `自检请求失败：${e}`;
  } finally {
    els.btnSelfcheck.disabled = false;
    refreshSelfcheck();
  }
}

function tickClock() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  els.clock.textContent = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

els.btnCapture.addEventListener("click", createCapture);
els.senderForm.addEventListener("submit", sendSample);
els.selfcheckForm.addEventListener("submit", startSelfcheck);
tickClock();
setInterval(tickClock, 1000);
refresh();
refreshSelfcheck();
setInterval(refresh, 1000);
setInterval(refreshSelfcheck, 800);
