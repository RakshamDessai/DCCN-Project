/* NetShield DNS Dashboard Client — Hardened, Accessible & Offline-Resilient */

const state = {
  logs: [],
  queuedLogs: [],
  paused: false,
  stats: null,
  health: null,
  policies: {},
  rules: [],
  activeTab: "overview",
  ws: null,
  wsRetries: 0,
  wsTimer: null,
  lineChart: null,
  doughnutChart: null,
  rafPending: false,
  dirtyStats: false,
  dirtyLogs: false,
  diagSeq: 0,
  lastModalTrigger: null,
  confirmTimers: new Map(),
};

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString();
}

function showToast(message, tone = "info") {
  const region = document.getElementById("toast-region");
  if (!region) return;
  const tones = {
    info: "bg-slate-800 border-sky-500/50 text-sky-100",
    success: "bg-slate-800 border-emerald-500/50 text-emerald-100",
    warning: "bg-slate-800 border-amber-500/50 text-amber-100",
    error: "bg-slate-900 border-rose-500/60 text-rose-200",
  };
  const toast = document.createElement("div");
  toast.className = `px-4 py-2.5 rounded-xl border text-xs shadow-xl flex items-center justify-between gap-3 ${tones[tone] || tones.info}`;
  toast.innerHTML = `<span>${escapeHtml(message)}</span>`;
  region.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4000);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  let data = null;
  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    data = await res.json().catch(() => null);
  } else {
    const text = await res.text().catch(() => "");
    data = text ? { detail: text } : null;
  }
  if (!res.ok) {
    const detail = data && data.detail ? data.detail : `HTTP ${res.status}`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return data;
}

function requireConfirm(buttonEl, confirmLabel, onConfirm) {
  if (buttonEl.dataset.confirming === "1") {
    clearTimeout(state.confirmTimers.get(buttonEl));
    state.confirmTimers.delete(buttonEl);
    buttonEl.dataset.confirming = "0";
    buttonEl.textContent = buttonEl.dataset.origLabel || confirmLabel;
    onConfirm();
    return;
  }
  buttonEl.dataset.origLabel = buttonEl.textContent.trim();
  buttonEl.dataset.confirming = "1";
  buttonEl.textContent = confirmLabel;
  const timer = setTimeout(() => {
    buttonEl.dataset.confirming = "0";
    buttonEl.textContent = buttonEl.dataset.origLabel;
    state.confirmTimers.delete(buttonEl);
  }, 3500);
  state.confirmTimers.set(buttonEl, timer);
}

function actionBadge(action) {
  const styles = {
    BLOCKED: "bg-rose-500/15 text-rose-200 border-rose-500/45",
    BLOCK_PAGE: "bg-amber-500/15 text-amber-200 border-amber-500/45 border-dashed",
    CACHED: "bg-emerald-500/15 text-emerald-200 border-emerald-500/45 border-dashed",
    ALLOWED: "bg-sky-500/15 text-sky-200 border-sky-500/45",
    MALFORMED: "bg-orange-500/15 text-orange-200 border-orange-500/45",
    ERROR: "bg-red-500/20 text-red-200 border-red-500/50",
  };
  const dots = {
    BLOCKED: "bg-rose-400",
    BLOCK_PAGE: "bg-amber-400 rotate-45",
    CACHED: "bg-emerald-400",
    ALLOWED: "bg-sky-400",
    MALFORMED: "bg-orange-400 rotate-45",
    ERROR: "bg-red-400 rotate-45",
  };
  const cls = styles[action] || "bg-slate-700 text-slate-200 border-slate-600";
  const dotCls = dots[action] || "bg-slate-400";
  return `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border mono ${cls}"><span aria-hidden="true" class="w-1.5 h-1.5 rounded-sm ${dotCls}"></span>${escapeHtml(action)}</span>`;
}

// --- Tabs (WAI-ARIA + Hash Persistence) ---
const TAB_ORDER = ["overview", "logs", "devices", "rules", "diagnostics"];

function switchTab(target, updateHash = true) {
  if (!TAB_ORDER.includes(target)) target = "overview";
  state.activeTab = target;
  if (updateHash && window.location.hash !== `#${target}`) {
    history.replaceState(null, "", `#${target}`);
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const isActive = btn.dataset.tab === target;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
    btn.setAttribute("tabindex", isActive ? "0" : "-1");
  });

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${target}`);
  });

  if (target === "overview") {
    if (state.stats) renderStats(state.stats);
    if (state.lineChart) state.lineChart.resize();
    if (state.doughnutChart) state.doughnutChart.resize();
  } else if (target === "logs") {
    renderQueryLogs();
  } else if (target === "devices") {
    loadPolicies();
  } else if (target === "rules") {
    loadRules();
  }
}

document.querySelectorAll(".tab-btn").forEach((btn, idx) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  btn.addEventListener("keydown", (e) => {
    let nextIdx = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % TAB_ORDER.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + TAB_ORDER.length) % TAB_ORDER.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = TAB_ORDER.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const nextBtn = document.getElementById(`tab-btn-${TAB_ORDER[nextIdx]}`);
      switchTab(TAB_ORDER[nextIdx]);
      if (nextBtn) nextBtn.focus();
    }
  });
});

window.addEventListener("hashchange", () => {
  const hashTab = window.location.hash.replace("#", "");
  if (TAB_ORDER.includes(hashTab)) switchTab(hashTab, false);
});

// --- Charts (Offline-Guarded with SVG/HTML Fallback) ---
function initCharts() {
  if (typeof Chart === "undefined") {
    return;
  }
  Chart.defaults.font.family = 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';
  Chart.defaults.font.size = 12;
  const lineCtx = document.getElementById("traffic-line-chart");
  const doughCtx = document.getElementById("breakdown-doughnut-chart");
  if (!lineCtx || !doughCtx) return;

  lineCtx.classList.remove("hidden");
  doughCtx.classList.remove("hidden");

  state.lineChart = new Chart(lineCtx, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "Total Queries",
          data: [],
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56, 189, 248, 0.14)",
          pointStyle: "circle",
          pointRadius: 3.5,
          fill: true,
          tension: 0.3,
        },
        {
          label: "Blocked Queries",
          data: [],
          borderColor: "#f43f5e",
          backgroundColor: "rgba(244, 63, 94, 0.14)",
          borderDash: [5, 4],
          pointStyle: "triangle",
          pointRadius: 4.5,
          fill: true,
          tension: 0.3,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: { legend: { labels: { color: "#e2e8f0" } } },
      scales: {
        x: { ticks: { color: "#cbd5e1", font: { size: 12 } }, grid: { color: "rgba(51,65,85,0.4)" } },
        y: { beginAtZero: true, ticks: { color: "#cbd5e1", precision: 0, font: { family: 'ui-monospace, Consolas, monospace', size: 12 } }, grid: { color: "rgba(51,65,85,0.4)" } },
      },
    },
  });

  state.doughnutChart = new Chart(doughCtx, {
    type: "doughnut",
    data: {
      labels: ["Allowed (Upstream)", "Cached", "Blocked"],
      datasets: [
        {
          data: [0, 0, 0],
          backgroundColor: ["#38bdf8", "#10b981", "#f43f5e"],
          borderColor: "#1e293b",
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: { legend: { position: "bottom", labels: { color: "#e2e8f0" } } },
    },
  });
}

function renderFallbackCharts(stats) {
  const timeline = stats.timeline || [];
  const lineFallback = document.getElementById("line-chart-fallback");
  if (!state.lineChart && lineFallback) {
    if (timeline.length) {
      lineFallback.classList.remove("hidden");
      const maxTotal = Math.max(...timeline.map((t) => t.total), 1);
      lineFallback.innerHTML = timeline
        .slice(-10)
        .map((t) => {
          const totPct = Math.round((t.total / maxTotal) * 100);
          const blkPct = Math.round((t.blocked / maxTotal) * 100);
          return `
            <div class="text-xs space-y-1">
              <div class="flex justify-between mono text-slate-300">
                <span>${escapeHtml(t.bucket)}</span>
                <span>${t.total} total / ${t.blocked} blocked</span>
              </div>
              <div class="w-full h-2 rounded bg-slate-900 overflow-hidden flex">
                <div class="bg-sky-400 h-full" style="width:${totPct}%"></div>
              </div>
              <div class="w-full h-1.5 rounded bg-slate-900 overflow-hidden">
                <div class="bg-rose-500 h-full" style="width:${blkPct}%"></div>
              </div>
            </div>`;
        })
        .join("");
    } else {
      lineFallback.classList.add("hidden");
    }
  }

  const doughFallback = document.getElementById("doughnut-chart-fallback");
  if (!state.doughnutChart && doughFallback) {
    const allowed = stats.allowed_queries ?? 0;
    const cached = stats.cached_queries ?? 0;
    const blocked = stats.blocked_queries ?? 0;
    const sum = allowed + cached + blocked;
    if (sum > 0) {
      doughFallback.classList.remove("hidden");
      const rows = [
        ["Allowed (Upstream)", allowed, "bg-sky-400"],
        ["Cached", cached, "bg-emerald-400"],
        ["Blocked", blocked, "bg-rose-500"],
      ];
      doughFallback.innerHTML = rows
        .map(([lbl, val, color]) => {
          const pct = Math.round((val / sum) * 100);
          return `
            <div>
              <div class="flex justify-between text-xs mb-1">
                <span class="text-slate-200">${lbl}</span>
                <span class="mono text-slate-300">${val} (${pct}%)</span>
              </div>
              <div class="w-full h-2 rounded-full bg-slate-900 overflow-hidden">
                <div class="${color} h-full" style="width:${pct}%"></div>
              </div>
            </div>`;
        })
        .join("");
    } else {
      doughFallback.classList.add("hidden");
    }
  }
}

// --- Protection UI State ---
function applyProtectionUI(enabled) {
  const toggle = document.getElementById("protection-toggle");
  const label = document.getElementById("protection-label");
  const banner = document.getElementById("paused-banner");
  if (toggle) toggle.checked = Boolean(enabled);
  if (label) {
    label.textContent = enabled ? "Protection Active" : "Protection Paused";
    label.className = enabled
      ? "text-xs font-medium text-emerald-300"
      : "text-xs font-medium text-amber-300";
  }
  if (banner) {
    banner.classList.toggle("hidden", Boolean(enabled));
  }
}

// --- Render Stats & Charts ---
function renderStats(stats) {
  if (!stats) return;
  state.stats = stats;

  const total = stats.total_queries ?? 0;
  const blocked = stats.blocked_queries ?? 0;
  const allowed = stats.allowed_queries ?? 0;
  const cached = stats.cached_queries ?? 0;

  document.getElementById("kpi-total").textContent = Number(total).toLocaleString();
  document.getElementById("kpi-allowed").textContent = `${Number(allowed).toLocaleString()} upstream`;
  document.getElementById("kpi-blocked").textContent = Number(blocked).toLocaleString();
  document.getElementById("kpi-blocked-pct").textContent = `${(stats.blocked_pct ?? 0).toFixed(1)}%`;
  document.getElementById("kpi-cache-pct").textContent = `${(stats.cache_hit_pct ?? 0).toFixed(1)}%`;
  const cacheCount = Number(stats.cache?.size ?? 0);
  document.getElementById("kpi-cache-size").textContent = `${cacheCount.toLocaleString()} ${cacheCount === 1 ? "entry" : "entries"}`;
  document.getElementById("kpi-latency").textContent = `${(stats.avg_latency_ms ?? 0).toFixed(2)} ms`;
  document.getElementById("kpi-rules-count").textContent = `${Number(stats.lists?.total_active_blocked ?? 0).toLocaleString()} domains`;

  if (typeof stats.protection_enabled === "boolean") {
    applyProtectionUI(stats.protection_enabled);
  }

  if (state.activeTab !== "overview") return;

  const timeline = stats.timeline || [];
  const lineEmpty = document.getElementById("line-chart-empty");
  if (lineEmpty) lineEmpty.classList.toggle("hidden", timeline.length > 0);

  if (state.lineChart) {
    state.lineChart.data.labels = timeline.map((t) => t.bucket);
    state.lineChart.data.datasets[0].data = timeline.map((t) => t.total);
    state.lineChart.data.datasets[1].data = timeline.map((t) => t.blocked);
    state.lineChart.update();
  }

  const doughEmpty = document.getElementById("doughnut-chart-empty");
  const hasCounts = allowed + cached + blocked > 0;
  if (doughEmpty) doughEmpty.classList.toggle("hidden", hasCounts);

  if (state.doughnutChart) {
    state.doughnutChart.data.datasets[0].data = [allowed, cached, blocked];
    state.doughnutChart.update();
  }

  renderFallbackCharts(stats);
  renderTopBlocked(stats.top_blocked || []);
  renderUpstreams(stats.upstreams || []);
}

function renderTopBlocked(items) {
  const container = document.getElementById("top-blocked-list");
  if (!items.length) {
    container.innerHTML = `<p class="text-slate-300 text-sm">No blocked queries yet.</p>`;
    return;
  }
  const maxCount = Math.max(...items.map((i) => i.count), 1);
  container.innerHTML = items
    .map((item, idx) => {
      const pct = Math.round((item.count / maxCount) * 100);
      return `
        <div>
          <div class="flex justify-between text-xs mb-1 gap-2">
            <span class="mono text-slate-100 truncate" title="${escapeHtml(item.domain)}"><span class="text-rose-300/80 mr-1.5">#${idx + 1}</span>${escapeHtml(item.domain)}</span>
            <span class="mono text-rose-300 font-semibold shrink-0">${Number(item.count).toLocaleString()}</span>
          </div>
          <div class="w-full h-1.5 rounded-full bg-rose-950/60 overflow-hidden">
            <div class="h-full bg-rose-500 rounded-full" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderUpstreams(upstreams) {
  const container = document.getElementById("upstream-cards");
  if (!upstreams || !upstreams.length) {
    container.innerHTML = `<p class="py-4 text-xs text-slate-400">No upstream DNS resolvers configured.</p>`;
    return;
  }
  container.innerHTML = upstreams
    .map((u) => {
      let dotCls = "bg-slate-400";
      let badge = `<span class="text-xs px-2 py-0.5 rounded bg-slate-700 text-slate-200 mono">STANDBY</span>`;
      let btn = "";
      if (u.simulated_down || !u.healthy) {
        dotCls = "bg-rose-400 rotate-45";
        badge = `<span class="text-xs px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 border border-rose-500/45 mono">${u.simulated_down ? "SIMULATED DOWN" : "UNREACHABLE"}</span>`;
        if (u.simulated_down) {
          btn = `<button type="button" data-upstream-host="${escapeHtml(u.host)}" data-simulate-down="false" class="upstream-failover-btn text-xs px-3.5 py-2 min-h-[38px] rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white font-medium transition">Restore</button>`;
        }
      } else if (u.active) {
        dotCls = "bg-emerald-400";
        badge = `<span class="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-200 border border-emerald-500/45 mono">ACTIVE</span>`;
        btn = `<button type="button" data-upstream-host="${escapeHtml(u.host)}" data-simulate-down="true" class="upstream-failover-btn text-xs px-3.5 py-2 min-h-[38px] rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/45 text-amber-200 font-medium transition">Simulate Failure</button>`;
      }
      const rtt = u.rtt_ms != null ? `${Number(u.rtt_ms).toFixed(1)} ms` : "-- ms";

      return `
        <div class="py-3 first:pt-1 last:pb-1 flex flex-wrap items-center justify-between gap-3">
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span aria-hidden="true" class="w-2 h-2 rounded-full ${dotCls}"></span>
              <span class="font-semibold text-sm text-slate-50 mono">${escapeHtml(u.host)}</span>
              <span class="text-xs text-slate-300">(${escapeHtml(u.label)})</span>
              ${badge}
            </div>
            <p class="text-xs text-sky-300 mt-0.5 mono pl-4">${rtt}</p>
          </div>
          ${btn}
        </div>
      `;
    })
    .join("");
}

document.getElementById("upstream-cards").addEventListener("click", async (e) => {
  const btn = e.target.closest(".upstream-failover-btn");
  if (!btn) return;
  const host = btn.dataset.upstreamHost;
  const down = btn.dataset.simulateDown === "true";
  btn.disabled = true;
  try {
    const data = await apiFetch("/api/upstreams/simulate-failure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host, down }),
    });
    renderUpstreams(data.upstreams || []);
    showToast(down ? `Simulated failure on ${host}` : `Restored ${host}`, down ? "warning" : "success");
  } catch (err) {
    showToast(`Upstream failover failed: ${err.message}`, "error");
    btn.disabled = false;
  }
});

// --- Live Query Log ---
function renderQueryLogs() {
  if (state.activeTab !== "logs") return;
  const tbody = document.getElementById("query-log-tbody");
  const searchEl = document.getElementById("log-search");
  const filterEl = document.getElementById("log-action-filter");
  const resetBtn = document.getElementById("reset-log-filters-btn");
  const countEl = document.getElementById("log-count-status");

  const search = searchEl.value.trim().toLowerCase();
  const filterAction = filterEl.value;
  sessionStorage.setItem("ns_log_search", searchEl.value);
  sessionStorage.setItem("ns_log_action", filterAction);

  const hasFilters = Boolean(search) || filterAction !== "ALL";
  resetBtn.classList.toggle("hidden", !hasFilters);

  const filtered = state.logs.filter((row) => {
    if (filterAction !== "ALL" && row.action !== filterAction) return false;
    if (search) {
      const dom = (row.domain || "").toLowerCase();
      const ip = (row.client_ip || "").toLowerCase();
      if (!dom.includes(search) && !ip.includes(search)) return false;
    }
    return true;
  });

  const shown = filtered.slice(0, 120);
  countEl.textContent =
    shown.length === filtered.length
      ? `${filtered.length} ${filtered.length === 1 ? "query" : "queries"}`
      : `Showing ${shown.length} of ${filtered.length}`;

  if (!shown.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="px-4 py-8 text-center text-slate-400 text-xs">${
      hasFilters ? "No DNS queries match your filters." : "Waiting for DNS queries..."
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = shown
    .map(
      (row) => `
      <tr class="query-row cursor-pointer" data-log-id="${row.id}">
        <td class="px-4 py-2.5 text-xs text-slate-300 mono whitespace-nowrap">${formatTime(row.timestamp)}</td>
        <td class="px-4 py-2.5 text-xs text-slate-200 mono whitespace-nowrap">${escapeHtml(row.client_ip)}</td>
        <td class="px-4 py-2.5 text-sm text-slate-50 font-medium mono max-w-xs truncate" title="${escapeHtml(row.domain)}">${escapeHtml(row.domain)}</td>
        <td class="px-4 py-2.5 text-xs text-slate-300 mono">${escapeHtml(row.qtype)}</td>
        <td class="px-4 py-2.5 whitespace-nowrap">${actionBadge(row.action)}</td>
        <td class="px-4 py-2.5 text-xs text-slate-300 mono truncate max-w-xs" title="${escapeHtml(row.upstream || row.reason)}">${escapeHtml(row.upstream || row.reason)}</td>
        <td class="px-4 py-2.5 text-xs text-right text-slate-200 mono whitespace-nowrap">${Number(row.latency_ms || 0).toFixed(2)} ms</td>
        <td class="px-4 py-2 text-right whitespace-nowrap">
          <button type="button" data-inspect-id="${row.id}" aria-label="Inspect packet ${escapeHtml(row.domain)}" class="inspect-packet-btn text-xs font-medium px-3 py-1.5 min-h-[36px] rounded-lg bg-slate-700 hover:bg-sky-700 text-slate-100 transition">
            Inspect
          </button>
        </td>
      </tr>
    `
    )
    .join("");
}

document.getElementById("query-log-tbody").addEventListener("click", (e) => {
  const btn = e.target.closest(".inspect-packet-btn");
  const row = e.target.closest("tr[data-log-id]");
  const trigger = btn || row;
  if (!trigger) return;
  const id = Number(btn ? btn.dataset.inspectId : row.dataset.logId);
  if (id) openPacketModal(id, btn || trigger);
});

document.getElementById("log-search").addEventListener("input", renderQueryLogs);
document.getElementById("log-action-filter").addEventListener("change", renderQueryLogs);
document.getElementById("reset-log-filters-btn").addEventListener("click", () => {
  document.getElementById("log-search").value = "";
  document.getElementById("log-action-filter").value = "ALL";
  renderQueryLogs();
});

document.getElementById("pause-stream-btn").addEventListener("click", () => {
  const btn = document.getElementById("pause-stream-btn");
  state.paused = !state.paused;
  btn.setAttribute("aria-pressed", state.paused ? "true" : "false");
  if (state.paused) {
    btn.textContent = "Resume (0)";
    btn.className = "text-xs px-3 py-2 min-h-[38px] rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 text-amber-200 font-medium transition";
  } else {
    if (state.queuedLogs.length) {
      state.logs = [...state.queuedLogs, ...state.logs].slice(0, 250);
      state.queuedLogs = [];
    }
    btn.textContent = "Pause";
    btn.className = "text-xs px-3 py-2 min-h-[38px] rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 transition";
    renderQueryLogs();
  }
});

// --- Packet Dissector Modal ---
function formatWiresharkDump(rawStr) {
  const text = (rawStr || "").trim();
  if (!text) return "";
  // Backend already sends offset + hex + ASCII; if plain hex arrives, group cleanly
  if (text.includes("|")) return text;
  const clean = text.replace(/\s+/g, "");
  const lines = [];
  for (let i = 0; i < clean.length; i += 32) {
    const chunk = clean.slice(i, i + 32);
    const bytes = chunk.match(/.{1,2}/g) || [];
    const offset = (i / 2).toString(16).padStart(4, "0");
    const left = bytes.slice(0, 8).join(" ").padEnd(23, " ");
    const right = bytes.slice(8).join(" ").padEnd(23, " ");
    const ascii = bytes
      .map((hx) => {
        const code = parseInt(hx, 16);
        return code >= 32 && code <= 126 ? String.fromCharCode(code) : ".";
      })
      .join("");
    lines.push(`${offset}  ${left}  ${right}  |${ascii}|`);
  }
  return lines.join("\n");
}

function closePacketModal() {
  const modal = document.getElementById("packet-modal");
  modal.classList.add("hidden");
  if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === "function") {
    state.lastModalTrigger.focus();
  }
  state.lastModalTrigger = null;
}

async function openPacketModal(logId, triggerEl = null) {
  const modal = document.getElementById("packet-modal");
  const body = document.getElementById("modal-body");
  const sub = document.getElementById("modal-subtitle");
  state.lastModalTrigger = triggerEl || document.activeElement;

  modal.classList.remove("hidden");
  sub.textContent = `Loading Query #${logId}...`;
  body.innerHTML = `<p class="text-xs text-slate-300 py-6 text-center">Loading raw DNS frame...</p>`;
  document.getElementById("modal-close-btn").focus();

  let item = state.logs.find((r) => r.id === logId);
  if (!item || !item.raw_hex) {
    try {
      item = await apiFetch(`/api/logs/${logId}`);
    } catch (err) {
      sub.textContent = `Query #${logId} failed to load`;
      body.innerHTML = `<div class="p-4 rounded-xl bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200">Unable to load packet details: ${escapeHtml(err.message)}</div>`;
      return;
    }
  }
  if (!item) return;

  const h = item.header_fields || {};
  const answers = item.answers || [];
  const ttlText = item.ttl != null ? `${item.ttl}s` : "—";
  const upstreamText = item.upstream || item.reason || "—";
  sub.textContent = `Query #${item.id} | ${item.client_ip} -> ${item.domain} (${item.qtype}) | ${upstreamText}`;

  const flagGrid = [
    ["TX ID", h.transaction_id, "16-bit request/reply matcher"],
    ["Flags", h.flags_raw, "Packed 16-bit header word"],
    ["QR", `${h.qr ?? "—"} (${h.qr === 0 ? "Query" : "Reply"})`, "0=Query, 1=Response"],
    ["Opcode", `${h.opcode ?? "—"} (${h.opcode_name ?? "QUERY"})`, "0=Standard Query"],
    ["AA / TC", `${h.aa ?? "—"} / ${h.tc ?? "—"}`, "Authoritative / Truncated"],
    ["RD / RA", `${h.rd ?? "—"} / ${h.ra ?? "—"}`, "Recursion Desired / Available"],
    ["RCODE", `${h.rcode ?? "—"} (${h.rcode_name ?? "NOERROR"})`, "0=OK, 1=FORMERR, 3=NXDOMAIN"],
    ["QD/AN/NS/AR", `${h.qdcount ?? 0}/${h.ancount ?? 0}/${h.nscount ?? 0}/${h.arcount ?? 0}`, "Section RR counts"],
  ]
    .map(
      ([k, v, hint]) => `
      <div class="bg-slate-950 p-3" title="${escapeHtml(hint)}">
        <div class="text-xs font-medium uppercase tracking-wider text-slate-300">${k}</div>
        <div class="text-sm text-sky-300 mono mt-0.5">${escapeHtml(v ?? "—")}</div>
      </div>`
    )
    .join("");

  const ansHtml = answers.length
    ? answers
        .map(
          (a) =>
            `<div class="flex flex-wrap items-center justify-between gap-2 text-xs mono py-1.5 border-b border-slate-800 last:border-0">
              <span class="text-slate-200 min-w-0 [overflow-wrap:anywhere]">${escapeHtml(a.name)} [${escapeHtml(a.rtype)}]</span>
              <span class="text-emerald-300 min-w-0 [overflow-wrap:anywhere]">${escapeHtml(a.rdata)} (TTL ${a.ttl}s)</span>
            </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-300">No Answer RRs (NXDOMAIN / NODATA / Malformed)</p>`;

  const reqHex = formatWiresharkDump(item.raw_hex);
  const respHex = formatWiresharkDump(item.response_raw_hex);
  const canRule = item.domain && item.domain !== "<malformed>";

  body.innerHTML = `
    <div class="border border-slate-800 rounded-xl overflow-hidden grid grid-cols-2 sm:grid-cols-4 gap-px bg-slate-800">
      <div class="bg-slate-950 p-3">
        <div class="text-xs font-medium uppercase tracking-wider text-slate-300">Status</div>
        <div class="mt-1">${actionBadge(item.action)}</div>
      </div>
      <div class="bg-slate-950 p-3">
        <div class="text-xs font-medium uppercase tracking-wider text-slate-300">Source</div>
        <div class="mt-1 text-xs text-slate-100 mono [overflow-wrap:anywhere]">${escapeHtml(upstreamText)}</div>
      </div>
      <div class="bg-slate-950 p-3">
        <div class="text-xs font-medium uppercase tracking-wider text-slate-300">Latency / TTL</div>
        <div class="mt-1 text-xs text-sky-300 mono">${Number(item.latency_ms || 0).toFixed(2)} ms / ${ttlText}</div>
      </div>
      <div class="bg-slate-950 p-3">
        <div class="text-xs font-medium uppercase tracking-wider text-slate-300">CRC32</div>
        <div class="mt-1 text-xs text-slate-200 mono">${escapeHtml(item.crc32 || "N/A")}</div>
      </div>
    </div>

    ${
      canRule
        ? `<div class="rounded-xl border border-slate-800 bg-slate-950/50 p-3 flex flex-wrap items-center justify-between gap-2">
            <span class="text-xs font-semibold uppercase tracking-wider text-slate-300">Quick Actions</span>
            <div class="flex flex-wrap items-center gap-2">
              <button type="button" data-quick-rule="blacklist" data-domain="${escapeHtml(item.domain)}" class="modal-quick-action text-xs font-medium px-3 py-2 min-h-[38px] rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 transition">
                + Blacklist
              </button>
              <button type="button" data-quick-rule="whitelist" data-domain="${escapeHtml(item.domain)}" class="modal-quick-action text-xs font-medium px-3 py-2 min-h-[38px] rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-200 transition">
                + Whitelist
              </button>
              <button type="button" data-quick-policy="${escapeHtml(item.client_ip)}" class="modal-quick-policy text-xs font-medium px-3 py-2 min-h-[38px] rounded-lg bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-sky-200 transition">
                + Policy (${escapeHtml(item.client_ip)})
              </button>
            </div>
          </div>`
        : ""
    }

    <div>
      <h4 class="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">12-Byte DNS Header (struct.unpack "!HHHHHH")</h4>
      <div class="border border-slate-800 rounded-xl overflow-hidden grid grid-cols-2 sm:grid-cols-4 gap-px bg-slate-800">${flagGrid}</div>
    </div>

    <div>
      <h4 class="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">Question &amp; Answer RRs</h4>
      <div class="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs mono pb-2 border-b border-slate-800">
          <span class="text-slate-50 font-medium min-w-0 [overflow-wrap:anywhere]">${escapeHtml(item.domain)}</span>
          <span class="text-sky-300 shrink-0">QTYPE: ${escapeHtml(item.qtype)} | QCLASS: IN</span>
        </div>
        <div>${ansHtml}</div>
      </div>
    </div>

    <div>
      <div class="flex items-center justify-between mb-2">
        <h4 class="text-xs font-semibold uppercase tracking-wider text-slate-300">Wireshark Hex Dump — Request Frame</h4>
        <button type="button" data-copy-target="modal-req-hex" class="copy-hex-btn text-xs font-medium px-3 py-1.5 min-h-[36px] rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sky-300">Copy Hex</button>
      </div>
      <div class="bg-slate-950 border border-slate-800 rounded-xl overflow-x-auto">
        <div class="px-3 py-1.5 border-b border-slate-800 text-xs text-slate-300 mono whitespace-pre">Offset  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |ASCII|</div>
        <pre id="modal-req-hex" class="p-3 text-xs text-emerald-300 mono whitespace-pre">${escapeHtml(reqHex)}</pre>
      </div>
    </div>

    ${
      respHex
        ? `<details class="bg-slate-950/60 border border-slate-800 rounded-xl p-3">
            <summary class="cursor-pointer text-xs font-semibold uppercase tracking-wider text-slate-300 py-1">
              Response Frame Hex Dump (RCODE ${escapeHtml(item.response_header_fields?.rcode_name || "NOERROR")})
            </summary>
            <div class="mt-3 space-y-2">
              <div class="flex justify-end">
                <button type="button" data-copy-target="modal-resp-hex" class="copy-hex-btn text-xs font-medium px-3 py-1.5 min-h-[36px] rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sky-300">Copy Response Hex</button>
              </div>
              <div class="bg-slate-950 border border-slate-800 rounded-xl overflow-x-auto">
                <div class="px-3 py-1.5 border-b border-slate-800 text-xs text-slate-300 mono whitespace-pre">Offset  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |ASCII|</div>
                <pre id="modal-resp-hex" class="p-3 text-xs text-sky-300 mono whitespace-pre">${escapeHtml(respHex)}</pre>
              </div>
            </div>
          </details>`
        : ""
    }
  `;
}

document.getElementById("modal-body").addEventListener("click", async (e) => {
  const copyBtn = e.target.closest(".copy-hex-btn");
  if (copyBtn) {
    const pre = document.getElementById(copyBtn.dataset.copyTarget);
    if (pre && navigator.clipboard) {
      await navigator.clipboard.writeText(pre.textContent).catch(() => {});
      showToast("Hex dump copied to clipboard", "success");
    }
    return;
  }

  const ruleBtn = e.target.closest(".modal-quick-action");
  if (ruleBtn) {
    const domain = ruleBtn.dataset.domain;
    const rule_type = ruleBtn.dataset.quickRule;
    ruleBtn.disabled = true;
    try {
      await apiFetch("/api/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain, rule_type }),
      });
      showToast(`Added ${domain} to ${rule_type}`, "success");
      refreshStats();
    } catch (err) {
      showToast(`Failed to add rule: ${err.message}`, "error");
      ruleBtn.disabled = false;
    }
    return;
  }

  const polBtn = e.target.closest(".modal-quick-policy");
  if (polBtn) {
    const ip = polBtn.dataset.quickPolicy;
    closePacketModal();
    switchTab("devices");
    document.getElementById("policy-target").value = `${ip}/32`;
    const labelInput = document.getElementById("policy-label");
    labelInput.value = `Device ${ip}`;
    labelInput.focus();
    showToast(`Prefilled policy form for ${ip}/32`, "info");
  }
});

document.getElementById("modal-close-btn").addEventListener("click", closePacketModal);
document.getElementById("packet-modal").addEventListener("click", (e) => {
  if (e.target.id === "packet-modal") closePacketModal();
});

// Global keyboard shortcuts: Esc & Tab trap inside modal (or close setup guide), '/' focuses log search
document.addEventListener("keydown", (e) => {
  const modal = document.getElementById("packet-modal");
  const guide = document.getElementById("setup-guide-panel");
  if (!modal.classList.contains("hidden")) {
    if (e.key === "Escape") {
      e.preventDefault();
      closePacketModal();
      return;
    }
    if (e.key === "Tab") {
      const focusable = Array.from(
        modal.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), summary, [tabindex]:not([tabindex="-1"])')
      ).filter((el) => el.offsetParent !== null);
      if (focusable.length) {
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
      return;
    }
  }
  if (e.key === "Escape" && guide && !guide.classList.contains("hidden")) {
    guide.classList.add("hidden");
    const guideBtn = document.getElementById("setup-guide-btn");
    if (guideBtn) {
      guideBtn.setAttribute("aria-expanded", "false");
      guideBtn.focus();
    }
    return;
  }
  if (
    e.key === "/" &&
    modal.classList.contains("hidden") &&
    !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)
  ) {
    e.preventDefault();
    if (state.activeTab !== "logs") switchTab("logs");
    document.getElementById("log-search").focus();
  }
});

// --- Header Controls ---
async function setProtection(enabled) {
  const prev = !enabled;
  applyProtectionUI(enabled);
  try {
    const data = await apiFetch("/api/protection", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    });
    applyProtectionUI(data.protection_enabled);
    showToast(enabled ? "DNS protection resumed" : "DNS protection paused", enabled ? "success" : "warning");
  } catch (err) {
    applyProtectionUI(prev);
    showToast(`Failed to toggle protection: ${err.message}`, "error");
  }
}

document.getElementById("protection-toggle").addEventListener("change", (e) => {
  setProtection(e.target.checked);
});
document.getElementById("resume-protection-btn").addEventListener("click", () => {
  setProtection(true);
});

document.getElementById("flush-cache-btn").addEventListener("click", (e) => {
  const btn = e.currentTarget;
  requireConfirm(btn, "Confirm?", async () => {
    try {
      const res = await apiFetch("/api/cache/flush", { method: "POST" });
      showToast(`Flushed ${res.evicted ?? 0} cached records`, "success");
      refreshStats();
    } catch (err) {
      showToast(`Flush failed: ${err.message}`, "error");
    }
  });
});

document.getElementById("clear-logs-btn").addEventListener("click", (e) => {
  const btn = e.currentTarget;
  requireConfirm(btn, "Confirm?", async () => {
    try {
      await apiFetch("/api/logs", { method: "DELETE" });
      state.logs = [];
      state.queuedLogs = [];
      renderQueryLogs();
      refreshStats();
      showToast("Query logs cleared", "success");
    } catch (err) {
      showToast(`Clear logs failed: ${err.message}`, "error");
    }
  });
});

document.getElementById("probe-upstreams-btn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = "Probing...";
  try {
    const data = await apiFetch("/api/upstreams/probe", { method: "POST" });
    renderUpstreams(data.upstreams || []);
    showToast("Upstream RTT probe complete", "success");
  } catch (err) {
    showToast(`Upstream probe failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Probe Now";
  }
});

document.getElementById("setup-guide-btn").addEventListener("click", () => {
  const panel = document.getElementById("setup-guide-panel");
  const btn = document.getElementById("setup-guide-btn");
  const isOpen = !panel.classList.contains("hidden");
  panel.classList.toggle("hidden", isOpen);
  btn.setAttribute("aria-expanded", isOpen ? "false" : "true");
});
document.getElementById("setup-guide-close").addEventListener("click", () => {
  document.getElementById("setup-guide-panel").classList.add("hidden");
  document.getElementById("setup-guide-btn").setAttribute("aria-expanded", "false");
});

document.getElementById("copy-dns-btn").addEventListener("click", async () => {
  if (!state.health?.local_ip || !navigator.clipboard) return;
  await navigator.clipboard.writeText(state.health.local_ip).catch(() => {});
  showToast(`Copied DNS IP ${state.health.local_ip}`, "success");
});

// --- Policies ---
async function loadPolicies() {
  try {
    const data = await apiFetch("/api/policies");
    state.policies = {};
    const policies = data.policies || [];
    const tbody = document.getElementById("policies-tbody");
    if (!policies.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="px-4 py-8 text-center text-slate-400 text-xs">No device policies configured.</td></tr>`;
      return;
    }

    const fieldLabels = {
      ad_block: "Ad-Block",
      social_block: "Social Media Block",
      aggressive_mode: "Aggressive Keyword Mode",
      redirect_to_block_page: "Custom Block Page",
    };

    tbody.innerHTML = policies
      .map((p) => {
        state.policies[p.target] = p;
        const chk = (field, val) => `
          <label class="inline-flex items-center justify-center min-w-[44px] min-h-[40px] cursor-pointer rounded-lg hover:bg-slate-700/40">
            <input type="checkbox" ${val ? "checked" : ""}
              data-policy-target="${escapeHtml(p.target)}"
              data-policy-field="${field}"
              aria-label="${fieldLabels[field]} for ${escapeHtml(p.target)}"
              class="policy-field-chk w-5 h-5 accent-sky-500 cursor-pointer" />
          </label>`;
        const delBtn =
          p.target === "0.0.0.0/0"
            ? `<span class="text-xs text-slate-300">Default</span>`
            : `<button type="button" data-delete-policy="${escapeHtml(p.target)}" class="policy-delete-btn text-xs font-medium px-3 py-1.5 min-h-[38px] rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 transition">Delete</button>`;
        return `
          <tr>
            <td class="px-4 py-3 mono text-xs text-white whitespace-nowrap">${escapeHtml(p.target)}</td>
            <td class="px-4 py-3 text-xs text-slate-200 max-w-xs truncate" title="${escapeHtml(p.label)}">${escapeHtml(p.label)}</td>
            <td class="px-4 py-2 text-center">${chk("ad_block", p.ad_block)}</td>
            <td class="px-4 py-2 text-center">${chk("social_block", p.social_block)}</td>
            <td class="px-4 py-2 text-center">${chk("aggressive_mode", p.aggressive_mode)}</td>
            <td class="px-4 py-2 text-center">${chk("redirect_to_block_page", p.redirect_to_block_page)}</td>
            <td class="px-4 py-2 text-right whitespace-nowrap">${delBtn}</td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    showToast(`Failed to load policies: ${err.message}`, "error");
  }
}

document.getElementById("policies-tbody").addEventListener("change", async (e) => {
  const chk = e.target.closest(".policy-field-chk");
  if (!chk) return;
  const target = chk.dataset.policyTarget;
  const field = chk.dataset.policyField;
  const policy = state.policies[target];
  if (!policy) return;
  const prevVal = Boolean(policy[field]);
  const updated = { ...policy, [field]: chk.checked };
  chk.disabled = true;
  try {
    await apiFetch("/api/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(updated),
    });
    state.policies[target] = updated;
    showToast(`Updated ${field.replace(/_/g, " ")} for ${target}`, "success");
  } catch (err) {
    chk.checked = prevVal;
    showToast(`Policy update failed: ${err.message}`, "error");
  } finally {
    chk.disabled = false;
  }
});

document.getElementById("policies-tbody").addEventListener("click", (e) => {
  const btn = e.target.closest(".policy-delete-btn");
  if (!btn) return;
  const target = btn.dataset.deletePolicy;
  requireConfirm(btn, "Confirm?", async () => {
    try {
      await apiFetch(`/api/policies?target=${encodeURIComponent(target)}`, { method: "DELETE" });
      showToast(`Deleted policy ${target}`, "success");
      loadPolicies();
    } catch (err) {
      showToast(`Delete failed: ${err.message}`, "error");
    }
  });
});

document.getElementById("policy-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("policy-error");
  errEl.classList.add("hidden");

  const target = document.getElementById("policy-target").value.trim();
  const label = document.getElementById("policy-label").value.trim() || target;
  if (!target) return;

  // Preserve existing flags if editing an already-registered target
  const existing = state.policies[target];
  const payload = existing
    ? { ...existing, target, label }
    : { target, label, ad_block: true, social_block: false, aggressive_mode: false, redirect_to_block_page: false };

  try {
    await apiFetch("/api/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    document.getElementById("policy-target").value = "";
    document.getElementById("policy-label").value = "";
    showToast(`Saved policy for ${target}`, "success");
    loadPolicies();
  } catch (err) {
    errEl.textContent = `Could not save policy: ${err.message}`;
    errEl.classList.remove("hidden");
  }
});

// --- Custom Rules ---
function renderRulesTable() {
  const tbody = document.getElementById("custom-rules-tbody");
  const filter = (document.getElementById("rule-search")?.value || "").trim().toLowerCase();
  const rules = filter
    ? state.rules.filter((r) => (r.domain || "").toLowerCase().includes(filter))
    : state.rules;

    const typeBadges = {
    blacklist: `<span class="px-2 py-0.5 text-xs font-medium rounded border mono tracking-wider bg-rose-500/15 text-rose-200 border-rose-500/40">BLACKLIST</span>`,
    whitelist: `<span class="px-2 py-0.5 text-xs font-medium rounded border mono tracking-wider bg-emerald-500/15 text-emerald-200 border-emerald-500/40">WHITELIST</span>`,
    social: `<span class="px-2 py-0.5 text-xs font-medium rounded border mono tracking-wider bg-amber-500/15 text-amber-200 border-amber-500/40">SOCIAL</span>`,
  };

  tbody.innerHTML = rules.length
    ? rules
        .map(
          (r) => `
        <tr>
          <td class="px-4 py-2.5 mono text-sm text-slate-50 max-w-xs truncate" title="${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</td>
          <td class="px-4 py-2.5">${typeBadges[r.rule_type] || escapeHtml(r.rule_type)}</td>
          <td class="px-4 py-2.5 text-xs text-slate-300 mono">${formatTime(r.created_at)}</td>
          <td class="px-4 py-2.5 text-right">
            <button type="button" data-remove-domain="${escapeHtml(r.domain)}" class="rule-remove-btn text-xs font-medium px-3 py-1.5 min-h-[38px] rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 transition">Remove</button>
          </td>
        </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="px-4 py-6 text-center text-xs text-slate-400">${
        filter ? "No custom rules match your filter." : "No custom rules added yet."
      }</td></tr>`;
}

async function loadRules() {
  try {
    const data = await apiFetch("/api/rules");
    const c = data.lists || {};
    state.rules = data.custom_rules || [];

    document.getElementById("list-counts-grid").innerHTML = [
      ["Blocklist", c.blocklist ?? 0, "text-rose-400"],
      ["Whitelist", c.whitelist ?? 0, "text-emerald-400"],
      ["Social Profile", c.social_block ?? 0, "text-amber-300"],
      ["Custom Rules", (c.custom_blacklist ?? 0) + (c.custom_whitelist ?? 0) + (c.custom_social ?? 0), "text-sky-400"],
    ]
      .map(
        ([lbl, val, cls]) => `
        <div class="bg-slate-800/95 p-4">
          <div class="text-xs font-medium uppercase tracking-wider text-slate-300">${lbl}</div>
          <div class="text-2xl font-bold mono tabular-nums mt-1 ${cls}">${Number(val).toLocaleString()}</div>
        </div>`
      )
      .join("");

    renderRulesTable();
  } catch (err) {
    showToast(`Failed to load rules: ${err.message}`, "error");
  }
}

document.getElementById("rule-search").addEventListener("input", renderRulesTable);

document.getElementById("custom-rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("rule-error");
  errEl.classList.add("hidden");

  const domain = document.getElementById("rule-domain").value.trim();
  const rule_type = document.getElementById("rule-type").value;
  if (!domain) return;
  try {
    await apiFetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, rule_type }),
    });
    document.getElementById("rule-domain").value = "";
    showToast(`Added ${domain} to ${rule_type}`, "success");
    loadRules();
  } catch (err) {
    errEl.textContent = `Could not add rule: ${err.message}`;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("custom-rules-tbody").addEventListener("click", async (e) => {
  const btn = e.target.closest(".rule-remove-btn");
  if (!btn) return;
  const domain = btn.dataset.removeDomain;
  btn.disabled = true;
  try {
    await apiFetch(`/api/rules?domain=${encodeURIComponent(domain)}`, { method: "DELETE" });
    showToast(`Removed rule for ${domain}`, "success");
    loadRules();
  } catch (err) {
    showToast(`Remove failed: ${err.message}`, "error");
    btn.disabled = false;
  }
});

document.getElementById("reload-lists-btn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = "Reloading...";
  try {
    await apiFetch("/api/rules/reload", { method: "POST" });
    showToast("Reloaded file blocklists", "success");
    loadRules();
  } catch (err) {
    showToast(`Reload failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Reload File Lists";
  }
});

// --- Diagnostics (Sequence-Guarded + Color-Coded Output) ---
async function runDiagnostic(endpoint, payload = null) {
  const out = document.getElementById("diag-output");
  const summary = document.getElementById("diag-summary");
  const copyBtn = document.getElementById("diag-copy-btn");
  const buttons = [
    document.getElementById("btn-diag-arp"),
    document.getElementById("btn-diag-nslookup"),
    document.getElementById("btn-diag-ping"),
  ];

  const seq = ++state.diagSeq;
  buttons.forEach((b) => { if (b) b.disabled = true; });
  summary.textContent = "Running diagnostic command...";
  out.className = "p-4 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-300 mono overflow-x-auto min-h-[240px] whitespace-pre-wrap";
  out.textContent = "Executing command...";

  try {
    const data = await apiFetch(endpoint, {
      method: payload ? "POST" : "GET",
      headers: payload ? { "Content-Type": "application/json" } : {},
      body: payload ? JSON.stringify(payload) : null,
    });
    if (seq !== state.diagSeq) return;
    const deviceSuffix = Array.isArray(data.devices) ? ` | ${data.devices.length} neighbors` : "";
    summary.textContent = `${data.command || endpoint}${deviceSuffix} | Exit ${data.returncode ?? 0} | ${new Date().toLocaleTimeString()}`;
    out.className = "p-4 rounded-xl bg-slate-950 border border-slate-800 text-xs text-emerald-300 mono overflow-x-auto min-h-[240px] whitespace-pre-wrap";
    out.textContent = data.output || JSON.stringify(data, null, 2);
    copyBtn.classList.remove("hidden");
  } catch (err) {
    if (seq !== state.diagSeq) return;
    summary.textContent = `Diagnostic failed at ${new Date().toLocaleTimeString()}`;
    out.className = "p-4 rounded-xl bg-slate-950 border border-rose-500/40 text-xs text-rose-300 mono overflow-x-auto min-h-[240px] whitespace-pre-wrap";
    out.textContent = `Error: ${err.message}`;
    copyBtn.classList.remove("hidden");
  } finally {
    if (seq === state.diagSeq) {
      buttons.forEach((b) => { if (b) b.disabled = false; });
    }
  }
}

document.getElementById("btn-diag-arp").addEventListener("click", () => runDiagnostic("/api/diagnostics/arp"));
document.getElementById("btn-diag-nslookup").addEventListener("click", () => {
  const target = document.getElementById("diag-target").value.trim();
  if (!target) {
    showToast("Enter a hostname or IP for nslookup", "warning");
    document.getElementById("diag-target").focus();
    return;
  }
  runDiagnostic("/api/diagnostics/nslookup", { target });
});
document.getElementById("btn-diag-ping").addEventListener("click", () => {
  const target = document.getElementById("diag-target").value.trim();
  if (!target) {
    showToast("Enter a hostname or IP for ping", "warning");
    document.getElementById("diag-target").focus();
    return;
  }
  runDiagnostic("/api/diagnostics/ping", { target });
});
document.getElementById("diag-copy-btn").addEventListener("click", async () => {
  const out = document.getElementById("diag-output");
  if (out && navigator.clipboard) {
    await navigator.clipboard.writeText(out.textContent).catch(() => {});
    showToast("Diagnostic output copied", "success");
  }
});

document.getElementById("discover-devices-btn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const box = document.getElementById("arp-devices-container");
  const list = document.getElementById("arp-devices-list");
  box.classList.remove("hidden");
  btn.disabled = true;
  list.innerHTML = `<p class="text-xs text-slate-300">Scanning ARP table...</p>`;
  try {
    const data = await apiFetch("/api/diagnostics/arp");
    const devs = data.devices || [];
    if (!devs.length) {
      list.innerHTML = `<p class="text-xs text-slate-400">No dynamic ARP neighbors detected.</p>`;
      return;
    }
    list.innerHTML = devs
      .map(
        (d) => `
        <div class="p-3 rounded-lg bg-slate-900 border border-slate-700 flex items-center justify-between gap-2">
          <div class="min-w-0">
            <div class="text-xs font-semibold text-slate-50 mono">${escapeHtml(d.ip)}</div>
            <div class="text-xs text-slate-300 mono truncate" title="${escapeHtml(d.mac)}">${escapeHtml(d.mac)} (${escapeHtml(d.type || "dynamic")})</div>
          </div>
          <button type="button" data-select-ip="${escapeHtml(d.ip)}" class="arp-select-btn text-xs font-medium px-3 py-1.5 min-h-[38px] rounded-lg bg-sky-500/20 hover:bg-sky-500/30 text-sky-200 shrink-0">Select</button>
        </div>`
      )
      .join("");
  } catch (err) {
    list.innerHTML = `<p class="text-xs text-rose-300">ARP scan failed: ${escapeHtml(err.message)}</p>`;
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("arp-devices-list").addEventListener("click", (e) => {
  const btn = e.target.closest(".arp-select-btn");
  if (!btn) return;
  const ip = btn.dataset.selectIp;
  document.getElementById("policy-target").value = `${ip}/32`;
  const labelInput = document.getElementById("policy-label");
  labelInput.value = `Device ${ip}`;
  labelInput.focus();
  showToast(`Selected ${ip}/32 — click Add / Update Device Policy to save`, "info");
});

// --- WebSocket & RAF Batched Rendering ---
function setWsStatus(connected, retryAttempt = 0) {
  const dot = document.getElementById("ws-dot");
  const text = document.getElementById("ws-text");
  const retryBtn = document.getElementById("ws-retry-btn");
  if (connected) {
    dot.className = "w-2 h-2 rounded-full bg-emerald-400 live-dot";
    text.textContent = "Live WebSocket";
    retryBtn.classList.add("hidden");
  } else {
    dot.className = "w-2 h-2 rounded-full bg-amber-400";
    text.textContent = retryAttempt > 0 ? `Reconnecting (${retryAttempt})...` : "Disconnected";
    retryBtn.classList.remove("hidden");
  }
}

function scheduleRender() {
  if (state.rafPending) return;
  state.rafPending = true;
  requestAnimationFrame(() => {
    state.rafPending = false;
    if (state.dirtyStats && state.stats) {
      state.dirtyStats = false;
      renderStats(state.stats);
    }
    if (state.dirtyLogs) {
      state.dirtyLogs = false;
      renderQueryLogs();
    }
  });
}

function connectWebSocket() {
  if (state.wsTimer) {
    clearTimeout(state.wsTimer);
    state.wsTimer = null;
  }
  if (state.ws && state.ws.readyState === WebSocket.OPEN) return;

  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${window.location.host}/ws/live`);
  state.ws = ws;

  ws.onopen = () => {
    state.wsRetries = 0;
    setWsStatus(true);
  };
  ws.onclose = () => {
    state.wsRetries += 1;
    setWsStatus(false, state.wsRetries);
    const delayMs = Math.min(15000, 1500 * Math.pow(1.5, Math.min(state.wsRetries - 1, 6)));
    state.wsTimer = setTimeout(connectWebSocket, delayMs);
  };
  ws.onerror = () => ws.close();
  ws.onmessage = (msg) => {
    try {
      const payload = JSON.parse(msg.data);
      if (payload.type === "snapshot") {
        state.logs = payload.logs || [];
        state.stats = payload.stats || state.stats;
        state.dirtyStats = true;
        state.dirtyLogs = true;
        scheduleRender();
      } else if (payload.type === "query_event") {
        if (payload.event) {
          if (state.paused) {
            state.queuedLogs.unshift(payload.event);
            const btn = document.getElementById("pause-stream-btn");
            if (btn) btn.textContent = `Resume (${state.queuedLogs.length})`;
          } else {
            state.logs.unshift(payload.event);
            if (state.logs.length > 250) state.logs.pop();
            state.dirtyLogs = true;
          }
        }
        if (payload.stats) {
          state.stats = payload.stats;
          state.dirtyStats = true;
        }
        scheduleRender();
      }
    } catch (err) {
      console.error("WS parse error:", err);
    }
  };
}

document.getElementById("ws-retry-btn").addEventListener("click", () => {
  state.wsRetries = 0;
  connectWebSocket();
});

async function refreshStats() {
  try {
    const [h, s] = await Promise.all([apiFetch("/api/health"), apiFetch("/api/stats")]);
    state.health = h;
    const bpText = h.block_page_active ? `Block :${h.block_page_port}` : "Block Page Off";
    document.getElementById("server-subtitle").textContent =
      `DNS :${h.dns_port} | IP ${h.local_ip} | ${bpText}`;
    document.getElementById("copy-dns-btn").classList.remove("hidden");
    document.getElementById("guide-dns-ip").textContent = h.local_ip || "192.168.137.1";
    document.getElementById("block-page-status-note").classList.toggle("hidden", Boolean(h.block_page_active));
    renderStats(s);
  } catch (err) {
    showToast(`Failed to refresh status: ${err.message}`, "error");
  }
}

// Restore saved filters & initial hash tab
const savedSearch = sessionStorage.getItem("ns_log_search");
if (savedSearch) document.getElementById("log-search").value = savedSearch;
const savedAction = sessionStorage.getItem("ns_log_action");
if (savedAction) document.getElementById("log-action-filter").value = savedAction;

initCharts();
const initialTab = window.location.hash.replace("#", "");
if (TAB_ORDER.includes(initialTab)) switchTab(initialTab, false);
refreshStats();
connectWebSocket();
