/* Win-Shield v2 AEGIS SENTINEL Frontend Controller (Zero-Build ES Module)
 * Strict CSP compliant (script-src 'self', style-src 'self' — zero inline styles, zero eval, zero innerHTML)
 */

import { createIcon, iconForExtension } from "./icons.js";
import { createAegisVisuals } from "./canvas_viz.js";
import { createCommandPalette } from "./command_palette.js";
import { createExclusionsAndPurgeController } from "./exclusions_drawer.js";
import { createInspectorCapsule } from "./inspector_capsule.js";

(() => {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="winshield-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const TIER_RSS_BUDGET = {
    TIER_0_LEXICAL: 120,
    TIER_1_BALANCED: 200,
    TIER_2_RICH_LOCAL: 350,
  };

  const TIER_TO_OVERRIDE_VALUE = {
    TIER_0_LEXICAL: "tier0",
    TIER_1_BALANCED: "tier1",
    TIER_2_RICH_LOCAL: "tier2",
  };

  const SEARCH_LIMIT = 75;
  const TAB_ORDER = ["overview", "search", "hygiene", "vault", "audit"];

  const LIVE_KIND_LABEL = {
    index_scan: "Index scan",
    dedupe_scan: "Duplicate scan",
    lifecycle_scan: "Lifecycle scan",
  };

  let activeTab = "overview";
  let activeJobId = null;
  let activePollTimer = null;
  let liveTickTimer = null;
  let liveIdleTimer = null;
  let lastJobText = "";
  let lastScanSummary = null;
  let lastOverviewIdx = null;
  let lastBreakdownKey = "";
  let aegisViz = null;
  let inspectorCapsule = null;
  let cmdPalette = null;
  let exclPurgeCtrl = null;
  let lastQuarantineUsage = { active_files: 0, active_bytes: 0, volumes: [] };
  let currentSearchHits = [];
  const selectedFiles = new Map();
  let pollInFlight = false;
  let overviewInFlight = false;
  let searchRequestSeq = 0;
  let browseRequestSeq = 0;
  let camStream = null;
  let searchDebounceTimer = null;
  let cachedAuditEvents = [];
  let activeAuditFilter = "ALL";
  const inFlightActions = new Set();

  const browseState = {
    open: false,
    includeFiles: false,
    currentPath: "",
    parentPath: null,
    currentSelectable: false,
    selectedFilePath: "",
    entries: [],
    onConfirm: null,
    triggerEl: null,
  };

  function toast(msg, isErr = false, action = null) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.replaceChildren(domEl("span", "", String(msg || "")));
    if (action && action.label && typeof action.onClick === "function") {
      const btn = makeBtn(action.label, "btn emerald sm", (_ev, b) => {
        el.classList.remove("is-visible");
        action.onClick(b);
      });
      el.appendChild(btn);
    }
    el.classList.toggle("is-error", isErr);
    el.classList.add("is-visible");
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => {
      el.classList.remove("is-visible");
    }, action ? 7500 : 4500);
  }

  function formatApiError(resStatus, data) {
    if (data && typeof data.message === "string" && data.message) {
      const hint = data.remediation || data.code;
      return hint ? `${data.message} (${hint})` : data.message;
    }
    if (data && Array.isArray(data.detail) && data.detail.length > 0) {
      return data.detail
        .map((item) => {
          const locParts = Array.isArray(item.loc) ? item.loc : [];
          const field = locParts.length > 0 ? locParts[locParts.length - 1] : "input";
          return `${field}: ${item.msg || "invalid value"}`;
        })
        .join("; ");
    }
    if (data && typeof data.detail === "string" && data.detail) {
      return data.detail;
    }
    return `HTTP ${resStatus}`;
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "X-WinShield-Token": TOKEN }, opts.headers || {});
    if (opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    let res;
    try {
      res = await fetch(path, Object.assign({}, opts, { headers }));
    } catch (_networkErr) {
      const led = document.getElementById("daemon-led");
      if (led) led.className = "led-dot is-warn";
      throw new Error("Cannot reach local Win-Shield daemon on 127.0.0.1.");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(formatApiError(res.status, data));
    }
    return data;
  }

  async function withBusyAction(actionKey, buttonEl, task) {
    if (inFlightActions.has(actionKey)) return;
    inFlightActions.add(actionKey);
    if (buttonEl) {
      buttonEl.disabled = true;
      buttonEl.setAttribute("aria-busy", "true");
    }
    try {
      await task();
    } finally {
      inFlightActions.delete(actionKey);
      if (buttonEl && buttonEl.isConnected) {
        buttonEl.removeAttribute("aria-busy");
        buttonEl.disabled = false;
      }
    }
  }

  function domEl(tag, className = "", text = "") {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== "" && text !== null && text !== undefined) {
      node.textContent = String(text);
    }
    return node;
  }

  function renderEmptyTableRow(tbody, colSpan, message) {
    const tr = document.createElement("tr");
    const td = domEl("td", "empty-state", message);
    td.colSpan = colSpan;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
  }

  function formatBytes(bytes) {
    const b = Number(bytes) || 0;
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
    return `${(b / 1073741824).toFixed(2)} GB`;
  }

  function sensClass(level) {
    if (level === "CRITICAL") return "pill crit";
    if (level === "HIGH") return "pill warn";
    if (level === "MEDIUM") return "pill info";
    return "pill";
  }

  function makeBtn(label, cls, handler) {
    const btn = domEl("button", cls, label);
    btn.type = "button";
    btn.addEventListener("click", (ev) => handler(ev, btn));
    return btn;
  }

  function stopCamera() {
    if (!camStream) return;
    camStream.getTracks().forEach((track) => track.stop());
    camStream = null;
    const vid = document.getElementById("bio-video");
    if (vid) vid.srcObject = null;
    const wrap = document.getElementById("cam-wrap");
    if (wrap) wrap.classList.add("hidden");
    const btn = document.getElementById("btn-cam-toggle");
    if (btn) btn.textContent = "Start Camera";
  }

  function switchTab(tabName) {
    if (!TAB_ORDER.includes(tabName)) return;
    activeTab = tabName;
    if (tabName !== "vault") {
      stopCamera();
    }
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const isTarget = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
    });
    const activeEl = document.activeElement;
    if (activeEl && activeEl.closest && activeEl.closest("main section.tab")) {
      const targetTab = document.getElementById(`tab-${tabName}`);
      if (!targetTab || !targetTab.contains(activeEl)) {
        if (typeof activeEl.blur === "function") activeEl.blur();
      }
    }
    document.querySelectorAll("main section.tab").forEach((sec) => {
      const isActivePanel = sec.id === `tab-${tabName}`;
      sec.classList.toggle("hidden", !isActivePanel);
      sec.setAttribute("aria-hidden", isActivePanel ? "false" : "true");
    });
    if (tabName === "overview") {
      if (aegisViz) aegisViz.setActive(true);
      refreshStorageBreakdown();
    } else if (aegisViz) {
      aegisViz.setActive(false);
    }
    if (tabName === "search") runSearch();
    if (tabName === "hygiene") refreshHygiene();
    if (tabName === "vault") refreshVault();
    if (tabName === "audit") loadAudit();
  }

  async function refreshOverview() {
    if (overviewInFlight) return;
    overviewInFlight = true;
    try {
      const ov = await api("/v1/system/overview");
      const hw = ov.hardware;
      const idx = ov.index;
      const hyg = ov.hygiene;
      const vlt = ov.vault;

      const budget = TIER_RSS_BUDGET[hw.tier] || 200;
      const rss = Number(hw.snapshot.process_rss_mb) || 0;
      const tierShort = String(hw.tier || "").replace("TIER_", "T");
      document.getElementById("hud-tier").textContent = tierShort;
      document.getElementById("hud-rss").textContent = `${rss} / ${budget} MB`;
      const govSummary = document.getElementById("gov-pill-summary");
      if (govSummary) govSummary.textContent = `${tierShort.split("_")[0]} · ${Math.round(rss)} MB · 127.0.0.1`;
      const isEco = hw.tier === "TIER_0_LEXICAL" || Boolean(hw.snapshot && hw.snapshot.on_battery);
      document.body.dataset.eco = isEco ? "true" : "false";
      const ecoBadge = document.getElementById("gov-eco-badge");
      if (ecoBadge) ecoBadge.classList.toggle("hidden", !isEco);
      const rssBar = document.getElementById("hud-rss-bar");
      rssBar.max = budget;
      rssBar.value = Math.min(budget, rss);
      rssBar.classList.toggle("is-amber", rss > budget * 0.8);
      document.getElementById("hud-cpu").textContent = `CPU: ${hw.ewma_cpu_percent}%`;
      document.getElementById("hud-workers").textContent = `Pool: ${hw.worker_count}w`;

      const tierSelect = document.getElementById("tier-select");
      if (tierSelect && document.activeElement !== tierSelect) {
        tierSelect.value = hw.is_override ? (TIER_TO_OVERRIDE_VALUE[hw.tier] || "auto") : "auto";
      }

      const vfLed = document.getElementById("veriface-led");
      vfLed.className = vlt.veriface_reachable ? "led-dot is-online" : "led-dot is-warn";
      document.getElementById("hud-veriface").textContent = vlt.veriface_reachable
        ? "VeriFace: Sidecar Online"
        : "VeriFace: Offline (PIN Ready)";

      document.getElementById("m-indexed-files").textContent = Number(idx.live_files || 0).toLocaleString();
      document.getElementById("m-indexed-bytes").textContent =
        `${formatBytes(idx.live_bytes)} across ${idx.roots_count} root(s)`;
      document.getElementById("m-cloud-skipped").textContent = `${idx.cloud_placeholders} cloud skipped`;
      lastOverviewIdx = idx;
      renderSearchCorpus();

      const totalReclaim = (hyg.dedupe_reclaimable_bytes || 0) + (hyg.lifecycle_reclaimable_bytes || 0);
      document.getElementById("m-reclaim-bytes").textContent = formatBytes(totalReclaim);
      document.getElementById("m-hygiene-counts").textContent =
        `${hyg.dedupe_groups} dupe grp · ${hyg.lifecycle_candidates} stale`;
      document.getElementById("m-quarantine-active").textContent =
        `${idx.quarantined_count} undoable`;
      document.getElementById("nav-badge-hygiene").textContent =
        String((hyg.dedupe_groups || 0) + (hyg.lifecycle_candidates || 0));

      const secretTotal = (idx.critical_count || 0) + (idx.high_count || 0);
      document.getElementById("m-secret-count").textContent = secretTotal.toLocaleString();
      document.getElementById("m-secret-breakdown").textContent =
        `${idx.critical_count} CRIT · ${idx.high_count} HIGH`;

      document.getElementById("m-vault-items").textContent = `${vlt.item_count} sealed .wsv`;
      const leasePill = document.getElementById("m-lease-pill");
      const leaseBar = document.getElementById("vault-lease-bar");
      if (vlt.active_lease) {
        const rem = Math.max(0, Math.round(vlt.active_lease.expires_at_epoch - Date.now() / 1000));
        document.getElementById("m-vault-state").textContent = "Unlocked";
        document.getElementById("nav-badge-vault").textContent = `${rem}s`;
        leasePill.textContent = `${rem}s lease`;
        leasePill.className = "pill ok";
        leaseBar.value = Math.min(120, rem);
      } else {
        const stateLabel = vlt.session_unlocked ? "Lease Expired" : "Locked";
        document.getElementById("m-vault-state").textContent = stateLabel;
        document.getElementById("nav-badge-vault").textContent = vlt.session_unlocked ? "Exp" : "Locked";
        leasePill.textContent = stateLabel;
        leasePill.className = vlt.session_unlocked ? "pill warn" : "pill";
        leaseBar.value = 0;
      }

      document.getElementById("nav-badge-audit").textContent = vlt.audit_chain_valid ? "OK" : "ERR";
      const ovAudit = document.getElementById("ov-audit-status");
      if (ovAudit) {
        ovAudit.textContent = vlt.audit_chain_valid ? "SHA-256 Chain Verified" : "Chain Tamper Detected";
      }
      const ovPosture = document.getElementById("ov-posture-pill");
      if (ovPosture) {
        ovPosture.textContent = vlt.audit_chain_valid ? "Verified" : "Check Audit";
        ovPosture.className = vlt.audit_chain_valid ? "pill ok" : "pill crit";
      }
      const scopeTag = document.getElementById("scope-eco-tag");
      if (scopeTag) scopeTag.textContent = isEco ? "ECO STATIC" : "LIVE 60-SAMPLE";
      if (aegisViz) {
        aegisViz.updateOverview(ov, budget, Boolean(activeJobId));
      }
      if (inspectorCapsule) {
        inspectorCapsule.updateVaultSnapshot(vlt);
      }
      const nextBkKey = `${idx.live_files}:${idx.live_bytes}:${idx.roots_count}`;
      if (nextBkKey !== lastBreakdownKey) {
        lastBreakdownKey = nextBkKey;
        refreshStorageBreakdown();
      }
      document.getElementById("daemon-led").className = "led-dot is-online";
    } catch (_err) {
      document.getElementById("daemon-led").className = "led-dot is-warn";
    } finally {
      overviewInFlight = false;
    }
  }

  function renderSunburstLegend(categories) {
    const host = document.getElementById("sunburst-legend");
    if (!host) return;
    host.replaceChildren();
    if (!Array.isArray(categories) || categories.length === 0) return;
    categories.forEach((cat) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "legend-chip";
      const dot = domEl("span", `legend-dot cat-${cat.id || "other"}`);
      dot.setAttribute("aria-hidden", "true");
      btn.appendChild(dot);
      btn.appendChild(domEl("span", "", `${cat.label} · ${formatBytes(cat.bytes)}`));
      const q = cat.id === "secrets" ? "sensitive:critical" : cat.top_ext ? `ext:${cat.top_ext}` : "";
      btn.addEventListener("click", () => {
        switchTab("search");
        const input = document.getElementById("search-input");
        if (input) input.value = q;
        runSearch();
      });
      host.appendChild(btn);
    });
  }

  async function refreshStorageBreakdown() {
    try {
      const data = await api("/v1/system/storage-breakdown");
      if (aegisViz) aegisViz.updateBreakdown(data);
      renderSunburstLegend(data.categories || []);
      const pill = document.getElementById("sunburst-meta-pill");
      if (pill) {
        const fCount = Array.isArray(data.folders) ? data.folders.length : 0;
        pill.textContent = fCount > 0 ? `${fCount} folder(s) · Click Slice` : "2-Ring · Click Slice";
      }
    } catch (_err) {
      /* non-fatal telemetry refresh */
    }
  }

  function renderSidebarRoots(roots) {
    const sb = document.getElementById("sidebar-roots-list");
    if (!sb) return;
    if (!roots.length) {
      sb.replaceChildren(domEl("span", "muted nav-text", "No folders watched yet."));
      return;
    }
    const frag = document.createDocumentFragment();
    for (const r of roots) {
      const item = domEl("div", "sidebar-root-item");
      item.title = r.display_path;
      const drive = String(r.display_path || "").slice(0, 3);
      const parts = String(r.display_path || "").replace(/[\\/]+$/, "").split(/[\\/]/);
      const leaf = parts[parts.length - 1] || r.display_path;
      const dot = domEl("span", "led-dot is-online");
      dot.setAttribute("aria-hidden", "true");
      const drv = domEl("span", "sidebar-root-drive", drive);
      const nm = domEl("span", "sidebar-root-name", leaf);
      const rm = domEl("button", "sidebar-root-x", "×");
      rm.type = "button";
      rm.title = `Remove ${r.display_path}`;
      rm.setAttribute("aria-label", `Remove ${r.display_path}`);
      rm.addEventListener("click", () => removeRoot(r.display_path, rm));
      item.append(dot, drv, nm, rm);
      frag.appendChild(item);
    }
    sb.replaceChildren(frag);
  }

  function hydrateStaticIcons() {
    document.querySelectorAll("[data-icon]").forEach((slot) => {
      slot.replaceChildren(createIcon(slot.dataset.icon));
    });
  }

  function setSidebarCollapsed(collapsed) {
    const shell = document.getElementById("app-shell");
    const btn = document.getElementById("btn-sidebar-toggle");
    if (!shell) return;
    shell.classList.toggle("is-collapsed", collapsed);
    if (btn) btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    try {
      localStorage.setItem("winshield.sidebarCollapsed", collapsed ? "1" : "0");
    } catch (_err) {
      /* storage disabled */
    }
  }

  async function loadRoots() {
    const el = document.getElementById("roots-list");
    try {
      const data = await api("/v1/roots");
      const roots = Array.isArray(data.roots) ? data.roots : [];
      renderSidebarRoots(roots);
      if (!roots.length) {
        el.replaceChildren(
          domEl("span", "muted", "No watched roots configured. Add a local folder above to start indexing.")
        );
        return;
      }
      const frag = document.createDocumentFragment();
      for (const r of roots) {
        const tag = domEl("span", "pill");
        const lbl = domEl("span", "", r.display_path);
        const x = domEl("button", "xbtn", "×");
        x.type = "button";
        x.title = "Remove watched root";
        x.setAttribute("aria-label", `Remove ${r.display_path}`);
        x.addEventListener("click", () => removeRoot(r.display_path, x));
        tag.append(lbl, x);
        frag.appendChild(tag);
      }
      el.replaceChildren(frag);
    } catch (err) {
      el.replaceChildren(domEl("span", "muted", "Unable to load watched roots."));
      toast(err.message, true);
    }
  }

  async function addRootPath(path) {
    try {
      await api("/v1/roots", { method: "POST", body: JSON.stringify({ path }) });
      await Promise.all([loadRoots(), refreshOverview()]);
      return true;
    } catch (err) {
      toast(err.message, true);
      return false;
    }
  }

  async function addRoot() {
    const input = document.getElementById("root-input");
    const path = input.value.trim();
    if (!path) {
      toast("Enter or browse for a local folder path first.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-add-root");
    let added = false;
    await withBusyAction("add-root", btn, async () => {
      added = await addRootPath(path);
      if (added) {
        input.value = "";
        toast(`Added ${path} to watched roots. Indexing it now.`);
      }
    });
    if (added) await startJob("index_scan", null);
  }

  async function runIndexScan() {
    const input = document.getElementById("root-input");
    const pending = input.value.trim();
    const btn = document.getElementById("btn-run-index-scan");
    let ready = true;
    await withBusyAction("run-index-scan", btn, async () => {
      if (pending) {
        ready = await addRootPath(pending);
        if (ready) input.value = "";
      }
    });
    if (ready) await startJob("index_scan", null);
  }

  async function removeRoot(displayPath, btnEl) {
    await withBusyAction(`remove-root:${displayPath}`, btnEl, async () => {
      try {
        await api(`/v1/roots?path=${encodeURIComponent(displayPath)}`, { method: "DELETE" });
        await Promise.all([loadRoots(), refreshOverview()]);
        toast("Watched root removed.");
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function renderSearchCorpus() {
    const corpus = document.getElementById("sum-corpus");
    const scan = document.getElementById("sum-scan");
    if (!corpus || !scan) return;
    if (lastOverviewIdx) {
      const idx = lastOverviewIdx;
      const roots = Number(idx.roots_count) || 0;
      corpus.textContent = roots
        ? `Corpus: ${Number(idx.live_files || 0).toLocaleString()} files · ${formatBytes(idx.live_bytes)} · ${roots} root(s)`
        : "Corpus: empty · add a folder to index";
      corpus.className = roots ? "sum-chip" : "sum-chip is-warn";
    }
    if (lastScanSummary) {
      const agoS = Math.round((Date.now() - lastScanSummary.whenMs) / 1000);
      scan.textContent = `Last scan (${agoS}s ago): ${lastScanSummary.text}`;
      scan.className = "sum-chip is-ok";
    } else {
      scan.textContent = "Last scan: none yet this session";
      scan.className = "sum-chip";
    }
  }

  function renderSearchSummary(query, hits, elapsedMs) {
    const setChip = (id, text, cls = "") => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = text;
      el.className = cls ? `sum-chip ${cls}` : "sum-chip";
    };
    const total = hits.length;
    const bytes = hits.reduce((acc, h) => acc + (Number(h.logical_size_bytes) || 0), 0);
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    for (const h of hits) {
      if (!h.is_vaulted && counts[h.sensitivity_level] !== undefined) counts[h.sensitivity_level] += 1;
    }
    const q = query.trim();
    const capped = total >= SEARCH_LIMIT ? ` · capped at ${SEARCH_LIMIT}` : "";
    setChip(
      "sum-results",
      `${total} result(s)${capped} · ${q ? `query: ${q}` : "all live files"}`,
      total > 0 ? "is-key" : "is-warn"
    );
    setChip("sum-size", `${formatBytes(bytes)} matched`);
    setChip(
      "sum-sens",
      `${counts.CRITICAL} CRIT · ${counts.HIGH} HIGH · ${counts.MEDIUM} MED`,
      counts.CRITICAL > 0 ? "is-crit" : counts.HIGH > 0 ? "is-warn" : ""
    );
    setChip("sum-latency", `${elapsedMs.toFixed(1)} ms`, elapsedMs < 50 ? "is-ok" : "is-warn");
    renderSearchCorpus();
  }

  async function runSearch() {
    const reqId = ++searchRequestSeq;
    const tbody = document.getElementById("search-rows");
    try {
      const q = document.getElementById("search-input").value;
      const t0 = performance.now();
      const data = await api(`/v1/search?q=${encodeURIComponent(q)}&limit=${SEARCH_LIMIT}`);
      const elapsedMs = performance.now() - t0;
      if (reqId !== searchRequestSeq) return;

      const hits = Array.isArray(data.hits) ? data.hits : [];
      currentSearchHits = hits;
      document.getElementById("search-hit-count").textContent = `${Number(data.count || 0)} result(s)`;
      renderSearchSummary(q, hits, elapsedMs);
      if (!hits.length) {
        renderEmptyTableRow(
          tbody,
          6,
          "No matching indexed files. Add a folder root and run an Index Scan, or clear active search filters."
        );
        syncBulkActionBar();
        return;
      }

      const inspectedKey = inspectorCapsule ? inspectorCapsule.currentPathKey() : null;
      const frag = document.createDocumentFragment();
      for (const h of hits) {
        const isChecked = selectedFiles.has(h.path_key);
        const tr = document.createElement("tr");
        tr.className = "stream-row";
        tr.dataset.pathKey = h.path_key;
        if (isChecked) tr.classList.add("is-selected");
        if (inspectedKey && inspectedKey === h.path_key) tr.classList.add("is-inspected");

        const tdCheck = domEl("td", "col-check");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.className = "ws-check";
        chk.disabled = Boolean(h.is_vaulted);
        chk.checked = isChecked && !h.is_vaulted;
        chk.setAttribute("aria-label", `Select ${h.name}`);
        chk.addEventListener("click", (ev) => ev.stopPropagation());
        chk.addEventListener("change", () => {
          if (chk.checked) {
            selectedFiles.set(h.path_key, {
              path_key: h.path_key,
              display_path: h.display_path,
              logical_size_bytes: Number(h.logical_size_bytes) || 0,
            });
            tr.classList.add("is-selected");
          } else {
            selectedFiles.delete(h.path_key);
            tr.classList.remove("is-selected");
          }
          syncBulkActionBar();
        });
        tdCheck.appendChild(chk);

        const tdFile = document.createElement("td");
        const cell = domEl("div", "stream-file-cell");
        const isSens = h.sensitivity_level === "CRITICAL" || h.sensitivity_level === "HIGH";
        cell.append(
          createIcon(iconForExtension(h.ext, isSens), isSens ? "ws-icon is-rose" : "ws-icon"),
          domEl("span", "stream-name mono", h.name)
        );
        if (h.snippet) {
          const cleanSnip = String(h.snippet).replace(/\s+/g, " ").trim().slice(0, 110);
          if (cleanSnip) {
            cell.appendChild(domEl("span", "stream-inline-snip mono", `— ${cleanSnip}`));
          }
        }
        tdFile.title = h.name;
        tdFile.appendChild(cell);

        const lastSep = String(h.display_path || "").lastIndexOf("\\");
        const folderPath = lastSep > 0 ? h.display_path.slice(0, lastSep) : h.display_path;
        const tdPath = domEl("td", "stream-folder mono", folderPath);
        tdPath.title = h.display_path;

        const tdSize = domEl("td", "col-num", formatBytes(h.logical_size_bytes));

        const tdBadge = document.createElement("td");
        if (h.is_vaulted) {
          tdBadge.appendChild(domEl("span", "pill info", "SEALED STUB"));
        } else {
          tdBadge.appendChild(domEl("span", sensClass(h.sensitivity_level), h.sensitivity_level));
        }

        const tdAct = document.createElement("td");
        tdAct.addEventListener("click", (ev) => ev.stopPropagation());
        if (!h.is_vaulted) {
          const row = domEl("div", "stream-actions");
          const revBtn = document.createElement("button");
          revBtn.type = "button";
          revBtn.className = "icon-btn";
          revBtn.title = "Reveal in Windows Explorer";
          revBtn.setAttribute("aria-label", `Reveal ${h.name} in Windows Explorer`);
          revBtn.appendChild(createIcon("externalLink", "ws-icon"));
          revBtn.addEventListener("click", () => revealInExplorer(h.display_path, revBtn));

          row.append(
            revBtn,
            makeBtn("Quarantine", "btn sm", (_ev, btn) => executeCleanup(
              [{ path_key: h.path_key, display_path: h.display_path, action_type: "quarantine" }],
              btn
            )),
            makeBtn("Vault", "btn emerald sm", (_ev, btn) => sealOrPrefillVault(h.display_path, null, btn))
          );
          tdAct.appendChild(row);
        } else {
          tdAct.appendChild(domEl("span", "muted", "In Shield Vault"));
        }

        tr.addEventListener("click", () => {
          tbody.querySelectorAll("tr.is-inspected").forEach((r) => r.classList.remove("is-inspected"));
          tr.classList.add("is-inspected");
          if (inspectorCapsule) inspectorCapsule.open(h);
        });

        tr.append(tdCheck, tdFile, tdPath, tdSize, tdBadge, tdAct);
        frag.appendChild(tr);
      }
      tbody.replaceChildren(frag);
      syncBulkActionBar();
    } catch (err) {
      if (reqId !== searchRequestSeq) return;
      if (!tbody.childNodes.length) {
        renderEmptyTableRow(tbody, 6, "Search unavailable while daemon is unreachable.");
      }
      const lat = document.getElementById("sum-latency");
      if (lat) {
        lat.textContent = "search failed";
        lat.className = "sum-chip is-crit";
      }
      toast(err.message, true);
    }
  }

  function syncBulkActionBar() {
    const bar = document.getElementById("bulk-action-bar");
    const sum = document.getElementById("bulk-selection-summary");
    const selectAll = document.getElementById("search-select-all");
    const count = selectedFiles.size;
    if (bar && sum) {
      bar.classList.toggle("hidden", count === 0);
      let totalBytes = 0;
      selectedFiles.forEach((v) => {
        totalBytes += Number(v.logical_size_bytes) || 0;
      });
      sum.textContent = `${count} file(s) selected · ${formatBytes(totalBytes)}`;
      const qBtn = document.getElementById("btn-bulk-quarantine");
      if (qBtn) qBtn.textContent = `Quarantine Selected (${count})`;
    }
    if (selectAll) {
      const liveVisible = currentSearchHits.filter((h) => !h.is_vaulted);
      const checkedVisible = liveVisible.filter((h) => selectedFiles.has(h.path_key));
      selectAll.checked = liveVisible.length > 0 && checkedVisible.length === liveVisible.length;
      selectAll.indeterminate = checkedVisible.length > 0 && checkedVisible.length < liveVisible.length;
    }
  }

  async function revealInExplorer(displayPath, btnEl) {
    await withBusyAction(`reveal:${displayPath}`, btnEl, async () => {
      try {
        await api("/v1/fs/reveal", {
          method: "POST",
          body: JSON.stringify({ path: displayPath }),
        });
        toast("Highlighted target in Windows Explorer.");
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function prefillVaultLock(displayPath) {
    switchTab("vault");
    const input = document.getElementById("lock-file-path");
    input.value = displayPath;
    input.focus();
    toast("Target path loaded in Shield Vault. Unlock session if needed, then click Seal File in Vault.");
  }

  async function sealOrPrefillVault(displayPath, vaultSnap, btnEl) {
    let snap = vaultSnap;
    if (!snap) {
      try {
        snap = await api("/v1/vault/status");
      } catch (_err) {
        snap = null;
      }
    }
    const rem = snap && snap.active_lease
      ? Math.round(snap.active_lease.expires_at_epoch - Date.now() / 1000)
      : 0;
    if (rem <= 0) {
      prefillVaultLock(displayPath);
      return false;
    }
    let sealedOk = false;
    await withBusyAction(`seal:${displayPath}`, btnEl, async () => {
      try {
        await api("/v1/vault/lock-file", {
          method: "POST",
          body: JSON.stringify({ path: displayPath }),
        });
        sealedOk = true;
        selectedFiles.delete(String(displayPath).toLowerCase());
        syncBulkActionBar();
        toast("File envelope-encrypted into Shield Vault (.wsv) and purged from FTS5.");
        await Promise.all([runSearch(), refreshVault(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
    return sealedOk;
  }

  async function undoBatchActions(actionIds, btnEl) {
    await withBusyAction(`undo-batch:${actionIds.join(",")}`, btnEl, async () => {
      let restored = 0;
      for (const id of actionIds) {
        try {
          await api(`/v1/cleanup/undo/${encodeURIComponent(id)}`, { method: "POST" });
          restored += 1;
        } catch (err) {
          toast(err.message, true);
          break;
        }
      }
      if (restored > 0) {
        toast(`Restored ${restored} file(s) with BLAKE3 integrity verification.`);
        await Promise.all([refreshHygiene(), runSearch(), refreshOverview()]);
      }
    });
  }

  async function executeCleanup(decisions, btnEl) {
    if (!Array.isArray(decisions) || !decisions.length) return;
    const key = `cleanup:${decisions.map((d) => d.path_key).join("|")}`;
    await withBusyAction(key, btnEl, async () => {
      try {
        const res = await api("/v1/cleanup/execute", {
          method: "POST",
          body: JSON.stringify({ decisions }),
        });
        const executed = Array.isArray(res.executed) ? res.executed : [];
        const count = executed.length || decisions.length;
        decisions.forEach((d) => selectedFiles.delete(d.path_key));
        syncBulkActionBar();
        const isRecycle = decisions[0]?.action_type === "recycle";
        const mode = isRecycle ? "Windows Recycle Bin" : "Soft Quarantine";
        const undoIds = !isRecycle
          ? executed.map((x) => x.action_id).filter(Boolean)
          : [];
        const undoSpec = undoIds.length > 0
          ? {
              label: undoIds.length === 1 ? "1-Click Undo" : `Undo (${undoIds.length})`,
              onClick: (b) => undoBatchActions(undoIds, b),
            }
          : null;
        toast(`Moved ${count} file(s) to ${mode}.`, false, undoSpec);
        await Promise.all([runSearch(), refreshHygiene(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function stopJobPolling() {
    if (activePollTimer !== null) {
      clearInterval(activePollTimer);
      activePollTimer = null;
    }
    pollInFlight = false;
  }

  function setLiveState(state, { title = "", stats = "", detail = "", pct = null } = {}) {
    const root = document.getElementById("live-status");
    const fill = document.getElementById("live-fill");
    if (!root || !fill) return;
    root.classList.remove("is-idle", "is-running", "is-done", "is-error", "is-cancelled", "is-indeterminate");
    root.classList.add(`is-${state}`);
    if (state === "running" && pct === null) root.classList.add("is-indeterminate");
    document.getElementById("live-title").textContent = title;
    document.getElementById("live-stats").textContent = stats;
    document.getElementById("live-detail").textContent = detail;
    if (state === "running" && pct !== null) {
      fill.style.width = `${pct}%`;
    } else {
      fill.style.removeProperty("width");
    }
    const pill = document.getElementById("search-job-banner");
    if (pill) {
      const pillClass = { running: "pill info", done: "pill ok", error: "pill crit", cancelled: "pill warn" };
      pill.textContent = title || "Scanner idle";
      pill.className = pillClass[state] || "pill";
    }
  }

  function formatElapsed(ms) {
    const s = Math.max(0, ms) / 1000;
    if (s < 60) return `${s.toFixed(1)}s`;
    return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  }

  function stopLiveTicker() {
    if (liveTickTimer !== null) {
      clearInterval(liveTickTimer);
      liveTickTimer = null;
    }
  }

  function startLiveTicker(startedMs) {
    stopLiveTicker();
    const el = document.getElementById("live-elapsed");
    const tick = () => {
      el.textContent = formatElapsed(Date.now() - startedMs);
    };
    tick();
    liveTickTimer = setInterval(tick, 250);
  }

  function scheduleLiveIdle(delayMs) {
    clearTimeout(liveIdleTimer);
    liveIdleTimer = setTimeout(() => {
      if (activeJobId !== null) return;
      document.getElementById("live-elapsed").textContent = "";
      setLiveState("idle", { title: "Idle", stats: lastJobText || "No background job running" });
    }, delayMs);
  }

  function summarizeJob(kind, s) {
    if (kind === "index_scan") {
      const seen = Number(s.files_seen) || 0;
      const text =
        `${seen.toLocaleString()} files seen · ${Number(s.files_updated) || 0} new/changed · ` +
        `${Number(s.files_skipped_unchanged) || 0} unchanged · ${Number(s.errors) || 0} errors · ` +
        `${Number(s.roots) || 0} root(s) · ${Number(s.elapsed_seconds || 0).toFixed(1)}s`;
      const warn = seen === 0
        ? "Scan finished but found 0 files: the folder may be empty, excluded by policy, or inaccessible."
        : "";
      return { text, warn };
    }
    if (kind === "dedupe_scan") {
      return {
        text: `${Number(s.groups) || 0} duplicate group(s) · ${formatBytes(s.reclaimable_bytes)} reclaimable`,
        warn: "",
      };
    }
    return {
      text: `${Number(s.candidates) || 0} lifecycle candidate(s) · ${formatBytes(s.reclaimable_bytes)} reviewable`,
      warn: "",
    };
  }

  async function startJob(kind, btnEl) {
    if (activeJobId !== null) {
      toast("Another job is still running. Wait for it to finish or cancel it first.", true);
      return false;
    }
    let started = false;
    await withBusyAction(`start-job:${kind}`, btnEl, async () => {
      try {
        const job = await api("/v1/jobs", { method: "POST", body: JSON.stringify({ kind }) });
        activeJobId = job.job_id;
        started = true;
        pollJob(job.job_id, kind);
      } catch (err) {
        toast(err.message, true);
      }
    });
    return started;
  }

  function renderRunningJob(snap, label, startedMs) {
    const [counts, where = ""] = String(snap.message || "").split(" @ ");
    const total = Number(snap.total_items) || 0;
    const done = Number(snap.processed_items) || 0;
    const pct = total > 0 ? Math.min(99, Math.round((done / total) * 100)) : null;
    const elapsedS = (Date.now() - startedMs) / 1000;
    const rate =
      snap.kind === "index_scan" && elapsedS > 0.5 && done > 0
        ? ` · ${Math.round(done / elapsedS).toLocaleString()} files/s`
        : "";
    setLiveState("running", {
      title: `${label} · ${snap.status}${pct !== null ? ` ${pct}%` : ""}`,
      stats: `${counts}${rate}`,
      detail: where ? `Now scanning: ${where}` : "",
      pct,
    });
  }

  async function finishJob(snap, label, startedMs) {
    stopJobPolling();
    stopLiveTicker();
    activeJobId = null;
    document.getElementById("cancel-job-btn").classList.add("hidden");
    document.getElementById("live-elapsed").textContent = formatElapsed(Date.now() - startedMs);
    if (snap.status === "failed") {
      const reason = snap.error_message || "Background job failed.";
      lastJobText = `${label} failed: ${reason}`;
      setLiveState("error", { title: `${label} · failed`, stats: reason, detail: snap.error_code || "" });
      toast(reason, true);
    } else if (snap.status === "cancelled") {
      lastJobText = `${label} cancelled`;
      setLiveState("cancelled", {
        title: `${label} · cancelled`,
        stats: "Stopped before completion. Work already indexed is kept.",
      });
      toast(`${label} cancelled.`);
    } else {
      const { text, warn } = summarizeJob(snap.kind, snap.result_summary || {});
      lastJobText = `${label} complete: ${text}`;
      if (snap.kind === "index_scan") {
        lastScanSummary = { text, whenMs: Date.now() };
      }
      setLiveState("done", { title: `${label} · complete`, stats: text, detail: warn });
      toast(warn || `${label} complete: ${text}`, Boolean(warn));
    }
    scheduleLiveIdle(15000);
    await Promise.all([refreshOverview(), runSearch(), refreshHygiene()]);
  }

  function pollJob(jobId, kind) {
    stopJobPolling();
    clearTimeout(liveIdleTimer);
    const cancelBtn = document.getElementById("cancel-job-btn");
    const label = LIVE_KIND_LABEL[kind] || kind;
    const startedMs = Date.now();
    cancelBtn.classList.remove("hidden");
    setLiveState("running", { title: `${label} · queued`, stats: "Waiting for a worker thread..." });
    startLiveTicker(startedMs);

    const tick = async () => {
      if (pollInFlight || activeJobId !== jobId) return;
      pollInFlight = true;
      try {
        const snap = await api(`/v1/jobs/${encodeURIComponent(jobId)}`);
        if (activeJobId !== jobId) return;
        if (["succeeded", "failed", "cancelled"].includes(snap.status)) {
          await finishJob(snap, label, startedMs);
        } else {
          renderRunningJob(snap, label, startedMs);
        }
      } catch (err) {
        stopJobPolling();
        stopLiveTicker();
        activeJobId = null;
        cancelBtn.classList.add("hidden");
        setLiveState("error", { title: `${label} · status unavailable`, stats: err.message });
        toast(err.message, true);
        scheduleLiveIdle(15000);
      } finally {
        pollInFlight = false;
      }
    };
    activePollTimer = setInterval(tick, 250);
    tick();
  }

  async function adoptActiveJob() {
    try {
      const data = await api("/v1/jobs");
      const running = (data.jobs || []).find((j) => j.status === "running" || j.status === "queued");
      if (running && activeJobId === null) {
        activeJobId = running.job_id;
        pollJob(running.job_id, running.kind);
      }
    } catch (_err) {
      /* daemon unreachable: the overview poll already flags the offline LED */
    }
  }

  async function cancelActiveJob() {
    if (!activeJobId) return;
    const btn = document.getElementById("cancel-job-btn");
    await withBusyAction("cancel-job", btn, async () => {
      if (!activeJobId) return;
      try {
        await api(`/v1/jobs/${encodeURIComponent(activeJobId)}/cancel`, { method: "POST" });
        toast("Cooperative cancellation signal sent.");
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function refreshHygiene() {
    try {
      const [ded, lif, jrn, usage] = await Promise.all([
        api("/v1/cleanup/dedupe-results"),
        api("/v1/cleanup/lifecycle-results"),
        api("/v1/cleanup/journal"),
        api("/v1/cleanup/quarantine-usage"),
      ]);
      renderDedupe(ded);
      renderLifecycle(lif);
      renderQuarantineUsage(usage);
      renderJournal(jrn);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderQuarantineUsage(usage) {
    lastQuarantineUsage = usage || { active_files: 0, active_bytes: 0, volumes: [] };
    const bar = document.getElementById("quarantine-usage-bar");
    const purgeAllBtn = document.getElementById("btn-purge-all-quarantine");
    const activeFiles = Number(lastQuarantineUsage.active_files) || 0;
    const activeBytes = Number(lastQuarantineUsage.active_bytes) || 0;
    if (purgeAllBtn) {
      purgeAllBtn.disabled = activeFiles === 0;
      purgeAllBtn.textContent = activeFiles > 0
        ? `Purge All Quarantined (${activeFiles})…`
        : "Purge All Quarantined…";
    }
    if (!bar) return;
    if (activeFiles === 0) {
      bar.replaceChildren(domEl("span", "sum-chip", "0 B currently held in Soft Quarantine"));
      return;
    }
    const frag = document.createDocumentFragment();
    frag.appendChild(
      domEl(
        "span",
        "sum-chip is-warn",
        `Active Quarantine: ${activeFiles} file(s) · ${formatBytes(activeBytes)}`
      )
    );
    const vols = Array.isArray(lastQuarantineUsage.volumes) ? lastQuarantineUsage.volumes : [];
    vols.forEach((v) => {
      const vsShort = String(v.volume_serial || "").slice(0, 8);
      frag.appendChild(
        domEl(
          "span",
          "sum-chip",
          `${v.drive_root} (Vol ${vsShort || "—"}) · ${v.files} file(s) · ${formatBytes(v.bytes)}`
        )
      );
    });
    bar.replaceChildren(frag);
  }

  function renderDedupe(ded) {
    const sumEl = document.getElementById("dedupe-summary");
    const box = document.getElementById("dedupe-container");
    const groups = Array.isArray(ded.groups) ? ded.groups : [];
    if (!groups.length) {
      sumEl.textContent = "Zero duplicate groups currently detected.";
      box.replaceChildren(
        domEl("div", "empty-state", "No byte-identical duplicate files found in indexed corpus.")
      );
      return;
    }

    sumEl.textContent = `${ded.group_count} group(s) · ${formatBytes(ded.reclaimable_bytes)} safely reclaimable`;
    const frag = document.createDocumentFragment();

    for (const grp of groups) {
      const card = domEl("div", "subcard");
      const head = domEl("div", "row-between");
      const metaRow = domEl("div", "row");
      const hashPrefix = String(grp.content_hash_blake3 || "").slice(0, 16);
      metaRow.append(
        domEl("span", "pill info", `BLAKE3 ${hashPrefix}…`),
        domEl(
          "span",
          "pill warn",
          `Reclaimable: ${formatBytes(grp.reclaimable_bytes)} (${formatBytes(grp.logical_size_bytes)} each)`
        )
      );
      const ctaBox = domEl("div");
      const candidates = Array.isArray(grp.candidates) ? grp.candidates : [];
      const dupDecisions = candidates
        .filter((c) => !c.recommended_keep)
        .map((c) => ({ path_key: c.path_key, display_path: c.display_path, action_type: "quarantine" }));
      if (dupDecisions.length > 0) {
        ctaBox.appendChild(
          makeBtn(
            `Quarantine ${dupDecisions.length} Duplicate(s)`,
            "btn primary sm",
            (_ev, btn) => executeCleanup(dupDecisions, btn)
          )
        );
      }
      head.append(metaRow, ctaBox);
      card.appendChild(head);

      const tblWrap = domEl("div", "table-wrap");
      const table = document.createElement("table");
      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      for (const colLabel of ["Copy Path", "Disposition", "Actions"]) {
        headRow.appendChild(domEl("th", "", colLabel));
      }
      thead.appendChild(headRow);

      const tb = document.createElement("tbody");
      for (const c of candidates) {
        const tr = document.createElement("tr");
        const tdPath = domEl("td", "mono word-break", c.display_path);
        const tdDisp = document.createElement("td");
        if (c.recommended_keep) {
          tdDisp.append(
            domEl("span", "pill ok", "PRIMARY KEEP"),
            document.createTextNode(" "),
            domEl("span", "muted", c.keep_reason)
          );
        } else {
          tdDisp.appendChild(domEl("span", "pill warn", "REDUNDANT COPY"));
        }

        const tdAct = document.createElement("td");
        if (!c.recommended_keep) {
          const r = domEl("div", "row");
          r.append(
            makeBtn("Quarantine", "btn sm", (_ev, btn) => executeCleanup(
              [{ path_key: c.path_key, display_path: c.display_path, action_type: "quarantine" }],
              btn
            )),
            makeBtn("Opt-In Recycle", "btn sm", (_ev, btn) => executeCleanup(
              [{ path_key: c.path_key, display_path: c.display_path, action_type: "recycle" }],
              btn
            ))
          );
          tdAct.appendChild(r);
        } else {
          tdAct.appendChild(domEl("span", "muted", "Retained anchor"));
        }

        tr.append(tdPath, tdDisp, tdAct);
        tb.appendChild(tr);
      }

      table.append(thead, tb);
      tblWrap.appendChild(table);
      card.appendChild(tblWrap);
      frag.appendChild(card);
    }

    box.replaceChildren(frag);
  }

  function renderLifecycle(lif) {
    const sumEl = document.getElementById("lifecycle-summary");
    const tbody = document.getElementById("lifecycle-rows");
    const candidates = Array.isArray(lif.candidates) ? lif.candidates : [];
    if (!candidates.length) {
      sumEl.textContent = "Zero lifecycle clutter candidates detected.";
      renderEmptyTableRow(
        tbody,
        6,
        "No stale installers, aged backups, or dormant bloat matched active thresholds."
      );
      return;
    }

    sumEl.textContent = `${lif.candidate_count} candidate(s) · ${formatBytes(lif.reclaimable_bytes)} reviewable`;
    const frag = document.createDocumentFragment();
    for (const c of candidates) {
      const tr = document.createElement("tr");
      const rCls = c.risk_level === "high"
        ? "pill crit"
        : (c.risk_level === "medium" ? "pill warn" : "pill ok");

      const tdRule = document.createElement("td");
      tdRule.appendChild(domEl("span", "pill info", c.rule_id));

      const tdPath = domEl("td", "mono word-break", c.display_path);
      const tdAge = domEl("td", "", `${Number(c.age_days) || 0}d · ${formatBytes(c.logical_size_bytes)}`);
      const tdRationale = domEl("td", "", c.rationale);

      const tdRisk = document.createElement("td");
      tdRisk.appendChild(domEl("span", rCls, c.risk_level));

      const tdAct = document.createElement("td");
      const row = domEl("div", "row");
      row.append(
        makeBtn("Quarantine", "btn primary sm", (_ev, btn) => executeCleanup(
          [{ path_key: c.path_key, display_path: c.display_path, action_type: "quarantine" }],
          btn
        )),
        makeBtn("Opt-In Recycle", "btn sm", (_ev, btn) => executeCleanup(
          [{ path_key: c.path_key, display_path: c.display_path, action_type: "recycle" }],
          btn
        ))
      );
      tdAct.appendChild(row);

      tr.append(tdRule, tdPath, tdAge, tdRationale, tdRisk, tdAct);
      frag.appendChild(tr);
    }
    tbody.replaceChildren(frag);
  }

  function renderJournal(jrn) {
    const tbody = document.getElementById("journal-rows");
    const actions = Array.isArray(jrn.actions) ? jrn.actions : [];
    if (!actions.length) {
      renderEmptyTableRow(
        tbody,
        6,
        "Write-ahead journal is clean — no cleanup mutations executed yet."
      );
      return;
    }

    const frag = document.createDocumentFragment();
    for (const a of actions) {
      const canUndo = a.action_type === "quarantine" && a.state === "done";
      const stCls = a.state === "restored"
        ? "pill info"
        : a.state === "purged"
          ? "pill"
          : (a.state === "done" ? "pill ok" : "pill warn");

      const tr = document.createElement("tr");
      const tdId = domEl("td", "mono", a.action_id);

      const tdMode = document.createElement("td");
      tdMode.appendChild(domEl("span", "pill", a.action_type));

      const tdPath = domEl("td", "mono word-break", a.source_display_path);

      const tdState = document.createElement("td");
      tdState.appendChild(domEl("span", stCls, a.state));

      const tdSize = domEl("td", "", formatBytes(a.size_bytes));

      const tdAct = document.createElement("td");
      if (canUndo) {
        const actRow = domEl("div", "row");
        actRow.append(
          makeBtn("1-Click Undo", "btn emerald sm", (_ev, btn) => undoAction(a.action_id, btn)),
          makeBtn("Purge…", "btn danger sm", () => {
            if (exclPurgeCtrl) {
              exclPurgeCtrl.requestPurge({
                actionIds: [a.action_id],
                purgeAll: false,
                count: 1,
                totalBytes: Number(a.size_bytes) || 0,
              });
            }
          })
        );
        tdAct.appendChild(actRow);
      } else {
        tdAct.appendChild(domEl("span", "muted", a.state === "purged" ? "Unlinked" : "—"));
      }

      tr.append(tdId, tdMode, tdPath, tdState, tdSize, tdAct);
      frag.appendChild(tr);
    }
    tbody.replaceChildren(frag);
  }

  async function undoAction(actionId, btnEl) {
    await withBusyAction(`undo:${actionId}`, btnEl, async () => {
      try {
        await api(`/v1/cleanup/undo/${encodeURIComponent(actionId)}`, { method: "POST" });
        toast("BLAKE3 checksum verified — file restored atomically and re-indexed.");
        await Promise.all([refreshHygiene(), runSearch(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function refreshVault() {
    try {
      const [vs, itemsResp] = await Promise.all([api("/v1/vault/status"), api("/v1/vault/items")]);
      const badge = document.getElementById("vault-status-line");
      badge.textContent = vs.initialized
        ? (vs.recovery_verified ? `Ready · ${vs.item_count} sealed` : "Pending Recovery Key Verification")
        : "Uninitialized";
      badge.className = vs.recovery_verified ? "pill ok" : "pill warn";

      document.getElementById("vault-init-box").classList.toggle("hidden", Boolean(vs.initialized));
      if (vs.initialized && !vs.recovery_verified) {
        document.getElementById("vault-confirm-box").classList.remove("hidden");
      }

      const tbody = document.getElementById("vault-items-rows");
      const items = Array.isArray(itemsResp.items) ? itemsResp.items : [];
      if (!items.length) {
        renderEmptyTableRow(tbody, 6, "No files currently sealed inside Shield Vault.");
        return;
      }

      const frag = document.createDocumentFragment();
      for (const it of items) {
        const tr = document.createElement("tr");
        const tdId = domEl("td", "mono", it.vault_id);
        const tdName = domEl("td", "mono", it.original_name);
        const tdLoc = domEl("td", "mono word-break", it.original_display_path);
        const tdSize = domEl("td", "", formatBytes(it.size_bytes));

        const tdSens = document.createElement("td");
        tdSens.appendChild(domEl("span", sensClass(it.sensitivity_level), it.sensitivity_level));

        const tdAct = document.createElement("td");
        const actRow = domEl("div", "row");
        actRow.append(
          makeBtn("Unvault & Restore", "btn primary sm", (_ev, btn) => unvaultItem(it.vault_id, btn)),
          makeBtn("Export to Folder…", "btn sm", () => browseExportVaultItem(it.vault_id, it.original_name))
        );
        tdAct.appendChild(actRow);

        tr.append(tdId, tdName, tdLoc, tdSize, tdSens, tdAct);
        frag.appendChild(tr);
      }
      tbody.replaceChildren(frag);
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function initVault() {
    const passInput = document.getElementById("init-pass");
    const pinInput = document.getElementById("init-pin");
    const passphrase = passInput.value;
    const rawPin = pinInput.value;

    if (passphrase.length < 8) {
      toast("Master Passphrase must be at least 8 characters.", true);
      passInput.focus();
      return;
    }
    if (rawPin && rawPin.length < 6) {
      toast("Optional Fallback PIN must be at least 6 characters, or left empty.", true);
      pinInput.focus();
      return;
    }

    const btn = document.getElementById("btn-init-vault");
    await withBusyAction("init-vault", btn, async () => {
      try {
        const res = await api("/v1/vault/init", {
          method: "POST",
          body: JSON.stringify({ passphrase, fallback_pin: rawPin || null }),
        });
        passInput.value = "";
        pinInput.value = "";
        document.getElementById("recovery-display").textContent = res.recovery_key;
        document.getElementById("vault-confirm-box").classList.remove("hidden");
        document.getElementById("confirm-rec-input").focus();
        toast("Master KEK created. Store and confirm your 256-bit Recovery Key to enable sealing.");
        await Promise.all([refreshVault(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function confirmRecovery() {
    const input = document.getElementById("confirm-rec-input");
    const recovery_key = input.value.trim();
    if (!recovery_key) {
      toast("Paste or type your 256-bit Recovery Key to verify.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-confirm-recovery");
    await withBusyAction("confirm-recovery", btn, async () => {
      try {
        await api("/v1/vault/confirm-recovery", {
          method: "POST",
          body: JSON.stringify({ recovery_key }),
        });
        input.value = "";
        document.getElementById("vault-confirm-box").classList.add("hidden");
        toast("Recovery Key cryptographically verified. File sealing is now enabled.");
        await Promise.all([refreshVault(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function unlockVault() {
    const input = document.getElementById("unlock-pass");
    if (!input.value) {
      toast("Enter your Master Passphrase to unlock the Vault session.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-unlock-vault");
    await withBusyAction("unlock-vault", btn, async () => {
      try {
        await api("/v1/vault/unlock", {
          method: "POST",
          body: JSON.stringify({ passphrase: input.value }),
        });
        input.value = "";
        toast("Argon2id + DPAPI KEK unwrapped — 120s session lease active.");
        await Promise.all([refreshOverview(), refreshVault()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function lockSession() {
    const btn = document.getElementById("btn-lock-session");
    await withBusyAction("lock-session", btn, async () => {
      stopCamera();
      try {
        await api("/v1/vault/lock-session", { method: "POST" });
        toast("Volatile Master KEK wiped and session lease revoked.");
        await Promise.all([refreshOverview(), refreshVault()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function renewWithPin() {
    const input = document.getElementById("pin-renew");
    if (!input.value) {
      toast("Enter your Fallback PIN to renew the Vault lease.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-pin-renew");
    await withBusyAction("pin-renew", btn, async () => {
      try {
        await api("/v1/biometric/fallback-pin", {
          method: "POST",
          body: JSON.stringify({ pin: input.value }),
        });
        input.value = "";
        toast("Session lease renewed via local Argon2id fallback PIN.");
        await refreshOverview();
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function lockFile() {
    const input = document.getElementById("lock-file-path");
    const path = input.value.trim();
    if (!path) {
      toast("Enter or browse for a local file path to seal in Shield Vault.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-lock-file");
    await withBusyAction("lock-file", btn, async () => {
      try {
        await api("/v1/vault/lock-file", { method: "POST", body: JSON.stringify({ path }) });
        input.value = "";
        toast("File envelope-encrypted, fsync disk-verified, purged from FTS5, and unlinked.");
        await Promise.all([refreshVault(), runSearch(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function unvaultItem(vaultId, btnEl) {
    await withBusyAction(`unvault:${vaultId}`, btnEl, async () => {
      try {
        const res = await api(`/v1/vault/unvault/${encodeURIComponent(vaultId)}`, { method: "POST" });
        toast(`Metadata MAC & SHA-256 verified — restored to ${res.restored_path}`);
        await Promise.all([refreshVault(), runSearch(), refreshOverview()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function browseExportVaultItem(vaultId, originalName) {
    openBrowseModal({
      title: `Export '${originalName}' to Folder`,
      confirmLabel: "Export Here",
      includeFiles: false,
      initialPath: "",
      onConfirm: async (chosenDir) => {
        await withBusyAction(`export:${vaultId}`, null, async () => {
          try {
            const res = await api(`/v1/vault/export/${encodeURIComponent(vaultId)}`, {
              method: "POST",
              body: JSON.stringify({ dest_dir: chosenDir }),
            });
            toast(`Decrypted & exported to ${res.exported_path}`);
            await Promise.all([refreshVault(), runSearch(), refreshOverview()]);
          } catch (err) {
            toast(err.message, true);
          }
        });
      },
    });
  }

  async function addAndIndexHygieneFolder() {
    const input = document.getElementById("hygiene-root-input");
    const path = input.value.trim();
    if (!path) {
      toast("Select or enter a local folder path first.", true);
      input.focus();
      return;
    }
    const btn = document.getElementById("btn-add-scan-hygiene");
    await withBusyAction("add-hygiene-folder", btn, async () => {
      try {
        await api("/v1/roots", { method: "POST", body: JSON.stringify({ path }) });
        input.value = "";
        await Promise.all([loadRoots(), refreshOverview()]);
        toast("Folder added to watched roots — starting incremental index scan.");
        await startJob("index_scan", null);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function getModalFocusableElements() {
    const modal = document.getElementById("fs-browse-modal");
    if (!modal) return [];
    const candidates = modal.querySelectorAll(
      'button:not(:disabled), input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])'
    );
    return Array.from(candidates).filter((el) => el.offsetParent !== null);
  }

  function trapModalTabFocus(e) {
    const focusables = getModalFocusableElements();
    if (!focusables.length) {
      e.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const modal = document.getElementById("fs-browse-modal");
    const active = document.activeElement;

    if (!modal.contains(active)) {
      e.preventDefault();
      first.focus();
    } else if (e.shiftKey && active === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  }

  function openBrowseModal(opts) {
    browseState.open = true;
    browseState.includeFiles = Boolean(opts.includeFiles);
    browseState.selectedFilePath = "";
    browseState.onConfirm = opts.onConfirm || null;
    browseState.triggerEl = document.activeElement;

    document.getElementById("browse-modal-title").textContent =
      opts.title || (browseState.includeFiles ? "Select Local File" : "Select Local Directory");
    const modePill = document.getElementById("browse-mode-pill");
    modePill.textContent = browseState.includeFiles ? "FILE PICKER" : "FOLDER MODE";
    document.getElementById("btn-browse-confirm").textContent =
      opts.confirmLabel || (browseState.includeFiles ? "Select File" : "Select Folder");
    document.getElementById("browse-filter-input").value = "";

    const modal = document.getElementById("fs-browse-modal");
    modal.classList.remove("hidden");
    modal.setAttribute("aria-hidden", "false");
    const shell = document.getElementById("app-shell");
    if (shell) shell.setAttribute("aria-hidden", "true");

    const pathInput = document.getElementById("browse-path-input");
    if (pathInput) pathInput.focus();

    loadBrowseDirectory(opts.initialPath || "");
  }

  function closeBrowseModal() {
    if (!browseState.open) return;
    browseState.open = false;
    browseRequestSeq += 1;

    const modal = document.getElementById("fs-browse-modal");
    modal.classList.add("hidden");
    modal.setAttribute("aria-hidden", "true");
    const shell = document.getElementById("app-shell");
    if (shell) shell.removeAttribute("aria-hidden");

    if (
      browseState.triggerEl &&
      browseState.triggerEl.isConnected &&
      typeof browseState.triggerEl.focus === "function"
    ) {
      browseState.triggerEl.focus();
    }
    browseState.triggerEl = null;
  }

  async function loadBrowseDirectory(targetPath) {
    const reqId = ++browseRequestSeq;
    try {
      const qs = new URLSearchParams();
      if (targetPath) qs.set("path", targetPath);
      if (browseState.includeFiles) qs.set("include_files", "true");
      qs.set("limit", "400");
      const data = await api(`/v1/fs/browse?${qs.toString()}`);
      if (!browseState.open || reqId !== browseRequestSeq) return;

      browseState.currentPath = data.current_path || "";
      browseState.parentPath = data.parent_path || null;
      browseState.currentSelectable = Boolean(data.current_selectable);
      browseState.selectedFilePath = "";
      browseState.entries = Array.isArray(data.entries) ? data.entries : [];

      document.getElementById("browse-path-input").value = browseState.currentPath;
      document.getElementById("btn-browse-up").disabled = !browseState.parentPath;

      renderBrowseShortcuts("browse-drives", data.drives || [], "DRV");
      renderBrowseShortcuts("browse-shortcuts", data.shortcuts || [], null);
      renderBrowseBreadcrumbs(data.breadcrumbs || []);
      renderBrowseEntries();
      updateBrowseSelectionFooter(data.current_badge);
    } catch (err) {
      if (!browseState.open || reqId !== browseRequestSeq) return;
      toast(err.message, true);
    }
  }

  function renderBrowseShortcuts(containerId, items, prefix) {
    const box = document.getElementById(containerId);
    const frag = document.createDocumentFragment();
    for (const item of items) {
      const label = prefix ? `${prefix} ${item.label}` : item.label;
      const isCurrent = String(item.path).toLowerCase() === browseState.currentPath.toLowerCase();
      const cls = isCurrent ? "btn chip is-active" : "btn chip";
      const btn = makeBtn(label, cls, () => loadBrowseDirectory(item.path));
      btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
      frag.appendChild(btn);
    }
    box.replaceChildren(frag);
  }

  function renderBrowseBreadcrumbs(crumbs) {
    const box = document.getElementById("browse-breadcrumbs");
    const frag = document.createDocumentFragment();
    crumbs.forEach((crumb, idx) => {
      if (idx > 0) {
        const sep = domEl("span", "crumb-sep", "›");
        sep.setAttribute("aria-hidden", "true");
        frag.appendChild(sep);
      }
      const isLast = idx === crumbs.length - 1;
      const cls = isLast ? "btn chip is-active" : "btn chip";
      const btn = makeBtn(crumb.label, cls, () => loadBrowseDirectory(crumb.path));
      if (isLast) btn.setAttribute("aria-current", "location");
      frag.appendChild(btn);
    });
    box.replaceChildren(frag);
  }

  function updateBrowseSelectionFooter(currentBadge = null) {
    const lbl = document.getElementById("browse-selected-label");
    const badgeEl = document.getElementById("browse-status-badge");
    const confirmBtn = document.getElementById("btn-browse-confirm");

    if (browseState.includeFiles) {
      lbl.textContent = browseState.selectedFilePath || "Click a file below to select";
      confirmBtn.disabled = !browseState.selectedFilePath;
      badgeEl.classList.add("hidden");
    } else {
      lbl.textContent = browseState.currentPath || "—";
      confirmBtn.disabled = !browseState.currentSelectable;
      if (currentBadge) {
        badgeEl.textContent = currentBadge;
        badgeEl.className = "pill warn";
      } else {
        badgeEl.classList.add("hidden");
      }
    }
  }

  function moveBrowseRowFocus(currentRow, delta) {
    const listEl = document.getElementById("browse-list");
    const rows = Array.from(listEl.querySelectorAll('.browse-row[tabindex="0"]'));
    const idx = rows.indexOf(currentRow);
    if (idx === -1) return;
    const nextIdx = Math.max(0, Math.min(rows.length - 1, idx + delta));
    rows[nextIdx].focus();
  }

  function selectBrowseFile(filePath, focusTargetPath = "") {
    browseState.selectedFilePath = filePath;
    renderBrowseEntries();
    updateBrowseSelectionFooter();
    if (focusTargetPath) {
      const listEl = document.getElementById("browse-list");
      const targetRow = Array.from(listEl.querySelectorAll('.browse-row[tabindex="0"]')).find(
        (r) => r.dataset.path === focusTargetPath
      );
      if (targetRow) targetRow.focus();
    }
  }

  function renderBrowseEntries() {
    const listEl = document.getElementById("browse-list");
    const filterTerm = document.getElementById("browse-filter-input").value.trim().toLowerCase();

    const visible = browseState.entries.filter(
      (e) => !filterTerm || String(e.name || "").toLowerCase().includes(filterTerm)
    );

    if (!visible.length) {
      const emptyMsg = browseState.includeFiles
        ? "No matching folders or files in this directory."
        : "No subdirectories found. Click 'Select Folder' below to choose this directory.";
      listEl.replaceChildren(domEl("div", "empty-state", emptyMsg));
      return;
    }

    const frag = document.createDocumentFragment();
    for (const entry of visible) {
      const row = document.createElement("div");
      row.setAttribute("role", "option");
      row.dataset.path = entry.display_path;
      const isSelectedFile =
        browseState.includeFiles && browseState.selectedFilePath === entry.display_path;
      const canInteract = Boolean(entry.navigable || entry.selectable);
      row.setAttribute("aria-selected", isSelectedFile ? "true" : "false");
      if (!canInteract) {
        row.setAttribute("aria-disabled", "true");
      } else {
        row.tabIndex = 0;
      }

      row.className = [
        "browse-row",
        canInteract ? "is-clickable" : "is-blocked",
        isSelectedFile ? "is-selected" : "",
      ].filter(Boolean).join(" ");

      const main = domEl("div", "browse-entry-main");
      const iconCls = entry.is_protected
        ? "browse-icon is-locked"
        : (entry.is_dir ? "browse-icon" : "browse-icon is-file");
      const iconLabel = entry.is_protected ? "LOCK" : (entry.is_dir ? "DIR" : "FILE");
      const icon = domEl("span", iconCls, iconLabel);

      const nameEl = domEl("span", "browse-name", entry.name);
      nameEl.title = entry.display_path;
      main.append(icon, nameEl);

      const meta = domEl("div", "browse-entry-meta");
      if (!entry.is_dir) {
        meta.appendChild(domEl("span", "muted mono", formatBytes(entry.size_bytes)));
      }
      if (entry.is_cloud_placeholder) {
        meta.appendChild(domEl("span", "pill info", "CLOUD"));
      }
      if (entry.badge) {
        meta.appendChild(
          domEl("span", entry.is_protected ? "pill crit" : "pill warn", entry.badge)
        );
      }

      if (!browseState.includeFiles && entry.is_dir && entry.selectable) {
        meta.appendChild(
          makeBtn("Choose", "btn sm", (ev) => {
            ev.stopPropagation();
            confirmBrowsePath(entry.display_path);
          })
        );
      } else if (browseState.includeFiles && !entry.is_dir && entry.selectable) {
        meta.appendChild(
          makeBtn("Choose File", "btn emerald sm", (ev) => {
            ev.stopPropagation();
            confirmBrowsePath(entry.display_path);
          })
        );
      }

      if (entry.navigable) {
        row.addEventListener("click", () => loadBrowseDirectory(entry.display_path));
        row.addEventListener("keydown", (ev) => {
          if (ev.target !== row) return;
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            loadBrowseDirectory(entry.display_path);
          } else if (ev.key === "ArrowDown") {
            ev.preventDefault();
            moveBrowseRowFocus(row, 1);
          } else if (ev.key === "ArrowUp") {
            ev.preventDefault();
            moveBrowseRowFocus(row, -1);
          }
        });
      } else if (browseState.includeFiles && !entry.is_dir && entry.selectable) {
        row.addEventListener("click", () => selectBrowseFile(entry.display_path));
        row.addEventListener("dblclick", () => confirmBrowsePath(entry.display_path));
        row.addEventListener("keydown", (ev) => {
          if (ev.target !== row) return;
          if (ev.key === " ") {
            ev.preventDefault();
            selectBrowseFile(entry.display_path, entry.display_path);
          } else if (ev.key === "Enter") {
            ev.preventDefault();
            if (browseState.selectedFilePath === entry.display_path) {
              confirmBrowsePath(entry.display_path);
            } else {
              selectBrowseFile(entry.display_path, entry.display_path);
            }
          } else if (ev.key === "ArrowDown") {
            ev.preventDefault();
            moveBrowseRowFocus(row, 1);
          } else if (ev.key === "ArrowUp") {
            ev.preventDefault();
            moveBrowseRowFocus(row, -1);
          }
        });
      }

      row.append(main, meta);
      frag.appendChild(row);
    }
    listEl.replaceChildren(frag);
  }

  function confirmBrowsePath(explicitPath) {
    const chosen = explicitPath || (
      browseState.includeFiles ? browseState.selectedFilePath : browseState.currentPath
    );
    if (!chosen) return;
    const cb = browseState.onConfirm;
    closeBrowseModal();
    if (typeof cb === "function") {
      cb(chosen);
    }
  }

  async function recoverVault() {
    const rk = document.getElementById("rec-key-reset");
    const np = document.getElementById("rec-new-pass");
    const recovery_key = rk.value.trim();
    const new_passphrase = np.value;

    if (!recovery_key) {
      toast("Enter your 256-bit Recovery Key to rotate the Master Passphrase.", true);
      rk.focus();
      return;
    }
    if (new_passphrase.length < 8) {
      toast("New Master Passphrase must be at least 8 characters.", true);
      np.focus();
      return;
    }

    const btn = document.getElementById("btn-recover-vault");
    await withBusyAction("recover-vault", btn, async () => {
      try {
        await api("/v1/vault/recover", {
          method: "POST",
          body: JSON.stringify({ recovery_key, new_passphrase }),
        });
        rk.value = "";
        np.value = "";
        toast("Master KEK rotated under new passphrase + current Windows DPAPI profile.");
        await Promise.all([refreshOverview(), refreshVault()]);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  async function toggleCamera() {
    const btn = document.getElementById("btn-cam-toggle");
    await withBusyAction("toggle-camera", btn, async () => {
      if (camStream) {
        stopCamera();
        return;
      }
      if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
        toast("Camera API unavailable in this browser. Use 'Send Synthetic Frame' or Fallback PIN.", true);
        return;
      }
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { width: 320, height: 240 },
        });
        if (activeTab !== "vault") {
          stream.getTracks().forEach((track) => track.stop());
          return;
        }
        camStream = stream;
        document.getElementById("bio-video").srcObject = camStream;
        document.getElementById("cam-wrap").classList.remove("hidden");
        btn.textContent = "Stop Camera";
      } catch (err) {
        toast(`Camera unavailable (${err.message}). Use 'Send Synthetic Frame' or Fallback PIN.`, true);
      }
    });
  }

  async function runBiometricVerify(useCamera) {
    const btn = document.getElementById(useCamera ? "btn-bio-capture" : "btn-bio-sim");
    await withBusyAction("biometric-verify", btn, async () => {
      const pill = document.getElementById("bio-verdict-pill");
      try {
        const user_id = document.getElementById("bio-user").value.trim() || "local_owner";
        const client_secret = document.getElementById("bio-secret").value || "secret";
        const canvas = document.getElementById("bio-canvas");
        const ctx = canvas.getContext("2d");
        if (useCamera) {
          if (!camStream) throw new Error("Start Camera first or click Send Synthetic Frame.");
          ctx.drawImage(document.getElementById("bio-video"), 0, 0, canvas.width, canvas.height);
        } else {
          ctx.fillStyle = "#0F151E";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
        }
        const frame_b64 = canvas.toDataURL("image/jpeg", 0.85).split(",")[1];
        pill.textContent = "Challenging sidecar...";
        const ch = await api("/v1/biometric/challenge", {
          method: "POST",
          body: JSON.stringify({ user_id, consent_granted: true }),
        });
        const res = await api("/v1/biometric/verify", {
          method: "POST",
          body: JSON.stringify({ challenge_id: ch.challenge_id, user_id, client_secret, frame_b64 }),
        });
        pill.textContent = `PASS · ${res.lease.assurance}`;
        pill.className = "pill ok";
        toast("Vault session lease renewed via VeriFace-Shield biometric verdict.");
        await refreshOverview();
      } catch (err) {
        pill.textContent = "Denied / Unreachable";
        pill.className = "pill crit";
        toast(err.message, true);
      }
    });
  }

  async function loadAudit() {
    try {
      const data = await api("/v1/audit/logs?limit=200");
      cachedAuditEvents = Array.isArray(data.events) ? data.events : [];
      const badge = document.getElementById("audit-chain-badge");
      badge.textContent = data.chain_valid
        ? "GENESIS → HEAD SHA-256 VERIFIED"
        : "CHAIN TAMPER DETECTED";
      badge.className = data.chain_valid ? "pill ok" : "pill crit";
      renderAuditRows();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderAuditRows() {
    const tbody = document.getElementById("audit-rows");
    const filtered = cachedAuditEvents.filter((e) => {
      if (activeAuditFilter === "ALL") return true;
      if (activeAuditFilter === "VERIFACE") return String(e.actor_assurance).startsWith("VERIFACE_");
      return e.actor_assurance === activeAuditFilter;
    });
    if (!filtered.length) {
      renderEmptyTableRow(tbody, 7, "No audit events recorded for this filter yet.");
      return;
    }

    const frag = document.createDocumentFragment();
    for (const e of filtered) {
      const tr = document.createElement("tr");
      const tdSeq = domEl("td", "mono", `#${e.seq_id}`);
      const tdTs = domEl("td", "mono", e.timestamp_utc);
      const tdEv = domEl("td", "mono", e.event_type);

      const tdAssurance = document.createElement("td");
      tdAssurance.appendChild(domEl("span", "pill info", e.actor_assurance));

      const tdTarget = domEl("td", "mono", e.target_ref_hash);
      const tdOutcome = domEl("td", "", e.outcome);
      const prevShort = String(e.prev_hash || "").slice(0, 10);
      const rowShort = String(e.row_hash || "").slice(0, 10);
      const tdChain = domEl("td", "mono", `${prevShort}… → ${rowShort}…`);

      tr.append(tdSeq, tdTs, tdEv, tdAssurance, tdTarget, tdOutcome, tdChain);
      frag.appendChild(tr);
    }
    tbody.replaceChildren(frag);
  }

  function bindEnterKey(inputId, handler) {
    const el = document.getElementById(inputId);
    if (!el) return;
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handler();
      }
    });
  }

  // Tab Click & WAI-ARIA Arrow-Key Tablist Navigation
  const navButtons = Array.from(document.querySelectorAll(".nav-item"));
  navButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    btn.addEventListener("keydown", (e) => {
      let targetIdx = null;
      if (e.key === "ArrowDown" || e.key === "ArrowRight") {
        targetIdx = (idx + 1) % navButtons.length;
      } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
        targetIdx = (idx - 1 + navButtons.length) % navButtons.length;
      } else if (e.key === "Home") {
        targetIdx = 0;
      } else if (e.key === "End") {
        targetIdx = navButtons.length - 1;
      }
      if (targetIdx !== null) {
        e.preventDefault();
        const nextBtn = navButtons[targetIdx];
        nextBtn.focus();
        switchTab(nextBtn.dataset.tab);
      }
    });
  });

  window.addEventListener("pagehide", stopCamera);

  document.addEventListener("keydown", (e) => {
    if (browseState.open) {
      if (e.key === "Escape") {
        e.preventDefault();
        closeBrowseModal();
      } else if (e.key === "Tab") {
        trapModalTabFocus(e);
      }
      return;
    }
    if ((cmdPalette && cmdPalette.isOpen()) || (exclPurgeCtrl && exclPurgeCtrl.isOpen())) {
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (cmdPalette) cmdPalette.toggle();
      else {
        switchTab("search");
        document.getElementById("search-input").focus();
      }
    } else if (e.key === "Escape" && inspectorCapsule && inspectorCapsule.isOpen()) {
      e.preventDefault();
      inspectorCapsule.close();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
      e.preventDefault();
      const shell = document.getElementById("app-shell");
      if (shell) setSidebarCollapsed(!shell.classList.contains("is-collapsed"));
    } else if (e.altKey && ["0", "1", "2", "3", "4"].includes(e.key)) {
      e.preventDefault();
      const map = { "0": "overview", "1": "search", "2": "hygiene", "3": "vault", "4": "audit" };
      switchTab(map[e.key]);
    }
  });

  const searchInput = document.getElementById("search-input");
  searchInput.addEventListener("input", () => {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(runSearch, 140);
  });
  searchInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      clearTimeout(searchDebounceTimer);
      runSearch();
    }
  });

  // Enter-key submissions across all form inputs
  bindEnterKey("root-input", addRoot);
  bindEnterKey("hygiene-root-input", addAndIndexHygieneFolder);
  bindEnterKey("init-pass", initVault);
  bindEnterKey("init-pin", initVault);
  bindEnterKey("confirm-rec-input", confirmRecovery);
  bindEnterKey("unlock-pass", unlockVault);
  bindEnterKey("pin-renew", renewWithPin);
  bindEnterKey("lock-file-path", lockFile);
  bindEnterKey("rec-key-reset", recoverVault);
  bindEnterKey("rec-new-pass", recoverVault);

  document.getElementById("tier-select").addEventListener("change", async (e) => {
    try {
      await api("/v1/system/tier-override", {
        method: "POST",
        body: JSON.stringify({ override: e.target.value }),
      });
      await refreshOverview();
      toast(`Hardware Governor mode updated to ${e.target.value}.`);
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById("btn-copy-recovery").addEventListener("click", async () => {
    const key = document.getElementById("recovery-display").textContent || "";
    if (!key) return;
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(key);
      toast("Recovery Key copied to clipboard — paste below to verify.");
    } catch (_err) {
      toast("Clipboard blocked by browser — select and copy the highlighted key manually.", true);
    }
  });

  document.getElementById("btn-add-root").addEventListener("click", addRoot);
  document.getElementById("btn-run-index-scan").addEventListener("click", runIndexScan);
  const openRootBrowse = () => {
    const cur = document.getElementById("root-input").value.trim();
    openBrowseModal({
      title: "Select Folder for Watched Roots",
      confirmLabel: "Add & Index Folder",
      includeFiles: false,
      initialPath: cur,
      onConfirm: (chosenDir) => {
        const input = document.getElementById("root-input");
        input.value = chosenDir;
        addRoot();
      },
    });
  };
  document.getElementById("btn-browse-root").addEventListener("click", openRootBrowse);
  const sbBrowseBtn = document.getElementById("btn-sidebar-browse-root");
  if (sbBrowseBtn) sbBrowseBtn.addEventListener("click", openRootBrowse);
  const sbToggleBtn = document.getElementById("btn-sidebar-toggle");
  if (sbToggleBtn) {
    sbToggleBtn.addEventListener("click", () => {
      const shell = document.getElementById("app-shell");
      if (shell) setSidebarCollapsed(!shell.classList.contains("is-collapsed"));
    });
  }
  const topSearchBtn = document.getElementById("btn-topbar-search");
  if (topSearchBtn) {
    topSearchBtn.addEventListener("click", () => {
      if (cmdPalette) cmdPalette.open("");
      else {
        switchTab("search");
        document.getElementById("search-input").focus();
      }
    });
  }
  const selectAllChk = document.getElementById("search-select-all");
  if (selectAllChk) {
    selectAllChk.addEventListener("change", () => {
      const liveVisible = currentSearchHits.filter((h) => !h.is_vaulted);
      if (selectAllChk.checked) {
        liveVisible.forEach((h) => {
          selectedFiles.set(h.path_key, {
            path_key: h.path_key,
            display_path: h.display_path,
            logical_size_bytes: Number(h.logical_size_bytes) || 0,
          });
        });
      } else {
        liveVisible.forEach((h) => selectedFiles.delete(h.path_key));
      }
      document.querySelectorAll("#search-rows tr.stream-row").forEach((tr) => {
        const pk = tr.dataset.pathKey;
        const checked = Boolean(pk && selectedFiles.has(pk));
        tr.classList.toggle("is-selected", checked);
        const box = tr.querySelector("input.ws-check");
        if (box && !box.disabled) box.checked = checked;
      });
      syncBulkActionBar();
    });
  }
  const bulkQuarBtn = document.getElementById("btn-bulk-quarantine");
  if (bulkQuarBtn) {
    bulkQuarBtn.addEventListener("click", () => {
      const decisions = Array.from(selectedFiles.values()).map((item) => ({
        path_key: item.path_key,
        display_path: item.display_path,
        action_type: "quarantine",
      }));
      executeCleanup(decisions, bulkQuarBtn);
    });
  }
  const bulkClearBtn = document.getElementById("btn-bulk-clear");
  if (bulkClearBtn) {
    bulkClearBtn.addEventListener("click", () => {
      selectedFiles.clear();
      document.querySelectorAll("#search-rows tr.stream-row").forEach((tr) => {
        tr.classList.remove("is-selected");
        const box = tr.querySelector("input.ws-check");
        if (box) box.checked = false;
      });
      syncBulkActionBar();
    });
  }
  const ovSearchBtn = document.getElementById("btn-ov-go-search");
  if (ovSearchBtn) ovSearchBtn.addEventListener("click", () => switchTab("search"));
  const ovVaultBtn = document.getElementById("btn-ov-go-vault");
  if (ovVaultBtn) ovVaultBtn.addEventListener("click", () => switchTab("vault"));
  document.getElementById("btn-browse-hygiene").addEventListener("click", () => {
    const cur = document.getElementById("hygiene-root-input").value.trim();
    openBrowseModal({
      title: "Select Target Folder for Hygiene Analysis",
      confirmLabel: "Add & Index Folder",
      includeFiles: false,
      initialPath: cur,
      onConfirm: (chosenDir) => {
        const input = document.getElementById("hygiene-root-input");
        input.value = chosenDir;
        addAndIndexHygieneFolder();
      },
    });
  });
  document.getElementById("btn-add-scan-hygiene").addEventListener("click", addAndIndexHygieneFolder);
  document.getElementById("btn-browse-vault-file").addEventListener("click", () => {
    openBrowseModal({
      title: "Select Local File to Seal in Shield Vault",
      confirmLabel: "Use Selected File",
      includeFiles: true,
      initialPath: "",
      onConfirm: (chosenFile) => {
        const input = document.getElementById("lock-file-path");
        input.value = chosenFile;
        input.focus();
      },
    });
  });
  document.getElementById("btn-browse-close").addEventListener("click", closeBrowseModal);
  document.getElementById("btn-browse-cancel").addEventListener("click", closeBrowseModal);
  document.getElementById("btn-browse-confirm").addEventListener("click", () => confirmBrowsePath());
  document.getElementById("btn-browse-up").addEventListener("click", () => {
    if (browseState.parentPath) loadBrowseDirectory(browseState.parentPath);
  });
  document.getElementById("btn-browse-go").addEventListener("click", () => {
    const raw = document.getElementById("browse-path-input").value.trim();
    loadBrowseDirectory(raw);
  });
  document.getElementById("browse-path-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      loadBrowseDirectory(e.target.value.trim());
    }
  });
  document.getElementById("browse-filter-input").addEventListener("input", renderBrowseEntries);
  document.getElementById("fs-browse-modal").addEventListener("click", (e) => {
    if (e.target.id === "fs-browse-modal") closeBrowseModal();
  });
  document.getElementById("btn-run-search").addEventListener("click", runSearch);
  document.getElementById("btn-refresh-hygiene").addEventListener("click", refreshHygiene);
  document.getElementById("cancel-job-btn").addEventListener("click", cancelActiveJob);
  document.getElementById("btn-init-vault").addEventListener("click", initVault);
  document.getElementById("btn-confirm-recovery").addEventListener("click", confirmRecovery);
  document.getElementById("btn-unlock-vault").addEventListener("click", unlockVault);
  document.getElementById("btn-lock-session").addEventListener("click", lockSession);
  document.getElementById("btn-pin-renew").addEventListener("click", renewWithPin);
  document.getElementById("btn-lock-file").addEventListener("click", lockFile);
  document.getElementById("btn-recover-vault").addEventListener("click", recoverVault);
  document.getElementById("btn-cam-toggle").addEventListener("click", toggleCamera);
  document.getElementById("btn-bio-capture").addEventListener("click", () => runBiometricVerify(true));
  document.getElementById("btn-bio-sim").addEventListener("click", () => runBiometricVerify(false));
  document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);

  document.querySelectorAll("button[data-job]").forEach((btn) => {
    btn.addEventListener("click", () => startJob(btn.dataset.job, btn));
  });

  document.querySelectorAll("button[data-q]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("button[data-q]").forEach((b) => {
        b.classList.remove("is-active");
        b.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("is-active");
      btn.setAttribute("aria-pressed", "true");
      searchInput.value = btn.dataset.q;
      runSearch();
    });
  });

  document.querySelectorAll("button[data-audit-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("button[data-audit-filter]").forEach((b) => {
        b.classList.remove("is-active");
        b.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("is-active");
      btn.setAttribute("aria-pressed", "true");
      activeAuditFilter = btn.dataset.auditFilter;
      renderAuditRows();
    });
  });

  hydrateStaticIcons();
  exclPurgeCtrl = createExclusionsAndPurgeController({
    exclusionsDialog: document.getElementById("exclusions-dialog"),
    purgeDialog: document.getElementById("purge-confirm-dialog"),
    api,
    formatBytes,
    toast,
    onBrowsePath: (cb) => {
      openBrowseModal({
        title: "Select Directory to Exclude from Scans",
        confirmLabel: "Use Directory",
        includeFiles: false,
        initialPath: "",
        onConfirm: cb,
      });
    },
    onRulesChanged: async () => {
      await Promise.all([refreshOverview(), runSearch(), refreshHygiene()]);
    },
    onPurgeCompleted: async () => {
      await Promise.all([refreshHygiene(), refreshOverview(), loadAudit()]);
    },
  });
  const openExclBtn = document.getElementById("btn-open-exclusions");
  if (openExclBtn) {
    openExclBtn.addEventListener("click", () => exclPurgeCtrl.openExclusions());
  }
  const purgeAllBtn = document.getElementById("btn-purge-all-quarantine");
  if (purgeAllBtn) {
    purgeAllBtn.addEventListener("click", () => {
      const count = Number(lastQuarantineUsage.active_files) || 0;
      if (count === 0) return;
      exclPurgeCtrl.requestPurge({
        actionIds: [],
        purgeAll: true,
        count,
        totalBytes: Number(lastQuarantineUsage.active_bytes) || 0,
      });
    });
  }
  inspectorCapsule = createInspectorCapsule({
    capsuleEl: document.getElementById("inspector-capsule"),
    api,
    formatBytes,
    sensClass,
    toast,
    onReveal: (displayPath, btnEl) => revealInExplorer(displayPath, btnEl),
    onQuarantine: (hit, btnEl) => executeCleanup(
      [{ path_key: hit.path_key, display_path: hit.display_path, action_type: "quarantine" }],
      btnEl
    ),
    onSealOrPrefill: (displayPath, vaultSnap, btnEl) => sealOrPrefillVault(displayPath, vaultSnap, btnEl),
  });
  cmdPalette = createCommandPalette({
    dialogEl: document.getElementById("cmd-palette-dialog"),
    inputEl: document.getElementById("cmd-palette-input"),
    listEl: document.getElementById("cmd-palette-list"),
    api,
    formatBytes,
    onInspectFile: (hit) => {
      switchTab("search");
      if (inspectorCapsule) inspectorCapsule.open(hit);
    },
    onRunFullSearch: (query) => {
      switchTab("search");
      searchInput.value = query;
      runSearch();
    },
    commands: [
      {
        title: "Go to Overview Telemetry",
        subtitle: "Topology graph, 2-ring storage sunburst & live oscilloscope",
        icon: "overview",
        shortcut: "Alt+0",
        keywords: "dashboard home canvas sunburst topology",
        run: () => switchTab("overview"),
      },
      {
        title: "Go to Instant Local Search",
        subtitle: "FTS5 lexical, prefix & trigram search stream",
        icon: "search",
        shortcut: "Alt+1",
        keywords: "find files query filter",
        run: () => {
          switchTab("search");
          searchInput.focus();
        },
      },
      {
        title: "Go to Cleaner & 1-Click Undo",
        subtitle: "BLAKE3 exact duplicates, lifecycle clutter & quarantine journal",
        icon: "cleaner",
        shortcut: "Alt+2",
        keywords: "hygiene dedupe duplicates quarantine undo",
        run: () => switchTab("hygiene"),
      },
      {
        title: "Go to Shield Vault",
        subtitle: "Argon2id + Win32 DPAPI envelope encryption & 120s session lease",
        icon: "vault",
        shortcut: "Alt+3",
        keywords: "encrypt lock unlock recovery",
        run: () => switchTab("vault"),
      },
      {
        title: "Go to SHA-256 Audit Ledger",
        subtitle: "Tamper-evident hash-chained security events",
        icon: "audit",
        shortcut: "Alt+4",
        keywords: "logs events chain verify",
        run: () => switchTab("audit"),
      },
      {
        title: "Run Incremental Index Scan",
        subtitle: "Scan all watched roots without hydrating cloud placeholders",
        icon: "refresh",
        shortcut: "Job",
        keywords: "scan reindex refresh files",
        run: () => startJob("index_scan", null),
      },
      {
        title: "Scan Exact Duplicates (BLAKE3)",
        subtitle: "Two-stage partial + full BLAKE3 hashing with NTFS hardlink collapse",
        icon: "cleaner",
        shortcut: "Job",
        keywords: "dedupe duplicates hash reclaim",
        run: () => {
          switchTab("hygiene");
          startJob("dedupe_scan", null);
        },
      },
      {
        title: "Scan Lifecycle Clutter",
        subtitle: "Identify stale downloads and dormant archives",
        icon: "archive",
        shortcut: "Job",
        keywords: "stale bloat old cleanup",
        run: () => {
          switchTab("hygiene");
          startJob("lifecycle_scan", null);
        },
      },
      {
        title: "Browse & Add Watched Folder…",
        subtitle: "Open local drive & directory picker with protected-path guards",
        icon: "folderPlus",
        shortcut: "Browse",
        keywords: "add root directory folder picker",
        run: openRootBrowse,
      },
      {
        title: "Manage Custom Scan Exclusions…",
        subtitle: "Exclude folder segments, file extensions, or exact paths (index.db V2)",
        icon: "folder",
        shortcut: "Policy",
        keywords: "exclude ignore filter git dist build log tmp",
        run: () => {
          if (exclPurgeCtrl) exclPurgeCtrl.openExclusions();
        },
      },
      {
        title: "Filter: CRITICAL Secrets (Rule N3)",
        subtitle: "Show metadata-only isolated secret files",
        icon: "key",
        shortcut: "Filter",
        keywords: "secrets env pem key critical n3",
        run: () => {
          switchTab("search");
          searchInput.value = "sensitive:critical";
          runSearch();
        },
      },
      {
        title: "Toggle Collapsible Sidebar",
        subtitle: "Collapse or expand left workstation command rail",
        icon: "panelLeft",
        shortcut: "Ctrl+B",
        keywords: "rail collapse expand layout",
        run: () => {
          const shell = document.getElementById("app-shell");
          if (shell) setSidebarCollapsed(!shell.classList.contains("is-collapsed"));
        },
      },
      {
        title: "Lock Shield Vault Session Now",
        subtitle: "Wipe volatile Master KEK and revoke active unlock lease",
        icon: "vault",
        shortcut: "Security",
        keywords: "revoke wipe lock session",
        run: lockSession,
      },
    ],
  });
  aegisViz = createAegisVisuals({
    topologyCanvas: document.getElementById("canvas-topology"),
    sunburstCanvas: document.getElementById("canvas-sunburst"),
    scopeCanvas: document.getElementById("canvas-scope"),
    onNavigate: (target) => {
      if (target === "roots") {
        const rootInput = document.getElementById("root-input");
        if (rootInput) {
          rootInput.focus();
          rootInput.scrollIntoView({ behavior: "smooth", block: "center" });
        }
        return;
      }
      switchTab(target);
    },
    onSearchFilter: (query) => {
      switchTab("search");
      const input = document.getElementById("search-input");
      if (input) input.value = query || "";
      runSearch();
    },
  });
  try {
    if (localStorage.getItem("winshield.sidebarCollapsed") === "1") {
      setSidebarCollapsed(true);
    }
  } catch (_err) {
    /* storage disabled */
  }
  refreshOverview();
  loadRoots();
  runSearch();
  adoptActiveJob();
  setInterval(refreshOverview, 3500);
  setInterval(renderSearchCorpus, 1000);
})();
