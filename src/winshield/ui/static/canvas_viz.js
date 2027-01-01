/* Win-Shield v2 AEGIS SENTINEL — GPU Canvas Visualizations
 * Zero dependencies, strict CSP compliant, HiDPI crisp, zero purple hues.
 * Auto-pauses animation loop on document.hidden, prefers-reduced-motion, or body[data-eco="true"].
 */

const PALETTE = {
  bg: "#050911",
  grid: "rgba(148, 163, 184, 0.12)",
  border: "rgba(148, 163, 184, 0.22)",
  text: "#F1F5F9",
  muted: "#94A3B8",
  sky: "#38BDF8",
  cyan: "#06B6D4",
  teal: "#2DD4BF",
  emerald: "#34D399",
  amber: "#FBBF24",
  rose: "#F87171",
  blue: "#60A5FA",
  slate: "#64748B",
};

const CAT_COLORS = {
  documents: "#38BDF8",
  code: "#2DD4BF",
  archives: "#FBBF24",
  media: "#60A5FA",
  secrets: "#F87171",
  other: "#94A3B8",
};

const FOLDER_COLORS = ["#0EA5E9", "#14B8A6", "#3B82F6", "#10B981", "#0284C7", "#0D9488", "#64748B", "#38BDF8"];

function formatBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

function isReducedOrEco() {
  if (document.hidden) return true;
  if (document.body && document.body.dataset.eco === "true") return true;
  return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

function syncCanvasSize(canvas) {
  const rect = canvas.getBoundingClientRect();
  if (rect.width < 10 || rect.height < 10) return null;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.round(rect.width * dpr);
  const h = Math.round(rect.height * dpr);
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w: rect.width, h: rect.height };
}

function drawRoundedRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.lineTo(x + w, y + h - r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - r);
  ctx.lineTo(x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();
}

function bezierPoint(p0, p1, p2, p3, t) {
  const mt = 1 - t;
  const x = mt * mt * mt * p0.x + 3 * mt * mt * t * p1.x + 3 * mt * t * t * p2.x + t * t * t * p3.x;
  const y = mt * mt * mt * p0.y + 3 * mt * mt * t * p1.y + 3 * mt * t * t * p2.y + t * t * t * p3.y;
  return { x, y };
}

export function createAegisVisuals({ topologyCanvas, sunburstCanvas, scopeCanvas, onNavigate, onSearchFilter }) {
  let overview = null;
  let breakdown = null;
  let jobActive = false;
  let rafId = null;
  let phase = 0;
  let lastTick = performance.now();

  let topoNodes = [];
  let hoveredNodeId = null;

  let sunburstArcs = [];
  let hoveredArc = null;

  const scopeHistory = [];
  const MAX_SCOPE_POINTS = 56;

  function computeTopoLayout(w, h) {
    const idx = (overview && overview.index) || {};
    const hyg = (overview && overview.hygiene) || {};
    const vlt = (overview && overview.vault) || {};

    const nodeW = Math.min(168, Math.max(122, w * 0.25));
    const nodeH = 56;
    const padX = Math.max(14, w * 0.035);
    const midX = w * 0.5 - nodeW * 0.5;
    const rightX = w - padX - nodeW;
    const centerY = h * 0.5 - nodeH * 0.5;
    const topY = Math.max(16, h * 0.16 - nodeH * 0.5);
    const botY = Math.min(h - nodeH - 16, h * 0.84 - nodeH * 0.5);

    const secretsCount = (Number(idx.critical_count) || 0) + (Number(idx.high_count) || 0);
    const reclaimBytes = (Number(hyg.dedupe_reclaimable_bytes) || 0) + (Number(hyg.lifecycle_reclaimable_bytes) || 0);
    const qCount = Number(idx.quarantined_count) || 0;
    const vItems = Number(vlt.item_count) || 0;
    const vState = !vlt.initialized ? "Not Init" : vlt.session_unlocked ? "Unlocked" : "Locked";

    return [
      {
        id: "roots",
        title: "Watched Folders",
        sub: `${idx.roots_count || 0} root(s) · ${Number(idx.live_files || 0).toLocaleString()} files`,
        accent: PALETTE.sky,
        x: padX,
        y: centerY,
        w: nodeW,
        h: nodeH,
        action: () => onNavigate && onNavigate("roots"),
      },
      {
        id: "fts5",
        title: "FTS5 Redaction (N3)",
        sub: secretsCount > 0 ? `${secretsCount} secret(s) metadata-only` : "Zero plaintext leaks",
        accent: secretsCount > 0 ? PALETTE.rose : PALETTE.cyan,
        x: midX,
        y: centerY,
        w: nodeW,
        h: nodeH,
        action: () => onNavigate && onNavigate("search"),
      },
      {
        id: "hygiene",
        title: "Duplicates & Clutter",
        sub: `${hyg.dedupe_groups || 0} dupes · ${formatBytes(reclaimBytes)}`,
        accent: PALETTE.amber,
        x: rightX,
        y: topY,
        w: nodeW,
        h: nodeH,
        action: () => onNavigate && onNavigate("hygiene"),
      },
      {
        id: "quarantine",
        title: "Soft Quarantine",
        sub: `${qCount} undoable · BLAKE3`,
        accent: PALETTE.teal,
        x: rightX,
        y: centerY,
        w: nodeW,
        h: nodeH,
        action: () => onNavigate && onNavigate("hygiene"),
      },
      {
        id: "vault",
        title: "Shield Vault (.wsv)",
        sub: `${vItems} sealed · ${vState}`,
        accent: PALETTE.emerald,
        x: rightX,
        y: botY,
        w: nodeW,
        h: nodeH,
        action: () => onNavigate && onNavigate("vault"),
      },
    ];
  }

  function drawTopology(t) {
    if (!topologyCanvas) return;
    const sized = syncCanvasSize(topologyCanvas);
    if (!sized) return;
    const { ctx, w, h } = sized;
    ctx.clearRect(0, 0, w, h);

    // Subtle dot reticle
    ctx.fillStyle = "rgba(148, 163, 184, 0.14)";
    for (let gx = 16; gx < w; gx += 28) {
      for (let gy = 16; gy < h; gy += 28) {
        ctx.fillRect(gx, gy, 1.2, 1.2);
      }
    }

    topoNodes = computeTopoLayout(w, h);
    const byId = Object.fromEntries(topoNodes.map((n) => [n.id, n]));
    const edges = [
      { from: byId.roots, to: byId.fts5, color: PALETTE.sky },
      { from: byId.fts5, to: byId.hygiene, color: PALETTE.amber },
      { from: byId.fts5, to: byId.quarantine, color: PALETTE.teal },
      { from: byId.fts5, to: byId.vault, color: PALETTE.emerald },
    ];

    const eco = isReducedOrEco();
    edges.forEach((edge, idx) => {
      const p0 = { x: edge.from.x + edge.from.w, y: edge.from.y + edge.from.h * 0.5 };
      const p3 = { x: edge.to.x, y: edge.to.y + edge.to.h * 0.5 };
      const dx = (p3.x - p0.x) * 0.5;
      const p1 = { x: p0.x + dx, y: p0.y };
      const p2 = { x: p3.x - dx, y: p3.y };

      ctx.beginPath();
      ctx.moveTo(p0.x, p0.y);
      ctx.bezierCurveTo(p1.x, p1.y, p2.x, p2.y, p3.x, p3.y);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
      ctx.lineWidth = 1.6;
      ctx.stroke();

      if (!eco) {
        const speed = jobActive ? 0.58 : 0.24;
        for (let k = 0; k < 2; k += 1) {
          const u = (t * speed + idx * 0.21 + k * 0.5) % 1;
          const pt = bezierPoint(p0, p1, p2, p3, u);
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, jobActive ? 3.2 : 2.5, 0, Math.PI * 2);
          ctx.fillStyle = edge.color;
          ctx.shadowColor = edge.color;
          ctx.shadowBlur = 10;
          ctx.fill();
          ctx.shadowBlur = 0;
        }
      }
    });

    topoNodes.forEach((n) => {
      const isHover = hoveredNodeId === n.id;
      drawRoundedRect(ctx, n.x, n.y, n.w, n.h, 10);
      ctx.fillStyle = isHover ? "rgba(15, 25, 42, 0.94)" : "rgba(10, 17, 29, 0.86)";
      ctx.fill();
      ctx.lineWidth = isHover ? 1.6 : 1;
      ctx.strokeStyle = isHover ? n.accent : "rgba(148, 163, 184, 0.24)";
      ctx.stroke();

      // Left accent bar
      drawRoundedRect(ctx, n.x + 1, n.y + 8, 3.5, n.h - 16, 2);
      ctx.fillStyle = n.accent;
      ctx.fill();

      // Node status LED
      ctx.beginPath();
      ctx.arc(n.x + n.w - 12, n.y + 14, 3.2, 0, Math.PI * 2);
      ctx.fillStyle = n.accent;
      ctx.fill();

      ctx.fillStyle = PALETTE.text;
      ctx.font = "600 12px 'Segoe UI', system-ui, sans-serif";
      ctx.textBaseline = "top";
      ctx.fillText(n.title, n.x + 13, n.y + 11, n.w - 30);

      ctx.fillStyle = PALETTE.muted;
      ctx.font = "500 10.5px Consolas, 'Cascadia Mono', monospace";
      ctx.fillText(n.sub, n.x + 13, n.y + 31, n.w - 20);
    });
  }

  function drawSunburst() {
    if (!sunburstCanvas) return;
    const sized = syncCanvasSize(sunburstCanvas);
    if (!sized) return;
    const { ctx, w, h } = sized;
    ctx.clearRect(0, 0, w, h);

    const cx = w * 0.5;
    const cy = h * 0.5;
    const maxR = Math.min(w, h) * 0.45;
    const innerR0 = maxR * 0.50;
    const innerR1 = maxR * 0.74;
    const outerR0 = maxR * 0.78;
    const outerR1 = maxR * 0.98;

    sunburstArcs = [];
    const totalBytes = breakdown ? Number(breakdown.total_bytes) || 0 : 0;
    const totalFiles = breakdown ? Number(breakdown.total_files) || 0 : 0;
    const folders = breakdown && Array.isArray(breakdown.folders) ? breakdown.folders : [];

    if (!folders.length || totalFiles === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, (innerR0 + outerR1) * 0.5, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(148, 163, 184, 0.18)";
      ctx.lineWidth = 14;
      ctx.stroke();

      ctx.fillStyle = PALETTE.text;
      ctx.font = "700 14px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("0 B", cx, cy - 8);
      ctx.fillStyle = PALETTE.muted;
      ctx.font = "500 11px 'Segoe UI', sans-serif";
      ctx.fillText("Run Index Scan", cx, cy + 11);
      ctx.textAlign = "left";
      return;
    }

    const useCountWeight = totalBytes === 0;
    const denom = useCountWeight
      ? folders.reduce((acc, f) => acc + (Number(f.files) || 0), 0) || 1
      : folders.reduce((acc, f) => acc + (Number(f.bytes) || 0), 0) || 1;

    let cursor = -Math.PI * 0.5;
    const gap = folders.length > 1 ? 0.025 : 0;

    folders.forEach((folder, fIdx) => {
      const fVal = useCountWeight ? Number(folder.files) || 0 : Number(folder.bytes) || 0;
      const span = (fVal / denom) * Math.PI * 2;
      if (span <= 0.002) return;
      const start = cursor + gap * 0.5;
      const end = Math.max(start + 0.01, cursor + span - gap * 0.5);
      const fColor = FOLDER_COLORS[fIdx % FOLDER_COLORS.length];

      sunburstArcs.push({
        ring: "inner",
        id: `f:${folder.id}`,
        label: folder.label,
        bytes: Number(folder.bytes) || 0,
        files: Number(folder.files) || 0,
        r0: innerR0,
        r1: innerR1,
        start,
        end,
        color: fColor,
        query: folder.label,
      });

      const cats = Array.isArray(folder.categories) ? folder.categories : [];
      const fDenom = useCountWeight
        ? cats.reduce((a, c) => a + (Number(c.files) || 0), 0) || 1
        : cats.reduce((a, c) => a + (Number(c.bytes) || 0), 0) || 1;

      let catCursor = start;
      const catGap = cats.length > 1 ? 0.014 : 0;
      cats.forEach((cat) => {
        const cVal = useCountWeight ? Number(cat.files) || 0 : Number(cat.bytes) || 0;
        const cSpan = (cVal / fDenom) * (end - start);
        if (cSpan <= 0.002) return;
        const cStart = catCursor + catGap * 0.5;
        const cEnd = Math.max(cStart + 0.008, catCursor + cSpan - catGap * 0.5);
        const query =
          cat.id === "secrets"
            ? "sensitive:critical"
            : cat.top_ext
              ? `ext:${cat.top_ext}`
              : "";
        sunburstArcs.push({
          ring: "outer",
          id: `c:${folder.id}:${cat.id}`,
          label: `${folder.label} · ${cat.label}`,
          shortLabel: cat.label,
          bytes: Number(cat.bytes) || 0,
          files: Number(cat.files) || 0,
          r0: outerR0,
          r1: outerR1,
          start: cStart,
          end: cEnd,
          color: CAT_COLORS[cat.id] || PALETTE.slate,
          query,
        });
        catCursor += cSpan;
      });

      cursor += span;
    });

    sunburstArcs.forEach((arc) => {
      const isHover = hoveredArc && hoveredArc.id === arc.id;
      ctx.beginPath();
      ctx.arc(cx, cy, isHover ? arc.r1 + 3 : arc.r1, arc.start, arc.end);
      ctx.arc(cx, cy, arc.r0, arc.end, arc.start, true);
      ctx.closePath();
      ctx.fillStyle = arc.color;
      ctx.globalAlpha = hoveredArc && !isHover ? 0.48 : 0.92;
      ctx.fill();
      ctx.globalAlpha = 1;
      if (isHover) {
        ctx.strokeStyle = "#F8FAFC";
        ctx.lineWidth = 1.4;
        ctx.stroke();
      }
    });

    // Center readout: real bytes & file count (or hovered slice details)
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    if (hoveredArc) {
      const pct = totalBytes > 0 ? Math.round((hoveredArc.bytes / totalBytes) * 100) : 0;
      ctx.fillStyle = PALETTE.text;
      ctx.font = "700 14px Consolas, monospace";
      ctx.fillText(formatBytes(hoveredArc.bytes), cx, cy - 12);
      ctx.fillStyle = hoveredArc.color;
      ctx.font = "600 11px 'Segoe UI', sans-serif";
      ctx.fillText(hoveredArc.shortLabel || hoveredArc.label, cx, cy + 5, innerR0 * 1.75);
      ctx.fillStyle = PALETTE.muted;
      ctx.font = "500 10px Consolas, monospace";
      ctx.fillText(`${hoveredArc.files} files · ${pct}%`, cx, cy + 20);
    } else {
      ctx.fillStyle = PALETTE.text;
      ctx.font = "700 15px Consolas, monospace";
      ctx.fillText(formatBytes(totalBytes), cx, cy - 8, innerR0 * 1.7);
      ctx.fillStyle = PALETTE.muted;
      ctx.font = "500 10.5px Consolas, monospace";
      ctx.fillText(`${totalFiles.toLocaleString()} live files`, cx, cy + 11, innerR0 * 1.65);
    }
    ctx.textAlign = "left";
  }

  function drawOscilloscope() {
    if (!scopeCanvas) return;
    const sized = syncCanvasSize(scopeCanvas);
    if (!sized) return;
    const { ctx, w, h } = sized;
    ctx.clearRect(0, 0, w, h);

    // Reticle grid
    ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
    ctx.lineWidth = 1;
    for (let i = 1; i < 4; i += 1) {
      const y = (h / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    if (scopeHistory.length < 2) {
      ctx.fillStyle = PALETTE.muted;
      ctx.font = "500 11px Consolas, monospace";
      ctx.fillText("Sampling CPU EWMA & Process RSS...", 10, h * 0.5 + 4);
      return;
    }

    const padY = 12;
    const usableH = Math.max(10, h - padY * 2);
    const stepX = w / (MAX_SCOPE_POINTS - 1);
    const offset = MAX_SCOPE_POINTS - scopeHistory.length;

    const plotTrace = (key, color, fillAlpha) => {
      ctx.beginPath();
      scopeHistory.forEach((pt, idx) => {
        const x = (offset + idx) * stepX;
        const pct = Math.max(0, Math.min(100, Number(pt[key]) || 0));
        const y = h - padY - (pct / 100) * usableH;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.8;
      ctx.stroke();

      const lastX = (offset + scopeHistory.length - 1) * stepX;
      const firstX = offset * stepX;
      ctx.lineTo(lastX, h - padY);
      ctx.lineTo(firstX, h - padY);
      ctx.closePath();
      ctx.fillStyle = fillAlpha;
      ctx.fill();
    };

    plotTrace("rssPct", PALETTE.sky, "rgba(56, 189, 248, 0.10)");
    plotTrace("cpu", PALETTE.emerald, "rgba(52, 211, 153, 0.08)");

    const latest = scopeHistory[scopeHistory.length - 1];
    ctx.font = "600 10.5px Consolas, monospace";
    ctx.fillStyle = PALETTE.sky;
    ctx.fillText(`RSS ${latest.rssMb} MB (${Math.round(latest.rssPct)}%)`, 8, 13);
    ctx.fillStyle = PALETTE.emerald;
    ctx.fillText(`CPU ${latest.cpu.toFixed(1)}%`, w - 82, 13);
  }

  function renderFrame(now) {
    const dt = Math.min(0.1, (now - lastTick) / 1000);
    lastTick = now;
    phase += dt;
    drawTopology(phase);
    drawSunburst();
    drawOscilloscope();
    if (!isReducedOrEco() && overviewVisible()) {
      rafId = requestAnimationFrame(renderFrame);
    } else {
      rafId = null;
    }
  }

  function overviewVisible() {
    const tab = document.getElementById("tab-overview");
    return Boolean(tab && !tab.classList.contains("hidden"));
  }

  function ensureRunning() {
    if (isReducedOrEco() || !overviewVisible()) {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      if (overviewVisible()) {
        drawTopology(phase);
        drawSunburst();
        drawOscilloscope();
      }
      return;
    }
    if (rafId === null) {
      lastTick = performance.now();
      rafId = requestAnimationFrame(renderFrame);
    }
  }

  function bindEvents() {
    if (topologyCanvas) {
      topologyCanvas.addEventListener("mousemove", (ev) => {
        const rect = topologyCanvas.getBoundingClientRect();
        const x = ev.clientX - rect.left;
        const y = ev.clientY - rect.top;
        const hit = topoNodes.find((n) => x >= n.x && x <= n.x + n.w && y >= n.y && y <= n.y + n.h);
        const nextId = hit ? hit.id : null;
        if (nextId !== hoveredNodeId) {
          hoveredNodeId = nextId;
          topologyCanvas.classList.toggle("is-clickable", Boolean(hit));
          if (isReducedOrEco()) drawTopology(phase);
        }
      });
      topologyCanvas.addEventListener("mouseleave", () => {
        hoveredNodeId = null;
        topologyCanvas.classList.remove("is-clickable");
        if (isReducedOrEco()) drawTopology(phase);
      });
      topologyCanvas.addEventListener("click", (ev) => {
        const rect = topologyCanvas.getBoundingClientRect();
        const x = ev.clientX - rect.left;
        const y = ev.clientY - rect.top;
        const hit = topoNodes.find((n) => x >= n.x && x <= n.x + n.w && y >= n.y && y <= n.y + n.h);
        if (hit && hit.action) hit.action();
      });
    }

    if (sunburstCanvas) {
      const hitTestArc = (ev) => {
        const rect = sunburstCanvas.getBoundingClientRect();
        const dx = ev.clientX - rect.left - rect.width * 0.5;
        const dy = ev.clientY - rect.top - rect.height * 0.5;
        const r = Math.hypot(dx, dy);
        let ang = Math.atan2(dy, dx);
        if (ang < -Math.PI * 0.5) ang += Math.PI * 2;
        return sunburstArcs.find((a) => r >= a.r0 && r <= a.r1 && ang >= a.start && ang <= a.end) || null;
      };
      sunburstCanvas.addEventListener("mousemove", (ev) => {
        const hit = hitTestArc(ev);
        const prevId = hoveredArc ? hoveredArc.id : null;
        const nextId = hit ? hit.id : null;
        if (prevId !== nextId) {
          hoveredArc = hit;
          sunburstCanvas.classList.toggle("is-clickable", Boolean(hit));
          drawSunburst();
        }
      });
      sunburstCanvas.addEventListener("mouseleave", () => {
        if (hoveredArc) {
          hoveredArc = null;
          sunburstCanvas.classList.remove("is-clickable");
          drawSunburst();
        }
      });
      sunburstCanvas.addEventListener("click", (ev) => {
        const hit = hitTestArc(ev);
        if (hit && onSearchFilter) onSearchFilter(hit.query || "");
      });
    }

    document.addEventListener("visibilitychange", ensureRunning);
    window.addEventListener("resize", () => {
      if (overviewVisible()) {
        drawTopology(phase);
        drawSunburst();
        drawOscilloscope();
      }
    });
  }

  bindEvents();

  return {
    updateOverview(ov, rssBudgetMb, isJobRunning) {
      overview = ov;
      jobActive = Boolean(isJobRunning);
      if (ov && ov.hardware && ov.hardware.snapshot) {
        const rssMb = Number(ov.hardware.snapshot.process_rss_mb) || 0;
        const budget = Math.max(1, Number(rssBudgetMb) || 200);
        const cpu = Number(ov.hardware.ewma_cpu_percent) || 0;
        scopeHistory.push({
          cpu,
          rssMb: Math.round(rssMb),
          rssPct: Math.min(100, (rssMb / budget) * 100),
        });
        if (scopeHistory.length > MAX_SCOPE_POINTS) scopeHistory.shift();
      }
      ensureRunning();
    },
    updateBreakdown(data) {
      breakdown = data;
      if (overviewVisible()) drawSunburst();
    },
    setActive(active) {
      if (active) ensureRunning();
      else if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    },
  };
}
