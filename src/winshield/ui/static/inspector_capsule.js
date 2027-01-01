/* Win-Shield v2 AEGIS SENTINEL — Right Slide-Over Shield Vault & File Inspector Capsule
 * Features 120s radial SVG Vault lease ring, on-demand BLAKE3 hash, Explorer reveal,
 * Soft Quarantine, and direct Shield Vault sealing. Strict CSP compliant (zero innerHTML / inline styles).
 */

import { createIcon, iconForExtension } from "./icons.js";

const RING_CIRCUMFERENCE = 163.36; // 2 * Math.PI * 26
const MAX_LEASE_SECONDS = 120;

export function createInspectorCapsule({
  capsuleEl,
  api,
  formatBytes,
  sensClass,
  toast,
  onQuarantine,
  onSealOrPrefill,
  onReveal,
}) {
  let currentTarget = null;
  let inspectSeq = 0;
  let vaultSnap = null;

  function isOpen() {
    return Boolean(capsuleEl && !capsuleEl.classList.contains("hidden"));
  }

  function close() {
    if (!capsuleEl) return;
    if (document.activeElement && capsuleEl.contains(document.activeElement)) {
      if (typeof document.activeElement.blur === "function") {
        document.activeElement.blur();
      }
    }
    capsuleEl.classList.add("hidden");
    capsuleEl.setAttribute("aria-hidden", "true");
    currentTarget = null;
    document.querySelectorAll("tr.is-inspected").forEach((tr) => tr.classList.remove("is-inspected"));
  }

  function formatNsUtc(ns) {
    const num = Number(ns) || 0;
    if (!num) return "—";
    const d = new Date(Math.floor(num / 1e6));
    return Number.isNaN(d.getTime()) ? "—" : d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function syncLeaseRing() {
    const arc = document.getElementById("insp-lease-arc");
    const valEl = document.getElementById("insp-lease-val");
    const subEl = document.getElementById("insp-lease-sub");
    if (!arc || !valEl || !subEl) return;

    const lease = vaultSnap && vaultSnap.active_lease;
    if (lease && lease.expires_at_epoch) {
      const rem = Math.max(0, Math.round(lease.expires_at_epoch - Date.now() / 1000));
      const ratio = Math.min(1, rem / MAX_LEASE_SECONDS);
      const offset = (RING_CIRCUMFERENCE * (1 - ratio)).toFixed(2);
      arc.setAttribute("stroke-dashoffset", String(offset));
      arc.setAttribute("class", rem > 20 ? "lease-ring-fg is-active" : "lease-ring-fg is-warn");
      valEl.textContent = `${rem}s`;
      subEl.textContent = rem > 0 ? "Vault Lease Active · Instant Seal Ready" : "Vault Lease Expired";
    } else {
      arc.setAttribute("stroke-dashoffset", String(RING_CIRCUMFERENCE));
      arc.setAttribute("class", "lease-ring-fg");
      const unlocked = Boolean(vaultSnap && vaultSnap.session_unlocked);
      valEl.textContent = unlocked ? "0s" : "LOCK";
      subEl.textContent = !vaultSnap || !vaultSnap.initialized
        ? "Shield Vault Uninitialized"
        : unlocked
          ? "Session Unlocked · Lease Expired"
          : "Shield Vault Locked (120s TTL Gate)";
    }
  }

  function updateVaultSnapshot(vlt) {
    vaultSnap = vlt || null;
    if (isOpen()) {
      syncLeaseRing();
    }
  }

  async function open(hit) {
    if (!capsuleEl || !hit || !hit.display_path) return;
    currentTarget = hit;
    const seq = ++inspectSeq;

    capsuleEl.classList.remove("hidden");
    capsuleEl.setAttribute("aria-hidden", "false");

    const isSens = hit.sensitivity_level === "CRITICAL" || hit.sensitivity_level === "HIGH";
    const icoHost = document.getElementById("insp-icon");
    if (icoHost) {
      icoHost.replaceChildren(createIcon(iconForExtension(hit.ext, isSens), isSens ? "ws-icon is-rose" : "ws-icon"));
    }

    document.getElementById("insp-name").textContent = hit.name || hit.display_path.split("\\").pop() || "File";
    const badge = document.getElementById("insp-sens");
    badge.className = hit.is_vaulted ? "pill info" : sensClass(hit.sensitivity_level || "NONE");
    badge.textContent = hit.is_vaulted ? "SEALED STUB" : (hit.sensitivity_level || "NONE");

    document.getElementById("insp-path").textContent = hit.display_path;
    document.getElementById("insp-size").textContent = formatBytes(hit.logical_size_bytes || 0);
    document.getElementById("insp-blake3").textContent = hit.is_vaulted
      ? "Sealed inside .wsv envelope"
      : "Computing BLAKE3…";
    document.getElementById("insp-mtime").textContent = formatNsUtc(hit.mtime_ns);
    document.getElementById("insp-vol").textContent = "Probing volume…";

    const tags = Array.isArray(hit.sensitivity_tags) && hit.sensitivity_tags.length
      ? hit.sensitivity_tags.join(", ")
      : "NONE — Full FTS5 Indexed";
    document.getElementById("insp-tags").textContent = tags;

    const snippetEl = document.getElementById("insp-snippet");
    if (hit.is_vaulted) {
      snippetEl.textContent = "Plaintext unlinked and purged from FTS5. Encrypted under Argon2id + Win32 DPAPI.";
    } else if (isSens) {
      snippetEl.textContent = "Rule N3 Metadata-Only Isolation: zero plaintext characters stored in FTS5.";
    } else {
      snippetEl.textContent = hit.snippet || "No extracted text preview (binary or empty snippet).";
    }

    const disableLiveActions = Boolean(hit.is_vaulted);
    document.getElementById("btn-insp-reveal").disabled = disableLiveActions;
    document.getElementById("btn-insp-quarantine").disabled = disableLiveActions;
    document.getElementById("btn-insp-seal").disabled = disableLiveActions;

    syncLeaseRing();

    try {
      const detail = await api(`/v1/fs/inspect?path=${encodeURIComponent(hit.display_path)}`);
      if (seq !== inspectSeq) return;
      currentTarget = Object.assign({}, hit, detail);
      document.getElementById("insp-size").textContent =
        `${formatBytes(detail.logical_size_bytes)} (${formatBytes(detail.allocated_size_bytes)} alloc)`;
      document.getElementById("insp-blake3").textContent = detail.blake3 || (
        detail.is_cloud_placeholder ? "Skipped (Cloud Placeholder)" : "Unavailable"
      );
      document.getElementById("insp-mtime").textContent = formatNsUtc(detail.mtime_ns);
      document.getElementById("insp-vol").textContent =
        `Vol ${detail.volume_serial || "—"} · ${detail.nlink || 1} link(s)`;
      if (Array.isArray(detail.sensitivity_tags) && detail.sensitivity_tags.length) {
        document.getElementById("insp-tags").textContent = detail.sensitivity_tags.join(", ");
      }
      if (!detail.exists_on_disk && !detail.is_vaulted) {
        document.getElementById("btn-insp-reveal").disabled = true;
      }
    } catch (_err) {
      if (seq !== inspectSeq) return;
      document.getElementById("insp-blake3").textContent = "Not available";
      document.getElementById("insp-vol").textContent = "—";
    }
  }

  async function copyText(val, label) {
    if (!val || val.startsWith("Computing") || val === "Not available" || val === "Unavailable") {
      toast(`No ${label} available to copy.`, true);
      return;
    }
    try {
      await navigator.clipboard.writeText(val);
      toast(`${label} copied to clipboard.`);
    } catch (_err) {
      toast(`Clipboard unavailable for ${label}.`, true);
    }
  }

  function bindControls() {
    const closeBtn = document.getElementById("btn-insp-close");
    if (closeBtn) closeBtn.addEventListener("click", close);

    const copyPathBtn = document.getElementById("btn-insp-copy-path");
    if (copyPathBtn) {
      copyPathBtn.addEventListener("click", () => {
        if (currentTarget) copyText(currentTarget.display_path, "Canonical path");
      });
    }

    const copyHashBtn = document.getElementById("btn-insp-copy-hash");
    if (copyHashBtn) {
      copyHashBtn.addEventListener("click", () => {
        const text = document.getElementById("insp-blake3").textContent;
        copyText(text, "BLAKE3 digest");
      });
    }

    const revealBtn = document.getElementById("btn-insp-reveal");
    if (revealBtn) {
      revealBtn.addEventListener("click", () => {
        if (currentTarget && onReveal) onReveal(currentTarget.display_path, revealBtn);
      });
    }

    const quarBtn = document.getElementById("btn-insp-quarantine");
    if (quarBtn) {
      quarBtn.addEventListener("click", async () => {
        if (!currentTarget || !onQuarantine) return;
        const target = currentTarget;
        await onQuarantine(target, quarBtn);
        close();
      });
    }

    const sealBtn = document.getElementById("btn-insp-seal");
    if (sealBtn) {
      sealBtn.addEventListener("click", async () => {
        if (!currentTarget || !onSealOrPrefill) return;
        const sealed = await onSealOrPrefill(currentTarget.display_path, vaultSnap, sealBtn);
        if (sealed) close();
      });
    }
  }

  bindControls();
  setInterval(() => {
    if (isOpen()) syncLeaseRing();
  }, 1000);

  return {
    open,
    close,
    isOpen,
    updateVaultSnapshot,
    currentPathKey: () => (currentTarget ? currentTarget.path_key : null),
  };
}
