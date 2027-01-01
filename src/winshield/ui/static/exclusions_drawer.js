/* Win-Shield v2 AEGIS SENTINEL — Custom Scan Exclusions & Explicit Quarantine Purge Dialogs
 * Enforces Rule N1 (explicit user confirmation before unlinking quarantine blobs)
 * and Rule N4 (honest OS unlink semantics). Strict CSP compliant (zero innerHTML / inline styles).
 */

function domEl(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "" && text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

const KIND_LABELS = {
  segment: "SEGMENT",
  ext: "EXT",
  path: "PATH",
};

const KIND_PLACEHOLDERS = {
  segment: "Folder or file name segment (e.g. dist, target, .cache)",
  ext: "File extension (e.g. .tmp, .log, .obj)",
  path: "Exact local folder path (e.g. G:\\Scratch)",
};

export function createExclusionsAndPurgeController({
  exclusionsDialog,
  purgeDialog,
  api,
  formatBytes,
  toast,
  onBrowsePath,
  onRulesChanged,
  onPurgeCompleted,
}) {
  let pendingPurgeSpec = null;

  async function refreshExclusions() {
    const defBox = document.getElementById("excl-defaults-list");
    const usrBox = document.getElementById("excl-user-list");
    const countPill = document.getElementById("excl-count-pill");
    if (!defBox || !usrBox) return;
    try {
      const data = await api("/v1/exclusions");
      const defaults = Array.isArray(data.default_segments) ? data.default_segments : [];
      const rules = Array.isArray(data.user_rules) ? data.user_rules : [];
      if (countPill) {
        countPill.textContent = `${rules.length} custom`;
      }

      const defFrag = document.createDocumentFragment();
      defaults.forEach((seg) => {
        defFrag.appendChild(domEl("span", "pill mono", seg));
      });
      defBox.replaceChildren(defFrag);

      if (!rules.length) {
        usrBox.replaceChildren(
          domEl("div", "cmd-empty", "No custom exclusion rules defined yet.")
        );
        return;
      }
      const usrFrag = document.createDocumentFragment();
      rules.forEach((r) => {
        const row = domEl("div", "excl-rule-row");
        const left = domEl("div", "row");
        left.append(
          domEl("span", "pill info", KIND_LABELS[r.kind] || r.kind.toUpperCase()),
          domEl("span", "mono word-break", r.pattern)
        );
        const delBtn = domEl("button", "btn danger sm", "Remove");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {
          delBtn.disabled = true;
          try {
            await api(`/v1/exclusions/${encodeURIComponent(r.rule_id)}`, { method: "DELETE" });
            toast(`Removed exclusion rule '${r.pattern}'. Run Index Scan to re-include files.`);
            await refreshExclusions();
            if (onRulesChanged) await onRulesChanged();
          } catch (err) {
            toast(err.message, true);
            delBtn.disabled = false;
          }
        });
        row.append(left, delBtn);
        usrFrag.appendChild(row);
      });
      usrBox.replaceChildren(usrFrag);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function syncKindInput() {
    const kindSel = document.getElementById("excl-kind");
    const patIn = document.getElementById("excl-pattern");
    const brBtn = document.getElementById("btn-excl-browse");
    if (!kindSel || !patIn) return;
    const k = kindSel.value;
    patIn.placeholder = KIND_PLACEHOLDERS[k] || KIND_PLACEHOLDERS.segment;
    if (brBtn) {
      brBtn.classList.toggle("hidden", k !== "path");
    }
  }

  async function submitExclusion() {
    const kindSel = document.getElementById("excl-kind");
    const patIn = document.getElementById("excl-pattern");
    const addBtn = document.getElementById("btn-excl-add");
    if (!kindSel || !patIn) return;
    const pattern = patIn.value.trim();
    if (!pattern) {
      toast("Enter a folder segment, extension, or directory path to exclude.", true);
      patIn.focus();
      return;
    }
    if (addBtn) addBtn.disabled = true;
    try {
      const res = await api("/v1/exclusions", {
        method: "POST",
        body: JSON.stringify({ kind: kindSel.value, pattern }),
      });
      patIn.value = "";
      const pruned = Number(res.pruned_indexed_files) || 0;
      toast(
        pruned > 0
          ? `Added exclusion and pruned ${pruned} matching file(s) from active index.`
          : "Added custom exclusion rule."
      );
      await refreshExclusions();
      if (onRulesChanged) await onRulesChanged();
    } catch (err) {
      toast(err.message, true);
    } finally {
      if (addBtn) addBtn.disabled = false;
    }
  }

  function openExclusions() {
    if (!exclusionsDialog) return;
    syncKindInput();
    if (!exclusionsDialog.open) exclusionsDialog.showModal();
    refreshExclusions();
    const patIn = document.getElementById("excl-pattern");
    if (patIn) patIn.focus();
  }

  function closeExclusions() {
    if (exclusionsDialog && exclusionsDialog.open) exclusionsDialog.close();
  }

  function requestPurge({ actionIds = [], purgeAll = false, count = 0, totalBytes = 0 }) {
    if (!purgeDialog) return;
    pendingPurgeSpec = { actionIds, purgeAll };
    const summaryEl = document.getElementById("purge-confirm-summary");
    if (summaryEl) {
      const label = purgeAll ? `all ${count} active quarantined file(s)` : `${count} quarantined file(s)`;
      summaryEl.textContent =
        `Permanently unlink ${label} (${formatBytes(totalBytes)}) from Win-Shield's Soft Quarantine store? ` +
        "Once unlinked, 1-Click Undo will no longer be available for these items.";
    }
    if (!purgeDialog.open) purgeDialog.showModal();
  }

  function closePurge() {
    pendingPurgeSpec = null;
    if (purgeDialog && purgeDialog.open) purgeDialog.close();
  }

  async function confirmPurge() {
    if (!pendingPurgeSpec) return;
    const spec = pendingPurgeSpec;
    const btn = document.getElementById("btn-purge-confirm");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/v1/cleanup/purge", {
        method: "POST",
        body: JSON.stringify({
          action_ids: spec.actionIds,
          purge_all: Boolean(spec.purgeAll),
          confirm: true,
        }),
      });
      closePurge();
      toast(
        `Unlinked ${res.purged_count} quarantined file(s) (${formatBytes(res.freed_bytes)} freed) and logged SHA-256 audit event.`
      );
      if (onPurgeCompleted) await onPurgeCompleted();
    } catch (err) {
      toast(err.message, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function bindEvents() {
    const kindSel = document.getElementById("excl-kind");
    if (kindSel) kindSel.addEventListener("change", syncKindInput);
    const addBtn = document.getElementById("btn-excl-add");
    if (addBtn) addBtn.addEventListener("click", submitExclusion);
    const patIn = document.getElementById("excl-pattern");
    if (patIn) {
      patIn.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          submitExclusion();
        }
      });
    }
    const brBtn = document.getElementById("btn-excl-browse");
    if (brBtn) {
      brBtn.addEventListener("click", () => {
        if (!onBrowsePath) return;
        closeExclusions();
        onBrowsePath((chosenDir) => {
          openExclusions();
          const k = document.getElementById("excl-kind");
          const p = document.getElementById("excl-pattern");
          if (k) k.value = "path";
          syncKindInput();
          if (p) {
            p.value = chosenDir;
            p.focus();
          }
        });
      });
    }
    const closeExclBtn = document.getElementById("btn-excl-close");
    if (closeExclBtn) closeExclBtn.addEventListener("click", closeExclusions);
    if (exclusionsDialog) {
      exclusionsDialog.addEventListener("click", (ev) => {
        if (ev.target === exclusionsDialog) closeExclusions();
      });
    }

    const cancelPurgeBtn = document.getElementById("btn-purge-cancel");
    if (cancelPurgeBtn) cancelPurgeBtn.addEventListener("click", closePurge);
    const okPurgeBtn = document.getElementById("btn-purge-confirm");
    if (okPurgeBtn) okPurgeBtn.addEventListener("click", confirmPurge);
    if (purgeDialog) {
      purgeDialog.addEventListener("click", (ev) => {
        if (ev.target === purgeDialog) closePurge();
      });
    }
  }

  bindEvents();
  refreshExclusions();

  return {
    openExclusions,
    closeExclusions,
    refreshExclusions,
    requestPurge,
    isOpen: () => Boolean((exclusionsDialog && exclusionsDialog.open) || (purgeDialog && purgeDialog.open)),
  };
}
