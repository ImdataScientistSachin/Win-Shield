/* Win-Shield v2 AEGIS SENTINEL — Ctrl+K Native <dialog> Command Palette
 * Combines workstation actions + live FTS5 file search with Arrow/Enter navigation.
 * Zero innerHTML, zero inline styles, strict CSP compliant.
 */

import { createIcon, iconForExtension } from "./icons.js";

function domEl(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "" && text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

export function createCommandPalette({
  dialogEl,
  inputEl,
  listEl,
  api,
  formatBytes,
  commands,
  onInspectFile,
  onRunFullSearch,
}) {
  let activeIndex = 0;
  let visibleItems = [];
  let fileHits = [];
  let debounceTimer = null;
  let reqSeq = 0;

  function isOpen() {
    return Boolean(dialogEl && dialogEl.open);
  }

  function open(initialQuery = "") {
    if (!dialogEl || !inputEl) return;
    if (!dialogEl.open) {
      dialogEl.showModal();
    }
    inputEl.value = initialQuery;
    fileHits = [];
    activeIndex = 0;
    renderList();
    inputEl.focus();
    inputEl.select();
    if (initialQuery.trim().length >= 2) {
      scheduleFileQuery(initialQuery.trim());
    }
  }

  function close() {
    if (!dialogEl || !dialogEl.open) return;
    clearTimeout(debounceTimer);
    dialogEl.close();
  }

  function toggle() {
    if (isOpen()) close();
    else open("");
  }

  function buildVisibleItems() {
    const q = (inputEl ? inputEl.value : "").trim();
    const qLower = q.toLowerCase();
    const items = [];

    if (q.length > 0) {
      items.push({
        kind: "action",
        icon: "search",
        title: `Search full index for "${q}"`,
        subtitle: "Instant FTS5 lexical + trigram search",
        hint: "Enter",
        run: () => {
          close();
          onRunFullSearch(q);
        },
      });
    }

    for (const h of fileHits) {
      const isSens = h.sensitivity_level === "CRITICAL" || h.sensitivity_level === "HIGH";
      items.push({
        kind: "file",
        icon: iconForExtension(h.ext, isSens),
        title: h.name,
        subtitle: h.display_path,
        hint: `${formatBytes(h.logical_size_bytes)}${isSens ? ` · ${h.sensitivity_level}` : ""}`,
        isSens,
        run: () => {
          close();
          onInspectFile(h);
        },
      });
    }

    for (const cmd of commands) {
      const hay = `${cmd.title} ${cmd.keywords || ""}`.toLowerCase();
      if (!qLower || hay.includes(qLower)) {
        items.push({
          kind: "command",
          icon: cmd.icon || "overview",
          title: cmd.title,
          subtitle: cmd.subtitle || "",
          hint: cmd.shortcut || "Action",
          run: () => {
            close();
            cmd.run();
          },
        });
      }
    }
    return items;
  }

  function renderList() {
    if (!listEl) return;
    visibleItems = buildVisibleItems();
    if (activeIndex >= visibleItems.length) {
      activeIndex = Math.max(0, visibleItems.length - 1);
    }

    if (!visibleItems.length) {
      listEl.replaceChildren(
        domEl("div", "cmd-empty", "No matching commands or indexed files.")
      );
      return;
    }

    const frag = document.createDocumentFragment();
    visibleItems.forEach((item, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `cmd-item${idx === activeIndex ? " is-active" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", idx === activeIndex ? "true" : "false");

      const left = domEl("div", "cmd-item-left");
      const icoClass = item.isSens ? "ws-icon is-rose" : "ws-icon";
      left.appendChild(createIcon(item.icon, icoClass));

      const copy = domEl("div", "cmd-item-copy");
      copy.appendChild(domEl("span", item.kind === "file" ? "cmd-title mono" : "cmd-title", item.title));
      if (item.subtitle) {
        copy.appendChild(domEl("span", "cmd-sub mono", item.subtitle));
      }
      left.appendChild(copy);

      const badge = domEl("span", item.isSens ? "pill crit" : "kbd-hint", item.hint);
      btn.append(left, badge);

      btn.addEventListener("mouseenter", () => {
        if (activeIndex !== idx) {
          activeIndex = idx;
          syncActiveClasses();
        }
      });
      btn.addEventListener("click", () => item.run());
      frag.appendChild(btn);
    });
    listEl.replaceChildren(frag);
  }

  function syncActiveClasses() {
    if (!listEl) return;
    const nodes = Array.from(listEl.querySelectorAll(".cmd-item"));
    nodes.forEach((node, idx) => {
      const active = idx === activeIndex;
      node.classList.toggle("is-active", active);
      node.setAttribute("aria-selected", active ? "true" : "false");
      if (active) {
        node.scrollIntoView({ block: "nearest" });
      }
    });
  }

  function scheduleFileQuery(query) {
    clearTimeout(debounceTimer);
    if (query.length < 2) {
      fileHits = [];
      renderList();
      return;
    }
    const seq = ++reqSeq;
    debounceTimer = setTimeout(async () => {
      try {
        const res = await api(`/v1/search?q=${encodeURIComponent(query)}&limit=6`);
        if (seq !== reqSeq || !isOpen()) return;
        fileHits = Array.isArray(res.hits) ? res.hits : [];
        activeIndex = 0;
        renderList();
      } catch (_err) {
        if (seq !== reqSeq) return;
        fileHits = [];
        renderList();
      }
    }, 110);
  }

  if (inputEl) {
    inputEl.addEventListener("input", () => {
      activeIndex = 0;
      const q = inputEl.value.trim();
      renderList();
      scheduleFileQuery(q);
    });

    inputEl.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (visibleItems.length > 0) {
          activeIndex = (activeIndex + 1) % visibleItems.length;
          syncActiveClasses();
        }
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (visibleItems.length > 0) {
          activeIndex = (activeIndex - 1 + visibleItems.length) % visibleItems.length;
          syncActiveClasses();
        }
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        const chosen = visibleItems[activeIndex];
        if (chosen) chosen.run();
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        close();
      }
    });
  }

  if (dialogEl) {
    dialogEl.addEventListener("click", (ev) => {
      if (ev.target === dialogEl) {
        close();
      }
    });
  }

  return { open, close, toggle, isOpen };
}
