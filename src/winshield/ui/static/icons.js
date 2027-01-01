/* Win-Shield Local Inline SVG Icon Set (Zero CDN, Zero innerHTML, Strict CSP) */

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_PATHS = {
  shield: [
    ["path", { d: "M12 2L4 5v6c0 5.5 3.4 10.7 8 12 4.6-1.3 8-6.5 8-12V5l-8-3z" }],
    ["path", { d: "M9 12l2 2 4-4" }],
  ],
  overview: [
    ["rect", { x: "3", y: "3", width: "7", height: "7", rx: "1.5" }],
    ["rect", { x: "14", y: "3", width: "7", height: "7", rx: "1.5" }],
    ["rect", { x: "3", y: "14", width: "7", height: "7", rx: "1.5" }],
    ["rect", { x: "14", y: "14", width: "7", height: "7", rx: "1.5" }],
  ],
  search: [
    ["circle", { cx: "11", cy: "11", r: "7" }],
    ["path", { d: "M20 20l-3.5-3.5" }],
  ],
  cleaner: [
    ["path", { d: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" }],
    ["path", { d: "M19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9L19 15z" }],
  ],
  vault: [
    ["rect", { x: "4", y: "11", width: "16", height: "10", rx: "2" }],
    ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }],
    ["circle", { cx: "12", cy: "16", r: "1.2" }],
  ],
  audit: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["path", { d: "M14 2v6h6" }],
    ["path", { d: "M9 15l2 2 4-4" }],
  ],
  folder: [
    ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" }],
  ],
  folderPlus: [
    ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" }],
    ["path", { d: "M12 11v5" }],
    ["path", { d: "M9.5 13.5h5" }],
  ],
  drive: [
    ["rect", { x: "3", y: "5", width: "18", height: "14", rx: "2" }],
    ["path", { d: "M3 13h18" }],
    ["circle", { cx: "7", cy: "16", r: "1" }],
  ],
  fileText: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["path", { d: "M14 2v6h6" }],
    ["path", { d: "M8 13h8" }],
    ["path", { d: "M8 17h5" }],
  ],
  fileCode: [
    ["path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }],
    ["path", { d: "M14 2v6h6" }],
    ["path", { d: "M10 13l-2 2 2 2" }],
    ["path", { d: "M14 13l2 2-2 2" }],
  ],
  archive: [
    ["rect", { x: "3", y: "4", width: "18", height: "5", rx: "1" }],
    ["path", { d: "M5 9v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9" }],
    ["path", { d: "M10 13h4" }],
  ],
  key: [
    ["circle", { cx: "8", cy: "15", r: "4" }],
    ["path", { d: "M11 12l9-9" }],
    ["path", { d: "M17 6l3 3" }],
    ["path", { d: "M14.5 8.5l2.5 2.5" }],
  ],
  cpu: [
    ["rect", { x: "6", y: "6", width: "12", height: "12", rx: "2" }],
    ["rect", { x: "9", y: "9", width: "6", height: "6", rx: "1" }],
    ["path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" }],
  ],
  panelLeft: [
    ["rect", { x: "3", y: "4", width: "18", height: "16", rx: "2" }],
    ["path", { d: "M9 4v16" }],
  ],
  refresh: [
    ["path", { d: "M21 12a9 9 0 1 1-2.64-6.36" }],
    ["path", { d: "M21 3v6h-6" }],
  ],
  x: [
    ["path", { d: "M18 6L6 18" }],
    ["path", { d: "M6 6l12 12" }],
  ],
  externalLink: [
    ["path", { d: "M15 3h6v6" }],
    ["path", { d: "M10 14L21 3" }],
    ["path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" }],
  ],
  copy: [
    ["rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
  ],
  eye: [
    ["path", { d: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z" }],
    ["circle", { cx: "12", cy: "12", r: "3" }],
  ],
};

export function createIcon(name, className = "ws-icon") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  if (className) svg.setAttribute("class", className);
  const spec = ICON_PATHS[name] || ICON_PATHS.fileText;
  for (const [tag, attrs] of spec) {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      child.setAttribute(k, v);
    }
    svg.appendChild(child);
  }
  return svg;
}

export function iconForExtension(ext, isSensitive = false) {
  const e = String(ext || "").toLowerCase();
  if (isSensitive || [".env", ".pem", ".key", ".pfx", ".kdbx"].includes(e)) return "key";
  if ([".zip", ".7z", ".rar", ".tar", ".gz", ".iso"].includes(e)) return "archive";
  if ([".py", ".js", ".ts", ".json", ".toml", ".yaml", ".yml", ".html", ".css", ".sql"].includes(e)) {
    return "fileCode";
  }
  return "fileText";
}
