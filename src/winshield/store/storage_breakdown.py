"""Hierarchical folder and category storage breakdown query for index.db."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

_DOC_EXTS = frozenset(
    {
        "txt",
        "md",
        "pdf",
        "doc",
        "docx",
        "rtf",
        "odt",
        "csv",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
    }
)
_CODE_EXTS = frozenset(
    {
        "py",
        "js",
        "ts",
        "tsx",
        "jsx",
        "json",
        "yaml",
        "yml",
        "toml",
        "xml",
        "html",
        "css",
        "sql",
        "sh",
        "ps1",
        "bat",
        "c",
        "cpp",
        "h",
        "rs",
        "go",
        "java",
        "cs",
        "ini",
        "cfg",
    }
)
_ARCHIVE_EXTS = frozenset(
    {
        "zip",
        "7z",
        "rar",
        "tar",
        "gz",
        "bz2",
        "xz",
        "iso",
        "msi",
        "exe",
        "cab",
        "bak",
        "log",
    }
)
_MEDIA_EXTS = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "svg",
        "bmp",
        "mp4",
        "mkv",
        "mov",
        "avi",
        "mp3",
        "wav",
    }
)
_SECRET_EXTS = frozenset({"env", "pem", "key", "p12", "pfx", "kdbx"})


@dataclass
class _CatAgg:
    cat_id: str
    label: str
    total_bytes: int = 0
    files: int = 0
    top_ext: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.cat_id,
            "label": self.label,
            "bytes": self.total_bytes,
            "files": self.files,
            "top_ext": self.top_ext,
        }


@dataclass
class _FolderAgg:
    folder_id: str
    label: str
    total_bytes: int = 0
    files: int = 0
    cats: dict[str, _CatAgg] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        sorted_cats = sorted(self.cats.values(), key=lambda c: c.total_bytes, reverse=True)
        return {
            "id": self.folder_id,
            "label": self.label,
            "bytes": self.total_bytes,
            "files": self.files,
            "categories": [c.to_dict() for c in sorted_cats],
        }


def _classify_category(ext: str, sensitivity: str) -> tuple[str, str]:
    clean_ext = ext.lower().lstrip(".")
    if sensitivity in {"CRITICAL", "HIGH"} or clean_ext in _SECRET_EXTS:
        return "secrets", "Secrets & Keys"
    if clean_ext in _DOC_EXTS:
        return "documents", "Documents"
    if clean_ext in _CODE_EXTS:
        return "code", "Code & Config"
    if clean_ext in _ARCHIVE_EXTS:
        return "archives", "Archives & Clutter"
    if clean_ext in _MEDIA_EXTS:
        return "media", "Media"
    return "other", "Other"


def _resolve_folder_bucket(
    path_key: str,
    display_path: str,
    roots: list[tuple[str, str]],
) -> tuple[str, str]:
    single_root = len(roots) == 1
    for r_key, r_disp in roots:
        prefix = r_key.rstrip("\\") + "\\"
        if path_key.startswith(prefix):
            if single_root:
                rel = display_path[len(r_disp.rstrip("\\")) + 1 :]
                parts = rel.split("\\")
                if len(parts) >= 2 and parts[0]:
                    return f"{r_key}\\{parts[0].lower()}", parts[0]
            label = r_disp.rstrip("\\").rsplit("\\", 1)[-1] or r_disp
            return r_key, label
    parent = display_path.rsplit("\\", 1)[0] if "\\" in display_path else display_path
    label = parent.rsplit("\\", 1)[-1] or parent or "Unassigned"
    return parent.lower(), label


def query_storage_breakdown(conn: sqlite3.Connection) -> dict[str, object]:
    """Compute hierarchical folder -> category byte/count breakdown for the UI sunburst."""
    root_rows = conn.execute(
        "SELECT path_key, display_path FROM roots ORDER BY added_at_utc ASC"
    ).fetchall()
    roots = [(str(r["path_key"]), str(r["display_path"])) for r in root_rows]
    rows = conn.execute(
        "SELECT path_key, display_path, ext, logical_size_bytes, sensitivity_level "
        "FROM files WHERE is_vaulted = 0"
    ).fetchall()

    folders: dict[str, _FolderAgg] = {}
    cat_totals: dict[str, _CatAgg] = {}
    total_bytes = 0
    total_files = 0

    for row in rows:
        size = max(0, int(row["logical_size_bytes"]))
        ext = str(row["ext"] or "").lower().lstrip(".")
        cat_id, cat_label = _classify_category(ext, str(row["sensitivity_level"] or "NONE"))
        f_key, f_label = _resolve_folder_bucket(
            str(row["path_key"]), str(row["display_path"]), roots
        )
        total_bytes += size
        total_files += 1

        f_agg = folders.setdefault(f_key, _FolderAgg(folder_id=f_key, label=f_label))
        f_agg.total_bytes += size
        f_agg.files += 1
        fc = f_agg.cats.setdefault(cat_id, _CatAgg(cat_id=cat_id, label=cat_label, top_ext=ext))
        fc.total_bytes += size
        fc.files += 1
        if ext and not fc.top_ext:
            fc.top_ext = ext

        ct = cat_totals.setdefault(cat_id, _CatAgg(cat_id=cat_id, label=cat_label, top_ext=ext))
        ct.total_bytes += size
        ct.files += 1

    top_folders = sorted(folders.values(), key=lambda f: f.total_bytes, reverse=True)[:8]
    top_cats = sorted(cat_totals.values(), key=lambda c: c.total_bytes, reverse=True)
    return {
        "total_bytes": total_bytes,
        "total_files": total_files,
        "roots_count": len(roots),
        "folders": [f.to_dict() for f in top_folders],
        "categories": [c.to_dict() for c in top_cats],
    }
