"""Edge WebView2 (--app) desktop wrapper launcher for local-only Win-Shield UI."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _edge_candidates() -> tuple[Path, ...]:
    """Return standard system and per-user Microsoft Edge executable paths on Windows."""
    local_app_edge = (
        Path.home() / "AppData" / "Local" / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    )
    return (
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        local_app_edge,
    )


def _is_safe_loopback_url(url: str) -> bool:
    """Verify URL targets an unauthenticated HTTP(S) loopback origin with no CLI flag characters."""
    stripped = url.strip()
    if not stripped or stripped != url or stripped.startswith("-"):
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in stripped):
        return False
    try:
        parsed = urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.hostname not in _LOOPBACK_HOSTS:
        return False
    return port is None or (1 <= port <= 65535)


def find_edge_executable() -> str | None:
    """Locate a verified Microsoft Edge binary on Windows if installed."""
    for name in ("msedge.exe", "msedge"):
        from_path = shutil.which(name)
        if from_path:
            resolved = Path(from_path)
            if resolved.is_file():
                return str(resolved)
    for candidate in _edge_candidates():
        if candidate.is_file():
            return str(candidate)
    return None


def launch_desktop_window(url: str) -> bool:
    """Open Win-Shield in a borderless Edge app window if Edge is installed and URL is loopback."""
    if not _is_safe_loopback_url(url):
        return False
    edge = find_edge_executable()
    if edge is None:
        return False
    edge_binary = Path(edge).resolve()
    if not edge_binary.is_file():
        return False
    try:
        subprocess.Popen(
            [str(edge_binary), f"--app={url}", "--new-window"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError:
        return False
    return True
