"""Click CLI entrypoint for Win-Shield (serve, desktop, demo, scan, search, dedupe, diagnose)."""

from __future__ import annotations

import contextlib
import json
import shutil
import threading
import time
import zipfile
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path

import click
import uvicorn
from pydantic import ValidationError

from winshield.api.server import create_app
from winshield.cli.demo_seed import export_vault_for_uninstall, seed_showcase_workspace
from winshield.config import WinShieldSettings, default_data_dir
from winshield.core.errors import PathPolicyError, WinShieldError
from winshield.index.scanner import ScanOptions
from winshield.runtime import WinShieldRuntime, ensure_default_roots
from winshield.ui.desktop import launch_desktop_window


@contextlib.contextmanager
def _cli_error_boundary() -> Iterator[None]:
    """Convert typed domain, config, and OS errors into structured ClickExceptions."""
    try:
        yield
    except click.ClickException:
        raise
    except WinShieldError as exc:
        raise click.ClickException(
            f"[{exc.code}] {exc.message} | Remediation: {exc.remediation}"
        ) from exc
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {"loc": ("config",), "msg": str(exc)}
        loc = ".".join(str(part) for part in first.get("loc", ()))
        msg = str(first.get("msg", "Invalid configuration"))
        raise click.ClickException(
            f"[CONFIG_INVALID] {loc}: {msg} | Remediation: Check CLI flags and WINSHIELD_* vars."
        ) from exc
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise click.ClickException(
            f"[OS_IO_ERROR] {detail} | Remediation: Check path permissions and open file handles."
        ) from exc


def _runtime_settings(data_dir: Path | None) -> WinShieldSettings:
    if data_dir is not None:
        return WinShieldSettings(data_dir=data_dir)
    return WinShieldSettings()


def _settings_for_cli(data_dir: Path | None, *, port: int = 8765) -> WinShieldSettings:
    base = (
        WinShieldSettings(port=port, data_dir=data_dir)
        if data_dir is not None
        else WinShieldSettings(port=port)
    )
    is_fresh_default = (
        data_dir is None
        and base.data_dir == default_data_dir()
        and not base.watched_roots
        and not (base.data_dir / "index.db").exists()
    )
    if not is_fresh_default:
        return base
    return base.model_copy(update={"watched_roots": ensure_default_roots(base)})


def _open_desktop_or_hint(url: str) -> None:
    if not launch_desktop_window(url):
        click.echo(
            f"Edge app window unavailable; open {url} in your local browser.",
            err=True,
        )


@click.group()
def app() -> None:
    """Win-Shield local disk-hygiene, encrypted Vault, and FTS5 search CLI."""


@app.command()
@click.option("--port", default=8765, show_default=True, type=click.IntRange(1024, 65535))
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
@click.option("--watch/--no-watch", default=True, show_default=True)
def serve(port: int, data_dir: Path | None, watch: bool) -> None:
    """Run the local-only FastAPI daemon on 127.0.0.1."""
    with _cli_error_boundary():
        cfg = _settings_for_cli(data_dir, port=port)
        asgi_app = create_app(cfg, enable_watcher=watch)
        uvicorn.run(asgi_app, host="127.0.0.1", port=cfg.port, log_level="info")


@app.command()
@click.option("--port", default=8765, show_default=True, type=click.IntRange(1024, 65535))
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def desktop(port: int, data_dir: Path | None) -> None:
    """Launch the daemon and open Win-Shield in an Edge WebView2 app window."""
    with _cli_error_boundary():
        cfg = _settings_for_cli(data_dir, port=port)
        asgi_app = create_app(cfg, enable_watcher=True)
        url = f"http://127.0.0.1:{cfg.port}"
        timer = threading.Timer(1.0, _open_desktop_or_hint, args=(url,))
        timer.daemon = True
        timer.start()
        try:
            uvicorn.run(asgi_app, host="127.0.0.1", port=cfg.port, log_level="info")
        finally:
            timer.cancel()


@app.command()
@click.option(
    "--dir",
    "target_dir",
    type=click.Path(path_type=Path),
    default=Path("showcase_sandbox"),
    show_default=True,
)
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def demo(target_dir: Path, data_dir: Path | None) -> None:
    """Seed an isolated synthetic showcase workspace and pre-index it for live demos."""
    with _cli_error_boundary():
        resolved_target = target_dir.resolve()
        resolved_data = data_dir if data_dir is not None else (resolved_target / ".ws_demo_data")
        cfg = WinShieldSettings(data_dir=resolved_data, watched_roots=())
        rt = WinShieldRuntime(cfg)
        try:
            summary = seed_showcase_workspace(resolved_target, rt)
            summary["data_dir"] = str(resolved_data)
            summary["next_step"] = f'winshield serve --data-dir "{resolved_data}"'
            print(json.dumps(summary, indent=2))
        finally:
            rt.close()


@app.command()
@click.argument("folder", type=click.Path(path_type=Path))
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def scan(folder: Path, data_dir: Path | None) -> None:
    """Index a local folder incrementally and print scan statistics."""
    with _cli_error_boundary():
        cfg = _runtime_settings(data_dir)
        rt = WinShieldRuntime(cfg)
        try:
            _, display = rt.add_root(str(folder))
            prog = rt.scanner.scan_roots(
                [rt.policy.normalize(display)],
                ScanOptions(max_extract_bytes=cfg.max_extract_bytes),
            )
            print(json.dumps(asdict(prog), indent=2))
        finally:
            rt.close()


@app.command()
@click.argument("query")
@click.option("--limit", default=20, show_default=True, type=click.IntRange(1, 500))
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def search(query: str, limit: int, data_dir: Path | None) -> None:
    """Run an FTS5 + metadata search against the local index."""
    with _cli_error_boundary():
        rt = WinShieldRuntime(_runtime_settings(data_dir))
        try:
            hits = rt.search_service.search(query, limit=limit)
            print(json.dumps([asdict(h) for h in hits], indent=2))
        finally:
            rt.close()


@app.command()
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def dedupe(data_dir: Path | None) -> None:
    """Identify byte-identical duplicate groups (excluding NTFS hard links)."""
    with _cli_error_boundary():
        rt = WinShieldRuntime(_runtime_settings(data_dir))
        try:
            groups = rt.dedupe_service.find_duplicates()
            print(json.dumps([asdict(g) for g in groups], indent=2))
        finally:
            rt.close()


@app.command(name="vault-status")
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def vault_status(data_dir: Path | None) -> None:
    """Print Shield Vault initialization, item count, and audit chain status."""
    with _cli_error_boundary():
        rt = WinShieldRuntime(_runtime_settings(data_dir))
        try:
            meta = rt.vault_db.get_meta()
            out = {
                "initialized": meta is not None,
                "recovery_verified": meta.recovery_verified if meta else False,
                "items": len(rt.vault_db.list_items()),
                "audit_chain_valid": rt.vault_db.verify_chain(),
                "veriface_reachable": rt.sidecar.health(),
            }
            print(json.dumps(out, indent=2))
        finally:
            rt.close()


@app.command()
@click.option("--out", "out_zip", required=True, type=click.Path(path_type=Path))
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
def diagnose(out_zip: Path, data_dir: Path | None) -> None:
    """Export a local-only diagnostic zip bundle (zero raw secrets or search queries)."""
    with _cli_error_boundary():
        rt = WinShieldRuntime(_runtime_settings(data_dir))
        try:
            out_norm = rt.policy.normalize(str(out_zip))
            if rt.policy.is_system_protected(out_norm):
                raise PathPolicyError(
                    code="PATH_SYSTEM_PROTECTED",
                    message=f"Diagnostic output '{out_norm.display_path}' is in a protected path.",
                    remediation="Write the .zip path outside Win-Shield data and OS folders.",
                )
            if out_zip.exists() and out_zip.is_dir():
                raise PathPolicyError(
                    code="DIAGNOSE_OUT_IS_DIRECTORY",
                    message=f"Output target '{out_norm.display_path}' is an existing directory.",
                    remediation="Specify a .zip file path for --out.",
                )
            decision = rt.governor.evaluate()
            report = {
                "generated_epoch": time.time(),
                "hardware": asdict(decision),
                "indexed_files": rt.index_db.count_files(),
                "roots_count": len(rt.index_db.list_roots()),
                "journal_count": len(rt.index_db.list_actions()),
                "vault_items_count": len(rt.vault_db.list_items()),
                "audit_chain_valid": rt.vault_db.verify_chain(),
            }
            out_zip.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("diagnostic_summary.json", json.dumps(report, indent=2))
            print(f"Diagnostic bundle written to {out_zip}")
        finally:
            rt.close()


@app.command()
@click.option("--data-dir", type=click.Path(path_type=Path), default=None)
@click.option("--vault-out", type=click.Path(path_type=Path), default=None)
@click.option("--passphrase", type=str, default="")
@click.option("--yes", is_flag=True, help="Confirm removal of index and local Win-Shield data.")
def uninstall(
    data_dir: Path | None,
    vault_out: Path | None,
    passphrase: str,
    yes: bool,
) -> None:
    """Safely export any vaulted files (via --vault-out) and remove local Win-Shield data."""
    with _cli_error_boundary():
        if not yes:
            raise click.ClickException(
                "[UNINSTALL_CONFIRM_REQUIRED] Pass --yes to confirm removing Win-Shield data "
                "directory. | Remediation: Re-run with --yes after reviewing Vault items."
            )
        cfg = _runtime_settings(data_dir)
        rt = WinShieldRuntime(cfg)
        try:
            item_count = len(rt.vault_db.list_items())
            if item_count > 0:
                if vault_out is None:
                    raise click.ClickException(
                        f"[VAULT_ITEMS_REMAIN] Refused uninstall: {item_count} encrypted Vault "
                        "item(s) remain. | Remediation: Unvault them first or pass "
                        "--vault-out <dir> --passphrase <pw>."
                    )
                exported = export_vault_for_uninstall(rt, passphrase, vault_out)
                print(f"Exported {exported} decrypted Vault item(s) to {vault_out}")
        finally:
            rt.close()

        if cfg.data_dir.exists():
            shutil.rmtree(cfg.data_dir)
        print(f"Removed Win-Shield local data at {cfg.data_dir}")
