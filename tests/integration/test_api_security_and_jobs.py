"""Integration tests for API security (Host/Origin/token), async jobs, E2E flows, and CLI."""

from __future__ import annotations

import asyncio
import json
import sys
import time
import zipfile
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from types import TracebackType

import httpx
import pytest
from click.testing import CliRunner
from fastapi import FastAPI

from tests.fakes.fake_security import FakeBiometricSidecar
from winshield.api.server import create_app
from winshield.cli.main import app as cli_app
from winshield.config import WinShieldSettings
from winshield.core.models import AssuranceClass
from winshield.ports.security import BiometricVerdict


class _AsgiSyncClient:
    """Zero-deprecation sync wrapper over httpx.ASGITransport with FastAPI lifespan."""

    def __init__(self, app: FastAPI, base_url: str = "http://127.0.0.1:8765") -> None:
        self._app = app
        self._base_url = base_url
        self._runner: asyncio.Runner | None = None
        self._lifespan_cm: AbstractAsyncContextManager[object] | None = None
        self._client: httpx.AsyncClient | None = None

    def __enter__(self) -> _AsgiSyncClient:
        self._runner = asyncio.Runner()
        self._runner.__enter__()

        async def _start() -> None:
            self._lifespan_cm = self._app.router.lifespan_context(self._app)
            await self._lifespan_cm.__aenter__()
            self._client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self._app),
                base_url=self._base_url,
            )

        self._runner.run(_start())
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        assert self._runner is not None

        async def _stop() -> None:
            if self._client is not None:
                await self._client.aclose()
            if self._lifespan_cm is not None:
                await self._lifespan_cm.__aexit__(exc_type, exc, tb)

        try:
            self._runner.run(_stop())
        finally:
            self._runner.__exit__(exc_type, exc, tb)

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> httpx.Response:
        assert self._runner is not None and self._client is not None
        return self._runner.run(self._client.get(url, headers=headers))

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: object = None,
    ) -> httpx.Response:
        assert self._runner is not None and self._client is not None
        return self._runner.run(self._client.post(url, headers=headers, json=json))

    def delete(self, url: str, *, headers: dict[str, str] | None = None) -> httpx.Response:
        assert self._runner is not None and self._client is not None
        return self._runner.run(self._client.delete(url, headers=headers))


def _make_client(
    tmp_path: Path,
) -> tuple[_AsgiSyncClient, dict[str, str], FakeBiometricSidecar]:
    sidecar = FakeBiometricSidecar(
        next_verdict=BiometricVerdict(
            passed=True,
            status="PASS",
            assurance=AssuranceClass.VERIFACE_HIGH_ACTIVE_OPTICAL,
            reason_codes=(),
            challenge_id="vf-fake-001",
            verified_user_id="alice",
        )
    )
    cfg = WinShieldSettings(data_dir=tmp_path / "winshield_data")
    app = create_app(cfg, biometric_sidecar=sidecar)
    client = _AsgiSyncClient(app)
    return client, {"X-WinShield-Token": app.state.session_token}, sidecar


def test_api_security_host_origin_token_and_headers(tmp_path: Path) -> None:
    client, headers, _ = _make_client(tmp_path)
    with client:
        # UI serves injected token, modular assets, and strict zero-unsafe-inline CSP.
        home = client.get("/")
        assert home.status_code == 200
        assert "__WINSHIELD_SESSION_TOKEN__" not in home.text
        assert headers["X-WinShield-Token"] in home.text
        assert home.headers["X-Frame-Options"] == "DENY"
        assert home.headers["X-Content-Type-Options"] == "nosniff"
        csp = home.headers["Content-Security-Policy"]
        assert "script-src 'self';" in csp
        assert "style-src 'self';" in csp
        assert "'unsafe-inline'" not in csp

        css = client.get("/static/styles.css")
        js = client.get("/static/app.js")
        assert css.status_code == 200
        assert js.status_code == 200
        for forbidden_hue in ("purple", "violet", "indigo", "#8b5cf6", "#a855f7", "#6366f1"):
            assert forbidden_hue not in css.text.casefold()

        ov = client.get("/v1/system/overview", headers=headers)
        assert ov.status_code == 200
        assert "hardware" in ov.json() and "index" in ov.json() and "vault" in ov.json()

        # DNS rebinding: foreign Host header is rejected with 403.
        bad_host = client.get("/healthz", headers={"Host": "evil.example:8765"})
        assert bad_host.status_code == 403
        assert bad_host.json()["code"] == "HOST_HEADER_REJECTED"

        # Missing/wrong X-WinShield-Token on /v1/* is rejected with 401.
        no_tok = client.get("/v1/roots")
        assert no_tok.status_code == 401
        bad_tok = client.get("/v1/roots", headers={"X-WinShield-Token": "wrong"})
        assert bad_tok.status_code == 401

        # Browser CSRF: foreign Origin on POST is rejected with 403.
        bad_origin = client.post(
            "/v1/roots",
            headers={**headers, "Origin": "http://evil.example"},
            json={"path": str(tmp_path)},
        )
        assert bad_origin.status_code == 403
        assert bad_origin.json()["code"] == "ORIGIN_HEADER_REJECTED"


def test_end_to_end_jobs_search_quarantine_undo_and_vault(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows DPAPI required for full Vault E2E")

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "quarterly_a.txt").write_text("Quarterly duplicate payload 2026.", encoding="utf-8")
    (docs / "quarterly_b.txt").write_text("Quarterly duplicate payload 2026.", encoding="utf-8")
    secret_path = docs / "passport_notes.txt"
    secret_payload = b"Passport metadata protected by Shield Vault."
    secret_path.write_bytes(secret_payload)

    client, headers, _ = _make_client(tmp_path)
    with client:
        assert client.get("/healthz").json()["status"] == "ok"
        assert (
            client.post("/v1/roots", headers=headers, json={"path": str(docs)}).status_code == 201
        )

        # Submit index_scan job and wait for completion.
        job_resp = client.post("/v1/jobs", headers=headers, json={"kind": "index_scan"})
        assert job_resp.status_code == 202
        job_id = job_resp.json()["job_id"]
        for _ in range(40):
            st = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
            if st["status"] in {"succeeded", "failed", "cancelled"}:
                break
            time.sleep(0.05)
        assert st["status"] == "succeeded"
        assert st["result_summary"]["files_seen"] == 3

        # Run dedupe_scan job and inspect duplicate group.
        ded_job = client.post("/v1/jobs", headers=headers, json={"kind": "dedupe_scan"}).json()
        for _ in range(40):
            dst = client.get(f"/v1/jobs/{ded_job['job_id']}", headers=headers).json()
            if dst["status"] == "succeeded":
                break
            time.sleep(0.05)
        ded_res = client.get("/v1/cleanup/dedupe-results", headers=headers).json()
        assert ded_res["group_count"] == 1

        # Quarantine one duplicate: cached dedupe drops to 0, then Undo immediately re-indexes it.
        q_target = docs / "quarterly_b.txt"
        exec_res = client.post(
            "/v1/cleanup/execute",
            headers=headers,
            json={
                "decisions": [
                    {
                        "path_key": str(q_target).casefold(),
                        "display_path": str(q_target),
                        "action_type": "quarantine",
                    }
                ]
            },
        )
        assert exec_res.status_code == 200
        action_id = exec_res.json()["executed"][0]["action_id"]
        assert not q_target.exists()
        assert client.get("/v1/cleanup/dedupe-results", headers=headers).json()["group_count"] == 0

        undo_res = client.post(f"/v1/cleanup/undo/{action_id}", headers=headers)
        assert undo_res.status_code == 200
        assert q_target.exists()
        reindexed = client.get("/v1/search?q=quarterly_b", headers=headers).json()["hits"]
        assert len(reindexed) == 1

        # Vault init -> recovery verify -> unlock -> lock file -> biometric renew -> unvault.
        init_res = client.post(
            "/v1/vault/init",
            headers=headers,
            json={"passphrase": "StrongVaultPassword!26", "fallback_pin": "654321"},
        ).json()
        assert (
            client.post(
                "/v1/vault/confirm-recovery",
                headers=headers,
                json={"recovery_key": init_res["recovery_key"]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/vault/unlock",
                headers=headers,
                json={"passphrase": "StrongVaultPassword!26"},
            ).status_code
            == 200
        )

        # VeriFace biometric challenge + verify renews lease cleanly.
        ch = client.post(
            "/v1/biometric/challenge", headers=headers, json={"user_id": "alice"}
        ).json()
        bio = client.post(
            "/v1/biometric/verify",
            headers=headers,
            json={
                "challenge_id": ch["challenge_id"],
                "user_id": "alice",
                "client_secret": "sec",
                "frame_b64": "FRAME_DATA_BASE64",
            },
        )
        assert bio.status_code == 200
        assert bio.json()["lease"]["assurance"] == "VERIFACE_HIGH_ACTIVE_OPTICAL"

        locked = client.post(
            "/v1/vault/lock-file", headers=headers, json={"path": str(secret_path)}
        )
        assert locked.status_code == 200
        vault_id = locked.json()["item"]["vault_id"]
        assert not secret_path.exists()
        assert client.get("/v1/search?q=passport_notes", headers=headers).json()["count"] == 0
        assert client.get("/v1/search?q=vaulted:true", headers=headers).json()["count"] == 1

        unvault = client.post(f"/v1/vault/unvault/{vault_id}", headers=headers)
        assert unvault.status_code == 200
        assert secret_path.read_bytes() == secret_payload
        # Unvault must clear stale is_vaulted=1 stub and immediately re-index restored file.
        assert client.get("/v1/search?q=vaulted:true", headers=headers).json()["count"] == 0
        live_hits = client.get("/v1/search?q=passport_notes", headers=headers).json()["hits"]
        assert len(live_hits) == 1
        assert live_hits[0]["is_vaulted"] is False

        audit = client.get("/v1/audit/logs", headers=headers).json()
        assert audit["chain_valid"] is True
        assert len(audit["events"]) >= 4


def test_cli_demo_scan_search_dedupe_diagnose_and_uninstall(tmp_path: Path) -> None:
    runner = CliRunner()
    data_dir = tmp_path / "cli_data"
    demo_dir = tmp_path / "demo_box"

    r_demo = runner.invoke(cli_app, ["demo", "--dir", str(demo_dir), "--data-dir", str(data_dir)])
    assert r_demo.exit_code == 0, r_demo.output
    demo_summary = json.loads(r_demo.output)
    assert demo_summary["duplicate_groups"] >= 1
    assert demo_summary["lifecycle_candidates"] >= 1

    r_search = runner.invoke(cli_app, ["search", "Forecast", "--data-dir", str(data_dir)])
    assert r_search.exit_code == 0
    assert len(json.loads(r_search.output)) == 2

    r_dedupe = runner.invoke(cli_app, ["dedupe", "--data-dir", str(data_dir)])
    assert r_dedupe.exit_code == 0
    assert len(json.loads(r_dedupe.output)) >= 1

    diag_zip = tmp_path / "bundle.zip"
    r_diag = runner.invoke(
        cli_app, ["diagnose", "--out", str(diag_zip), "--data-dir", str(data_dir)]
    )
    assert r_diag.exit_code == 0
    with zipfile.ZipFile(diag_zip) as zf:
        summary = json.loads(zf.read("diagnostic_summary.json").decode("utf-8"))
        assert summary["indexed_files"] >= 6

    if sys.platform == "win32":
        # Verify uninstall --vault-out decrypts and exports locked Vault items cleanly.
        from winshield.runtime import WinShieldRuntime

        rt = WinShieldRuntime(WinShieldSettings(data_dir=data_dir))
        try:
            rec_key = rt.vault_service.initialize_vault("UninstallPass!2026")
            rt.vault_service.confirm_recovery_key(rec_key)
            lease = rt.vault_service.unlock_with_passphrase("UninstallPass!2026")
            sample_target = demo_dir / "Engineering_Notes" / "winshield_architecture_brief.md"
            orig_bytes = sample_target.read_bytes()
            rt.vault_service.lock_file(str(sample_target), lease)
        finally:
            rt.close()

        refused = runner.invoke(cli_app, ["uninstall", "--yes", "--data-dir", str(data_dir)])
        assert refused.exit_code != 0

        export_dir = tmp_path / "exported_vault"
        ok_uninst = runner.invoke(
            cli_app,
            [
                "uninstall",
                "--yes",
                "--data-dir",
                str(data_dir),
                "--vault-out",
                str(export_dir),
                "--passphrase",
                "UninstallPass!2026",
            ],
        )
        assert ok_uninst.exit_code == 0, ok_uninst.output
        assert (export_dir / "winshield_architecture_brief.md").read_bytes() == orig_bytes
    else:
        r_uninst = runner.invoke(cli_app, ["uninstall", "--yes", "--data-dir", str(data_dir)])
        assert r_uninst.exit_code == 0
    assert not data_dir.exists()


def test_filesystem_browse_root_guards_and_vault_export_api(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows DPAPI required for Vault export test")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    export_target = tmp_path / "export_out"
    export_target.mkdir()
    doc_file = workspace / "confidential_spec.txt"
    payload = b"Win-Shield directory picker and vault folder export payload"
    doc_file.write_bytes(payload)

    client, headers, _ = _make_client(tmp_path)
    data_dir = tmp_path / "winshield_data"

    with client:
        # 1. Directory browse returns drives, shortcuts, breadcrumbs, and policy badges.
        res_dir = client.get(f"/v1/fs/browse?path={tmp_path}", headers=headers)
        assert res_dir.status_code == 200
        body = res_dir.json()
        assert body["current_path"] == str(tmp_path)
        assert len(body["drives"]) >= 1
        entries = {e["name"]: e for e in body["entries"]}
        assert entries["workspace"]["selectable"] is True
        assert entries["winshield_data"]["is_protected"] is True
        assert entries["winshield_data"]["selectable"] is False

        # 2. File browse mode surfaces selectable files for Shield Vault sealing.
        res_files = client.get(
            f"/v1/fs/browse?path={workspace}&include_files=true", headers=headers
        )
        assert res_files.status_code == 200
        f_entries = {e["name"]: e for e in res_files.json()["entries"]}
        assert f_entries["confidential_spec.txt"]["selectable"] is True

        # 3. Protected, missing, and non-directory paths are blocked on browse and /v1/roots.
        prot_browse = client.get(f"/v1/fs/browse?path={data_dir}", headers=headers)
        assert prot_browse.status_code == 400
        assert prot_browse.json()["code"] == "PATH_SYSTEM_PROTECTED"

        missing_browse = client.get(f"/v1/fs/browse?path={tmp_path / 'missing'}", headers=headers)
        assert missing_browse.status_code == 404

        prot_root = client.post("/v1/roots", headers=headers, json={"path": str(data_dir)})
        assert prot_root.status_code == 400
        assert prot_root.json()["code"] == "PATH_SYSTEM_PROTECTED"

        file_root = client.post("/v1/roots", headers=headers, json={"path": str(doc_file)})
        assert file_root.status_code == 400
        assert file_root.json()["code"] == "ROOT_NOT_DIRECTORY"

        missing_root = client.post(
            "/v1/roots", headers=headers, json={"path": str(tmp_path / "no_such_dir")}
        )
        assert missing_root.status_code == 404

        # 4. Seal file via browsed path and export to browsed destination folder.
        init_res = client.post(
            "/v1/vault/init",
            headers=headers,
            json={"passphrase": "ExportFolderPass!2026"},
        )
        assert init_res.status_code == 200
        rk = init_res.json()["recovery_key"]
        assert (
            client.post(
                "/v1/vault/confirm-recovery", headers=headers, json={"recovery_key": rk}
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/vault/unlock",
                headers=headers,
                json={"passphrase": "ExportFolderPass!2026"},
            ).status_code
            == 200
        )

        sealed = client.post("/v1/vault/lock-file", headers=headers, json={"path": str(doc_file)})
        assert sealed.status_code == 200
        vault_id = sealed.json()["item"]["vault_id"]
        assert not doc_file.exists()

        bad_export = client.post(
            f"/v1/vault/export/{vault_id}",
            headers=headers,
            json={"dest_dir": str(data_dir)},
        )
        assert bad_export.status_code == 400
        assert bad_export.json()["code"] == "PATH_SYSTEM_PROTECTED"

        ok_export = client.post(
            f"/v1/vault/export/{vault_id}",
            headers=headers,
            json={"dest_dir": str(export_target)},
        )
        assert ok_export.status_code == 200
        exported_file = Path(ok_export.json()["exported_path"])
        assert exported_file == export_target / "confidential_spec.txt"
        assert exported_file.read_bytes() == payload


def test_storage_breakdown_endpoint_and_canvas_assets(tmp_path: Path) -> None:
    root_dir = tmp_path / "workspace"
    (root_dir / "Reports").mkdir(parents=True)
    (root_dir / "Scripts").mkdir(parents=True)
    (root_dir / "Reports" / "summary.txt").write_bytes(b"A" * 2048)
    (root_dir / "Scripts" / "deploy.py").write_bytes(b"print('ok')\n" * 64)
    (root_dir / "Scripts" / "prod.env").write_text("SECRET_KEY=demo\n", encoding="utf-8")

    settings = WinShieldSettings(data_dir=tmp_path / "data")
    app = create_app(settings)
    headers = {"X-WinShield-Token": app.state.session_token}

    with _AsgiSyncClient(app) as client:
        assert client.get("/static/canvas_viz.js").status_code == 200
        assert (
            client.post("/v1/roots", headers=headers, json={"path": str(root_dir)}).status_code
            == 201
        )
        job_id = client.post("/v1/jobs", headers=headers, json={"kind": "index_scan"}).json()[
            "job_id"
        ]
        for _ in range(40):
            st = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
            if st["status"] == "succeeded":
                break
            time.sleep(0.05)
        assert st["status"] == "succeeded"

        t0 = time.perf_counter()
        resp = client.get("/v1/system/storage-breakdown", headers=headers)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert resp.status_code == 200
        assert elapsed_ms < 250.0
        body = resp.json()
        assert body["total_files"] == 3
        assert body["roots_count"] == 1
        assert body["total_bytes"] >= 2048
        folder_labels = {f["label"] for f in body["folders"]}
        assert {"Reports", "Scripts"} <= folder_labels
        cat_ids = {c["id"] for c in body["categories"]}
        assert {"documents", "code", "secrets"} <= cat_ids


def test_reveal_and_inspect_endpoints_and_phase3_assets(tmp_path: Path) -> None:
    root_dir = tmp_path / "workspace"
    root_dir.mkdir(parents=True)
    target_file = root_dir / "design_brief.txt"
    target_file.write_text("Win-Shield Phase 3 inspector & reveal test\n", encoding="utf-8")

    data_dir = tmp_path / "data"
    settings = WinShieldSettings(data_dir=data_dir)
    app = create_app(settings)
    headers = {"X-WinShield-Token": app.state.session_token}

    with _AsgiSyncClient(app) as client:
        assert client.get("/static/command_palette.js").status_code == 200
        assert client.get("/static/inspector_capsule.js").status_code == 200

        assert (
            client.post("/v1/roots", headers=headers, json={"path": str(root_dir)}).status_code
            == 201
        )
        job_id = client.post("/v1/jobs", headers=headers, json={"kind": "index_scan"}).json()[
            "job_id"
        ]
        for _ in range(40):
            st = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
            if st["status"] == "succeeded":
                break
            time.sleep(0.05)
        assert st["status"] == "succeeded"

        # Safe Explorer reveal (dry_run=True) + protected & missing path refusals.
        ok_rev = client.post(
            "/v1/fs/reveal",
            headers=headers,
            json={"path": str(target_file), "dry_run": True},
        )
        assert ok_rev.status_code == 200
        assert ok_rev.json()["is_dir"] is False
        assert ok_rev.json()["launched"] is False

        prot_rev = client.post(
            "/v1/fs/reveal",
            headers=headers,
            json={"path": str(data_dir), "dry_run": True},
        )
        assert prot_rev.status_code == 400
        assert prot_rev.json()["code"] == "PATH_SYSTEM_PROTECTED"

        miss_rev = client.post(
            "/v1/fs/reveal",
            headers=headers,
            json={"path": str(root_dir / "missing.txt"), "dry_run": True},
        )
        assert miss_rev.status_code == 404
        assert miss_rev.json()["code"] == "REVEAL_PATH_NOT_FOUND"

        # Inspector endpoint computes and caches full BLAKE3 hash on demand.
        from urllib.parse import quote

        insp = client.get(
            f"/v1/fs/inspect?path={quote(str(target_file))}",
            headers=headers,
        )
        assert insp.status_code == 200
        detail = insp.json()
        assert detail["name"] == "design_brief.txt"
        assert detail["exists_on_disk"] is True
        assert isinstance(detail["blake3"], str) and len(detail["blake3"]) == 64

        prot_insp = client.get(
            f"/v1/fs/inspect?path={quote(str(data_dir / 'index.db'))}",
            headers=headers,
        )
        assert prot_insp.status_code == 400
        assert prot_insp.json()["code"] == "PATH_SYSTEM_PROTECTED"


def test_custom_exclusions_v2_migration_and_explicit_quarantine_purge(tmp_path: Path) -> None:
    root_dir = tmp_path / "workspace"
    (root_dir / "dist").mkdir(parents=True)
    (root_dir / "docs").mkdir(parents=True)
    bundle_js = root_dir / "dist" / "app.bundle.js"
    bundle_js.write_text("console.log('bundle');\n", encoding="utf-8")
    temp_log = root_dir / "docs" / "trace.tmp"
    temp_log.write_text("temporary trace\n", encoding="utf-8")
    keep_doc = root_dir / "docs" / "guide.txt"
    keep_doc.write_text("permanent guide content\n", encoding="utf-8")

    settings = WinShieldSettings(data_dir=tmp_path / "data")
    app = create_app(settings)
    headers = {"X-WinShield-Token": app.state.session_token}

    with _AsgiSyncClient(app) as client:
        assert client.get("/static/exclusions_drawer.js").status_code == 200
        assert (
            client.post("/v1/roots", headers=headers, json={"path": str(root_dir)}).status_code
            == 201
        )
        job_id = client.post("/v1/jobs", headers=headers, json={"kind": "index_scan"}).json()[
            "job_id"
        ]
        for _ in range(40):
            st = client.get(f"/v1/jobs/{job_id}", headers=headers).json()
            if st["status"] == "succeeded":
                break
            time.sleep(0.05)
        assert st["status"] == "succeeded"
        assert client.get("/v1/search?q=", headers=headers).json()["count"] == 3

        # 1. Exclusions CRUD + immediate pruning of already-indexed matching files.
        init_excl = client.get("/v1/exclusions", headers=headers).json()
        assert ".git" in init_excl["default_segments"]
        assert init_excl["user_rules"] == []

        add_seg = client.post(
            "/v1/exclusions",
            headers=headers,
            json={"kind": "segment", "pattern": "dist"},
        )
        assert add_seg.status_code == 201
        assert add_seg.json()["pruned_indexed_files"] == 1
        seg_rule_id = add_seg.json()["rule"]["rule_id"]

        add_ext = client.post(
            "/v1/exclusions",
            headers=headers,
            json={"kind": "ext", "pattern": ".tmp"},
        )
        assert add_ext.status_code == 201
        assert add_ext.json()["pruned_indexed_files"] == 1
        assert client.get("/v1/search?q=", headers=headers).json()["count"] == 1

        del_seg = client.delete(f"/v1/exclusions/{seg_rule_id}", headers=headers)
        assert del_seg.status_code == 200
        assert len(client.get("/v1/exclusions", headers=headers).json()["user_rules"]) == 1

        # 2. Quarantine keep_doc -> check usage -> refuse unconfirmed purge -> confirm purge.
        q_exec = client.post(
            "/v1/cleanup/execute",
            headers=headers,
            json={
                "decisions": [
                    {
                        "path_key": str(keep_doc).casefold(),
                        "display_path": str(keep_doc),
                        "action_type": "quarantine",
                    }
                ]
            },
        )
        assert q_exec.status_code == 200
        act_id = q_exec.json()["executed"][0]["action_id"]
        q_dest = Path(q_exec.json()["executed"][0]["dest_path"])
        assert q_dest.exists()

        usage = client.get("/v1/cleanup/quarantine-usage", headers=headers).json()
        assert usage["active_files"] == 1
        assert usage["active_bytes"] > 0
        assert len(usage["volumes"]) == 1

        # Rule N1: unconfirmed or empty selection purge MUST fail closed.
        unconfirmed = client.post(
            "/v1/cleanup/purge",
            headers=headers,
            json={"action_ids": [act_id], "confirm": False},
        )
        assert unconfirmed.status_code == 400
        assert unconfirmed.json()["code"] == "PURGE_CONFIRMATION_REQUIRED"

        empty_sel = client.post(
            "/v1/cleanup/purge",
            headers=headers,
            json={"action_ids": [], "purge_all": False, "confirm": True},
        )
        assert empty_sel.status_code == 400
        assert empty_sel.json()["code"] == "PURGE_SELECTION_REQUIRED"

        # Explicit confirmed purge unlinks blob, updates journal to 'purged', and audits.
        purged = client.post(
            "/v1/cleanup/purge",
            headers=headers,
            json={"action_ids": [act_id], "purge_all": False, "confirm": True},
        )
        assert purged.status_code == 200
        assert purged.json()["purged_count"] == 1
        assert not q_dest.exists()

        # Verify purge_all=True path on an empty active quarantine returns 0 cleanly.
        purged_all = client.post(
            "/v1/cleanup/purge",
            headers=headers,
            json={"action_ids": [], "purge_all": True, "confirm": True},
        )
        assert purged_all.status_code == 200
        assert purged_all.json()["purged_count"] == 0

        usage_after = client.get("/v1/cleanup/quarantine-usage", headers=headers).json()
        assert usage_after["active_files"] == 0

        jrn = client.get("/v1/cleanup/journal", headers=headers).json()["actions"]
        assert jrn[0]["state"] == "purged"

        audit = client.get("/v1/audit/logs", headers=headers).json()
        assert audit["chain_valid"] is True
        assert any(ev["event_type"] == "QUARANTINE_PURGE" for ev in audit["events"])
