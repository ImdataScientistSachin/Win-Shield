"""Phase 0 Spike G5: Measure real Windows RSS footprint across lazy-load stages."""

from __future__ import annotations

import json
import subprocess
import sys

STAGES = [
    ("stage_a_python_only", "import psutil; print(psutil.Process().memory_info().rss)"),
    (
        "stage_b_fastapi_uvicorn_tier0_idle",
        "import sqlite3, fastapi, uvicorn, pydantic, pydantic_settings, psutil; "
        "app = fastapi.FastAPI(); print(psutil.Process().memory_info().rss)",
    ),
    (
        "stage_c_tier0_with_watcher_httpx",
        "import sqlite3, fastapi, uvicorn, pydantic, pydantic_settings, httpx, "
        "watchdog.observers, psutil; print(psutil.Process().memory_info().rss)",
    ),
    (
        "stage_d_after_vault_dedupe_lazy_imports",
        "import sqlite3, fastapi, uvicorn, pydantic, pydantic_settings, httpx, watchdog.observers, "
        "cryptography.hazmat.primitives.ciphers.aead, argon2, blake3, psutil; "
        "print(psutil.Process().memory_info().rss)",
    ),
]


def measure_stage(code: str) -> float:
    out = subprocess.check_output([sys.executable, "-c", code], text=True).strip()
    return round(int(out) / (1024 * 1024), 2)


def main() -> int:
    measurements = {name: measure_stage(code) for name, code in STAGES}
    tier0_mb = measurements["stage_c_tier0_with_watcher_httpx"]
    tier1_mb = measurements["stage_d_after_vault_dedupe_lazy_imports"]
    passed = tier0_mb <= 120.0 and tier1_mb <= 200.0
    result = {
        "gate": "G5",
        "passed": passed,
        "rss_mb": measurements,
        "tier0_budget_mb": 120.0,
        "tier1_budget_mb": 200.0,
    }
    print(json.dumps(result, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
