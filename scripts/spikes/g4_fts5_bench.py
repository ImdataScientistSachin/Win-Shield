"""Phase 0 Spike G4: SQLite FTS5 benchmark (unicode61 vs prefix='2 3' vs filename trigram)."""

from __future__ import annotations

import json
import random
import shutil
import sqlite3
import statistics
import time
from pathlib import Path

VOCAB = [
    "invoice",
    "report",
    "quarterly",
    "budget",
    "receipt",
    "passport",
    "project",
    "architecture",
    "security",
    "backup",
    "archive",
    "contract",
    "proposal",
    "meeting",
    "summary",
    "database",
    "migration",
    "telemetry",
    "windows",
    "shield",
    "vault",
    "cleanup",
    "duplicate",
    "lifecycle",
    "document",
    "spreadsheet",
    "presentation",
    "financial",
    "statement",
    "taxation",
    "personal",
    "utilities",
    "electricity",
]


def bench_query(con: sqlite3.Connection, sql: str, param: str, runs: int = 30) -> dict[str, float]:
    times: list[float] = []
    hits = 0
    for _ in range(runs):
        t0 = time.perf_counter()
        rows = con.execute(sql, (param,)).fetchall()
        times.append((time.perf_counter() - t0) * 1000.0)
        hits = len(rows)
    times.sort()
    p50 = statistics.median(times)
    p95 = times[int(len(times) * 0.95)]
    return {"p50_ms": round(p50, 3), "p95_ms": round(p95, 3), "hits": hits}


def run_variant(
    db_path: Path, docs: list[tuple[str, str]], fts_options: str, name: str
) -> dict[str, object]:
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL;")
    con.execute("PRAGMA synchronous=NORMAL;")
    con.execute(f"CREATE VIRTUAL TABLE docs_fts USING fts5(name, body, {fts_options});")

    t0 = time.perf_counter()
    con.executemany("INSERT INTO docs_fts(name, body) VALUES (?, ?);", docs)
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    build_s = time.perf_counter() - t0
    size_mb = db_path.stat().st_size / (1024 * 1024)

    full = bench_query(
        con, "SELECT rowid FROM docs_fts WHERE docs_fts MATCH ? LIMIT 50;", "quarterly"
    )
    prefix = bench_query(con, "SELECT rowid FROM docs_fts WHERE docs_fts MATCH ? LIMIT 50;", "rep*")
    substr = bench_query(con, "SELECT rowid FROM docs_fts WHERE docs_fts MATCH ? LIMIT 50;", "port")
    con.close()
    return {
        "variant": name,
        "build_s": round(build_s, 2),
        "size_mb": round(size_mb, 2),
        "full_token": full,
        "prefix_rep": prefix,
        "substring_port": substr,
    }


def main() -> int:
    tmp_root = Path("scripts/spikes/.tmp/g4_fts")
    if tmp_root.exists():
        shutil.rmtree(tmp_root, ignore_errors=True)
    tmp_root.mkdir(parents=True, exist_ok=True)

    rng = random.Random(42)
    doc_count = 20_000
    docs: list[tuple[str, str]] = []
    for i in range(doc_count):
        w1 = rng.choice(VOCAB)
        w2 = rng.choice(VOCAB)
        fname = f"{w1}_{w2}_{i:05d}.txt"
        body = " ".join(rng.choices(VOCAB, k=80)) + f" id{i}"
        docs.append((fname, body))

    try:
        r_bare = run_variant(
            tmp_root / "bare.db",
            docs,
            "tokenize='unicode61 remove_diacritics 2'",
            "unicode61_bare",
        )
        r_prefix = run_variant(
            tmp_root / "prefix.db",
            docs,
            "tokenize='unicode61 remove_diacritics 2', prefix='2 3'",
            "unicode61_prefix_2_3",
        )
        # Filename-only trigram table (avoids 2x full-body bloat)
        tri_db = tmp_root / "name_trigram.db"
        con = sqlite3.connect(tri_db)
        con.execute("PRAGMA journal_mode=WAL;")
        con.execute("CREATE VIRTUAL TABLE names_tri USING fts5(name, tokenize='trigram');")
        t0 = time.perf_counter()
        con.executemany("INSERT INTO names_tri(name) VALUES (?);", [(d[0],) for d in docs])
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        tri_build_s = time.perf_counter() - t0
        tri_size_mb = tri_db.stat().st_size / (1024 * 1024)
        tri_sub = bench_query(
            con, "SELECT rowid FROM names_tri WHERE names_tri MATCH ? LIMIT 50;", "port"
        )
        con.close()

        prefix_p95 = float(r_prefix["prefix_rep"]["p95_ms"])  # type: ignore[index]
        full_p95 = float(r_prefix["full_token"]["p95_ms"])  # type: ignore[index]
        passed = full_p95 < 50.0 and prefix_p95 < 120.0 and tri_sub["hits"] > 0

        result = {
            "gate": "G4",
            "passed": passed,
            "sqlite_version": sqlite3.sqlite_version,
            "doc_count": doc_count,
            "variants": [
                r_bare,
                r_prefix,
                {
                    "variant": "filename_only_trigram",
                    "build_s": round(tri_build_s, 2),
                    "size_mb": round(tri_size_mb, 2),
                    "substring_port": tri_sub,
                },
            ],
        }
        print(json.dumps(result, indent=2))
        return 0 if passed else 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
