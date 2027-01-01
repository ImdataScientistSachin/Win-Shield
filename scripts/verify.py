"""Single-command local verification gate for Win-Shield (instructions.md Step 4)."""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable

SKIP_DIRS = {
    ".venv",
    ".git",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "showcase_sandbox",
}
CHECK_SUFFIXES = {".py", ".md", ".toml", ".html", ".css", ".js"}

FORBIDDEN_CORE_IMPORTS = {
    "os",
    "time",
    "datetime",
    "secrets",
    "sqlite3",
    "ctypes",
    "fastapi",
    "cryptography",
    "argon2",
    "blake3",
    "watchdog",
    "psutil",
    "httpx",
    "send2trash",
    "winshield.platform",
    "winshield.store",
    "winshield.index",
    "winshield.security",
    "winshield.api",
    "winshield.cli",
    "winshield.ui",
}

BANNED_N4_PATTERN = re.compile(
    r"zero-trust|military-grade|securely erased|securely removed|unhackable",
    re.IGNORECASE,
)
TODO_OWNER_PATTERN = re.compile(r"#\s*TODO\b(?!\([^)]+\):)", re.IGNORECASE)


def iter_project_files(base: Path | None = None) -> list[Path]:
    """Yield tracked source/doc/config files excluding runtime/venv artifacts."""
    start = base or ROOT
    files: list[Path] = []
    for path in start.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix in CHECK_SUFFIXES:
            files.append(path)
    return sorted(files)


def check_encoding_and_parse() -> list[str]:
    """Verify UTF-8, zero BOM, zero CRLF, and valid Python AST."""
    errors: list[str] = []
    for path in iter_project_files():
        raw = path.read_bytes()
        rel = path.relative_to(ROOT)
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: contains UTF-8 BOM")
        if b"\r\n" in raw:
            errors.append(f"{rel}: contains CRLF line endings")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel}: invalid UTF-8 ({exc})")
            continue
        if path.suffix == ".py":
            try:
                ast.parse(text, filename=str(rel))
            except SyntaxError as exc:
                errors.append(f"{rel}: syntax error ({exc})")
    return errors


def check_rule_n4_copy() -> list[str]:
    """Enforce Rule N4: prohibited security marketing terms never appear in product docs/code."""
    targets: list[Path] = []
    for rel_file in (
        "README.md",
        "PROJECT_OVERVIEW.md",
        "PROJECT_STATUS.md",
        "implementation_plan.md",
    ):
        p = ROOT / rel_file
        if p.exists():
            targets.append(p)
    for rel_dir in ("src", "docs"):
        d = ROOT / rel_dir
        if d.exists():
            targets.extend(iter_project_files(d))

    errors: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for match in BANNED_N4_PATTERN.finditer(text):
            rel = path.relative_to(ROOT)
            errors.append(f"{rel}: prohibited N4 phrase '{match.group(0)}'")
    return errors


def check_r1_core_imports() -> list[str]:
    """Enforce Rule R1: core/ must never import adapter, OS, DB, HTTP, or crypto modules."""
    core_dir = ROOT / "src" / "winshield" / "core"
    if not core_dir.exists():
        return []
    errors: list[str] = []
    for path in sorted(core_dir.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_forbidden_import(alias.name):
                        errors.append(f"{rel}:{node.lineno}: forbidden core import '{alias.name}'")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and _is_forbidden_import(node.module)
            ):
                errors.append(f"{rel}:{node.lineno}: forbidden core import '{node.module}'")
    return errors


def _is_forbidden_import(module_name: str) -> bool:
    for forbidden in FORBIDDEN_CORE_IMPORTS:
        if module_name == forbidden or module_name.startswith(f"{forbidden}."):
            return True
    return False


def _is_protocol_or_abc(class_node: ast.ClassDef) -> bool:
    for base in class_node.bases:
        if isinstance(base, ast.Name) and base.id in {"Protocol", "ABC"}:
            return True
        if isinstance(base, ast.Attribute) and base.attr in {"Protocol", "ABC"}:
            return True
    return False


def check_stub_and_todo_sweep() -> list[str]:
    """Fail on unowned TODOs, non-Protocol ellipsis bodies, or non-abstract NotImplementedError."""
    src_dir = ROOT / "src" / "winshield"
    if not src_dir.exists():
        return []
    errors: list[str] = []
    for path in sorted(src_dir.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)
        for idx, line in enumerate(text.splitlines(), start=1):
            if TODO_OWNER_PATTERN.search(line):
                errors.append(f"{rel}:{idx}: unowned TODO comment (use TODO(phase-x): ...)")

        tree = ast.parse(text, filename=str(rel))
        errors.extend(_scan_ast_stubs(tree, rel, in_abstract=False))
    return errors


def _scan_ast_stubs(node: ast.AST, rel: Path, in_abstract: bool) -> list[str]:
    errors: list[str] = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            is_abs = in_abstract or _is_protocol_or_abc(child)
            errors.extend(_scan_ast_stubs(child, rel, is_abs))
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not in_abstract and _has_ellipsis_body(child):
                errors.append(f"{rel}:{child.lineno}: ellipsis stub in '{child.name}'")
            if not in_abstract and _raises_not_implemented(child):
                errors.append(f"{rel}:{child.lineno}: NotImplementedError in '{child.name}'")
        else:
            errors.extend(_scan_ast_stubs(child, rel, in_abstract))
    return errors


def _has_ellipsis_body(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = fn.body
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    return (
        len(body) == 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and body[0].value.value is Ellipsis
    )


def _raises_not_implemented(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Raise)
            and isinstance(node.exc, ast.Call)
            and isinstance(node.exc.func, ast.Name)
            and node.exc.func.id == "NotImplementedError"
        ):
            return True
    return False


def check_code_shape() -> list[str]:
    """Enforce instructions.md §3.4: <=400 lines/module, <=60 lines/fn, <=5 params."""
    src_dir = ROOT / "src" / "winshield"
    if not src_dir.exists():
        return []
    errors: list[str] = []
    for path in sorted(src_dir.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)
        lines = text.splitlines()
        if len(lines) > 400:
            errors.append(f"{rel}: module exceeds 400 lines ({len(lines)})")
        tree = ast.parse(text, filename=str(rel))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno:
                fn_len = node.end_lineno - node.lineno + 1
                if fn_len > 60:
                    errors.append(f"{rel}:{node.lineno}: '{node.name}' is {fn_len} lines (>60)")
                params = list(node.args.args) + list(node.args.kwonlyargs)
                if params and params[0].arg in {"self", "cls"}:
                    params = params[1:]
                if len(params) > 5:
                    errors.append(
                        f"{rel}:{node.lineno}: '{node.name}' has {len(params)} params (>5)"
                    )
    return errors


def run_cmd(label: str, args: list[str]) -> int:
    print(f"\n==> {label}")
    proc = subprocess.run(args, cwd=ROOT, check=False)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Win-Shield verification gate")
    parser.add_argument("--fix", action="store_true", help="Apply ruff format and lint autofixes")
    args = parser.parse_args()

    if args.fix:
        subprocess.run([PYTHON, "-m", "ruff", "format", "src", "tests", "scripts"], cwd=ROOT)
        subprocess.run(
            [PYTHON, "-m", "ruff", "check", "--fix", "src", "tests", "scripts"],
            cwd=ROOT,
        )

    for label, checker in (
        ("1. UTF-8 / LF / AST parse", check_encoding_and_parse),
        ("2. Rule N4 copy compliance", check_rule_n4_copy),
        ("3. Rule R1 core/ import direction", check_r1_core_imports),
        ("4. Dead-code & stub sweep", check_stub_and_todo_sweep),
        ("4b. Code shape (<=400 mod, <=60 fn, <=5 params)", check_code_shape),
    ):
        print(f"\n==> {label}")
        errs = checker()
        if errs:
            for e in errs:
                print(f"  FAIL: {e}")
            return 1
        print("  OK")

    targets = [p for p in ("src", "tests", "scripts") if (ROOT / p).exists()]
    if run_cmd("5. ruff format --check", [PYTHON, "-m", "ruff", "format", "--check", *targets]):
        return 1
    if run_cmd("6. ruff check", [PYTHON, "-m", "ruff", "check", *targets]):
        return 1

    mypy_targets = [
        p
        for p in (
            "src/winshield",
            "scripts/spikes",
            "scripts/verify.py",
            "scripts/run_benchmarks.py",
        )
        if (ROOT / p).exists()
    ]
    if run_cmd("7. mypy --strict", [PYTHON, "-m", "mypy", *mypy_targets]):
        return 1

    cov_args = ["--cov=winshield.core", "--cov-branch", "--cov-fail-under=90"]
    if (ROOT / "src" / "winshield" / "platform" / "paths.py").exists():
        cov_args.insert(1, "--cov=winshield.platform.paths")

    pytest_cmd = [PYTHON, "-m", "pytest", "-v", "-rs", *cov_args]
    print("\n==> 8. pytest + coverage")
    proc = subprocess.run(pytest_cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    print(proc.stdout)
    if proc.stderr:
        print(proc.stderr)
    skipped_lines = [ln for ln in proc.stdout.splitlines() if "SKIPPED" in ln]
    print(f"Platform/conditional skips reported: {len(skipped_lines)}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
