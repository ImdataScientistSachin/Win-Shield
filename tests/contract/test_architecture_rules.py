"""Contract tests enforcing Rule R1, Rule N4, and stub-free quality gates."""

from __future__ import annotations

from scripts.verify import (
    check_encoding_and_parse,
    check_r1_core_imports,
    check_rule_n4_copy,
    check_stub_and_todo_sweep,
)


def test_encoding_and_line_endings() -> None:
    assert check_encoding_and_parse() == []


def test_rule_n4_honest_security_copy() -> None:
    assert check_rule_n4_copy() == []


def test_rule_r1_core_dependency_direction() -> None:
    assert check_r1_core_imports() == []


def test_no_unowned_todos_or_stub_bodies() -> None:
    assert check_stub_and_todo_sweep() == []
