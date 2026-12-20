"""Regression checks for continued extended-glob pattern openers."""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.trace import normalize_trace


@pytest.mark.parametrize("introducer", ["@", "*", "?", "+", "!"])
@pytest.mark.parametrize(
    "continuation", ["", "\\\n", "\\\n\\\n"], ids=["plain", "continued", "repeated"]
)
def test_extglob_opener_preserves_grouping(introducer: str, continuation: str) -> None:
    cmd = f"[[ label == {introducer}{continuation}(red|blue) ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", "==", f"{introducer}(red|blue)", "]]"], "/tmp")
    ]


def test_continued_extglob_preserves_surrounding_commands() -> None:
    cmd = "printf before; [[ label == @\\\n(red|$(echo blue)) ]]; printf after"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert list(iter_shell_commands(step, "/tmp")) == [
        (["printf", "before"], "/tmp"),
        (["echo", "blue"], "/tmp"),
        (["[[", "label", "==", "@(red|${...})", "]]"], "/tmp"),
        (["printf", "after"], "/tmp"),
    ]
