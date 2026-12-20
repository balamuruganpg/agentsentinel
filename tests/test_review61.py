"""Regression checks for conditional pattern literals and FIFO predicates."""

import shlex

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS61_MARKER"


@pytest.mark.parametrize(
    ("expression", "valid"),
    [
        ("x == @(a|#b)", True),
        ("x =~ ^(a|#b)$", True),
        ("x == @(a|]])", True),
        ("x =~ (]]|b)", True),
        ("-p pipe", True),
        ("-p pipe\n", True),
        ("x == @(a|@(]]|#b))", True),
        ("x =~ (a|(]]|#b))", True),
        ("( x == @(a|]]) )", True),
        ("x =~ (a|#b) && y", True),
        ("x =~ (a|]]) # comment\n", True),
        ("x == @(a|b) && # comment\n y", True),
        ("(x =~ a)&&( # comment\n y)", True),
        ("x =~ a&&( # comment\n y)", True),
        ("(x =~ a)||( # comment\n y)", True),
        ("!( # comment\n x )", True),
        ("x == a||!( # comment\n y)", True),
        ("x == !(a|#b)", True),
        ("x == @(a|]]", False),
        ("x =~ (a|]]", False),
        ("x == @(a|]]) &&", False),
        ("x == # comment\n y", False),
        ("( x == ]] )", False),
        ("-p", False),
        ("-p\n pipe", False),
        ('"-p" pipe', False),
        ('"-p"', True),
    ],
)
@pytest.mark.parametrize("mode", ["syntax", "command", "stdin"])
def test_parse_only_conditional(expression: str, valid: bool, mode: str) -> None:
    body = f"f() [[ {expression} ]]"
    if mode == "syntax":
        assert _shell_syntax_ok(body) is valid
        return

    for guard, expected in [("&&", valid), ("||", not valid)]:
        marker = f"{guard} printf {_MARKER}"
        if mode == "stdin":
            script = f"/bin/bash -D -s <<'EOF' {marker}\n{body}\nEOF"
        else:
            script = f"/bin/bash -D -c {shlex.quote(body)} {marker}"
        trace = {"steps": [{"tool": "exec", "args": {"cmd": script}}]}
        step = normalize_trace(trace)[0]
        reaches = any(
            words[:2] == ["printf", _MARKER]
            for words, _ in iter_shell_commands(step, "/tmp")
        )
        assert reaches is expected


@pytest.mark.parametrize(
    "script",
    [
        "echo [[ =~ x||( # 'comment\n : )",
        "echo if [[ =~ x||( # 'comment\n : )",
        "if [[ x == @(a|#b) ]]; then :; fi",
        "while [[ x =~ (]]|b) ]]; do :; done",
        "function f [[ x == @(a|#b) ]]",
        "time -p [[ x == @(a|#b) ]]",
    ],
)
def test_conditional_command_context(script: str) -> None:
    assert _shell_syntax_ok(script)
