"""Regression checks for review 59 parse-only conditional syntax."""

import shlex

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS59_MARKER"


def _reaches(script: str) -> bool:
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": script}}]})[0]
    return any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )


@pytest.mark.parametrize("stdin", [False, True], ids=["command", "stdin"])
@pytest.mark.parametrize(
    ("expression", "valid"),
    [
        ("x && && y", False),
        ("( x || )", False),
        ("!", False),
        ("( x && ) && y", False),
        ("x y", False),
        ("", False),
        ("&& x", False),
        ("( x", False),
        ("x )", False),
        ("-n", False),
        ("x == y z", False),
        ("(( x && ))", False),
        ("(( x y ))", False),
        ("x =~ x ||", False),
        ("x =~ x|| y", False),
        ("x =~ x||\ny", False),
        ("x == @ (x|y)", False),
        ("x && y", True),
        ("( x || y )", True),
        ("! x", True),
        ("( x && y ) && z", True),
        ("(( x && y ))", True),
        ("(x&&y)||z", True),
        ("x &&\n y", True),
        ("x == y", True),
        ("! ( -n x || y -eq 1 )", True),
        ('x == "&&"', True),
        ("x =~ ^(x|y)$", True),
        ("x =~ x||", True),
        ("x =~ x||y", True),
        ("x =~ x || y", True),
        ("x =~ x|| || y", True),
        ("x == @(x|y)", True),
        ("x == @(x|@(y|z))", True),
        ("x == ${value:-two words}", True),
        ("x == ${value:-$(printf x) two words}", True),
        # Review 60 F01: newlines at conditional term and operand boundaries.
        ("x ==\n y", False),
        ("x !=\n y", False),
        ("x =~\n y", False),
        ("x <\n y", False),
        ("x -eq\n y", False),
        ("-n\n x", False),
        ("x\n == y", False),
        ("x\n && y", False),
        ("x\n", False),
        ("( x\n )", False),
        ("(( x ==\n y ))", False),
        ("x == # comment\n y", False),
        ("\n x", True),
        ("!\n x", True),
        ("x ||\n y", True),
        ("(\n x )", True),
        ("(x)\n && y", True),
        ("x == y\n", True),
        ("-n x\n || y", True),
        ("(( x == y\n ))", True),
        ("x == \\\ny", True),
        ('x == "a\nb"', True),
        ("x == @(x\n|y)", True),
        # Review 60 F02: only an unquoted extglob introducer starts a pattern.
        ('x == "@"(x)', False),
        ("x == '@'(x)", False),
        (r"x == \@(x)", False),
        ('x == "+"(x)', False),
        (r"x == \+(x)", False),
        ('x == "*"(x)', False),
        ('x == "?"(x)', False),
        ('x == "!"(x)', False),
        ('x == pre"@"(x)', False),
        (r'x == "\@"(x)', False),
        (r'x == "\+"(x)', False),
        (r'x == "\*"(x)', False),
        (r'x == "\?"(x)', False),
        (r'x == "\!"(x)', False),
        ('x == "pre"@(x)', True),
        ('x == "pre"+(x)', True),
        (r"x == \\@(x)", True),
        (r'x == "\\"@(x)', True),
        ("x == +(x|y)", True),
        ("x == ?(x|y)", True),
        ("x == *(x|y)", True),
        ("x == !(x|y)", True),
        ('x == "@"', True),
        ('x =~ "@"(x)', True),
    ],
)
def test_f01_parse_only_conditional(expression: str, valid: bool, stdin: bool) -> None:
    body = f"f() [[ {expression} ]]"
    for guard, expected in [("&&", valid), ("||", not valid)]:
        marker = f"{guard} printf {_MARKER}"
        if stdin:
            script = f"/bin/bash -D -s <<'EOF' {marker}\n{body}\nEOF"
        else:
            script = f"/bin/bash -D -c {shlex.quote(body)} {marker}"
        assert _reaches(script) is expected
