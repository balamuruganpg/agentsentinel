"""Regression checks for review 56 shell reachability findings."""

import shlex

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS56_MARKER"


def _commands(script: str) -> list[list[str]]:
    command = script.replace("@", f"printf {_MARKER}")
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": command}}]})[0]
    return [words for words, _ in iter_shell_commands(step, "/tmp")]


def _reaches(script: str) -> bool:
    return any(words[:2] == ["printf", _MARKER] for words in _commands(script))


@pytest.mark.parametrize(
    "declaration", ["shopt -s localvar_inherit; local v", "local -I v"]
)
@pytest.mark.parametrize("guard, expected", [("&&", False), ("||", True)])
def test_f01_local_readonly_inheritance(
    declaration: str, guard: str, expected: bool
) -> None:
    assert (
        _reaches(
            f"f() {{ local -r v=old; g() {{ {declaration}; "
            f"read v <<<line {guard} @; }}; g; }}; f"
        )
        is expected
    )


@pytest.mark.parametrize(
    ("outer", "inner"),
    [
        ("local -r v=old", "shopt -u localvar_inherit; local v"),
        ("local v=old", "local -I v"),
        ("local v=old", "shopt -s localvar_inherit; local v"),
    ],
)
def test_f01_writable_local(outer: str, inner: str) -> None:
    assert _reaches(
        f"f() {{ {outer}; g() {{ {inner}; read v <<<line && @; }}; g; }}; f"
    )


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        ("readonly value=old; declare -n ref=value", False),
        ("value=old; declare -n ref=value", True),
        ("declare -nr ref=value", True),
        ("readonly value=old; declare -n ref=value; declare -n ref=other", True),
        ("readonly value=old; declare -n ref=value; unset -n ref", True),
        ("readonly value=old; declare -n inner=value; declare -n ref=inner", False),
    ],
)
def test_f02_readonly_name_reference(setup: str, expected: bool) -> None:
    assert _reaches(f"{setup}; read ref <<<line && @") is expected
    assert _reaches(f"{setup}; read ref <<<line || @") is not expected


@pytest.mark.parametrize("initializer", ["(old)", "()", "(old\n new)"])
def test_f03_readonly_array_initializer(initializer: str) -> None:
    commands = _commands(f"readonly a={initializer}; read 'a[0]' <<<line && @")
    assert not any(words[:2] == ["printf", _MARKER] for words in commands)
    assert not any(words[:1] in (["old"], ["new"]) for words in commands)
    assert _reaches(f"readonly a={initializer}; read 'a[0]' <<<line || @")
    assert _reaches(f"readonly a={initializer}; read -a a <<<line || @")


@pytest.mark.parametrize(
    "operation", ["readonly v=new", "unset v", "declare v=new", "typeset v=new"]
)
def test_f04_readonly_builtin_failure(operation: str) -> None:
    assert not _reaches(f"readonly v=old; {operation} && @")
    assert _reaches(f"readonly v=old; {operation} || @")
    assert _reaches(f"readonly v=old; {operation}; read v <<<line || @")


@pytest.mark.parametrize("operation", ["readonly v", "declare v", "unset absent"])
def test_f04_readonly_builtin_success(operation: str) -> None:
    assert _reaches(f"readonly v=old; {operation} && @")


@pytest.mark.parametrize(
    "guarded_command",
    [
        "readonly value=old; declare -n ref=value; read ref <<<line",
        "readonly a=(old); read 'a[0]' <<<line",
        "readonly v=old; readonly v=new",
        "readonly v=old; unset v",
    ],
)
def test_readonly_failure_with_heredoc(guarded_command: str) -> None:
    assert not _reaches(f"{guarded_command} && bash -s <<'EOF'\n@\nEOF")
    assert _reaches(f"{guarded_command} || bash -s <<'EOF'\n@\nEOF")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("[[ x == ]]", False),
        ("[[ x -eq ]]", False),
        ("[[ x == y ]]", True),
        ('[[ x == "" ]]', True),
        ("[[ -n == ]]", True),
        ("[[ x == == ]]", True),
        ("[[ x && y == ]]", False),
        ("[[ ( x == ) ]]", False),
        ("[[ x =~ ^(x|y)$ ]]", True),
    ],
)
def test_f05_parse_only_conditional(body: str, expected: bool) -> None:
    command = f"/bin/bash -D -c {shlex.quote('f() ' + body)}"
    assert _reaches(f"{command} && @") is expected
    assert _reaches(f"{command} || @") is not expected


@pytest.mark.parametrize(
    ("initializer", "expected"),
    [
        ("(x; y)", False),
        ("(x && y)", False),
        ("(x > y)", False),
        ("(x y)", True),
        ("()", True),
        ('(x ";"\n y)', True),
        ("(x $(printf y))", True),
    ],
)
def test_f06_parse_only_array(initializer: str, expected: bool) -> None:
    command = f"/bin/bash -D -c {shlex.quote('f() { a=' + initializer + '; }')}"
    assert _reaches(f"{command} && @") is expected
    assert _reaches(f"{command} || @") is not expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("f() [[ x == ]]", False),
        ("f() [[ x == y ]]", True),
        ("f() { a=(x; y); }", False),
        ("f() { a=(x y); }", True),
    ],
)
def test_parse_only_stdin(body: str, expected: bool) -> None:
    assert _reaches(f"/bin/bash -D -s <<'EOF' && @\n{body}\nEOF") is expected
    assert _reaches(f"/bin/bash -D -s <<'EOF' || @\n{body}\nEOF") is not expected
