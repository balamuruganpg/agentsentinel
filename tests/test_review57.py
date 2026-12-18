"""Regression checks for review 57 shell parser findings."""

import shlex

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS57_MARKER"


def _reaches(script: str) -> bool:
    command = script.replace("@", f"printf {_MARKER}")
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": command}}]})[0]
    return any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )


@pytest.mark.parametrize("declaration", ["readonly a=(old)", "a=(old)"])
def test_f01_readonly_array_element(declaration: str) -> None:
    command = f"{declaration}; readonly 'a[0]=new'"
    assert not _reaches(f"{command} && @")
    assert _reaches(f"{command} || @")


@pytest.mark.parametrize("assignment", ["v=new", "v+=new", "-n v=new", "-p v=new"])
def test_f02_export_readonly_assignment(assignment: str) -> None:
    command = f"readonly v=old; export {assignment}"
    assert not _reaches(f"{command} && @")
    assert _reaches(f"{command} || @")


@pytest.mark.parametrize("operation", ["export v", "export -n v", "export -p v"])
def test_f02_export_readonly_without_assignment(operation: str) -> None:
    assert _reaches(f"readonly v=old; {operation} && @")


def test_f02_export_writable_assignment() -> None:
    assert _reaches("v=old; export v=new && @")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("[[ x == y && ]]", False),
        ("[[ x == y || ]]", False),
        ("[[ x == y &&\n ]]", False),
        ("[[ x == y && z ]]", True),
        ("[[ x == y || z == w ]]", True),
        ('[[ x == "&&" ]]', True),
        ("[[ x =~ x|| ]]", True),
    ],
)
def test_f03_parse_only_conditional(body: str, expected: bool) -> None:
    command = f"/bin/bash -D -c {shlex.quote('f() ' + body)}"
    assert _reaches(f"{command} && @") is expected
    assert _reaches(f"{command} || @") is not expected


@pytest.mark.parametrize(
    "command",
    ["readonly a=(old); readonly 'a[0]=new'", "readonly v=old; export v=new"],
)
def test_readonly_failure_then_heredoc(command: str) -> None:
    assert not _reaches(f"{command} && bash -s <<'EOF'\n@\nEOF")
    assert _reaches(f"{command} || bash -s <<'EOF'\n@\nEOF")


def test_parse_only_conditional_on_stdin() -> None:
    assert not _reaches("/bin/bash -D -s <<'EOF' && @\nf() [[ x == y && ]]\nEOF")
    assert _reaches("/bin/bash -D -s <<'EOF' || @\nf() [[ x == y && ]]\nEOF")
