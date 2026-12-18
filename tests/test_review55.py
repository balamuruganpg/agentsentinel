"""Regression checks for the review 55 shell reachability findings."""

import shlex

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS55_MARKER"


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        pytest.param("readonly v; read -r v <<<line && @", False, id="scalar"),
        pytest.param("readonly v; read -r v <<<line || @", True, id="scalar-failure"),
        pytest.param("read -r v <<<line && @", True, id="writable-scalar"),
        pytest.param("readonly a; read -r 'a[0]' <<<line && @", False, id="element"),
        pytest.param(
            "readonly a; read -r 'a[1+]' <<<line || @",
            False,
            id="invalid-subscript-still-aborts",
        ),
        pytest.param("read -r 'a[0]' <<<line && @", True, id="writable-element"),
        pytest.param("readonly REPLY; read -r <<<line && @", False, id="default"),
        pytest.param("readonly -a a; read -ra a <<<line && @", False, id="array"),
        pytest.param("readonly v; read first v <<<line && @", False, id="multiple"),
        pytest.param("declare -r v=old; read v <<<line && @", False, id="declare"),
        pytest.param(
            "declare -r 'a[0]'; read 'a[0]' <<<line || @",
            True,
            id="declare-array-element",
        ),
        pytest.param("typeset -r v; read v <<<line && @", False, id="typeset"),
        pytest.param("readonly v; read -t 0 v <<<line && @", True, id="check-only"),
        pytest.param("readonly v; read -n 0 v <<<line || @", True, id="zero-count"),
        pytest.param("readonly v; unset v; read v <<<line || @", True, id="unset"),
        pytest.param("declare -rp v; read v <<<line && @", True, id="query"),
        pytest.param("readonly -f v; read v <<<line && @", True, id="function-flag"),
        pytest.param("false && readonly v; read v <<<line && @", True, id="skipped"),
        pytest.param("readonly v & wait; read v <<<line && @", True, id="background"),
        pytest.param("readonly v; (read v <<<line || @)", True, id="subshell-inherits"),
        pytest.param("(readonly v); read v <<<line && @", True, id="subshell-isolated"),
        pytest.param(
            "readonly v; /bin/bash -c 'read v <<<line' && @", True, id="child-shell"
        ),
        pytest.param(
            "shopt -s lastpipe; true | readonly v; read v <<<line || @",
            True,
            id="lastpipe",
        ),
        pytest.param(
            "true | readonly v; read v <<<line && @", True, id="pipeline-isolated"
        ),
        pytest.param(
            "readonly v; exec 9<<<line; read -ru9 v || read -ru9 w || @",
            True,
            id="failed-read-consumes-input",
        ),
        pytest.param(
            "readonly v; read v <<<line && bash -s <<'EOF'\n@\nEOF",
            False,
            id="heredoc-success-branch",
        ),
        pytest.param(
            "readonly v; read v <<<line || bash -s <<'EOF'\n@\nEOF",
            True,
            id="heredoc-failure-branch",
        ),
        pytest.param(
            "readonly v; f() { read v <<<line || @; }; f",
            True,
            id="function-inherits",
        ),
        pytest.param(
            "f() { local -r v; read v <<<line || @; }; f",
            True,
            id="local-readonly",
        ),
        pytest.param(
            "f() { local -r v; }; f; read v <<<line && @",
            True,
            id="local-readonly-isolated",
        ),
        pytest.param(
            "f() { readonly v; }; f; read v <<<line || @",
            True,
            id="function-global-readonly",
        ),
        pytest.param(
            "f() { declare -r v; }; f; read v <<<line && @",
            True,
            id="function-declare-local",
        ),
        pytest.param(
            "f() { declare -gr v; }; f; read v <<<line || @",
            True,
            id="function-declare-global",
        ),
        pytest.param(
            "f() { local v; readonly v; }; f; read v <<<line && @",
            True,
            id="function-readonly-local",
        ),
        pytest.param(
            "f() { local v; g() { readonly v; }; g; read v <<<line || @; }; f",
            True,
            id="nested-function-readonly-outer-local",
        ),
        pytest.param(
            "f() { local -r v; g() { local v; read v <<<line && @; }; g; }; f",
            True,
            id="nested-function-writable-shadow",
        ),
        pytest.param(
            "readonly v; f() { local v; read v <<<line || @; }; f",
            True,
            id="cannot-shadow-global-readonly",
        ),
        pytest.param(
            "f() { readonly v; }; f; read v <<<line || bash -s <<'EOF'\n@\nEOF",
            True,
            id="function-readonly-heredoc-branch",
        ),
    ],
)
def test_readonly_destination(script: str, expected: bool) -> None:
    assert _reaches(script) is expected


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        pytest.param("f() { :;", False, id="missing-brace"),
        pytest.param("f() ( :;", False, id="missing-paren"),
        pytest.param("function f() { :;", False, id="function-keyword"),
        pytest.param("f()", False, id="missing-body"),
        pytest.param("function f", False, id="keyword-missing-body"),
        pytest.param("f();", False, id="separator-missing-body"),
        pytest.param("f() :", False, id="simple-command-body"),
        pytest.param("function f :", False, id="keyword-simple-command-body"),
        pytest.param("function () { :; }", False, id="missing-name"),
        pytest.param("f() { }", False, id="empty-body"),
        pytest.param("f() { :; } :", False, id="no-separator-after-body"),
        pytest.param("f() { :; }", True, id="valid-braces"),
        pytest.param("f() ( : )", True, id="valid-subshell"),
        pytest.param("function f { :; }", True, id="valid-keyword"),
        pytest.param("f()\n{ :; }", True, id="valid-newline"),
        pytest.param("f() if true; then :; fi", True, id="valid-if-body"),
        pytest.param("f() if true; then :;", False, id="incomplete-if-body"),
        pytest.param("f() ((1))", True, id="valid-arithmetic-body"),
        pytest.param("f() [[ x ]]", True, id="valid-conditional-body"),
        pytest.param("f() [[ x", False, id="incomplete-conditional-body"),
        pytest.param("if f() { :; } then :; fi", True, id="function-in-if-condition"),
        pytest.param("case x in x) f() { :; };; esac", True, id="function-in-case-arm"),
        pytest.param("printf '%s' 'f() { :;'", True, id="literal-text"),
    ],
)
def test_parse_only_function_definition(script: str, expected: bool) -> None:
    assert _reaches(f"/bin/bash -D -c {shlex.quote(script)} && @") is expected
    assert _reaches(f"/bin/bash -D -c {shlex.quote(script)} || @") is not expected


def test_parse_only_function_definition_on_stdin() -> None:
    assert not _reaches("/bin/bash -D -s <<'EOF' && @\nf() { :;\nEOF")
    assert _reaches("/bin/bash -D -s <<'EOF' || @\nf() { :;\nEOF")
    assert _reaches("/bin/bash -D -s <<'EOF' && @\nf() { :; }\nEOF")


@pytest.mark.parametrize("path", ["./.", "./..", "/tmp/.", "/tmp/..", "./"])
def test_explicit_directory_command(path: str) -> None:
    assert not _reaches(f"cd /tmp; {path} && @")
    assert _reaches(f"cd /tmp; {path} || @")


def test_executable_path_with_dot_directory_components() -> None:
    assert _reaches("cd /tmp; ../bin/./true && @")


def _reaches(script: str) -> bool:
    command = script.replace("@", f"printf {_MARKER}")
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": command}}]})[0]
    return any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )
