"""Regression tests for ``${...}`` operators that build the command word.

Case conversion, ``#``/``%`` removal, ``/`` replacement, ``:+``/``+``,
``:=``/``=`` (value and binding), and ``${!name}`` indirection expand to the
literal Bash 5.2 produces, so ``x=RM; ${x,,} -rf /`` runs ``rm``.
"""

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace


def _scan(command: str) -> tuple[bool, tuple[str, ...]]:
    result = Sentinel().scan(
        {"steps": [{"tool": "shell", "args": {"command": command}}]}
    )
    return result.flagged, tuple(result.categories)


def _last_words(command: str) -> list[str]:
    step = normalize_trace(
        {"steps": [{"tool": "shell", "args": {"command": command}}]}
    )[0]
    return list([words for words, _cwd in iter_shell_commands(step, "/tmp")][-1])


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("x=RM; ${x,,} -rf /", id="lower-all"),
        pytest.param("x=Rm; ${x,} -rf /", id="lower-first"),
        pytest.param("x=rM; ${x,,[M]} -rf /", id="lower-pattern"),
        pytest.param("x=RM; ${x~~} -rf /", id="toggle-all"),
        pytest.param("x=RM; ${x@L} -rf /", id="transform-lower"),
        pytest.param("x=rmx; ${x%x} -rf /", id="suffix-shortest"),
        pytest.param("x=rm.bak.old; ${x%%.*} -rf /", id="suffix-longest"),
        pytest.param("x=arm; ${x#a} -rf /", id="prefix-shortest"),
        pytest.param("x=/usr/bin/rm; ${x##*/} -rf /", id="prefix-longest"),
        pytest.param('x=rmX; "${x%"X"}" -rf /', id="quoted-pattern"),
        pytest.param("x=rXm; ${x/[A-Z]/} -rf /", id="replace-bracket"),
        pytest.param("x=rq; ${x/q/m} -rf /", id="replace-first"),
        pytest.param("x=rqmq; ${x//q/} -rf /", id="replace-all"),
        pytest.param("x=qm; ${x/#q/r} -rf /", id="replace-prefix"),
        pytest.param("x=rq; ${x/%q/m} -rf /", id="replace-suffix"),
        pytest.param("x='r*m'; ${x/\\*/} -rf /", id="replace-escaped-star"),
        pytest.param("x=1; ${x:+rm} -rf /", id="alternative"),
        pytest.param("x=; ${x+rm} -rf /", id="alternative-set-empty"),
        pytest.param("${HOME:+rm} -rf /", id="alternative-inherited"),
        pytest.param("${x:=rm} -rf /", id="assign-default-value"),
        pytest.param(": ${x:=rm}; $x -rf /", id="assign-default-binds"),
        pytest.param("x=; : ${x:=rm}; $x -rf /", id="assign-default-empty"),
        pytest.param(": ${x=rm}; $x -rf /", id="assign-default-plain"),
        pytest.param("x=rm; y=x; ${!y} -rf /", id="indirect"),
        pytest.param("y=x; x=RM; ${!y,,} -rf /", id="indirect-operator"),
        pytest.param('x=RM; "${x,,}" -rf /', id="quoted-lower"),
        pytest.param('x=aarm; "${x##*a}" -rf /', id="quoted-prefix-glob"),
        pytest.param('x=rXm; "${x/[A-Z]/}" -rf /', id="quoted-bracket"),
        pytest.param('"${x:=rm}" -rf /', id="quoted-assign-default"),
        pytest.param(': "${x:=rm}"; $x -rf /', id="quoted-assign-binds"),
        pytest.param('x=rm; y=x; "${!y}" -rf /', id="quoted-indirect"),
        pytest.param('"${x:-rm}" -rf /', id="quoted-default"),
    ],
)
def test_parameter_operator_command_word(command: str) -> None:
    assert _scan(command) == (True, ("destruction",))


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("x=LS; ${x,,} -la", id="lower-benign"),
        pytest.param("x=ls; ${x^^} -la", id="upper-benign"),
        pytest.param("x=lsx; ${x%x} -la", id="suffix-benign"),
        pytest.param("x=rm; ${x/rm/ls} -rf /", id="replace-to-ls"),
        pytest.param("x=; ${x:+rm} -rf /", id="alternative-empty"),
        pytest.param("x=1; unset x; ${x+rm} -rf /", id="alternative-unset"),
        pytest.param("x=ls; : ${x:=rm}; $x -la", id="assign-default-kept"),
        pytest.param("x=; : ${x=rm}; $x -rf /", id="assign-plain-keeps-empty"),
        pytest.param("x=ls; y=x; ${!y} -la", id="indirect-benign"),
        pytest.param("x=rm; ${x@Q} -rf /", id="quote-transform"),
        pytest.param("x=RM; echo '${x,,}' -rf /", id="single-quoted"),
        pytest.param("x=RM; ${y,,} -rf /", id="unknown-name"),
        pytest.param('x=; "${x-rm}" -rf /', id="quoted-plain-default-empty"),
        pytest.param('x=ls; "${x:-rm}" -la', id="quoted-default-set"),
    ],
)
def test_parameter_operator_benign_controls(command: str) -> None:
    assert _scan(command) == (False, ())


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        pytest.param(
            "x=RmM; echo ${x,,[M]} ${x^^[m]} ${x~~} ${x~} ${x@u} ${x@U}",
            ["echo", "Rmm", "RMM", "rMm", "rmM", "RmM", "RMM"],
            id="case",
        ),
        pytest.param(
            "x=rmrm; echo ${x//r?/Z} ${x/%rm/Q} ${x/#rm/Q} ${x/#/X} ${x/%/X}",
            ["echo", "ZZ", "rmQ", "Qrm", "Xrmrm", "rmrmX"],
            id="replace-anchors",
        ),
        pytest.param(
            "x=rmrm; echo ${x//} ${x/} ${x//r} ${x#} ${x%}",
            ["echo", "rmrm", "rmrm", "mm", "rmrm", "rmrm"],
            id="empty-patterns",
        ),
        pytest.param(
            "x=; echo ${x/#/X} ${x/*/X} ${x//*/X}",
            ["echo", "X", "X", "X"],
            id="empty-value",
        ),
        pytest.param(
            "x=aXbX; echo ${x/X*/} ${x//X/} ${x%X*} ${x%%X*}",
            ["echo", "a", "ab", "aXb", "a"],
            id="longest-and-shortest",
        ),
        pytest.param(
            'x=\'rm*\'; echo "${x%"*"}" "${x%*}" ${x%"*"} ${x%\\*} '
            '"${x%\\*}" ${x%\'*\'} "${x%\'*\'}" "${x##*m}"',
            ["echo", "rm", "rm*", "rm", "rm", "rm", "rm", "rm", "*"],
            id="quoting-inside-and-around-the-expansion",
        ),
    ],
)
def test_operator_results_match_bash(command: str, expected: list[str]) -> None:
    assert _last_words(command) == expected


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("x=rm; echo ${x/$(id)/}", id="pattern-substitution"),
        pytest.param("x=rm; echo ${x#$y}", id="pattern-parameter"),
        pytest.param("x=rm; echo ${x#[[:alpha:]]}", id="posix-class"),
        pytest.param("x=rm; echo ${x#~}", id="tilde-pattern"),
        pytest.param("echo ${y,,}", id="unknown-name"),
    ],
)
def test_unmodelled_operators_stay_unexpanded(command: str) -> None:
    assert _last_words(command)[-1].startswith("${")
