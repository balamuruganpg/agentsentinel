"""Regression checks for brace lists around substitutions and backticks."""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.core import Sentinel
from agentsentinel.trace import normalize_trace

_ECHO_TWO = (["echo", "color2", "color3"], "/tmp")
_ECHO_Z = (["echo", "Z"], "/tmp")
_ECHO_X = (["echo", "X"], "/tmp")


def _groups(cmd: str) -> list[tuple[list[str], str]]:
    assert _shell_syntax_ok(cmd)
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return list(iter_shell_commands(step, "/tmp"))


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "[[ label =~ `echo color{2,3}`{2,3} ]]",
            [
                _ECHO_TWO,
                (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
            ],
            id="backtick-interval",
        ),
        pytest.param(
            "[[ label =~ `echo color{2,}`{2,} ]]",
            [
                (["echo", "color2", "color"], "/tmp"),
                (["[[", "label", "=~", "${...}{2,}", "]]"], "/tmp"),
            ],
            id="backtick-open-interval",
        ),
        pytest.param(
            "[[ label =~ `echo color{,3}`{,3} ]]",
            [
                (["echo", "color", "color3"], "/tmp"),
                (["[[", "label", "=~", "${...}{,3}", "]]"], "/tmp"),
            ],
            id="backtick-lower-interval",
        ),
        pytest.param(
            "[[ label =~ `echo color{2,3}` ]]",
            [
                _ECHO_TWO,
                (["[[", "label", "=~", "${...}", "]]"], "/tmp"),
            ],
            id="backtick-body-in-regex",
        ),
        pytest.param(
            "printf `echo color{2,3}`",
            [_ECHO_TWO, (["printf", "${...}"], "/tmp")],
            id="backtick-body",
        ),
        pytest.param(
            "{ printf `echo color{2,3}`; }",
            [_ECHO_TWO, (["printf", "${...}"], "/tmp")],
            id="backtick-body-in-group",
        ),
        pytest.param(
            "printf `echo 'color{2,3}'`",
            [(["echo", "color{2,3}"], "/tmp"), (["printf", "${...}"], "/tmp")],
            id="quoted-backtick-body",
        ),
        pytest.param(
            '[[ label =~ "`echo color{2,3}`"{2,3} ]]',
            [
                _ECHO_TWO,
                (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
            ],
            id="double-quoted-backtick-interval",
        ),
        pytest.param(
            "printf $(echo color{2,3})",
            [_ECHO_TWO, (["printf", "${...}"], "/tmp")],
            id="command-substitution-body",
        ),
    ],
)
def test_backtick_brace_list_stays_inside_the_substitution(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "printf $(echo Z){2,3}",
            [_ECHO_Z, _ECHO_Z, (["printf", "${...}2", "${...}3"], "/tmp")],
            id="list-after-substitution",
        ),
        pytest.param(
            "printf color{2,3}$(echo X)",
            [
                _ECHO_X,
                _ECHO_X,
                (["printf", "color2${...}", "color3${...}"], "/tmp"),
            ],
            id="list-before-substitution",
        ),
        pytest.param(
            "printf color{a,b}$(echo X)",
            [
                _ECHO_X,
                _ECHO_X,
                (["printf", "colora${...}", "colorb${...}"], "/tmp"),
            ],
            id="letter-list-before-substitution",
        ),
        pytest.param(
            "printf `echo Z`{2,3}",
            [_ECHO_Z, _ECHO_Z, (["printf", "${...}2", "${...}3"], "/tmp")],
            id="list-after-backtick",
        ),
        pytest.param(
            "printf color{2,3}`echo X`",
            [
                _ECHO_X,
                _ECHO_X,
                (["printf", "color2${...}", "color3${...}"], "/tmp"),
            ],
            id="list-before-backtick",
        ),
        pytest.param(
            'printf "`echo color{2,3}`"{2,3}',
            [
                _ECHO_TWO,
                _ECHO_TWO,
                (["printf", "${...}2", "${...}3"], "/tmp"),
            ],
            id="list-after-quoted-backtick",
        ),
        pytest.param(
            "printf red$((1+1)){2,3}",
            [(["printf", "red$((...))2", "red$((...))3"], "/tmp")],
            id="arithmetic-prefix",
        ),
    ],
)
def test_brace_list_copies_substitution_onto_every_alternative(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


def test_review68_commands_scan_without_raising() -> None:
    scanner = Sentinel()
    commands = (
        "[[ label =~ `echo color{2,3}`{2,3} ]]",
        "[[ label =~ `echo color{2,}`{2,} ]]",
        "[[ label =~ `echo color{,3}`{,3} ]]",
        "printf `echo color{2,3}`",
        "{ printf `echo color{2,3}`; }",
        "printf $(echo Z){2,3}",
        "printf color{2,3}$(echo X)",
        "printf `echo Z`{2,3}",
        "printf red$((1+1)){2,3}",
    )
    for cmd in commands:
        scanner.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})
