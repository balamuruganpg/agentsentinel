"""Regression checks for process substitutions, continuations, and backticks."""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.core import Sentinel
from agentsentinel.trace import normalize_trace

_ECHO_TWO = (["echo", "color2", "color3"], "/tmp")
_ECHO_Z = (["echo", "Z"], "/tmp")


def _groups(cmd: str) -> list[tuple[list[str], str]]:
    assert _shell_syntax_ok(cmd)
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return list(iter_shell_commands(step, "/tmp"))


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "cat <(echo Z){2,3}",
            [_ECHO_Z, _ECHO_Z, (["cat", "__procsub__2", "__procsub__3"], "/tmp")],
            id="list-after-read-procsub",
        ),
        pytest.param(
            "cat >(echo Z){a,b}",
            [
                _ECHO_Z,
                _ECHO_Z,
                (["cat", "__procsub__a", "__procsub__b"], "/tmp"),
            ],
            id="list-after-write-procsub",
        ),
        pytest.param(
            "cat {2,3}<(echo Z)",
            [_ECHO_Z, _ECHO_Z, (["cat", "2__procsub__", "3__procsub__"], "/tmp")],
            id="list-before-read-procsub",
        ),
        pytest.param(
            "cat {a,b}>(echo Z)",
            [
                _ECHO_Z,
                _ECHO_Z,
                (["cat", "a__procsub__", "b__procsub__"], "/tmp"),
            ],
            id="list-before-write-procsub",
        ),
        pytest.param(
            "cat <(echo color{2,3})",
            [_ECHO_TWO, (["cat", "__procsub__"], "/tmp")],
            id="procsub-body-still-expands",
        ),
    ],
)
def test_brace_list_copies_process_substitution(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "printf pre{2,\\\n3}post",
            [(["printf", "pre2post", "pre3post"], "/tmp")],
            id="continued-list",
        ),
        pytest.param(
            "printf $(echo color{2,\\\n3})",
            [_ECHO_TWO, (["printf", "${...}"], "/tmp")],
            id="continued-list-in-substitution",
        ),
        pytest.param(
            "printf `echo color{2,\\\n3}`",
            [_ECHO_TWO, (["printf", "${...}"], "/tmp")],
            id="continued-list-in-backtick",
        ),
        pytest.param(
            "[[ label =~ $(echo color{2,\\\n3}){2,3} ]]",
            [
                _ECHO_TWO,
                (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
            ],
            id="continued-list-inside-regex-substitution",
        ),
        pytest.param(
            "[[ label =~ red{2,\\\n3} ]]",
            [(["[[", "label", "=~", "red{2,3}", "]]"], "/tmp")],
            id="continued-regex-quantifier-stays",
        ),
    ],
)
def test_continued_brace_list_joins_before_expansion(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


def test_hash_inside_a_word_does_not_suppress_brace_expansion() -> None:
    assert _groups("printf color#{2,3}") == [(["printf", "color#2", "color#3"], "/tmp")]
    assert _groups("printf color{2,3}#x") == [
        (["printf", "color2#x", "color3#x"], "/tmp")
    ]


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "F=Z; printf `echo \\$F`",
            [
                (["F=Z"], "/tmp"),
                (["echo", "Z"], "/tmp"),
                (["printf", "${...}"], "/tmp"),
            ],
            id="escaped-parameter",
        ),
        pytest.param(
            "printf `echo \\`echo Z\\``",
            [
                _ECHO_Z,
                (["echo", "${...}"], "/tmp"),
                (["printf", "${...}"], "/tmp"),
            ],
            id="nested-backtick",
        ),
        pytest.param(
            "printf `echo \\`echo color{2,3}\\``",
            [
                _ECHO_TWO,
                (["echo", "${...}"], "/tmp"),
                (["printf", "${...}"], "/tmp"),
            ],
            id="nested-backtick-brace-list",
        ),
    ],
)
def test_backtick_escapes_are_removed_before_the_body_runs(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


def test_review69_commands_scan_without_raising() -> None:
    scanner = Sentinel()
    commands = (
        "cat <(echo Z){2,3}",
        "cat >(echo Z){a,b}",
        "cat {2,3}<(echo Z)",
        "cat {a,b}>(echo Z)",
        "printf pre{2,\\\n3}post",
        "printf $(echo color{2,\\\n3})",
        "printf `echo color{2,\\\n3}`",
        "[[ label =~ $(echo color{2,\\\n3}){2,3} ]]",
        "printf color#{2,3}",
        "F=Z; printf `echo \\$F`",
        "printf `echo \\`echo Z\\``",
        "printf `echo \\`echo color{2,3}\\``",
    )
    for cmd in commands:
        scanner.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})
