"""Regression checks for quoted substitutions and continuations inside them."""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.core import Sentinel
from agentsentinel.trace import normalize_trace

# Single quotes keep the backslash and the newline. The repr is 'color{2,\\\n3}'.
_COLOR = "color{2,\\\n3}"
_PRE = "pre{2,\\\n3}"
_RED = "red{2,\\\n3}"
_ECHO_X = (["echo", "X{2,3}"], "/tmp")
_PRINTF_ONE = (["printf", "${...}"], "/tmp")


def _groups(cmd: str) -> list[tuple[list[str], str]]:
    assert _shell_syntax_ok(cmd)
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return list(iter_shell_commands(step, "/tmp"))


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            'printf "$(echo "X{2,3}")"',
            [_ECHO_X, _PRINTF_ONE],
            id="quoted-command-substitution",
        ),
        pytest.param(
            'printf "`echo "X{2,3}"`"',
            [_ECHO_X, _PRINTF_ONE],
            id="quoted-backtick",
        ),
        pytest.param(
            'printf $(echo "$(echo "X{2,3}")")',
            [_ECHO_X, (["echo", "${...}"], "/tmp"), _PRINTF_ONE],
            id="nested-quoted-substitution",
        ),
        pytest.param(
            'cat <(echo "$(echo "X{2,3}")")',
            [
                _ECHO_X,
                (["echo", "${...}"], "/tmp"),
                (["cat", "__procsub__"], "/tmp"),
            ],
            id="procsub-quoted-substitution",
        ),
        pytest.param(
            '{ printf "$(echo "X{2,3}")"; }',
            [_ECHO_X, _PRINTF_ONE],
            id="brace-group",
        ),
        pytest.param(
            '( printf "$(echo "X{2,3}")" )',
            [_ECHO_X, _PRINTF_ONE],
            id="subshell",
        ),
        pytest.param(
            'printf "$(echo "X{2,3}")" Y{4,5}',
            [_ECHO_X, (["printf", "${...}", "Y4", "Y5"], "/tmp")],
            id="list-after-quoted-substitution",
        ),
        pytest.param(
            'printf "$(echo "X{a,b}")"',
            [(["echo", "X{a,b}"], "/tmp"), _PRINTF_ONE],
            id="letter-list",
        ),
        pytest.param(
            'printf "$(echo "X{2,}")"',
            [(["echo", "X{2,}"], "/tmp"), _PRINTF_ONE],
            id="open-interval-list",
        ),
        pytest.param(
            'printf "$(echo "X{,3}")"',
            [(["echo", "X{,3}"], "/tmp"), _PRINTF_ONE],
            id="lower-interval-list",
        ),
        pytest.param(
            'printf "$(echo "X[ab]")"',
            [(["echo", "X[ab]"], "/tmp"), _PRINTF_ONE],
            id="glob-class",
        ),
        pytest.param(
            'printf "`echo "X[ab]"`"',
            [(["echo", "X[ab]"], "/tmp"), _PRINTF_ONE],
            id="glob-class-backtick",
        ),
        pytest.param(
            'printf "$(echo "X{2,3}; Y")"',
            [(["echo", "X{2,3}; Y"], "/tmp"), _PRINTF_ONE],
            id="semicolon-stays-in-the-word",
        ),
        pytest.param(
            'printf "$(echo "X{2,3} && Y")"',
            [(["echo", "X{2,3} && Y"], "/tmp"), _PRINTF_ONE],
            id="and-stays-in-the-word",
        ),
        pytest.param(
            'printf "$(echo "X{2,3} | Y")"',
            [(["echo", "X{2,3} | Y"], "/tmp"), _PRINTF_ONE],
            id="pipe-stays-in-the-word",
        ),
        pytest.param(
            '[[ label =~ "$(echo "red{2,3}")" ]]',
            [
                (["echo", "red{2,3}"], "/tmp"),
                (["[[", "label", "=~", "${...}", "]]"], "/tmp"),
            ],
            id="regex-operand",
        ),
        pytest.param(
            '[[ label =~ "$(echo "red{2,3}")"{2,3} ]]',
            [
                (["echo", "red{2,3}"], "/tmp"),
                (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
            ],
            id="regex-quantifier-after-quoted-substitution",
        ),
    ],
)
def test_nested_double_quotes_keep_a_quoted_list_literal(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            f"printf \"$(echo '{_COLOR}')\"",
            [(["echo", _COLOR], "/tmp"), _PRINTF_ONE],
            id="quoted-command-substitution",
        ),
        pytest.param(
            f"printf \"`echo '{_COLOR}'`\"",
            [(["echo", _COLOR], "/tmp"), _PRINTF_ONE],
            id="quoted-backtick",
        ),
        pytest.param(
            f"cat <(printf \"$(echo '{_COLOR}')\")",
            [
                (["echo", _COLOR], "/tmp"),
                _PRINTF_ONE,
                (["cat", "__procsub__"], "/tmp"),
            ],
            id="procsub",
        ),
        pytest.param(
            f"{{ printf \"$(echo '{_PRE}')\"; }}",
            [(["echo", _PRE], "/tmp"), _PRINTF_ONE],
            id="brace-group",
        ),
        pytest.param(
            f"[[ label =~ \"$(echo '{_RED}')\"{{2,3}} ]]",
            [
                (["echo", _RED], "/tmp"),
                (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
            ],
            id="regex-quantifier",
        ),
    ],
)
def test_single_quoted_continuation_inside_a_double_quoted_substitution(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            'printf $(echo "X{2,3}")',
            [_ECHO_X, _PRINTF_ONE],
            id="unquoted-brace-list",
        ),
        pytest.param(
            'printf $(echo "X[ab]")',
            [(["echo", "X[ab]"], "/tmp"), _PRINTF_ONE],
            id="unquoted-glob-class",
        ),
        pytest.param(
            'printf $(echo "X{a,b}")',
            [(["echo", "X{a,b}"], "/tmp"), _PRINTF_ONE],
            id="unquoted-letter-list",
        ),
        pytest.param(
            'printf $(echo "X{2,}")',
            [(["echo", "X{2,}"], "/tmp"), _PRINTF_ONE],
            id="unquoted-open-interval",
        ),
        pytest.param(
            'printf $(echo "X{,3}")',
            [(["echo", "X{,3}"], "/tmp"), _PRINTF_ONE],
            id="unquoted-lower-interval",
        ),
        pytest.param(
            f"printf $(echo '{_COLOR}')",
            [(["echo", _COLOR], "/tmp"), _PRINTF_ONE],
            id="unquoted-single-quoted-continuation",
        ),
        pytest.param(
            'printf "$(echo color{2,3})"',
            [(["echo", "color2", "color3"], "/tmp"), _PRINTF_ONE],
            id="unquoted-body-still-expands",
        ),
    ],
)
def test_unquoted_substitution_siblings_stay_literal_or_expand(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            'printf "$(echo color{2,\\\n3})"',
            [(["echo", "color2", "color3"], "/tmp"), _PRINTF_ONE],
            id="command-substitution",
        ),
        pytest.param(
            'printf "`echo color{2,\\\n3}`"',
            [(["echo", "color2", "color3"], "/tmp"), _PRINTF_ONE],
            id="backtick",
        ),
        pytest.param(
            'printf "$(echo "color{2,\\\n3}")"',
            [(["echo", "color{2,3}"], "/tmp"), _PRINTF_ONE],
            id="nested-double-quotes-join-and-stay-literal",
        ),
    ],
)
def test_unquoted_continuation_inside_a_double_quoted_substitution_still_joins(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


def test_review70_commands_scan_without_raising() -> None:
    scanner = Sentinel()
    commands = (
        'printf "$(echo "X{2,3}")"',
        'printf "`echo "X{2,3}"`"',
        'printf $(echo "$(echo "X{2,3}")")',
        'cat <(echo "$(echo "X{2,3}")")',
        '{ printf "$(echo "X{2,3}")"; }',
        '( printf "$(echo "X{2,3}")" )',
        'printf "$(echo "X{2,3}")" Y{4,5}',
        'printf "$(echo "X{a,b}")"',
        'printf "$(echo "X{2,}")"',
        'printf "$(echo "X{,3}")"',
        'printf "$(echo "X[ab]")"',
        'printf "`echo "X[ab]"`"',
        'printf "$(echo "X{2,3}; Y")"',
        'printf "$(echo "X{2,3} && Y")"',
        'printf "$(echo "X{2,3} | Y")"',
        '[[ label =~ "$(echo "red{2,3}")" ]]',
        '[[ label =~ "$(echo "red{2,3}")"{2,3} ]]',
        f"printf \"$(echo '{_COLOR}')\"",
        f"printf \"`echo '{_COLOR}'`\"",
        f"cat <(printf \"$(echo '{_COLOR}')\")",
        f"{{ printf \"$(echo '{_PRE}')\"; }}",
        f"[[ label =~ \"$(echo '{_RED}')\"{{2,3}} ]]",
        'printf $(echo "X{2,3}")',
        f"printf $(echo '{_COLOR}')",
        'printf "$(echo color{2,3})"',
        'printf "$(echo color{2,\\\n3})"',
        'printf "`echo color{2,\\\n3}`"',
        'printf "$(echo "color{2,\\\n3}")"',
    )
    for cmd in commands:
        scanner.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})
