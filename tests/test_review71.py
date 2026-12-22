"""Regression checks for brace lists and substitutions in conditionals and case.

Review 71: a brace list that is a conditional word, a case subject, or a case
pattern stays one word, and a command substitution or backtick in a tested
case pattern runs. Quoted patterns and arm bodies keep their previous rules.
"""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.core import Sentinel
from agentsentinel.trace import normalize_trace

_ECHO_X = (["echo", "X{2,3}"], "/tmp")
_PRINTF_NO = (["printf", "no"], "/tmp")


def _groups(cmd: str) -> list[tuple[list[str], str]]:
    assert _shell_syntax_ok(cmd)
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return list(iter_shell_commands(step, "/tmp"))


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "[[ label =~ (red|blue){a,b} || true ]]",
            [(["[[", "label", "=~", "(red|blue){a,b}", "||", "true", "]]"], "/tmp")],
            id="letter-list-keeps-or",
        ),
        pytest.param(
            "[[ label =~ (red|blue){a,b} && label ]]",
            [(["[[", "label", "=~", "(red|blue){a,b}", "&&", "label", "]]"], "/tmp")],
            id="letter-list-keeps-and",
        ),
        pytest.param(
            "[[ Xa == X{a,b} && label ]]",
            [(["[[", "Xa", "==", "X{a,b}", "&&", "label", "]]"], "/tmp")],
            id="equality-letter-list",
        ),
        pytest.param(
            "[[ X2 == X{2,3} ]]",
            [(["[[", "X2", "==", "X{2,3}", "]]"], "/tmp")],
            id="equality-interval",
        ),
        pytest.param(
            "[[ 'X{2,3}' == X{2,3} ]]",
            [(["[[", "X{2,3}", "==", "X{2,3}", "]]"], "/tmp")],
            id="quoted-and-unquoted-interval",
        ),
        pytest.param(
            "[[ label =~ X{a,b} && label ]]; printf after",
            [
                (["[[", "label", "=~", "X{a,b}", "&&", "label", "]]"], "/tmp"),
                (["printf", "after"], "/tmp"),
            ],
            id="following-command-stays",
        ),
        pytest.param(
            "[[ label =~ (red|blue){2,3} || true ]]",
            [(["[[", "label", "=~", "(red|blue){2,3}", "||", "true", "]]"], "/tmp")],
            id="regex-interval-still-one-operand",
        ),
    ],
)
def test_brace_list_inside_conditional_stays_one_word(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            'case x in "$(echo "X{2,3}")") printf match;; *) printf no;; esac',
            [_ECHO_X, _PRINTF_NO],
            id="quoted-command-substitution",
        ),
        pytest.param(
            'case x in `echo "X{2,3}"`) printf match;; *) printf no;; esac',
            [_ECHO_X, _PRINTF_NO],
            id="quoted-backtick",
        ),
        pytest.param(
            "case x in `echo color{2,3}`) printf match;; *) printf no;; esac",
            [(["echo", "color2", "color3"], "/tmp"), _PRINTF_NO],
            id="unquoted-backtick-expands",
        ),
        pytest.param(
            '{ case x in "$(echo "X{2,3}")") printf match;; *) printf no;; esac; }',
            [_ECHO_X, _PRINTF_NO],
            id="brace-group",
        ),
        pytest.param(
            "( case x in `echo color{2,3}`) printf match;; *) printf no;; esac )",
            [(["echo", "color2", "color3"], "/tmp"), _PRINTF_NO],
            id="subshell",
        ),
        pytest.param(
            'case "$(echo "X{2,3}")" in \'X{2,3}\') printf match;; *) printf no;; esac',
            [_ECHO_X, _PRINTF_NO],
            id="subject-substitution-still-runs",
        ),
        pytest.param(
            "case x in '$(echo X{2,3})') printf match;; *) printf no;; esac",
            [_PRINTF_NO],
            id="single-quoted-pattern-does-not-run",
        ),
    ],
)
def test_case_pattern_substitution_runs(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "case X{a,b} in Xa) printf a;; *) printf no;; esac",
            [_PRINTF_NO],
            id="letter-list-subject",
        ),
        pytest.param(
            "case X{2,3} in X2) printf q;; *) printf no;; esac",
            [_PRINTF_NO],
            id="interval-subject",
        ),
        pytest.param(
            "case X2 in X{2,3}) printf q;; *) printf no;; esac",
            [_PRINTF_NO],
            id="interval-pattern",
        ),
        pytest.param(
            "case Xa in X{a,b}) printf l;; *) printf no;; esac",
            [_PRINTF_NO],
            id="letter-list-pattern",
        ),
        pytest.param(
            'case X2 in "X{2,3}") printf q;; *) printf no;; esac',
            [_PRINTF_NO],
            id="double-quoted-pattern",
        ),
        pytest.param(
            "case X2 in 'X{2,3}') printf q;; *) printf no;; esac",
            [_PRINTF_NO],
            id="single-quoted-pattern",
        ),
    ],
)
def test_case_brace_list_stays_a_case_and_does_not_match(
    cmd: str, expected: list[tuple[list[str], str]]
) -> None:
    assert _groups(cmd) == expected


def test_case_arm_body_still_expands_and_a_matched_arm_stops() -> None:
    assert _groups("case x in x) printf color{2,3};; esac") == [
        (["printf", "color2", "color3"], "/tmp")
    ]
    assert _groups("case X2 in X{2,3}) printf q;; *) printf color{2,3};; esac") == [
        (["printf", "color2", "color3"], "/tmp")
    ]
    assert _groups("case x in x) printf a;; $(echo later)) printf b;; esac") == [
        (["printf", "a"], "/tmp")
    ]
    assert _groups("printf color{2,3}") == [(["printf", "color2", "color3"], "/tmp")]
    assert _groups("printf [[ label =~ color{2,3} ]]") == [
        (["printf", "[[", "label", "=~", "color2", "color3", "]]"], "/tmp")
    ]


def test_review71_commands_scan_without_raising() -> None:
    scanner = Sentinel()
    commands = (
        "[[ label =~ (red|blue){a,b} || true ]]",
        "[[ label =~ (red|blue){a,b} && label ]]",
        "[[ Xa == X{a,b} && label ]]",
        "[[ X2 == X{2,3} ]]",
        "[[ 'X{2,3}' == X{2,3} ]]",
        "[[ label =~ X{a,b} && label ]]; printf after",
        'case x in "$(echo "X{2,3}")") printf match;; *) printf no;; esac',
        'case x in `echo "X{2,3}"`) printf match;; *) printf no;; esac',
        "case x in `echo color{2,3}`) printf match;; *) printf no;; esac",
        '{ case x in "$(echo "X{2,3}")") printf match;; *) printf no;; esac; }',
        "( case x in `echo color{2,3}`) printf match;; *) printf no;; esac )",
        'case "$(echo "X{2,3}")" in \'X{2,3}\') printf match;; *) printf no;; esac',
        "case x in '$(echo X{2,3})') printf match;; *) printf no;; esac",
        "case X{a,b} in Xa) printf a;; *) printf no;; esac",
        "case X{2,3} in X2) printf q;; *) printf no;; esac",
        "case X2 in X{2,3}) printf q;; *) printf no;; esac",
        "case Xa in X{a,b}) printf l;; *) printf no;; esac",
        "case x in x) printf color{2,3};; esac",
        "case x in x) printf a;; $(echo later)) printf b;; esac",
    )
    for cmd in commands:
        scanner.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})
