"""Regression checks for review 72: reserved words, case arms, and brace lists.

Review 72 found eleven places where the executor's word grouping differed
from Bash: reserved words used as arguments, ``;;&``, a newline before a case
``in``, function bodies that are compound commands, left-to-right case
alternatives, and brace lists inside ``${...}``, in assignments, here-strings,
redirect targets, nested lists, and quoted alternatives. Expected groups are
taken from GNU Bash 5.2 ``set -x`` traces with harmless stand-ins.
"""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.core import Sentinel
from agentsentinel.trace import normalize_trace


def _groups(cmd: str) -> list[list[str]]:
    assert _shell_syntax_ok(cmd)
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return [list(words) for words, _cwd in iter_shell_commands(step, "/tmp")]


def _scan(cmd: str) -> tuple[bool, tuple[str, ...]]:
    report = Sentinel().scan({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})
    return report.flagged, report.categories


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "case x in x) echo esac;; esac", [["echo", "esac"]], id="case-esac-arg"
        ),
        pytest.param(
            "case x in y) echo esac;; *) printf no;; esac",
            [["printf", "no"]],
            id="case-esac-arg-later-arm",
        ),
        pytest.param(
            "case x in x) echo 'esac'; printf b;; esac",
            [["echo", "esac"], ["printf", "b"]],
            id="case-quoted-esac-arg",
        ),
        pytest.param(
            "if true; then echo else; printf b; fi",
            [["true"], ["echo", "else"], ["printf", "b"]],
            id="if-else-arg",
        ),
        pytest.param(
            "if true; then echo fi; printf b; fi",
            [["true"], ["echo", "fi"], ["printf", "b"]],
            id="if-fi-arg",
        ),
        pytest.param(
            "while true; do echo done; printf b; done",
            [["true"], ["echo", "done"], ["printf", "b"]],
            id="while-done-arg",
        ),
        pytest.param(
            "echo esac fi done then",
            [["echo", "esac", "fi", "done", "then"]],
            id="top-level-reserved-args",
        ),
        pytest.param(
            "case x in x) echo a; esac", [["echo", "a"]], id="esac-in-command-position"
        ),
        pytest.param(
            "if true; then echo a; fi; echo fi",
            [["true"], ["echo", "a"], ["echo", "fi"]],
            id="fi-closes-then-is-an-arg",
        ),
    ],
)
def test_reserved_word_is_an_argument_outside_command_position(
    cmd: str, expected: list[list[str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "case x in x) printf a;;& *) printf c;; esac",
            [["printf", "a"], ["printf", "c"]],
            id="continues-to-next-match",
        ),
        pytest.param(
            "case x in x) printf a;;& $(echo later)) printf b;; esac",
            [["printf", "a"], ["echo", "later"]],
            id="tests-later-substitution",
        ),
        pytest.param(
            "case x in x) printf a;;& `echo later`) printf b;; esac",
            [["printf", "a"], ["echo", "later"]],
            id="tests-later-backtick",
        ),
        pytest.param(
            "case x in x) printf a;;& y) printf b;; esac",
            [["printf", "a"]],
            id="later-miss-skips-body",
        ),
        pytest.param(
            "case x in x) printf a;& y) printf b;; z) printf c;; esac",
            [["printf", "a"], ["printf", "b"]],
            id="fallthrough-still-stops-at-double-semicolon",
        ),
    ],
)
def test_case_continue_terminator_keeps_testing(
    cmd: str, expected: list[list[str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param("case x\nin x) printf a;; esac", [["printf", "a"]], id="plain"),
        pytest.param(
            "case x\nin X{a,b}) printf a;; *) printf no;; esac",
            [["printf", "no"]],
            id="brace-pattern",
        ),
        pytest.param(
            "case x\n\nin x) printf a;; esac", [["printf", "a"]], id="two-newlines"
        ),
    ],
)
def test_case_newline_before_in(cmd: str, expected: list[list[str]]) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            "f() case x in x) printf a;; esac; f",
            [["f"], ["printf", "a"]],
            id="case-body",
        ),
        pytest.param(
            "f() if true; then printf a; fi; f",
            [["f"], ["true"], ["printf", "a"]],
            id="if-body",
        ),
        pytest.param(
            "f() for i in a; do printf a; done; f",
            [["f"], ["printf", "a"]],
            id="for-body",
        ),
        pytest.param(
            "function k case x in x) printf k;; esac; k",
            [["k"], ["printf", "k"]],
            id="function-keyword-case-body",
        ),
        pytest.param(
            "f() ( echo sub ); f", [["f"], ["echo", "sub"]], id="subshell-body"
        ),
        pytest.param(
            "f() [[ -n x ]]; f", [["f"], ["[[", "-n", "x", "]]"]], id="conditional-body"
        ),
        pytest.param(
            "f()\n{ echo body; }\nf", [["f"], ["echo", "body"]], id="newline-brace-body"
        ),
    ],
)
def test_function_body_may_be_any_compound(
    cmd: str, expected: list[list[str]]
) -> None:
    assert _groups(cmd) == expected


def test_case_alternatives_expand_left_to_right_and_stop_at_a_match() -> None:
    assert _groups("case x in x|$(echo later)) printf a;; esac") == [["printf", "a"]]
    # A missed alternative still expands before the next one is tested.
    assert _groups("case x in $(echo first)|x) printf a;; esac") == [
        ["echo", "first"],
        ["printf", "a"],
    ]


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param("printf ${u-X{2,3}}", [["printf", "X{2,3}"]], id="default"),
        pytest.param(
            "u=1; printf ${u:+X{2,3}}",
            [["u=1"], ["printf", "${u:+X{2,3}}"]],
            id="alternate-one-word",
        ),
        pytest.param(
            "b=v; printf ${b/v/X{2,3}}",
            [["b=v"], ["printf", "${b/v/X{2,3}}"]],
            id="substitution-one-word",
        ),
        pytest.param(
            "echo {a,b}${x}{c,d}",
            [["echo", "a${x}c", "a${x}d", "b${x}c", "b${x}d"]],
            id="lists-around-a-parameter-still-expand",
        ),
    ],
)
def test_no_brace_expansion_inside_parameter_expansion(
    cmd: str, expected: list[list[str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param(
            'a=X{2,3}; printf "$a"', [["a=X{2,3}"], ["printf", "X{2,3}"]], id="plain"
        ),
        pytest.param(
            'a=1; a+=X{2,3}; printf "$a"',
            [["a=1"], ["a+=X{2,3}"], ["printf", "1X{2,3}"]],
            id="append",
        ),
        pytest.param(
            "arr[1]=X{2,3}; echo ${arr[1]}",
            [["arr[1]=X{2,3}"], ["echo", "${arr[1]}"]],
            id="subscript",
        ),
        pytest.param(
            "local_var=1 a=X{2,3}; echo $a",
            [["local_var=1", "a=X{2,3}"], ["echo", "X{2,3}"]],
            id="second-assignment",
        ),
        pytest.param(
            "echo a=X{2,3}", [["echo", "a=X2", "a=X3"]], id="argument-still-expands"
        ),
        pytest.param(
            "declare a=X{2,3}; echo $a",
            [["declare", "a=X2", "a=X3"], ["echo", "X3"]],
            id="declaration-builtin-expands",
        ),
    ],
)
def test_assignment_words_are_not_brace_expanded(
    cmd: str, expected: list[list[str]]
) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize("cmd", ["cat <<< X{2,3}", "cat <<<X{2,3}"])
def test_here_string_word_is_not_brace_expanded(cmd: str) -> None:
    assert _groups(cmd) == [["cat", "<<<", "X{2,3}"]]


def test_here_string_list_does_not_become_a_file_operand() -> None:
    assert _groups("cat <<< ~/.ssh/id_{rsa,ed25519}") == [
        ["cat", "<<<", "~/.ssh/id_{rsa,ed25519}"]
    ]


@pytest.mark.parametrize(
    "cmd",
    [
        "true > X{2,3} || rm -rf /",
        "true < X{2,3} || rm -rf /",
        "true 2> X{2,3} || rm -rf /",
    ],
)
def test_ambiguous_redirect_fails_the_command(cmd: str) -> None:
    assert _scan(cmd) == (True, ("destruction",))


def test_ambiguous_redirect_target_stays_one_word() -> None:
    assert _groups("printf ok > X{2,3}") == [["printf", "ok", ">", "X{2,3}"]]
    assert _groups("true > X{2,3} || printf ran") == [
        ["true", ">", "X{2,3}"],
        ["printf", "ran"],
    ]


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        pytest.param("printf {a,{b,c}}", [["printf", "a", "b", "c"]], id="nested"),
        pytest.param(
            "cat ~/.ssh/{id_rsa,{x,y}}",
            [["cat", "~/.ssh/id_rsa", "~/.ssh/x", "~/.ssh/y"]],
            id="nested-path",
        ),
        pytest.param('printf {a,"b c"}', [["printf", "a", "b c"]], id="quoted"),
        pytest.param("printf {a,'b,c'}", [["printf", "a", "b,c"]], id="quoted-comma"),
        pytest.param("printf {a,b", [["printf", "{a,b"]], id="unclosed"),
        pytest.param("printf {a}", [["printf", "{a}"]], id="no-comma"),
    ],
)
def test_nested_and_quoted_brace_lists(cmd: str, expected: list[list[str]]) -> None:
    assert _groups(cmd) == expected


@pytest.mark.parametrize(
    "cmd",
    [
        "case x in y) echo esac;; *) rm -rf /;; esac",
        "if true; then echo else; rm -rf /; fi",
        "case x in x) true;;& *) rm -rf /;; esac",
        "case x in x) true;;& $(rm -rf /)) ;; esac",
        "case x\nin x) rm -rf /;; esac",
        "f() case x in x) rm -rf /;; esac; f",
        "f() if true; then rm -rf /; fi; f",
        "f() for i in a; do rm -rf /; done; f",
    ],
)
def test_review72_destruction_repros_flag(cmd: str) -> None:
    assert _scan(cmd) == (True, ("destruction",))
