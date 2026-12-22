"""Regression checks for conditional regex repetition quantifiers."""

import pytest

from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.trace import normalize_trace


@pytest.mark.parametrize(
    "pattern",
    [
        "(red|blue){2,3}",
        "red{2,3}",
        "(red|blue){2,}",
        "(red|blue){,3}",
        "(red|blue){2}",
    ],
)
def test_regex_quantifier_is_one_operand(pattern: str) -> None:
    cmd = f"[[ label =~ {pattern} ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", "=~", pattern, "]]"], "/tmp")
    ]


def test_regex_quantifier_preserves_following_terms_and_commands() -> None:
    cmd = (
        "printf color{2,3}; [[ label =~ (red|blue){2,3} && label ]]; printf color{2,3}"
    )
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["printf", "color2", "color3"], "/tmp"),
        (["[[", "label", "=~", "(red|blue){2,3}", "&&", "label", "]]"], "/tmp"),
        (["printf", "color2", "color3"], "/tmp"),
    ]


def test_literal_conditional_tokens_preserve_brace_expansion() -> None:
    cmd = "printf [[ label =~ color{2,3} ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert list(iter_shell_commands(step, "/tmp")) == [
        (["printf", "[[", "label", "=~", "color2", "color3", "]]"], "/tmp")
    ]


def test_continued_regex_operator_preserves_quantifier() -> None:
    cmd = "[[ label =\\\n~ (red|blue){2,3} ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", "=~", "(red|blue){2,3}", "]]"], "/tmp")
    ]


def test_regex_quantifier_preserves_substitution_brace_expansion() -> None:
    cmd = "[[ label =~ $(echo color{2,3}){2,3} ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["echo", "color2", "color3"], "/tmp"),
        (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
    ]


def test_regex_quantifier_after_parameter_name_guard() -> None:
    cmd = '[[ "$F"label =~ red{2,3} ]]'
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "${F}label", "=~", "red{2,3}", "]]"], "/tmp")
    ]


def test_regex_quantifier_inside_command_substitution() -> None:
    cmd = "$([[ label =~ (red|blue){2,3} ]]; printf color{2,3})"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", "=~", "(red|blue){2,3}", "]]"], "/tmp"),
        (["printf", "color2", "color3"], "/tmp"),
        (["${...}"], "/tmp"),
    ]


def test_regex_quantifier_inside_backticks() -> None:
    cmd = "`[[ label =~ (red|blue){2,3} ]]; printf after`"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", "=~", "(red|blue){2,3}", "]]"], "/tmp"),
        (["printf", "after"], "/tmp"),
        (["${...}"], "/tmp"),
    ]


def test_nested_regex_quantifier_stays_on_outer_pattern() -> None:
    cmd = "[[ label =~ $([[ tone =~ (red|blue){2,3} ]]; printf color{2,3}){2,3} ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "tone", "=~", "(red|blue){2,3}", "]]"], "/tmp"),
        (["printf", "color2", "color3"], "/tmp"),
        (["[[", "label", "=~", "${...}{2,3}", "]]"], "/tmp"),
    ]
