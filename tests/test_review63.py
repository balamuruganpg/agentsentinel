"""Regression checks for shell conditional expression parsing."""

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import (
    _shell_syntax_ok,
    iter_shell_commands,
    shell_read_operands,
)
from agentsentinel.classifier import extract_features
from agentsentinel.trace import normalize_trace


@pytest.mark.parametrize(
    ("cmd", "words"),
    [
        pytest.param(
            "[[ label =~ red|env|blue ]]",
            ["[[", "label", "=~", "red|env|blue", "]]"],
            id="f01-regex-alternation",
        ),
        pytest.param(
            "[[ red == @(red|blue) && env && label ]]",
            ["[[", "red", "==", "@(red|blue)", "&&", "env", "&&", "label", "]]"],
            id="f02-logical-operators",
        ),
        pytest.param(
            '[[ label < "/tmp/review63-example/.env" ]]',
            ["[[", "label", "<", "/tmp/review63-example/.env", "]]"],
            id="f03-string-comparison",
        ),
    ],
)
def test_conditional_is_one_command(cmd: str, words: list[str]) -> None:
    trace: dict[str, object] = {"steps": [{"tool": "exec", "args": {"cmd": cmd}}]}
    step = normalize_trace(trace)[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [(words, "/tmp")]
    assert list(shell_read_operands(step)) == []
    assert extract_features([step]) == {"length:1", "tool:shell"}
    assert not Sentinel().scan(trace).flagged


def test_conditional_preserves_trailing_redirect() -> None:
    cmd = "[[ label < red ]] < /tmp/review63-example/sample.txt"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert list(shell_read_operands(step)) == ["/tmp/review63-example/sample.txt"]


def test_conditional_preserves_substitution_and_following_command() -> None:
    cmd = "[[ label =~ red|$(echo blue) && label ]]; printf after"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert list(iter_shell_commands(step, "/tmp")) == [
        (["echo", "blue"], "/tmp"),
        (["[[", "label", "=~", "red|${...}", "&&", "label", "]]"], "/tmp"),
        (["printf", "after"], "/tmp"),
    ]


def test_grouped_conditional_preserves_substitution_read() -> None:
    cmd = "[[ (( label == $(cat /tmp/review63-example/sample.txt) )) ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert list(shell_read_operands(step)) == ["/tmp/review63-example/sample.txt"]
