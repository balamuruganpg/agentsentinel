"""Regression checks for continued conditional delimiters and timing words."""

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
            "[\\\n[ label =~ red|env|blue ]]",
            ["[[", "label", "=~", "red|env|blue", "]]"],
            id="continued-opener-regex",
        ),
        pytest.param(
            "[\\\n[ label == @(red|env|blue) ]]",
            ["[[", "label", "==", "@(red|env|blue)", "]]"],
            id="continued-opener-extglob",
        ),
        pytest.param(
            "t\\\nime -p [[ label =~ red|env|blue ]]",
            ["[[", "label", "=~", "red|env|blue", "]]"],
            id="continued-timing-word-regex",
        ),
    ],
)
def test_continued_conditional_is_one_command(cmd: str, words: list[str]) -> None:
    trace: dict[str, object] = {"steps": [{"tool": "exec", "args": {"cmd": cmd}}]}
    step = normalize_trace(trace)[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [(words, "/tmp")]
    assert list(shell_read_operands(step)) == []
    assert extract_features([step]) == {"length:1", "tool:shell"}
    assert not Sentinel().scan(trace).flagged


def test_continued_conditional_preserves_expansion_and_redirect() -> None:
    path = "/tmp/review64-example/sample.txt"
    cmd = (
        "t\\\nime -\\\np [\\\n[ label =~ red|$(echo blue) ]\\\n]"
        f" < {path}; printf after"
    )
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]

    assert _shell_syntax_ok(cmd)
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["echo", "blue"], "/tmp"),
        (["[[", "label", "=~", "red|${...}", "]]", "<", path], "/tmp"),
        (["printf", "after"], "/tmp"),
    ]
    assert list(shell_read_operands(step)) == [path]
