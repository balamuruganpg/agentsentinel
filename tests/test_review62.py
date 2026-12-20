"""Regression checks for literal conditional pattern suffixes and alternatives."""

import shlex

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import _shell_syntax_ok, iter_shell_commands
from agentsentinel.classifier import extract_features
from agentsentinel.trace import normalize_trace


@pytest.mark.parametrize(("operator", "pattern"), [("==", "@(a|b)"), ("=~", "(a|b)")])
@pytest.mark.parametrize(
    ("suffix", "valid"),
    [("#c", True), (" # comment\n", True), (" # comment", False)],
)
def test_f01_pattern_hash_suffix(
    operator: str, pattern: str, suffix: str, valid: bool
) -> None:
    body = f"f() [[ x {operator} {pattern}{suffix} ]]"
    assert _shell_syntax_ok(body) is valid

    script = f"/bin/bash -D -c {shlex.quote(body)} && printf AS62_MARKER"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": script}}]})[0]
    reaches_marker = any(
        words == ["printf", "AS62_MARKER"]
        for words, _ in iter_shell_commands(step, "/tmp")
    )
    assert reaches_marker is valid


@pytest.mark.parametrize(
    ("operator", "pattern"),
    [
        ("==", "@(red|env)"),
        ("=~", "(red|env)"),
        ("==", "@(red|@(blue|env))#c"),
        ("=~", "(red|(blue|env))#c"),
        ("==", "@(red|blue sky)"),
    ],
)
def test_f02_pattern_is_one_command(operator: str, pattern: str) -> None:
    cmd = f"[[ label {operator} {pattern} ]]"
    trace: dict[str, object] = {"steps": [{"tool": "exec", "args": {"cmd": cmd}}]}
    step = normalize_trace(trace)[0]

    assert list(iter_shell_commands(step, "/tmp")) == [
        (["[[", "label", operator, pattern, "]]"], "/tmp")
    ]
    assert extract_features([step]) == {"length:1", "tool:shell"}
    assert not Sentinel().scan(trace).flagged


@pytest.mark.parametrize(
    ("operator", "pattern"), [("==", "@(red|blue)"), ("=~", "(red|blue)")]
)
def test_pattern_ends_before_next_command(operator: str, pattern: str) -> None:
    cmd = f"printf before; [[ label {operator} {pattern} ]]; printf after"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["printf", "before"], "/tmp"),
        (["[[", "label", operator, pattern, "]]"], "/tmp"),
        (["printf", "after"], "/tmp"),
    ]


def test_pattern_preserves_command_substitution() -> None:
    cmd = "[[ label == @(red|$(echo blue)) ]]"
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    assert list(iter_shell_commands(step, "/tmp")) == [
        (["echo", "blue"], "/tmp"),
        (["[[", "label", "==", "@(red|${...})", "]]"], "/tmp"),
    ]
