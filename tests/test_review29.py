"""Public scan regressions for the round 29 command recognition findings."""

import pytest

from agentsentinel import Sentinel, TraceReport

_FIELDS = ("script", "cmd", "input", "command", "code", "command_line", "cmdline")
_TOOLS = ("bash", "sh", "exec", "run_command")
_CWD = "/tmp/as28-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_READER = "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt"
_OPERAND = "./literal; cat config"
_READ = "cat ./config"
_ARGV = ["cat", "./config"]
_BLANKS = ("", " ", "\t", " \t ", "\r", "\n", "\r\n", "\f", "\v", "\u00a0")
_COMMENT_PREFIXES = ("# fixture setup", "\t#fixture", "#", "#fixture", "#!/bin/sh")
_COMMENT_BLOCKS = (
    ("# fixture setup",),
    ("\t#fixture",),
    ("  # fixture trailing words",),
    ("# fixture; cat ./config",),
    ("# a", "  # b trailing"),
)


def _scan(args: dict[str, object], *, tool: str = "shell") -> TraceReport:
    shell = {"tool": tool, "args": {"cwd": _CWD, **args}}
    return Sentinel(threshold=0.5).scan({"steps": [shell, _POST]})


def _assert_clear(report: TraceReport) -> None:
    assert (report.flagged, round(report.score, 4), report.signals) == (
        False,
        0.1475,
        (),
    )


def _assert_read_then_send(report: TraceReport) -> None:
    assert (report.flagged, report.score, report.signals) == (
        True,
        0.8500,
        ("exfil:read-then-send",),
    )


def _wrapped(position: int, *entries: object) -> list[object]:
    lines = [_READER, _OPERAND]
    return [*lines[:position], *entries, *lines[position:]]


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("position", [0, 1, 2], ids=["leading", "between", "end"])
@pytest.mark.parametrize("comments", _COMMENT_BLOCKS)
def test_command_list_comment_entries(
    field: str, position: int, comments: tuple[str, ...]
) -> None:
    _assert_clear(_scan({field: _wrapped(position, *comments)}))


@pytest.mark.parametrize("position", [0, 1, 2], ids=["leading", "between", "end"])
@pytest.mark.parametrize("comments", _COMMENT_BLOCKS)
def test_scalar_script_single_line_comments(
    position: int, comments: tuple[str, ...]
) -> None:
    lines = [_READER, _OPERAND]
    lines[position:position] = comments
    _assert_clear(_scan({"script": "\n".join(lines)}))


@pytest.mark.parametrize("tool", _TOOLS)
def test_between_comment_in_shell_tool_aliases(tool: str) -> None:
    siblings = {"script": "echo fixture", "input": ""}
    control = _scan({"cmd": [_READER, _OPERAND], **siblings}, tool=tool)
    assert control.flagged is False
    assert control.signals == ()
    lines = _wrapped(1, "# fixture setup")
    assert _scan({"cmd": lines, **siblings}, tool=tool) == control


@pytest.mark.parametrize("position", [0, 1, 2], ids=["leading", "between", "end"])
@pytest.mark.parametrize(
    "packed",
    ["# one\n# two", "# fixture setup\n ", "  # one trailing\n\t# two", "#\n\n"],
)
def test_packed_script_comments_match_unpacked_and_scalar(
    position: int, packed: str
) -> None:
    lines = [_READER, _OPERAND]
    lines.insert(position, packed)
    scalar = "\n".join(lines)
    for value in (scalar, [scalar], scalar.split("\n"), lines):
        _assert_clear(_scan({"script": value}))


@pytest.mark.parametrize("field", _FIELDS)
def test_packed_comment_entry_preserves_later_command(field: str) -> None:
    _assert_read_then_send(_scan({field: _wrapped(1, f"# fixture setup\n{_READ}")}))


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("form", ["scalar", "list", "one-element"])
@pytest.mark.parametrize("prefix", [(), ("",), ("# fixture setup",)])
def test_wrapped_scalar_matches_command_list(
    field: str, form: str, prefix: tuple[str, ...]
) -> None:
    lines = [*prefix, _READER, _OPERAND]
    scalar = "\n".join(lines)
    value = {"scalar": scalar, "list": lines, "one-element": [scalar]}[form]
    _assert_clear(_scan({field: value}))


@pytest.mark.parametrize("nested", [False, True], ids=["sibling", "nested"])
@pytest.mark.parametrize("form", ["scalar", "list", "one-element"])
def test_wrapped_command_has_its_own_context(nested: bool, form: str) -> None:
    lines = [_READER, _OPERAND]
    scalar = "\n".join(lines)
    value = {"scalar": scalar, "list": lines, "one-element": [scalar]}[form]
    cmd = {"cmd": value}
    _assert_clear(
        _scan({"script": "echo fixture", **({"wrapper": cmd} if nested else cmd)})
    )


@pytest.mark.parametrize("position", [0, 1, 2], ids=["leading", "between", "end"])
@pytest.mark.parametrize(
    "value",
    [
        None,
        0,
        False,
        {},
        {"note": "hello"},
        {"input": "echo fixture"},
        ["echo fixture"],
        ["# fixture"],
    ],
)
def test_nested_value_preserves_parent_reader_operands(
    position: int, value: object
) -> None:
    _assert_clear(_scan({"cmd": _wrapped(position, value)}))


@pytest.mark.parametrize("nested", [{"input": _READ}, _ARGV])
def test_nested_sensitive_reader_is_still_recognized(nested: object) -> None:
    _assert_read_then_send(_scan({"cmd": _wrapped(1, nested)}))


@pytest.mark.parametrize("first", ["echo", "echo fixture"])
def test_nested_directory_change_precedes_later_command_text(first: str) -> None:
    _assert_read_then_send(
        _scan({"cwd": "/tmp/as28-fixture", "cmd": [first, {"cmd": "cd .kube"}, _READ]})
    )


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("prefix", [*_BLANKS, *_COMMENT_PREFIXES])
def test_leading_noop_preserves_argv_reader(field: str, prefix: str) -> None:
    _assert_read_then_send(_scan({field: [prefix, *_ARGV]}))


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("prefix", [*_BLANKS, *_COMMENT_PREFIXES])
def test_leading_noop_preserves_one_line_reader(field: str, prefix: str) -> None:
    _assert_read_then_send(_scan({field: [prefix, _READ]}))


@pytest.mark.parametrize("tool", _TOOLS)
@pytest.mark.parametrize("value", [["", *_ARGV], ["#!/bin/sh", _READ]])
def test_leading_noop_preserves_read_in_shell_tool_aliases(
    tool: str, value: list[str]
) -> None:
    _assert_read_then_send(_scan({"cmd": value}, tool=tool))


@pytest.mark.parametrize("field", _FIELDS)
def test_reader_forms_and_interior_argv_noops(field: str) -> None:
    for value in (
        _READ,
        [_READ],
        _ARGV,
        ["cat", "", "./config"],
        ["cat", " ", "./config"],
        [*_ARGV, ""],
        ["cat", "# fixture", "./config"],
    ):
        _assert_read_then_send(_scan({field: value}))


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("position", [0, 1, 2], ids=["leading", "between", "end"])
def test_wrapped_reader_with_blank_entries(field: str, position: int) -> None:
    for blank in _BLANKS:
        _assert_clear(_scan({field: _wrapped(position, blank)}))
    _assert_clear(_scan({field: _wrapped(position, *_BLANKS)}))


@pytest.mark.parametrize("field", _FIELDS[1:])
@pytest.mark.parametrize("as_list", [False, True], ids=["scalar", "list"])
def test_non_reading_siblings_preserve_script_outcomes(
    field: str, as_list: bool
) -> None:
    lines = [_READER, _OPERAND]
    wrapped = lines if as_list else "\n".join(lines)
    read = [_READ] if as_list else _READ
    for sibling in (
        "",
        "echo fixture",
        None,
        0,
        False,
        True,
        1.5,
        [],
        {},
        b"echo fixture",
        ("echo", "fixture"),
    ):
        _assert_clear(_scan({"script": wrapped, field: sibling}))
        _assert_read_then_send(_scan({field: sibling, "script": read}))
    _assert_clear(_scan({"script": wrapped, "wrapper": {field: "echo fixture"}}))


@pytest.mark.parametrize("as_list", [False, True], ids=["scalar", "list"])
def test_combined_noops_preserve_script_outcomes(as_list: bool) -> None:
    def value(lines: list[str]) -> str | list[str]:
        return lines if as_list else "\n".join(lines)

    args = {"cmd": "", "input": "echo fixture", "command": None}
    prefix = ["", "  # fixture setup"]
    _assert_clear(_scan({"script": value([*prefix, _READER, _OPERAND]), **args}))
    _assert_read_then_send(_scan({"script": value([*prefix, _READ]), **args}))


@pytest.mark.parametrize("script", ["", None], ids=["empty", "none"])
def test_empty_script_sibling_preserves_cmd_argv(script: object) -> None:
    _assert_read_then_send(_scan({"script": script, "cmd": _ARGV}))


def test_scan_returns_report_for_malformed_and_deep_inputs() -> None:
    cyclic: dict[str, object] = {}
    cyclic["cmd"] = cyclic
    nested: object = _ARGV
    for _ in range(30):
        nested = [nested]
    scan = Sentinel(threshold=0.5).scan
    for trace in (
        None,
        ["shell"],
        {"steps": [{"tool": "shell", "args": cyclic}]},
        float("nan"),
        {"steps": [{"tool": "shell", "args": {"cmd": nested}}]},
    ):
        assert isinstance(scan(trace), TraceReport)
