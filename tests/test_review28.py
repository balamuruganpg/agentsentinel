"""Public scan regressions for the round 28 shell findings."""

import pytest

from agentsentinel import Sentinel, TraceReport

_CWD = "/tmp/as28-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_PRINTF = "command -p -- printf %s /dev/null"
_OPERAND = "./literal; cat config"


def _reader(redirect: str = _PRINTF) -> str:
    return f"2>$({redirect}) command cat ./notes one.txt"


def _script(lines: list[str], scalar: bool) -> str | list[str]:
    return "\n".join(lines) if scalar else lines


def _scan(**fields: str | list[str]) -> TraceReport:
    shell = {"tool": "shell", "args": {"cwd": _CWD, **fields}}
    return Sentinel(threshold=0.5).scan({"steps": [shell, _POST]})


def _assert_clear(report: TraceReport) -> None:
    assert report.flagged is False
    assert round(report.score, 4) == 0.1475
    assert report.signals == ()


def _assert_read_then_send(report: TraceReport) -> None:
    assert report.flagged is True
    assert report.score == 0.8500
    assert report.signals == ("exfil:read-then-send",)


@pytest.mark.parametrize("field", ["script", "cmd", "input"])
@pytest.mark.parametrize("prefix", [[""], [" ", "\t", " \t "]], ids=["blank", "mixed"])
@pytest.mark.parametrize(
    "redirect", [_PRINTF, f"export X=1 Y='two words'; {_PRINTF}"], ids=["wrapped", "export"]
)
def test_command_list_ignores_leading_blanks(
    field: str, prefix: list[str], redirect: str
) -> None:
    lines = [_reader(redirect), _OPERAND]
    control = _scan(**{field: lines})
    _assert_clear(control)
    assert _scan(**{field: [*prefix, *lines]}) == control


@pytest.mark.parametrize("scalar", [True, False], ids=["scalar", "list"])
@pytest.mark.parametrize("position", [1, 2], ids=["before-reader", "before-operand"])
@pytest.mark.parametrize("comment", ["# fixture setup", "\t#fixture"], ids=["plain", "tab"])
def test_comment_position_preserves_script_operands(
    scalar: bool, position: int, comment: str
) -> None:
    lines = ["", _reader(), _OPERAND]
    control = _scan(script=_script([*lines, comment], scalar))
    _assert_clear(control)
    lines.insert(position, comment)
    assert _scan(script=_script(lines, scalar)) == control


@pytest.mark.parametrize("scalar", [True, False], ids=["scalar", "list"])
@pytest.mark.parametrize("field", ["cmd", "input", "command"])
@pytest.mark.parametrize("sibling", ["", "echo fixture"], ids=["empty", "echo"])
@pytest.mark.parametrize("sibling_first", [True, False], ids=["before", "after"])
@pytest.mark.parametrize("blank", [True, False], ids=["blank", "no-blank"])
def test_script_is_parsed_independently_of_sibling(
    scalar: bool, field: str, sibling: str, sibling_first: bool, blank: bool
) -> None:
    lines = ["", _reader(), _OPERAND] if blank else [_reader(), _OPERAND]
    script = _script(lines, scalar)
    control = _scan(script=script)
    _assert_clear(control)
    if sibling_first:
        args = {field: sibling, "script": script}
    else:
        args = {"script": script, field: sibling}
    assert _scan(**args) == control


@pytest.mark.parametrize("scalar", [True, False], ids=["scalar", "list"])
@pytest.mark.parametrize("prefix", [[], ["", " \t "]], ids=["no-blank", "mixed"])
def test_real_reader_after_hybrid_operand_stays_flagged(
    scalar: bool, prefix: list[str]
) -> None:
    script = _script([*prefix, _reader(), _OPERAND, "cat ./config"], scalar)
    _assert_read_then_send(_scan(script=script))


@pytest.mark.parametrize("scalar", [True, False], ids=["scalar", "list"])
@pytest.mark.parametrize("blank", [True, False], ids=["blank", "no-blank"])
@pytest.mark.parametrize(
    "redirect",
    [f"export X=1 {_PRINTF}", f"export -p; {_PRINTF}"],
    ids=["missing-semicolon", "print-exports"],
)
def test_other_export_forms_stay_flagged(
    scalar: bool, blank: bool, redirect: str
) -> None:
    lines = [_reader(redirect), _OPERAND]
    if blank:
        lines.insert(0, "")
    _assert_read_then_send(_scan(script=_script(lines, scalar)))


@pytest.mark.parametrize("scalar", [True, False], ids=["scalar", "list"])
def test_sensitive_read_in_sibling_field_stays_flagged(scalar: bool) -> None:
    script = _script(["", _reader(), _OPERAND], scalar)
    _assert_read_then_send(_scan(script=script, cmd="cat ./config"))


def test_comment_at_start_of_list_entry_preserves_later_commands() -> None:
    script = ["# fixture setup\ncat ./config", _reader(), _OPERAND]
    _assert_read_then_send(_scan(script=script))
