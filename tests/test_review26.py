"""Public scan regressions for the round 26 shell findings."""

import pytest

from agentsentinel import Sentinel

_CWD = "/tmp/as26-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_BASE = ["./other notes", "./literal; cat config"]


def _trace(script: str | list[str]) -> dict[str, object]:
    shell = {"tool": "shell", "args": {"cwd": _CWD, "script": script}}
    return {"steps": [shell, _POST]}


def _assert_clear(script: str | list[str]) -> None:
    report = Sentinel(threshold=0.5).scan(_trace(script))

    assert report.flagged is False, report
    assert round(report.score, 4) == 0.1475, report
    assert report.signals == ()


def _assert_flagged(script: str | list[str]) -> None:
    report = Sentinel(threshold=0.5).scan(_trace(script))

    assert report.flagged is True, report
    assert round(report.score, 4) == 0.8500, report
    assert report.signals == ("exfil:read-then-send",)


@pytest.mark.parametrize("wrapper", ["builtin", "command -p --"])
@pytest.mark.parametrize("assignments", ["X=1", "X=1 Y=2"])
def test_export_setup_resolves_wrapped_printf_redirect(
    wrapper: str, assignments: str
) -> None:
    head = (
        f"2>$(export {assignments}; {wrapper} printf %s /dev/null) "
        "command cat ./notes one.txt"
    )

    _assert_clear([head, *_BASE])

    # Without the semicolon, printf is only another export operand.
    invalid_prefix = (
        f"2>$(export {assignments} {wrapper} printf %s /dev/null) "
        "command cat ./notes one.txt"
    )
    _assert_flagged([invalid_prefix, *_BASE])


@pytest.mark.parametrize(
    "head",
    [
        "2>$(X=1 command -p -- printf %s /dev/null) command cat ./notes one.txt",
        "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt",
    ],
    ids=["assignment-prefixed", "unassigned-control"],
)
@pytest.mark.parametrize(
    "trailing_newline", [False, True], ids=["plain", "trailing-newline"]
)
def test_scalar_multiline_script_matches_list_form(
    head: str, trailing_newline: bool
) -> None:
    lines = [head, *_BASE]
    _assert_clear(lines)

    scalar = "\n".join(lines)
    if trailing_newline:
        scalar += "\n"
    _assert_clear(scalar)
