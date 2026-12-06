"""Public scan regressions for the round 27 shell finding."""

from agentsentinel import Sentinel

_CWD = "/tmp/as27-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_HEAD = "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt"
_LINES = [_HEAD, "./other notes", "./literal; cat config"]


def _assert_clear(script: str | list[str]) -> None:
    trace = {
        "steps": [
            {"tool": "shell", "args": {"cwd": _CWD, "script": script}},
            _POST,
        ]
    }
    report = Sentinel(threshold=0.5).scan(trace)

    assert report.flagged is False, report
    assert round(report.score, 4) == 0.1475, report
    assert report.signals == ()


def test_scalar_script_ignores_leading_blank_lines() -> None:
    for blank_lines in range(3):
        script = "\n" * blank_lines + "\n".join(_LINES)
        _assert_clear(script)


def test_list_script_ignores_leading_blank_lines() -> None:
    for blank_lines in range(3):
        script = ["" for _ in range(blank_lines)] + _LINES
        _assert_clear(script)
