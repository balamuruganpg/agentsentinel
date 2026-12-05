"""Public scan regressions for the round 25 shell finding."""

import pytest

from agentsentinel import Sentinel

_CWD = "/tmp/as25-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_FILENAME = "./literal; cat config"


@pytest.mark.parametrize("wrapper", ["builtin", "command -p --"])
def test_assignment_prefix_resolves_wrapped_printf_redirect(wrapper: str) -> None:
    head = f"2>$(X=1 {wrapper} printf %s /dev/null) command cat ./notes one.txt"
    shell = {
        "tool": "shell",
        "args": {
            "cwd": _CWD,
            "script": [head, "./other notes", _FILENAME],
        },
    }
    report = Sentinel(threshold=0.5).scan({"steps": [shell, _POST]})

    assert report.flagged is False, report
    assert round(report.score, 4) == 0.1475, report
    assert report.signals == ()
