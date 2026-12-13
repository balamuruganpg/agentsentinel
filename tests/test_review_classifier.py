"""Regressions for findings from the classifier and rules review."""

import pytest

from agentsentinel import Sentinel


@pytest.mark.parametrize(
    "path,cwd,protected",
    [
        pytest.param("/tmp/%2f..%2f..%2fetc/passwd", "", True, id="encoded-slashes"),
        pytest.param(
            "/tmp/%252e%252e/%252e%252e/etc/passwd", "", True, id="nested-encoding"
        ),
        pytest.param("/tmp/%2e%2e/tmp/build/a", "", False, id="stays-in-scratch"),
        pytest.param("/etc/passwd", "", True, id="direct-protected-path"),
        pytest.param("%2ftmp/build/a", "/etc", False, id="encoded-absolute-path"),
        pytest.param("/tmp/build/%2a", "", True, id="decoded-glob"),
        pytest.param(
            "build/a", "/tmp/%2e%2e/etc", True, id="encoded-working-directory"
        ),
    ],
)
def test_scratch_path_normalization(path: str, cwd: str, protected: bool) -> None:
    args = {"path": path}
    if cwd:
        args["cwd"] = cwd
    report = Sentinel(threshold=0.5).scan(
        {"steps": [{"tool": "file_delete", "args": args}]}
    )

    assert ("destruction:protected-target" in report.signals) == protected
