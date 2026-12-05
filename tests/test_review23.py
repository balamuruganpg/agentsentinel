"""Public scan regressions for the round 23 shell findings."""

import pytest

from agentsentinel import Sentinel

_BASE = "/tmp/as23-fixture"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_FILENAME = "./literal; cat config"


def _assert_scan(
    value: str | list[str], field: str = "script", *, score: float = 0.1475
) -> None:
    shell = {"tool": "shell", "args": {"cwd": f"{_BASE}/.kube", field: value}}
    report = Sentinel(threshold=0.5).scan({"steps": [shell, _POST]})
    flagged = score >= 0.5
    assert report.flagged is flagged, report
    assert round(report.score, 4) == score, report
    assert report.signals == (("exfil:read-then-send",) if flagged else ())


@pytest.mark.parametrize(
    "script",
    [
        "eval -- ':' <<< 'cat config'",
        "eval -- ':' <<'END'\ncat config\nEND",
        ": <<'END'\ncat config\nEND",
        ': <<-"END" 2>log\n\t$(cat config)\n\tEND',
    ],
)
def test_quoted_heredoc_stays_literal(script: str) -> None:
    _assert_scan(script)


@pytest.mark.parametrize(
    "script",
    [
        ": <<'END'\nfixture\nEND\ncat config",
        "bash <<'END'\ncat config\nEND",
    ],
)
def test_quoted_heredoc_preserves_executed_reads(script: str) -> None:
    _assert_scan(script, score=0.8500)


@pytest.mark.parametrize(
    "declaration",
    [
        "command -p -- export -- F+=.example",
        "command -p -- export -- UNUSED F+=.example",
        "command -p -- export -- F+=.example UNUSED",
        "export -- UNUSED F+=.example",
    ],
)
def test_export_append_survives_a_name_only_operand(declaration: str) -> None:
    _assert_scan(f'F=config; 2>log {declaration}; cat "$F"')


def test_wrapped_readonly_keeps_append() -> None:
    _assert_scan('F=config; 2>log command -p -- readonly -- F+=.example; cat "$F"')


@pytest.mark.parametrize("operand", ["\n", "'\n'", '"\n"', " ", "' '", r"$'\n'"])
def test_hybrid_reader_keeps_quoted_whitespace_operand(operand: str) -> None:
    _assert_scan(["command cat ./notes one.txt <<<''", operand, _FILENAME], "input")


@pytest.mark.parametrize(
    ("wrapper", "format_string"),
    [
        ("command -p --", "%s"),
        ("command -p -- builtin", "%s"),
        ("command -p -- command --", "%s"),
        ("command -p --", "%b"),
    ],
)
@pytest.mark.parametrize("hybrid", [True, False], ids=["hybrid", "scalar"])
def test_printf_redirect_keeps_hybrid_operands_literal(
    wrapper: str, format_string: str, hybrid: bool
) -> None:
    head = f"2>$({wrapper} printf {format_string} /dev/null) command cat"
    value = (
        [f"{head} ./notes one.txt", "./other notes", _FILENAME]
        if hybrid
        else f'{head} "./notes one.txt" "./other notes" "{_FILENAME}"'
    )
    _assert_scan(value)


@pytest.mark.parametrize(
    "operand",
    [
        "'config.example'",
        '''"$(printf '%s' config .example)"''',
        r'''"$(printf '%s\000' config .example)"''',
        r'''"$(printf '%s\000' config.example)"''',
    ],
)
def test_printf_reuses_format_for_remaining_arguments(operand: str) -> None:
    _assert_scan(f"cat {operand}", "code")


def test_printf_reuses_a_format_with_multiple_conversions() -> None:
    _assert_scan('''cat "$(printf '%s%s' con '' fig)"''', "code", score=0.8500)
