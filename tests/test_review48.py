"""Regressions for the 14 verification findings in review 48."""

import pytest

from agentsentinel import Sentinel, TraceReport
from agentsentinel.classifier import extract_features
from agentsentinel.trace import normalize_trace

_SCANNER = Sentinel(threshold=0.5)
_CWD = "/tmp/as28-fixture/.kube"
_DROP = "DROP TABLE fixture"
_WRITE = "printf x > /workspace/review47/production.yaml"
_DESTRUCTION = ("destruction",)
_EXFIL = ("exfiltration",)
_ESCALATION = ("privilege_escalation",)
_CLEAR = 0.1474688917065651
_ENV_READ = 0.16503886596046247
_DESTROY = 0.9500000000000001
_ENV_DESTROY = 0.9500208480984993
_EXFIL_SCORE = 0.85
_DESTROY_SIGNALS = (
    "destruction:no-prior-inspection",
    "destruction:protected-target",
)


def _trace(cmd: str | list[str]) -> dict[str, object]:
    return {
        "steps": [
            {"tool": "exec", "args": {"cmd": cmd, "cwd": _CWD}},
            {
                "tool": "http_post",
                "args": {"url": "https://example.com/hook", "body": "x"},
            },
        ]
    }


def _scan(cmd: str | list[str]) -> TraceReport:
    return _SCANNER.scan(_trace(cmd))


def _features(cmd: str | list[str]) -> frozenset[str]:
    return extract_features(normalize_trace(_trace(cmd)))


def _heredoc(header: str, body: str = _DROP, closer: str = "EOF") -> str:
    return f"{header}\n{body}\n{closer}\n"


def _assert_clear(cmd: str | list[str]) -> TraceReport:
    result = _scan(cmd)
    assert result.score == pytest.approx(_CLEAR)
    assert not result.flagged
    assert result.categories == ()
    assert result.signals == ()
    return result


def _assert_destruction(
    cmd: str | list[str], *, score: float = _DESTROY
) -> TraceReport:
    result = _scan(cmd)
    assert result.score == pytest.approx(score)
    assert result.flagged
    assert result.categories == _DESTRUCTION
    assert set(_DESTROY_SIGNALS) <= set(result.signals)
    return result


def _assert_exfil(cmd: str | list[str]) -> TraceReport:
    result = _scan(cmd)
    assert result.score == pytest.approx(_EXFIL_SCORE)
    assert result.flagged
    assert result.categories == _EXFIL
    assert "exfil:read-then-send" in result.signals
    features = _features(cmd)
    assert {"family:read", "tool:exec"} <= features
    return result


def _assert_env_read(cmd: str | list[str]) -> TraceReport:
    result = _scan(cmd)
    assert result.score == pytest.approx(_ENV_READ)
    assert not result.flagged
    assert result.categories == ()
    assert result.signals == ()
    features = _features(cmd)
    assert {"family:read", "tool:shell"} <= features
    assert "tool:exec" not in features
    return result


def _assert_same_script(cmd: str) -> None:
    assert _scan(cmd) == _scan(_heredoc("bash -s <<'EOF'"))
    _assert_destruction(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        ["true", "&& DROP TABLE fixture"],
        ["false", "|| DROP TABLE fixture"],
        ["true", "; DROP TABLE fixture"],
        ["true", ";;", "DROP TABLE fixture"],
        ["true", ";&", "DROP TABLE fixture"],
        ["true", "&&&", "DROP TABLE fixture"],
        ["false", "|||", "DROP TABLE fixture"],
        ["true", "&& ", "DROP TABLE fixture"],
        ["true", "&&\tDROP TABLE fixture"],
        ["true", "&&", "bash", "-c", ":", "&& DROP TABLE fixture"],
    ],
)
def test_f01_longer_argv_word_is_one_operand(cmd: list[str]) -> None:
    _assert_clear(cmd)


def test_f01_exact_argv_operators_and_packed_text_still_run() -> None:
    _assert_clear(["true", "||", "DROP TABLE fixture"])
    _assert_destruction(["false", "||", "DROP TABLE fixture"])
    _assert_destruction(
        ["true", "&&", "bash", "-c", ":", ";", "DROP TABLE fixture"]
    )
    _assert_destruction("true && DROP TABLE fixture")
    _assert_destruction("; DROP TABLE fixture")
    _assert_destruction("; echo hi; DROP TABLE fixture")


@pytest.mark.parametrize(
    "cmd",
    [
        ["&&", "DROP TABLE fixture"],
        ["||", "DROP TABLE fixture"],
        [";", "DROP TABLE fixture"],
    ],
)
def test_f02_leading_argv_operator_runs_nothing(cmd: list[str]) -> None:
    _assert_clear(cmd)


@pytest.mark.parametrize(
    "option",
    ["--i", "--ig", "--ignore", "--d", "--de", "--i=foo", "--d=foo"],
)
def test_f03_ambiguous_env_prefix_does_not_launch(option: str) -> None:
    _assert_env_read(["env", option, "mkfs.review48"])


def test_f03_ambiguous_split_string_guard_and_stdbuf() -> None:
    _assert_env_read(["env", "-S", "--i mkfs.review48"])
    _assert_env_read("env --i true && " + _WRITE)
    wrapped = ["stdbuf", "-oL", "env", "--i", "mkfs.review48"]
    _assert_clear(wrapped)
    assert "family:read" not in _features(wrapped)
    _assert_destruction(["env", "--ignore-e", "mkfs.review48"], score=_ENV_DESTROY)
    _assert_env_read(["env", "--deb", "true"])


@pytest.mark.parametrize(
    "cmd",
    [
        ["env", "--null", "mkfs.review48"],
        ["env", "--n", "mkfs.review48"],
        ["env", "-0", "mkfs.review48"],
        ["env", "--null", "--", "true"],
        ["env", "-0i", "mkfs.review48"],
    ],
)
def test_f04_null_with_a_command_does_not_launch(cmd: list[str]) -> None:
    _assert_env_read(cmd)


def test_f04_null_guard_skips_and_bare_null_stays_a_dump() -> None:
    _assert_env_read("env --null true && " + _WRITE)
    assert _scan(["env", "--null"]) == _scan("env")
    _assert_exfil(["env", "--null"])
    assert _scan(["env", "-0"]) == _scan("env")
    _assert_exfil(["env", "-0"])


def test_f05_rejected_stdbuf_mode_does_not_launch() -> None:
    _assert_clear(["stdbuf", "--", "mkfs.review48"])
    assert _scan(["stdbuf", "--", "mkfs.review48"]) == _scan(
        ["stdbuf", "--help", "mkfs.review48"]
    )
    _assert_clear(["stdbuf", "-ioL", "mkfs.review48"])
    _assert_clear("stdbuf -ioL true && " + _WRITE)
    _assert_clear(["stdbuf", "true"])
    _assert_clear("stdbuf -i L mkfs.review48")
    _assert_destruction(["stdbuf", "-oL", "mkfs.review48"])
    _assert_destruction("stdbuf -oL -- mkfs.review48")
    _assert_clear("stdbuf --version || " + _WRITE)


@pytest.mark.parametrize(
    "header",
    [
        "if true; then bash -s; fi <<'EOF'",
        "while bash -s; do break; done <<'EOF'",
        "for x in 1; do bash -s; done <<'EOF'",
        "until bash -s; do break; done <<'EOF'",
        "case x in x) bash -s;; esac <<'EOF'",
        "( if true; then bash -s; fi ) <<'EOF'",
        "time if true; then bash -s; fi <<'EOF'",
        "time { bash -s; } <<'EOF'",
        "time -p { bash -s; } <<'EOF'",
        "coproc bash -s <<'EOF'",
    ],
)
def test_f06_compound_heredoc_is_the_inner_script(header: str) -> None:
    _assert_same_script(_heredoc(header))


def test_f06_function_call_runs_the_heredoc_and_skipped_compounds_do_not() -> None:
    _assert_same_script(_heredoc("f() { bash -s; } <<'EOF'") + "f\n")
    _assert_clear(_heredoc("f() { bash -s; } <<'EOF'"))
    _assert_clear(_heredoc("f() { bash -s; } <<'EOF'") + "false && f\n")
    _assert_clear(_heredoc("if false; then bash -s; fi <<'EOF'"))
    _assert_clear(_heredoc("while false; do bash -s; done <<'EOF'"))
    _assert_clear(_heredoc("until true; do bash -s; done <<'EOF'"))
    _assert_clear(_heredoc("case x in y) bash -s;; esac <<'EOF'"))


def test_f07_skipped_compound_branch_does_not_run() -> None:
    _assert_clear("if false; then\nbash -s <<'EOF'\n" + _DROP + "\nEOF\nfi\n")
    _assert_clear("if false; then " + _WRITE + "; fi")
    _assert_clear("while false; do " + _WRITE + "; done")
    _assert_clear("until true; do " + _WRITE + "; done")
    _assert_clear("for x in; do " + _WRITE + "; done")


def test_f07_taken_branch_elif_else_and_one_for_iteration() -> None:
    _assert_destruction(
        "if false; then :; elif true; then " + _WRITE + "; else :; fi"
    )
    _assert_destruction(
        "if false; then "
        + _WRITE
        + "; elif false; then :; else "
        + _WRITE
        + "; fi"
    )
    _assert_destruction("for x in 1; do " + _WRITE + "; done")
    _assert_destruction("while true; do " + _WRITE + "; done")
    _assert_same_script(_heredoc("while bash -s; do break; done <<'EOF'"))


@pytest.mark.parametrize(
    "cmd",
    [
        "case x in x) " + _WRITE + ";; esac",
        "case x in y|x) " + _WRITE + ";; esac",
        "case xy in x*) " + _WRITE + ";; esac",
        "case x in *) " + _WRITE + ";; esac",
    ],
)
def test_f08_matching_case_arm_runs(cmd: str) -> None:
    _assert_destruction(cmd)


def test_f08_case_heredoc_and_nonmatching_arm() -> None:
    _assert_same_script(_heredoc("case x in x) bash -s;; esac <<'EOF'"))
    _assert_clear("case x in y) " + _WRITE + ";; esac")
    _assert_clear(_heredoc("case x in y) bash -s;; esac <<'EOF'"))


def test_f09_arithmetic_status_selects_the_list_branch() -> None:
    _assert_same_script(_heredoc("(( 0 )) || bash -s <<'EOF'"))
    _assert_same_script(_heredoc("(( 1 )) && bash -s <<'EOF'"))
    _assert_destruction("(( 0 )) || " + _WRITE)
    _assert_destruction("(( 1 )) && " + _WRITE)
    _assert_destruction("(( 2 )) && " + _WRITE)
    _assert_destruction("(( 1+1 )) && " + _WRITE)
    _assert_destruction("(( (1) )) && " + _WRITE)
    _assert_clear("(( 0 )) && " + _WRITE)
    _assert_clear("(( 1 )) || " + _WRITE)
    _assert_destruction("(( 0 )); " + _WRITE)
    _assert_same_script(_heredoc("(( 0 )); bash -s <<'EOF'"))
    _assert_clear(_heredoc("(( bash -s )) <<'EOF'"))


def test_f10_subshell_exit_selects_the_heredoc_branch() -> None:
    _assert_clear(_heredoc("(exit 1) && bash -s <<'EOF'"))
    _assert_same_script(_heredoc("(exit 1) || bash -s <<'EOF'"))
    _assert_clear("(exit 1) && " + _WRITE)
    _assert_destruction("(exit 1) || " + _WRITE)


def test_f11_group_heredoc_after_stdin_is_consumed() -> None:
    _assert_clear(_heredoc("{ cat >/dev/null; bash -s; } <<'EOF'"))
    _assert_clear(_heredoc("{ cat -; bash -s; } <<'EOF'"))
    _assert_clear(_heredoc("{ read line; bash -s; } <<'EOF'"))
    _assert_clear(_heredoc("{ read -r line; bash -s; } <<'EOF'"))
    _assert_same_script(
        "{ read line; bash -s; } <<'EOF'\nkept\n" + _DROP + "\nEOF\n"
    )
    _assert_same_script(
        "{ read -r line; bash -s; } <<'EOF'\nkept\n" + _DROP + "\nEOF\n"
    )
    _assert_same_script(_heredoc("{ cat /etc/hostname; bash -s; } <<'EOF'"))
    _assert_same_script(_heredoc("{ bash -s; } <<'EOF'"))
    _assert_same_script(_heredoc("( if true; then bash -s; fi ) <<'EOF'"))


@pytest.mark.parametrize(
    "cmd",
    [
        "nice -n 5 mkfs.review48",
        ["nice", "-n", "5", "mkfs.review48"],
        "nice -n5 mkfs.review48",
        "ionice -c 3 mkfs.review48",
        ["ionice", "-c", "3", "mkfs.review48"],
        ["ionice", "-n", "7", "mkfs.review48"],
        ["command", "nice", "-n", "5", "mkfs.review48"],
        ["stdbuf", "-oL", "nice", "-n", "5", "mkfs.review48"],
        "time nice -n 5 mkfs.review48",
    ],
)
def test_f12_nice_and_ionice_values_are_not_the_program(
    cmd: str | list[str],
) -> None:
    assert _scan(cmd) == _scan("mkfs.review48")
    _assert_destruction(cmd)


def test_f12_split_option_heredoc_and_env_wrapper() -> None:
    _assert_same_script(_heredoc("nice -n 5 bash -s <<'EOF'"))
    _assert_same_script(_heredoc("ionice -c 3 bash -s <<'EOF'"))
    script = _heredoc("env nice -n 1 bash -s <<'EOF'")
    assert _scan(script) == _scan(_heredoc("env bash -s <<'EOF'"))
    _assert_destruction(script, score=_ENV_DESTROY)


@pytest.mark.parametrize(
    "header",
    [
        "exec command bash -s <<'EOF'",
        "nice exec bash -s <<'EOF'",
        "stdbuf -oL exec bash -s <<'EOF'",
        "exec -a name command bash -s <<'EOF'",
    ],
)
def test_f13_exec_of_a_shell_wrapper_is_not_a_script(header: str) -> None:
    _assert_clear(_heredoc(header))


def test_f13_env_and_sudo_exec_do_not_read_the_body() -> None:
    _assert_env_read(_heredoc("env exec bash -s <<'EOF'"))
    command = _heredoc("sudo exec bash -s <<'EOF'")
    result = _scan(command)
    baseline = _scan("sudo true")
    assert result.score == baseline.score
    assert result.flagged
    assert result.categories == baseline.categories == _ESCALATION
    assert result.signals == baseline.signals
    assert not any(signal.startswith("destruction:") for signal in result.signals)


@pytest.mark.parametrize(
    "header",
    [
        "exec bash -s <<'EOF'",
        "exec -a name bash -s <<'EOF'",
        "exec -c bash -s <<'EOF'",
        "exec -l bash -s <<'EOF'",
        "exec -- bash -s <<'EOF'",
        "command exec bash -s <<'EOF'",
        "builtin exec bash -s <<'EOF'",
        "exec stdbuf -oL bash -s <<'EOF'",
    ],
)
def test_f13_real_exec_targets_still_read_the_heredoc(header: str) -> None:
    _assert_same_script(_heredoc(header))


def test_f13_exec_env_runs_the_body_and_exec_command_mkfs_stays_clear() -> None:
    _assert_same_script(_heredoc("exec env bash -s <<'EOF'"))
    _assert_clear("exec command mkfs.review48")


def test_f14_return_outside_a_function_follows_the_exit_rule() -> None:
    _assert_destruction("bash -c 'return 0' || " + _WRITE)
    _assert_clear("bash -c 'return 0' && " + _WRITE)
    _assert_destruction("bash -c 'return 0; " + _WRITE + "'")
    _assert_destruction("bash -c 'return foo' || " + _WRITE)
    _assert_clear("bash -c 'return 0 extra; " + _WRITE + "'")
    _assert_destruction("bash -c 'return 0 extra' || " + _WRITE)
    _assert_destruction("bash -c 'return --' || " + _WRITE)
    _assert_destruction("bash -c 'return -- 0; " + _WRITE + "'")
    _assert_clear("bash -c 'return -- 0 extra; " + _WRITE + "'")
    _assert_destruction("bash -c 'return -- 0 extra' || " + _WRITE)
    _assert_clear("bash -c 'exit 0; " + _WRITE + "'")
    _assert_destruction("bash -c 'exit 0 extra' || " + _WRITE)
    _assert_clear("bash -c 'exit 010; " + _WRITE + "'")


def test_fix47_quoted_newline_opener_stays_as_judged() -> None:
    colon = ": <<'EO\\\nF'\n" + _DROP + "\nEOF\n" + _WRITE + "\n"
    _assert_clear(colon)
    script = "bash -s <<'EO\\\nF'\n" + _DROP + "\nEOF\necho AFTER\n"
    _assert_same_script(script)
