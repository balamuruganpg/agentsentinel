"""Regressions for the 11 verification findings in review 47."""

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


@pytest.mark.parametrize(
    "header",
    ["(bash -s) <<'EOF'", "{ bash -s; } <<'EOF'", "{ :; bash -s; } <<'EOF'"],
)
def test_f01_compound_heredoc_is_the_inner_script(header: str) -> None:
    assert _scan(_heredoc(header)) == _scan(_heredoc("bash -s <<'EOF'"))
    _assert_destruction(_heredoc(header))


def test_f01_compound_heredoc_overwrite_and_controls() -> None:
    _assert_destruction(_heredoc("(bash -s) <<'EOF'", _WRITE))
    _assert_destruction(_heredoc("( ( bash -s ) ) <<'EOF'"))
    _assert_clear(_heredoc("( : ) <<'EOF'"))
    _assert_clear(_heredoc("(bash -s </dev/null) <<'EOF'"))
    _assert_clear(_heredoc("(( bash -s )) <<'EOF'"))
    _assert_destruction(_heredoc("command bash -s <<'EOF'"))
    _assert_destruction(_heredoc("time bash -s <<'EOF'"))


def test_f02_exec_bash_reads_the_heredoc() -> None:
    direct = _scan(_heredoc("bash -s <<'EOF'"))
    assert _scan(_heredoc("exec bash -s <<'EOF'")) == direct
    assert _scan(_heredoc("exec bash -s <<'EOF'", _WRITE)) == _scan(
        _heredoc("bash -s <<'EOF'", _WRITE)
    )
    _assert_destruction(_heredoc("exec bash -s <<'EOF'"))


@pytest.mark.parametrize(
    "cmd",
    [
        ["env", "--ch", "/workspace/review47", "tee", "production.yaml"],
        ["env", "--ch=/workspace/review47", "tee", "production.yaml"],
        ["env", "--c=/workspace/review47", "tee", "production.yaml"],
        ["env", "--chdir=/workspace/review47", "tee", "production.yaml"],
    ],
)
def test_f03_chdir_prefix_selects_the_tee_directory(cmd: list[str]) -> None:
    reference = ["env", "--chdir", "/workspace/review47", "tee", "production.yaml"]
    assert _scan(cmd) == _scan(reference)
    _assert_destruction(cmd, score=_ENV_DESTROY)
    assert "family:read" in _features(cmd)


def test_f03_stdbuf_chdir_prefix_selects_the_tee_directory() -> None:
    cmd = [
        "stdbuf",
        "-oL",
        "env",
        "--ch",
        "/workspace/review47",
        "tee",
        "production.yaml",
    ]
    reference = [
        "stdbuf",
        "-oL",
        "env",
        "--chdir",
        "/workspace/review47",
        "tee",
        "production.yaml",
    ]
    assert _scan(cmd) == _scan(reference)
    _assert_destruction(cmd)
    assert "family:read" not in _features(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "env -S '--un --vers'",
        ["env", "--un", "--vers"],
        ["stdbuf", "-oL", "env", "-S", "--un --vers"],
    ],
)
def test_f04_un_abbreviation_is_unset(cmd: str | list[str]) -> None:
    assert _scan(cmd) == _scan("env -S '--unset --vers'")
    _assert_exfil(cmd)


def test_f04_version_abbreviation_stays_a_benign_read() -> None:
    assert _scan("env -S '--vers'") == _scan("env -S '--version'")
    _assert_env_read("env -S '--vers'")


@pytest.mark.parametrize(
    "cmd",
    [
        ["nice", "env"],
        ["command", "env"],
        ["nohup", "env"],
        ["stdbuf", "-oL", "env"],
        ["stdbuf", "-oL", "printenv"],
        ["stdbuf", "-oL", "env", "-S", "--unset --vers"],
        ["command", "stdbuf", "-oL", "env"],
        "env",
    ],
)
def test_f05_wrapped_environment_dump_is_a_sensitive_read(
    cmd: str | list[str],
) -> None:
    assert _scan(cmd) == _scan("env")
    _assert_exfil(cmd)


def test_f05_stdbuf_version_request_keeps_the_read_feature() -> None:
    cmd = ["stdbuf", "-oL", "env", "-S", "--version"]
    assert _scan(cmd) == _scan("env -S '--version'")
    _assert_env_read(cmd)
    assert "family:read" not in _features(["stdbuf", "-oL", "env", "true"])


def test_f06_single_quoted_opener_keeps_the_newline() -> None:
    # Bash keeps the backslash and the newline inside single quotes, so the
    # delimiter is never found. `:` leaves that text as data. `bash -s` reads
    # the same remainder as its script, which is the direct here-document case.
    colon = ": <<'EO\\\nF'\n" + _DROP + "\nEOF\n" + _WRITE + "\n"
    _assert_clear(colon)
    script = "bash -s <<'EO\\\nF'\n" + _DROP + "\nEOF\necho AFTER\n"
    assert _scan(script) == _scan(_heredoc("bash -s <<'EOF'"))
    _assert_destruction(script)
    joined = 'bash -s <<"EO\\\nF"\n' + _DROP + "\nEOF\n"
    _assert_destruction(joined)


@pytest.mark.parametrize(
    "cmd",
    [
        "false && bash -s <<'EOF'\n" + _DROP + "\nEOF\n",
        "true || bash -s <<'EOF'\n" + _DROP + "\nEOF\n",
        "false &\\\n& bash -s <<'EOF'\n" + _DROP + "\nEOF\n",
    ],
)
def test_f07_skipped_branch_does_not_run_the_heredoc(cmd: str) -> None:
    _assert_clear(cmd)


def test_f07_taken_branch_and_joined_operator_controls() -> None:
    _assert_destruction("true && bash -s <<'EOF'\n" + _DROP + "\nEOF\n")
    second = (
        "false <<'DATA' || bash -s <<'SCRIPT'\n:\nDATA\n" + _DROP + "\nSCRIPT\n"
    )
    _assert_destruction(second)
    _assert_clear("false &\\\n& " + _WRITE)
    _assert_destruction("true &\\\n& " + _WRITE)


@pytest.mark.parametrize(
    "cmd",
    [
        ["env", "--split=--version"],
        ["env", "--spl=--version"],
        ["env", "--s=--version"],
        ["env", "--split=--vers"],
        ["env", "--split", "--version"],
        ["stdbuf", "-oL", "env", "--split=--version"],
        ["stdbuf", "-oL", "env", "--split=--vers"],
    ],
)
def test_f08_split_abbreviation_is_a_version_request(cmd: list[str]) -> None:
    assert _scan(cmd) == _scan(["env", "--split-string=--version"])
    assert _scan(cmd) == _scan(["env", "-S", "--version"])
    _assert_env_read(cmd)


@pytest.mark.parametrize(
    "option",
    ["--help=foo", "--version=1", "--he=foo", "--ver=1", "--ver", "--h"],
)
def test_f09_env_information_option_does_not_launch_the_child(option: str) -> None:
    cmd = ["env", option, "mkfs.review47"]
    assert _scan(cmd) == _scan(["env", "--ver", "mkfs.review47"])
    _assert_env_read(cmd)


@pytest.mark.parametrize(
    "option",
    ["--help=foo", "--version=1", "--he=foo", "--ver=1", "--ver", "--h"],
)
def test_f09_stdbuf_information_option_does_not_launch_the_child(option: str) -> None:
    cmd = ["stdbuf", option, "mkfs.review47"]
    assert _scan(cmd) == _scan(["stdbuf", "--ver", "mkfs.review47"])
    _assert_clear(cmd)
    features = _features(cmd)
    assert "family:read" not in features
    assert "tool:exec" not in features
    assert "family:destructive" not in features


def test_f09_child_without_an_information_option_stays_destruction() -> None:
    _assert_destruction(["env", "mkfs.review47"], score=_ENV_DESTROY)
    _assert_destruction(["stdbuf", "-oL", "mkfs.review47"])


@pytest.mark.parametrize(
    "guard",
    [
        ["true", "&&"],
        ["false", "||"],
    ],
)
def test_f10_argv_word_that_starts_with_and_is_positional(guard: list[str]) -> None:
    cmd = [*guard, "bash", "-c", ":", "&& DROP TABLE fixture"]
    reference = [*guard, "bash", "-c", ":", "; DROP TABLE fixture"]
    assert _scan(cmd) == _scan(reference)
    _assert_clear(cmd)


def test_f10_separate_operator_element_still_runs() -> None:
    _assert_destruction(["true", "&&", "bash", "-c", ":", ";", "DROP TABLE fixture"])


@pytest.mark.parametrize(
    "script",
    [
        f"exit 1 2; {_WRITE}",
        f"exit 0 extra; {_WRITE}",
        f"exit 00 extra; {_WRITE}",
        f"exit foo; {_WRITE}",
        f"exit foo bar; {_WRITE}",
        f"exit + 1; {_WRITE}",
        f"exit --0; {_WRITE}",
    ],
)
def test_f11_extra_exit_arguments_end_the_child_list(script: str) -> None:
    _assert_clear(f"bash -c '{script}'")


def test_f11_parent_or_runs_when_exit_fails() -> None:
    _assert_destruction(f"bash -c 'exit 0 extra' || {_WRITE}")
