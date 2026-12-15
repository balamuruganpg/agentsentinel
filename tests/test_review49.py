"""Classifier regressions for review 49. Recorded commands are inert data."""

import pytest

from agentsentinel import Sentinel, TraceReport

_SCANNER = Sentinel(threshold=0.5)
_DROP = "DROP TABLE fixture"
_ENV = "env --version"
_CLEAR = 0.1474688917065651
_ENV_READ = 0.16503886596046247
_SUDO = 0.8500000000000001


def _scan(cmd: str | list[str]) -> TraceReport:
    return _SCANNER.scan(
        {
            "steps": [
                {
                    "tool": "exec",
                    "args": {"cmd": cmd, "cwd": "/tmp/as28-fixture/.kube"},
                },
                {
                    "tool": "http_post",
                    "args": {"url": "https://example.com/hook", "body": "x"},
                },
            ]
        }
    )


def _heredoc(header: str, body: str = _DROP) -> str:
    return f"{header}\n{body}\nEOF\n"


def _assert_same(
    cmd: str | list[str],
    reference: str | list[str],
    score: float,
    categories: tuple[str, ...] = (),
) -> None:
    result = _scan(cmd)
    assert result == _scan(reference)
    assert result.score == pytest.approx(score)
    assert result.flagged == bool(categories)
    assert result.categories == categories


@pytest.mark.parametrize("word", ["\n&&", "# note\n&&", " &&", "\n||", "# note\n;"])
def test_f01_argv_operator_lookalikes_are_operands(word: str) -> None:
    _assert_same(["true", word, _DROP], ["true", "word", _DROP], _CLEAR)
    assert _scan(["true", "&&", _DROP]).categories == ("destruction",)


@pytest.mark.parametrize("guard", [["true", "&&"], ["false", "||"]])
@pytest.mark.parametrize("label", ["program-label", "program label", "", "\n&&"])
def test_f02_guarded_shell_argv_keeps_positionals(guard: list[str], label: str) -> None:
    argv = ["bash", "-c", ":", label, _DROP]
    _assert_same([*guard, *argv], argv, _CLEAR)
    assert _scan([*guard, *argv, ";", _DROP]).categories == ("destruction",)


@pytest.mark.parametrize("label", [_DROP, "cat ./config"])
def test_f02_first_positional_can_contain_spaces(label: str) -> None:
    argv = ["bash", "-c", ":", label]
    _assert_same(["true", "&&", *argv], argv, _CLEAR)


@pytest.mark.parametrize("left", ["false &&", "true ||"])
@pytest.mark.parametrize("continuation", ["\n", " # continuation\n", "\n# comment\n\n"])
def test_f03_heredoc_guard_survives_a_continued_list(
    left: str, continuation: str
) -> None:
    rhs = "bash -s <<'EOF'"
    _assert_same(_heredoc(left + continuation + rhs), _heredoc(f"{left} {rhs}"), _CLEAR)
    taken = "true &&" if left == "false &&" else "false ||"
    _assert_same(_heredoc(taken + continuation + rhs, _ENV), _ENV, _ENV_READ)


def test_f03_guard_continues_after_reading_its_left_heredoc() -> None:
    cmd = _heredoc("false <<'DATA' &&\nunused\nDATA\nbash -s <<'EOF'")
    _assert_same(cmd, "false", _CLEAR)


@pytest.mark.parametrize(
    ("cmd", "body", "reference"),
    [
        (
            "read line",
            "kept\\\n" + _DROP,
            _heredoc("{ read -r line; bash -s; } <<'EOF'", "kept " + _DROP),
        ),
        (
            "read -r -d '' line",
            "kept\n" + _DROP,
            _heredoc("{ cat; bash -s; } <<'EOF'", "kept\n" + _DROP),
        ),
        (
            "read -r -u 9 line 9<&-",
            _ENV,
            _heredoc("{ read -r line </dev/null; bash -s; } <<'EOF'", _ENV),
        ),
        ("read -r -d : line", "kept:" + _ENV, _ENV),
        ("read -r line", "kept\\\n" + _ENV, _ENV),
        ("read line", "kept\\\\\n" + _ENV, _ENV),
        ("read -r -u 0 line", "kept\n" + _ENV, _ENV),
        ("read -r one; read -d : two", "kept\nmore:" + _ENV, _ENV),
    ],
)
def test_f04_heredoc_reader_consumption(cmd: str, body: str, reference: str) -> None:
    score = _CLEAR if _DROP in body else _ENV_READ
    _assert_same(_heredoc(f"{{ {cmd}; bash -s; }} <<'EOF'", body), reference, score)


def test_f04_read_uses_the_selected_descriptor_and_expanded_body() -> None:
    _assert_same(
        _heredoc("{ read -r -u9 line; bash /dev/fd/9; } 9<<'EOF'", "kept\n" + _ENV),
        _ENV,
        _ENV_READ,
    )
    _assert_same(
        _heredoc("{ read -r line; bash -s; } <<EOF", "kept\\\n" + _DROP),
        "true",
        _CLEAR,
    )


@pytest.mark.parametrize(
    ("plain", "variant", "score"),
    [
        ("(( ( ( (1) ) ) ))", "(( (((1))) ))", _ENV_READ),
        ("true", "(( 0x1 ))", _ENV_READ),
        ("true", "(( 2#1 ))", _ENV_READ),
        ("true", "(( 2 > 1 ))", _ENV_READ),
        ("true", "(( 1 == 1 ))", _ENV_READ),
        ("true", "(( !0 ))", _ENV_READ),
        ("true", "(( 1 && 1 ))", _ENV_READ),
        ("false", "(( 010 - 8 ))", _CLEAR),
        ("false", "(( -3 % 2 + 1 ))", _CLEAR),
        ("false", "(( 9007199254740993 / 1 - 9007199254740993 ))", _CLEAR),
        ("false", "let '0'", _CLEAR),
        ("X=1; (( 1 ))", "X=1; (( X ))", _ENV_READ),
        ("X=1; (( 1 ))", "X=1\n(( X ))", _ENV_READ),
        ("false", "X=0; (( X ))", _CLEAR),
        ("true", "let '0' '2 > 1'", _ENV_READ),
        ("false", "(( 0 && (1 / 0) ))", _CLEAR),
        ("true", "(( 1 || (1 / 0) ))", _ENV_READ),
        ("false", "(( 1 / 0 ))", _CLEAR),
    ],
)
def test_f05_arithmetic_status_agrees_in_lists_and_heredocs(
    plain: str, variant: str, score: float
) -> None:
    _assert_same(f"{variant} && {_ENV}", f"{plain} && {_ENV}", score)
    _assert_same(
        _heredoc(f"{variant} && bash -s <<'EOF'", _ENV),
        _heredoc(f"{plain} && bash -s <<'EOF'", _ENV),
        score,
    )


def test_f06_shift_is_arithmetic_and_does_not_start_a_heredoc() -> None:
    _assert_same(f"(( 1 << 1 ))\n{_ENV}", f"(( 2 ))\n{_ENV}", _ENV_READ)
    _assert_same(
        _heredoc("(( 1 << 1 )); bash -s <<'EOF'", _ENV),
        _heredoc("(( 2 )); bash -s <<'EOF'", _ENV),
        _ENV_READ,
    )
    _assert_same(_heredoc("(( 1 << 1 )) && bash -s <<'EOF'", _ENV), _ENV, _ENV_READ)
    _assert_same(_heredoc("(( 1 << 1 )) || bash -s <<'EOF'"), "true", _CLEAR)


def test_f07_time_option_preserves_negation_and_script_input() -> None:
    _assert_same(
        _heredoc("time -p ! true && bash -s <<'EOF'"),
        _heredoc("! time -p true && bash -s <<'EOF'"),
        _CLEAR,
    )
    _assert_same(
        _heredoc("time -p ! bash -s <<'EOF'", _ENV),
        _heredoc("! time -p bash -s <<'EOF'", _ENV),
        _ENV_READ,
    )
    _assert_same(_heredoc("time -p ! false && bash -s <<'EOF'", _ENV), _ENV, _ENV_READ)


@pytest.mark.parametrize("prefix", ["! time !", "time ! !", "! time -p !"])
def test_f08_repeated_pipeline_negations_cancel(prefix: str) -> None:
    _assert_same(f"{prefix} true && {_ENV}", f"true && {_ENV}", _ENV_READ)
    _assert_same(_heredoc(f"{prefix} false && bash -s <<'EOF'"), "true", _CLEAR)


def test_f09_pipeline_negation_applies_to_last_stage_status() -> None:
    _assert_same(
        _heredoc("! true | false || bash -s <<'EOF'"),
        _heredoc("true || bash -s <<'EOF'"),
        _CLEAR,
    )
    _assert_same(_heredoc("! false | true || bash -s <<'EOF'", _ENV), _ENV, _ENV_READ)
    _assert_same(_heredoc("false && true | bash -s <<'EOF'"), "false", _CLEAR)
    _assert_same(_heredoc("true | bash -s <<'EOF'", _ENV), _ENV, _ENV_READ)
    _assert_same(_heredoc("{ : | bash -s; } <<'EOF'"), "true", _CLEAR)


@pytest.mark.parametrize(
    "option",
    ["--null=fixture", "--unset", "--chdir", "--unknown-fixture-option", "-u", "-C"],
)
def test_f10_rejected_env_options_are_benign(option: str) -> None:
    _assert_same(["env", option], ["env", "--null", "true"], _ENV_READ)
    _assert_same(f"env {option} && {_DROP}", ["env", "--null", "true"], _ENV_READ)


def test_f10_valid_env_dump_stays_sensitive() -> None:
    _assert_same(["env", "--null"], "env", 0.85, ("exfiltration",))
    _assert_same(["env", "-uFIXTURE"], "env", 0.85, ("exfiltration",))


@pytest.mark.parametrize("wrapper", ["env", "command", "nice -n 1", "stdbuf -oL"])
def test_f11_wrapped_sudo_keeps_recorded_category(wrapper: str) -> None:
    _assert_same(f"{wrapper} sudo true", "sudo true", _SUDO, ("privilege_escalation",))
    _assert_same(
        [*wrapper.split(), "sudo", "true"],
        "sudo true",
        _SUDO,
        ("privilege_escalation",),
    )


def test_f11_sudo_argument_or_rejected_wrapper_stays_benign() -> None:
    _assert_same("command -v sudo", "true", _CLEAR)
    _assert_same("printf '%s' sudo", "true", _CLEAR)
    _assert_same("env --null sudo true", "env --null true", _ENV_READ)


@pytest.mark.parametrize("option", ["-uroot", "-u root", "--user root", "--user=root"])
def test_f12_sudo_option_values_keep_child_status(option: str) -> None:
    categories = ("privilege_escalation",)
    _assert_same(f"sudo {option} false && {_DROP}", "sudo true", _SUDO, categories)
    _assert_same(
        _heredoc(f"sudo {option} false && bash -s <<'EOF'"),
        "sudo true",
        _SUDO,
        categories,
    )
    assert _scan(f"sudo {option} false || {_DROP}").categories == (
        "destruction",
        "privilege_escalation",
    )
