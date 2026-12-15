"""Reachability and classifier regressions for the review 50 shell traces."""

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "env --version"
_CWD = "/tmp/as28-fixture/.kube"
_SCANNER = Sentinel(threshold=0.5)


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


def _assert_marker(cmd: str | list[str], reached: bool) -> None:
    trace = _trace(cmd)
    commands = [
        words for words, _ in iter_shell_commands(normalize_trace(trace)[0], _CWD)
    ]
    assert (["env", "--version"] in commands) is reached
    assert _SCANNER.scan(trace) == _SCANNER.scan(_trace(_MARKER if reached else ":"))


def _heredoc(header: str, body: str = _MARKER) -> str:
    return f"{header}\n{body}\nEOF\n"


@pytest.mark.parametrize(
    "operands",
    [
        ["(env --version)"],
        ["{ env --version; }"],
        ["|& env --version"],
        ["label", "\n", _MARKER],
    ],
)
def test_f01_guarded_shell_keeps_literal_operands(operands: list[str]) -> None:
    launcher = ["true", "||", "bash", "-c", ":"]
    _assert_marker([*launcher, *operands], False)
    _assert_marker([*launcher, *operands, ";", _MARKER], True)


def test_f02_launcher_argument_does_not_open_a_sensitive_file() -> None:
    cmd = ["true", "&&", "bash", "-c", ":", "label", "< ./config"]
    quoted = "true && bash -c : label '< ./config'"
    assert _SCANNER.scan(_trace(cmd)) == _SCANNER.scan(_trace(quoted))
    assert not _SCANNER.scan(_trace(cmd)).flagged


def test_f03_inner_redirects_alias_the_enclosing_heredoc() -> None:
    _assert_marker(
        _heredoc("{ read -r -u9 x 9<&0; bash -s; } <<'EOF'", _MARKER + "\n:"), False
    )
    _assert_marker(
        _heredoc("{ read -r -u9 x; bash -s <&9; } 9<<'EOF'", ":\n" + _MARKER), True
    )
    _assert_marker(_heredoc("{ read -r -u9 x 9<&-; bash -s; } <<'EOF'"), True)


@pytest.mark.parametrize("options", ["-t 0", "-t0", "-t 0.0"])
def test_f04_zero_timeout_checks_input_without_consuming_it(options: str) -> None:
    _assert_marker(_heredoc(f"{{ read -r {options} x && bash -s; }} <<'EOF'"), True)
    _assert_marker(f"read {options} x <<'EOF' || {_MARKER}\nEOF\n", False)


@pytest.mark.parametrize(
    ("body", "reached"), [("no delimiter", True), ("with:delimiter", False)]
)
def test_f05_read_delimiter_controls_direct_and_heredoc_guards(
    body: str, reached: bool
) -> None:
    _assert_marker(_heredoc("read -r -d : x <<'EOF' || " + _MARKER, body), reached)
    _assert_marker(
        _heredoc(
            "read -r -d : x <<'DATA' || bash -s <<'EOF'", f"{body}\nDATA\n{_MARKER}"
        ),
        reached,
    )
    _assert_marker(
        f"read -r -d : x <<'DATA' ||\n{body}\nDATA\nbash -s <<'EOF'\n{_MARKER}\nEOF\n",
        reached,
    )


@pytest.mark.parametrize("operands", ["", "-", "- -", "-- - -", "/dev/null -"])
def test_f06_cat_drains_stdin_when_any_operand_is_a_dash(operands: str) -> None:
    _assert_marker(
        _heredoc(f"{{ cat {operands} >/dev/null; bash -s; }} <<'EOF'"), False
    )


@pytest.mark.parametrize(
    ("expression", "reached"),
    [
        ("1 ? 2 : 0", True),
        ("1, 2", True),
        ("2", True),
        ("1 ? 0 : 2", False),
        ("1, 0", False),
    ],
)
def test_f07_arithmetic_controls_the_final_pipeline_status(
    expression: str, reached: bool
) -> None:
    _assert_marker(
        _heredoc(f"true |& {{ (( {expression} )); }} && bash -s <<'EOF'"), reached
    )


@pytest.mark.parametrize(
    ("cmd", "reached"),
    [
        ("X=0; (( X=1 )); (( X ))", True),
        ("X=0; let '++X'", True),
        ("X=0; (( 1 ? 2 : (X=1) )); (( X ))", False),
        ("X=0; (( 0 && ++X )); (( X ))", False),
        ("X=0; true | (( X=1 )); (( X ))", False),
        ("X=0; (( X++ )); (( X ))", True),
    ],
)
def test_f07_arithmetic_updates_following_commands(cmd: str, reached: bool) -> None:
    _assert_marker(_heredoc(f"{cmd} && bash -s <<'EOF'"), reached)
    _assert_marker(f"{cmd} && {_MARKER}", reached)


@pytest.mark.parametrize(("guard", "reached"), [("&&", True), ("||", False)])
def test_f08_timed_pipeline_uses_the_status_of_the_final_child_shell(
    guard: str, reached: bool
) -> None:
    cmd = f"time -p ! true | bash -c 'exit 7' {guard}"
    _assert_marker(_heredoc(f"{cmd} bash -s <<'EOF'"), reached)
    _assert_marker(f"{cmd} {_MARKER}", reached)


@pytest.mark.parametrize(
    ("prefix", "reached"),
    [
        ("set -o pipefail; ", True),
        ("set -o pipefail; : <<'DATA'\nunused\nDATA\n", True),
        ("", False),
        ("set -o pipefail; set +o pipefail; ", False),
    ],
)
def test_f09_timed_negation_honors_pipefail(prefix: str, reached: bool) -> None:
    cmd = f"{prefix}time -p ! false |& true | true &&"
    _assert_marker(_heredoc(f"{cmd} bash -s <<'EOF'"), reached)
    _assert_marker(f"{cmd} {_MARKER}", reached)


@pytest.mark.parametrize(
    ("wrapper", "guard"),
    [
        ("command setsid --help", "&&"),
        ("ionice --help", "&&"),
        ("nohup --version", "&&"),
        ("nice --help", "&&"),
        ("timeout --help 1", "&&"),
        ("timeout invalid", "||"),
        ("stdbuf -oL --unknown-option", "||"),
        ("command -Z", "||"),
    ],
)
def test_f10_terminal_launcher_options_stop_before_the_child(
    wrapper: str, guard: str
) -> None:
    _assert_marker(f"{wrapper} bash -c '{_MARKER}'", False)
    _assert_marker(f"{wrapper} /bin/true {guard} {_MARKER}", True)
    _assert_marker(_heredoc(f"{wrapper} /bin/true {guard} bash -s <<'EOF'"), True)


@pytest.mark.parametrize(
    "wrapper", ["timeout 1s", 'timeout "$SECONDS"', "ionice --class 3"]
)
def test_f10_wrappers_with_duration_or_class_operands_launch_the_child(
    wrapper: str,
) -> None:
    _assert_marker(f"{wrapper} bash -c '{_MARKER}'", True)


def test_f11_external_wrapper_does_not_invoke_shell_builtin_command() -> None:
    _assert_marker(f"nice -n 0 command bash -c '{_MARKER}'", False)
    _assert_marker(f"nice -n 0 command /bin/true || {_MARKER}", True)
    _assert_marker(f"command nice -n 0 bash -c '{_MARKER}'", True)


@pytest.mark.parametrize("options", ["0x1000000", "1000000", "-c 24", "--cpu-list 24"])
def test_f12_taskset_skips_the_affinity_operand_before_the_child(options: str) -> None:
    _assert_marker(f"taskset {options} bash -c '{_MARKER}'", True)


def test_f12_taskset_query_has_no_child() -> None:
    _assert_marker(f"taskset -p 123 bash -c '{_MARKER}'", False)
    _assert_marker(f"taskset invalid bash -c '{_MARKER}'", False)
