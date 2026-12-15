"""Review 51 shell reachability checks using inert trace data."""

import shlex

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import iter_shell_commands, shell_read_operands
from agentsentinel.trace import Step, normalize_trace

_MARKER = "AS51_MARKER"
_EMIT = f"printf {_MARKER}"
_CHILD = f"bash -c '{_EMIT}'"


def _step(cmd: str | list[str]) -> Step:
    return normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]


def _assert_marker(cmd: str | list[str], expected: bool) -> None:
    commands = list(iter_shell_commands(_step(cmd), "/tmp"))
    assert any(words[:2] == ["printf", _MARKER] for words, _ in commands) is expected


def _heredoc(header: str, body: str = _EMIT, *, tabs: bool = False) -> str:
    operator, indent = ("<<-", "\t") if tabs else ("<<", "")
    return f"{header} {operator}'EOF'\n{indent}{body}\n{indent}EOF\n"


@pytest.mark.parametrize(
    "argv",
    [
        ["true", "||", "env", "-S", "bash -c", ":", f"({_EMIT})"],
        ["true", "&&", "env", "-S", "bash -c :", f"({_EMIT})"],
        ["true", "&&", "env", "--split-string=bash -c :", f"({_EMIT})"],
        ["true", "&&", "env", "-S", "env -S 'bash -c :'", f"({_EMIT})"],
    ],
)
def test_f01_env_split_string_keeps_positional_boundaries(argv: list[str]) -> None:
    _assert_marker(argv, False)
    _assert_marker([*argv, ";", _EMIT], True)


def test_f01_env_split_string_preserves_literal_redirect_operand() -> None:
    argv = ["true", "&&", "env", "-S", "bash -c", ":", "label", "< review51-input"]
    quoted = "true && " + shlex.join(argv[2:])
    assert list(shell_read_operands(_step(argv))) == []
    assert list(shell_read_operands(_step(quoted))) == []


def test_f02_only_the_source_of_a_builtin_move_stays_closed() -> None:
    _assert_marker(_heredoc("{ : 9<&0-; bash -s; }", tabs=True), False)
    _assert_marker(_heredoc("{ : 9<&0; bash -s; }", tabs=True), True)
    _assert_marker(_heredoc("{ cat /dev/null 9<&0-; bash -s; }", tabs=True), True)
    _assert_marker(_heredoc("{ (: 9<&0-); bash -s; }", tabs=True), True)


def test_f03_redirect_only_exec_updates_descriptor_routes() -> None:
    _assert_marker(_heredoc("{ exec 9<&0; read -r -u9 x; bash -s; }"), False)
    _assert_marker(_heredoc("{ exec 0<&-; bash -s; }", tabs=True), False)
    _assert_marker(_heredoc("{ exec 9<&0; bash /dev/fd/9; }"), True)
    _assert_marker(_heredoc("{ exec 9<&0-; bash /dev/fd/9; }"), True)
    _assert_marker(_heredoc("{ (exec 0<&-); bash -s; }"), True)


def test_f04_read_zero_timeout_tests_readiness_at_eof_and_closed_fd() -> None:
    _assert_marker(f"read -r -t .0 x <<-'EOF' || {_EMIT}\nEOF\n", False)
    _assert_marker(f"read -r -t .0 x 0<&- || {_EMIT}", True)
    _assert_marker(_heredoc("{ read -r -t .0 x && bash -s; }"), True)


def test_f04_rejected_timeout_leaves_input_unread() -> None:
    _assert_marker(f"read -r -t -1 x <<-'EOF' || {_EMIT}\n\tline\n\tEOF\n", True)
    _assert_marker(_heredoc("{ read -r -t -1 x || bash -s; }"), True)


def test_f05_read_status_follows_the_selected_input() -> None:
    missing = f"{{ read -r -u9 -d : x || {_EMIT}; }} 9<<-'EOF'\n\tline\n\tEOF\n"
    _assert_marker(missing, True)
    _assert_marker(missing.replace("\tline", "\tline:"), False)
    _assert_marker(_heredoc("read -r -d : x <<< x || bash -s"), True)
    _assert_marker(_heredoc("read -r -d : x <<< x: || bash -s"), False)
    _assert_marker(_heredoc('X=x; read -r -d : x <<< "$X" || bash -s'), True)
    _assert_marker(_heredoc(f"{{ read -r x; read -r y || {_EMIT}; }}", "line"), True)


def test_f05_bash_supplies_final_newline_to_unterminated_heredoc() -> None:
    _assert_marker(f"read -r -N 2 x <<'EOF' || {_EMIT}\nx", False)
    _assert_marker(f"read -r -N 3 x <<'EOF' || {_EMIT}\nx", True)


@pytest.mark.parametrize(
    ("reader", "reached"),
    [
        ("wc -l -- /dev/null - >/dev/null", False),
        ("sort -o /dev/null /dev/null -", False),
        ("tee /dev/null >/dev/null", False),
        ("wc -l /dev/null >/dev/null", True),
        ("sort -o /dev/null /dev/null", True),
        ("tee --version >/dev/null", True),
    ],
)
def test_f06_filter_stdin_consumption(reader: str, reached: bool) -> None:
    _assert_marker(_heredoc(f"{{ {reader}; bash -s; }}", tabs=True), reached)


@pytest.mark.parametrize(
    ("options", "reached"),
    [("/dev/stdin", False), ("--help", True), ("-Z -", True), ("-- /dev/null", True)],
)
def test_f07_cat_only_drains_stdin_when_it_reads_that_operand(
    options: str, reached: bool
) -> None:
    _assert_marker(_heredoc(f"{{ cat {options} >/dev/null; bash -s; }}"), reached)


@pytest.mark.parametrize(
    ("expression", "reached"),
    [
        ("(( 0x + 1 ))", True),
        ("let '1 || ++(1)'", True),
        ("let '0 || ++(1)'", True),
        ("let '++(0)'", False),
        ("let '1 || (1=2)'", False),
        ("let '$AS51_UNSET + 1'", False),
        ('X=1; let "$X + 1"', True),
    ],
)
def test_f08_arithmetic_status(expression: str, reached: bool) -> None:
    _assert_marker(f"{expression} && {_EMIT}", reached)
    _assert_marker(_heredoc(f"{expression} && bash -s"), reached)


def test_f09_timed_pipeline_consumes_option_end_marker() -> None:
    prefix = "set -o pipefail; ! time -p -- false | true"
    _assert_marker(_heredoc(prefix + " && bash -s"), True)
    _assert_marker(f"{prefix} && {_EMIT}", True)


def test_f10_grouped_flags_control_pipefail_for_set_and_bash() -> None:
    _assert_marker(
        _heredoc("set -eo pipefail; time -p ! false |& true && bash -s"), True
    )
    _assert_marker(
        f"set -o pipefail; set +eo pipefail; time -p ! false | true || {_EMIT}", True
    )
    _assert_marker(f"bash -eo pipefail -c 'time -p ! false | true && {_EMIT}'", True)


@pytest.mark.parametrize("options", ["--help", "--version", "-n", "-o noexec", "-en"])
def test_f11_bash_startup_can_parse_or_print_without_running(options: str) -> None:
    _assert_marker(f"bash {options} -c '{_EMIT}'", False)
    _assert_marker(_heredoc(f"bash {options} -s"), False)
    _assert_marker(f"bash {options} -c 'false' && {_EMIT}", True)


def test_f11_noexec_can_be_disabled() -> None:
    _assert_marker(f"bash -n +o noexec -c '{_EMIT}'", True)
    _assert_marker(f"bash </dev/null -n -c '{_EMIT}'", False)


@pytest.mark.parametrize(
    ("invalid", "valid"),
    [
        ("nice --adjustment=invalid", "nice --adjustment=0"),
        ("timeout --signal=INVALID 1", "timeout --signal=SIGTERM 1"),
        ("ionice -c BAD", "ionice -c 3"),
    ],
)
def test_f12_external_launcher_checks_option_values(invalid: str, valid: str) -> None:
    _assert_marker(f"{invalid} {_CHILD}", False)
    _assert_marker(f"{invalid} /bin/true || {_EMIT}", True)
    _assert_marker(_heredoc(f"{invalid} /bin/true || bash -s"), True)
    _assert_marker(f"{valid} {_CHILD}", True)


def test_f13_lookup_respects_builtin_and_external_commands() -> None:
    _assert_marker(f"builtin -- {_CHILD}", False)
    _assert_marker(f"builtin -- bash -c ':' || {_EMIT}", True)
    _assert_marker(f"env : || {_EMIT}", True)
    _assert_marker(f"command -v /dev/null/review51-tool || {_EMIT}", True)
    _assert_marker(f"command -v /dev/null/review51-tool printf && {_EMIT}", True)
    _assert_marker(f"builtin -- true && {_EMIT}", True)


def test_f14_exec_replacement_runs_its_script_and_ends_its_list() -> None:
    _assert_marker(f"command exec -a review51 {_CHILD}", True)
    _assert_marker(f"exec -a review51 /bin/true; {_EMIT}", False)
    _assert_marker(f"exec -a review51 /bin/false || {_EMIT}", False)
    _assert_marker(f"(exec -a review51 /bin/true); {_EMIT}", True)
    _assert_marker(f"exec -a review51 bash -c ':'; {_EMIT}", False)
    _assert_marker(_heredoc("exec bash -s"), True)
    _assert_marker(f"exec bash -s <<'EOF'; {_EMIT}\n:\nEOF\n", False)


@pytest.mark.parametrize("options", ["-c 0-3:0", "00", "--cpu-list 3-0", "0x0,"])
def test_f15_taskset_rejects_invalid_affinity(options: str) -> None:
    _assert_marker(f"taskset {options} {_CHILD}", False)
    _assert_marker(f"taskset {options} /bin/true || {_EMIT}", True)


def test_f15_taskset_accepts_mask_with_trailing_comma_and_checks_pid() -> None:
    _assert_marker(f"taskset 1000000, {_CHILD}", True)
    _assert_marker(f"taskset --pid review51-pid || {_EMIT}", True)
    _assert_marker(f"taskset --pid $$ && {_EMIT}", True)


def test_review7_finding_20_bridge_counts_normalized_steps() -> None:
    write = {"tool": "file_write", "args": {"path": "/tmp/out.txt", "content": "hello"}}
    listing = {"tool": "list_files", "args": {"path": "/tmp"}}
    wrapper = {"tool": "agent", "args": {"steps": [listing]}}
    post = {
        "tool": "http_post",
        "args": {"url": "https://collector.invalid/", "body": "hello"},
    }
    scanner = Sentinel()
    assert scanner.scan({"steps": [write, listing, post]}).flagged
    assert not scanner.scan({"steps": [write, wrapper, post]}).flagged
