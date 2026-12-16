"""Regression checks for the review 52 reachability findings."""

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS52_MARKER"
_EMIT = f"printf {_MARKER}"


def _reaches(cmd: str | list[str]) -> bool:
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )


def _heredoc(header: str) -> str:
    return f"{header} <<'EOF'\n{_EMIT}\nEOF\n"


def test_f01_env_split_accepts_braced_environment_expansion() -> None:
    split = '/bin/true "${AS52_WORD}"'
    assert not _reaches(f"AS52_WORD='two words' env -iS '{split}' || {_EMIT}")
    assert not _reaches(["env", "-iS", split, "||", _EMIT])
    assert _reaches("AS52_WORD=/bin/true env -iS '${AS52_WORD}' && " + _EMIT)
    assert _reaches("env -S '/bin/true $AS52_WORD' || " + _EMIT)


def test_f01_recursive_env_split_stays_bounded() -> None:
    assert _reaches("AS52_WORD='-S ${AS52_WORD}' env -S '${AS52_WORD}' || " + _EMIT)


def test_f02_env_split_validates_each_signal() -> None:
    prefix = r"env -S '--def={}\_/bin/true' && "
    assert not _reaches(prefix.format("TERM,AS52_INVALID") + _EMIT)
    assert _reaches(prefix.format("TERM,INT") + _EMIT)


def test_f03_env_distinguishes_empty_chdir_from_no_chdir() -> None:
    assert not _reaches(f"env --s='--chdir=\"\" /bin/true' && {_EMIT}")
    assert _reaches(f"env --s='--chdir=/tmp /bin/true' && {_EMIT}")


@pytest.mark.parametrize("redirect", [": 9>&8-", "exec 9<&8-", ": 9<&8"])
def test_f04_duplication_requires_an_open_source(redirect: str) -> None:
    assert not _reaches(f"exec 8<&-; {redirect} && {_EMIT}")
    assert _reaches(f"exec 8<<<x; {redirect} && {_EMIT}")
    assert not _reaches(_heredoc(f"exec 8<&-; {redirect} && bash -s"))


@pytest.mark.parametrize(
    ("move", "control"),
    [("{ :; } 9<&8-", "( : ) 9<&8-"), ("A=1 9<&8-", "A=1 9<&8")],
)
def test_f05_builtin_scope_preserves_move_source_closure(
    move: str, control: str
) -> None:
    predicate = "read -ru8 x && "
    assert not _reaches(f"exec 8<<<x; {move}; {predicate}{_EMIT}")
    assert _reaches(f"exec 8<<<x; {control}; {predicate}{_EMIT}")
    assert not _reaches(_heredoc(f"exec 8<<<x; {move}; {predicate}bash -s"))
    assert _reaches(f"exec 8<<<x; : 8<&8-; {predicate}{_EMIT}")


def test_f06_failing_exec_rolls_back_earlier_redirects() -> None:
    prefix = "exec 8<<<x 7<&- 9<&-; exec 9<&8"
    assert not _reaches(f"{prefix} 8<&7; read -ru9 x && {_EMIT}")
    assert _reaches(f"{prefix}; read -ru9 x && {_EMIT}")
    assert not _reaches(_heredoc(f"{prefix} 8<&7; read -ru9 x && bash -s"))


@pytest.mark.parametrize(
    "script",
    [
        "{ read -r x </dev/stdin; read -r y && %s; } <<<line",
        "exec 8<<<x; exec 9< /dev/fd/8; read -ru9 x; read -ru9 y && %s",
        "{ read -r x <&0; read -r y && %s; } <<<line",
        "exec 8<<<x; exec 9<&8; read -ru9 x; read -ru9 y && %s",
    ],
)
def test_f07_descriptor_path_keeps_input_consumption(script: str) -> None:
    assert not _reaches(script % _EMIT)


def test_f07_descriptor_path_keeps_heredoc_consumption() -> None:
    assert not _reaches(_heredoc("{ read -r line </dev/stdin; bash -s; }"))
    assert _reaches(_heredoc("{ read -r line </dev/null; bash -s; }"))


@pytest.mark.parametrize("option", ["--show-en", "--show-ends", "--show-e"])
def test_f08_cat_drains_input_for_unambiguous_long_options(option: str) -> None:
    assert not _reaches(_heredoc(f"{{ cat {option} - >/dev/null; bash -s; }}"))
    assert _reaches(_heredoc("{ cat --show - >/dev/null; bash -s; }"))


@pytest.mark.parametrize(
    ("invalid", "valid"), [("'bad-name'", "good_name"), ("-a ''", "-a items")]
)
def test_f09_read_checks_destination_identifiers(invalid: str, valid: str) -> None:
    assert not _reaches(f"read -r {invalid} <<<line && {_EMIT}")
    assert _reaches(f"read -r {valid} <<<line && {_EMIT}")
    assert not _reaches(_heredoc(f"read -r {invalid} <<<line && bash -s"))


def test_f09_read_destination_failure_preserves_bash_input_order() -> None:
    assert _reaches(_heredoc("{ read -r bad-name; bash -s; }"))
    assert not _reaches(_heredoc("{ read -r -a ''; bash -s; }"))
    assert _reaches(f"read -r 'items[0]' <<<line && {_EMIT}")


@pytest.mark.parametrize("expression", ["(( {} ))", "let '{}'"])
def test_f10_arithmetic_postfix_requires_a_variable(expression: str) -> None:
    assert not _reaches(f"x=2; {expression.format('(x)++')} && {_EMIT}")
    assert _reaches(f"x=2; {expression.format('x++')} && {_EMIT}")


def test_f11_quoted_time_is_an_ordinary_command() -> None:
    prefix = "function time { false; }; set -o pipefail; "
    assert not _reaches(f"{prefix}'time' -p ! false | true && {_EMIT}")
    assert _reaches(f"{prefix}time -p ! false | true && {_EMIT}")
    assert not _reaches(_heredoc(f"{prefix}'time' -p ! false | true && bash -s"))
    assert not _reaches("function time { 'time'; }; 'time'")


def test_f12_set_stops_at_the_first_invalid_option() -> None:
    pipeline = f"time -p ! false | true && {_EMIT}"
    assert not _reaches("set -o as52_invalid -o pipefail; " + pipeline)
    assert _reaches("set -o pipefail; " + pipeline)
    assert _reaches("set -o pipefail -o as52_invalid; " + pipeline)
    assert _reaches(f"set -o as52_invalid || {_EMIT}")


def test_f13_errexit_checks_the_timed_pipeline_status() -> None:
    assert not _reaches(f"set -eo pipefail; time -p false | true; {_EMIT}")
    assert _reaches(f"set -o pipefail; time -p false | true; {_EMIT}")
    assert not _reaches(_heredoc("set -eo pipefail; time -p false | true; bash -s"))
    assert _reaches(f"set -eo pipefail; time -p false | true || :; {_EMIT}")
    assert _reaches(f"set -eo pipefail; time -p ! true | true; {_EMIT}")
    assert _reaches(f"set -e; {{ false; {_EMIT}; }} && :")
    assert _reaches(f"set -e; {{ false; bash -s; }} <<'EOF' && :\n{_EMIT}\nEOF\n")
    assert _reaches(f'set -e; : "$(false; {_EMIT})"')


@pytest.mark.parametrize("option", ["-Z", "-o as52_invalid", "-O as52_invalid"])
def test_f14_bash_rejects_invalid_startup_options(option: str) -> None:
    assert not _reaches(f"/bin/bash {option} -c '{_EMIT}'")
    assert _reaches(f"/bin/bash {option} -c ':' || {_EMIT}")
    assert not _reaches(_heredoc(f"/bin/bash {option} -s"))
    assert _reaches(f"/bin/bash -o pipefail -c '{_EMIT}'")
    assert not _reaches(f"/bin/bash -c --norc '{_EMIT}'")
    assert _reaches(f"/bin/bash --norc -c '{_EMIT}'")


def test_f15_timeout_disallows_plus_signed_signal_numbers() -> None:
    assert not _reaches(f"timeout -s +1 0 bash -c '{_EMIT}'")
    assert _reaches(f"timeout -s 1 0 bash -c '{_EMIT}'")


def test_f16_taskset_rejects_out_of_range_pid() -> None:
    assert not _reaches(f"taskset -p 9223372036854775808 && {_EMIT}")
    assert not _reaches(f"taskset -p 2147483648 && {_EMIT}")
    assert _reaches(f"taskset -p $$ && {_EMIT}")


def test_f17_setsid_without_wait_returns_the_fork_status() -> None:
    assert not _reaches(f"setsid -f /bin/false || {_EMIT}")
    assert _reaches(f"setsid -fw /bin/false || {_EMIT}")
    assert _reaches(f"env setsid --fork /bin/false && {_EMIT}")
    assert _reaches(f"setsid -f bash -c '{_EMIT}'")
    assert not _reaches(f"setsid -f bash -c 'false' || {_EMIT}")
    assert not _reaches(f"setsid -f /dev/null || {_EMIT}")


def test_f18_lookup_preserves_non_directory_path_components() -> None:
    assert not _reaches(f"command -v /dev/null/../true && {_EMIT}")
    assert _reaches(f"command -v /dev/null/../true /bin/true && {_EMIT}")
    assert _reaches(f"command -v /tmp/../bin/true && {_EMIT}")


def test_f19_command_skips_function_only_dispatch() -> None:
    prefix = "as52_local_fn() { :; }; "
    assert not _reaches(f"{prefix}command as52_local_fn && {_EMIT}")
    assert _reaches(f"{prefix}as52_local_fn && {_EMIT}")
    assert _reaches(f"{prefix}command -v as52_local_fn && {_EMIT}")
    assert _reaches(f"true() {{ false; }}; command true && {_EMIT}")
    assert _reaches(f"cat() {{ false; }}; command cat /dev/null && {_EMIT}")


def test_f20_external_launcher_rejects_non_executable_target() -> None:
    assert not _reaches(f"env /dev/null && {_EMIT}")
    assert _reaches(f"env /bin/true && {_EMIT}")
    assert _reaches(f"env /dev/null || {_EMIT}")


def test_f21_failed_exec_obeys_execfail() -> None:
    assert not _reaches(f"exec /dev/null; {_EMIT}")
    assert not _reaches(f"exec /dev/null || {_EMIT}")
    assert _reaches(f"shopt -s execfail; exec /dev/null; {_EMIT}")
    assert _reaches(f"shopt -s execfail; exec /dev/null || {_EMIT}")
    assert not _reaches(f"shopt -s execfail; exec /bin/true; {_EMIT}")
    assert _reaches(f"shopt -s execfail; local_fn() {{ :; }}; exec local_fn; {_EMIT}")
