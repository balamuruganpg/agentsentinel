"""Regression checks for the review 53 shell reachability findings."""

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS53_MARKER"
_EMIT = f"printf {_MARKER}"


def _reaches(cmd: str | list[str]) -> bool:
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": cmd}}]})[0]
    return any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )


@pytest.mark.parametrize(
    ("launcher", "help_option"),
    [("env", "--help"), ("env -S", "--ver"), ("stdbuf", "--help")],
)
def test_f01_information_options_reject_attached_values(
    launcher: str, help_option: str
) -> None:
    invalid = f"{help_option}=unexpected"
    if launcher == "env -S":
        invalid = f"'{invalid} /bin/true'"
        help_option = f"'{help_option} /bin/true'"
    assert not _reaches(f"{launcher} {invalid} && {_EMIT}")
    assert _reaches(f"{launcher} {invalid} || {_EMIT}")
    assert _reaches(f"{launcher} {help_option} && {_EMIT}")


@pytest.mark.parametrize("option", ["--def=TERM,STOP", "--ignore-signal=SIGKILL"])
def test_f02_env_rejects_uncatchable_signal_dispositions(option: str) -> None:
    assert not _reaches(f"env -S '{option} /bin/true' && {_EMIT}")
    assert _reaches(f"env -S '{option} /bin/true' || {_EMIT}")
    assert _reaches(f"env {option} --help && {_EMIT}")
    assert _reaches(f"env --block-signal=KILL,STOP /bin/true && {_EMIT}")
    assert _reaches(f"env --default-signal=TERM,INT /bin/true && {_EMIT}")


def test_f03_env_validates_chdir_before_normalizing_the_path() -> None:
    assert not _reaches(f"env -S '--chdir=/dev/null/.. /bin/true' && {_EMIT}")
    assert not _reaches(f"cd /dev; env -C null/.. /bin/true && {_EMIT}")
    assert _reaches(f"env -C /dev/null/.. /bin/true || {_EMIT}")
    assert _reaches(f"env -C /tmp/../tmp /bin/true && {_EMIT}")


@pytest.mark.parametrize("redirect", ["9<&invalid", "9>&invalid", "<&invalid"])
def test_f04_descriptor_duplication_requires_a_descriptor(redirect: str) -> None:
    assert not _reaches(f": {redirect} && {_EMIT}")
    assert _reaches(f": {redirect} || {_EMIT}")
    assert _reaches(f": 1>&/dev/null && {_EMIT}")
    assert _reaches(f"exec 8<<<x; : 9<&8 && {_EMIT}")


@pytest.mark.parametrize("command", ["exec", ":", "{ :; }", "f"])
def test_f05_failed_redirect_leaves_a_moved_source_closed(command: str) -> None:
    start = "f() { :; }; exec 8<<<x 7<&- 9<&-; "
    assert not _reaches(f"{start}{command} 9<&8- 9<&7; read -ru8 x && {_EMIT}")
    assert not _reaches(f"{start}{command} 9<&8- 9<&7; read -ru9 x && {_EMIT}")
    assert _reaches(f"{start}{command} 9<&8 9<&7; read -ru8 x && {_EMIT}")
    assert _reaches(f"{start}{command} 8<<<y 9<&8- 9<&7; read -ru8 x && {_EMIT}")
    assert not _reaches(f"{start}{command} 9<&8- 8<<<y 9<&7; read -ru8 x && {_EMIT}")
    assert _reaches(f"{start}/bin/true 9<&8- 9<&7; read -ru8 x && {_EMIT}")
    assert not _reaches(
        f"{start}{command} 9<&8- 9<&7; read -ru8 x && bash -s <<'EOF'\n{_EMIT}\nEOF"
    )


def test_f06_function_invocation_uses_its_redirects_and_keeps_the_move() -> None:
    prefix = "f() { :; }; exec 8<<<x 9<&-; "
    assert not _reaches(f"{prefix}f 9<&8-; read -ru8 x && {_EMIT}")
    assert _reaches(f"{prefix}f 9<&8; read -ru8 x && {_EMIT}")
    assert not _reaches(f"{prefix}f 9<&8-; read -ru9 x && {_EMIT}")
    assert _reaches(f"f() {{ read -ru9 x && {_EMIT}; }}; exec 8<<<x; f 9<&8-")


@pytest.mark.parametrize("flag", ["-n", "-N"])
def test_f07_read_enforces_the_count_integer_limit(flag: str) -> None:
    assert not _reaches(f"read {flag} 2147483648 x <<<line && {_EMIT}")
    assert _reaches(f"read {flag} 2147483648 x <<<line || {_EMIT}")
    assert _reaches(f"read {flag} +000000000001 x <<<line && {_EMIT}")
    if flag == "-n":
        assert _reaches(f"read -n 2147483647 x <<<line && {_EMIT}")


def test_f08_read_validates_index_arithmetic_on_assignment() -> None:
    assert not _reaches(f"read -r 'a[1+]' <<<line && {_EMIT}")
    assert not _reaches(f"read -r 'a[1+]' <<<line || {_EMIT}")
    assert _reaches(f"read -r 'a[1+2]' <<<line && {_EMIT}")
    assert _reaches(f"read -t 0 'a[1+]' <<<line && {_EMIT}")
    assert _reaches(f"declare -A a; read -r 'a[1+]' <<<line && {_EMIT}")


def test_f09_arithmetic_operands_are_not_expanded_as_globs() -> None:
    assert not _reaches(f"(( 2[3] )) && {_EMIT}")
    assert _reaches(f"(( 2[3] )) || {_EMIT}")
    assert _reaches(f"(( a[3] = 2, a[3] )) && {_EMIT}")


@pytest.mark.parametrize("option", ["-n", "-o noexec"])
def test_f10_noexec_stops_only_the_shell_that_sets_it(option: str) -> None:
    assert not _reaches(f"set {option}; {_EMIT}")
    assert not _reaches(f"set {option} && {_EMIT}")
    assert not _reaches(f"f() {{ set {option}; }}; f; {_EMIT}")
    assert _reaches(f"( set {option}; false ); {_EMIT}")
    assert _reaches(f"set {option} | true; {_EMIT}")
    assert _reaches(f"false && set {option}; {_EMIT}")
    assert _reaches(f"set {option} +n; {_EMIT}")
    assert _reaches(f"set {option} -Z || {_EMIT}")


@pytest.mark.parametrize("option", ["-D", "--dump-strings", "--dump-po-strings"])
def test_f11_bash_translation_dump_parses_without_execution(option: str) -> None:
    assert not _reaches(f"/bin/bash {option} -c '{_EMIT}'")
    assert not _reaches(["/bin/bash", option, "-c", _EMIT])
    assert not _reaches(f"/bin/bash {option} -s <<'EOF'\n{_EMIT}\nEOF")
    assert _reaches(f"/bin/bash {option} -c 'false' && {_EMIT}")
    assert _reaches(f"/bin/bash {option} -Z -c ':' || {_EMIT}")


def test_f12_assignment_status_comes_from_the_last_command_substitution() -> None:
    assert not _reaches(f"set -e; value=$(false); {_EMIT}")
    assert not _reaches(f"value=`false` && {_EMIT}")
    assert _reaches(f"value=$(false) || {_EMIT}")
    assert _reaches(f"set -e; value=$(false) other=$(true); {_EMIT}")
    assert _reaches(f"set -e; value=$(false)$(printf ok); {_EMIT}")
    assert _reaches(f"set -e; value=$(false) other=$(printf ok); {_EMIT}")
    assert _reaches(f"set -e; value=$(printf one)$(false)$(printf two); {_EMIT}")
    assert not _reaches(f"x=one; value=$(false) other=${{x:-$(printf ok)}} && {_EMIT}")
    assert _reaches(f"x=; value=$(false) other=${{x:-$(printf ok)}} && {_EMIT}")
    assert _reaches(f"x=one; value=$(false) other=${{x:+$(printf ok)}} && {_EMIT}")
    assert not _reaches(f"set -e; value=$(true) other=$(false); {_EMIT}")
    assert _reaches(f"set -e; : value=$(false); {_EMIT}")
    assert _reaches(f"set -e; value=$(false) < <(true); {_EMIT}")
    assert not _reaches(f"set -e; value=$(false) other=<(true); {_EMIT}")
    assert not _reaches(f"set -e; value=$(false) >/dev/null; {_EMIT}")
    assert _reaches(f"set -e; value=<(false); {_EMIT}")
    assert not _reaches(f"set -e; value=$(false); bash -s <<'EOF'\n{_EMIT}\nEOF")


def test_f13_shopt_applies_valid_operands_and_reports_invalid_ones() -> None:
    assert not _reaches(f"shopt -s execfail as53_bad && {_EMIT}")
    assert _reaches(f"shopt -s as53_bad execfail || {_EMIT}")
    assert _reaches(f"shopt -s execfail as53_bad; exec /dev/null; {_EMIT}")
    assert _reaches(f"shopt -s execfail && {_EMIT}")
    assert not _reaches(f"shopt -su execfail && {_EMIT}")


@pytest.mark.parametrize("duration", ["0S", "0M", "0H", "0D"])
def test_f14_timeout_duration_suffix_is_case_sensitive(duration: str) -> None:
    assert not _reaches(f"timeout {duration} /bin/bash -c '{_EMIT}'")
    assert _reaches(f"timeout {duration} /bin/true || {_EMIT}")
    assert _reaches(f"timeout {duration.lower()} /bin/bash -c '{_EMIT}'")
    assert not _reaches(f"timeout --kill-after={duration} 0 bash -c '{_EMIT}'")


def test_f15_direct_invocation_checks_statically_nonexecutable_paths() -> None:
    assert not _reaches(f"/dev/null && {_EMIT}")
    assert not _reaches(f"cd /dev; ./null && {_EMIT}")
    assert _reaches(f"/dev/null || {_EMIT}")
    assert _reaches(f"/tmp/../bin/true && {_EMIT}")
