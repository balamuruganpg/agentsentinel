"""Regression checks for the review 54 shell reachability findings."""

import pytest

from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

_MARKER = "AS54_MARKER"


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        pytest.param("env --unset= --help && @", True, id="f01-env-help"),
        pytest.param(
            "env -S '--default-signal=32 /bin/true' && @",
            False,
            id="f02a-env-reserved-signal",
        ),
        pytest.param(
            "timeout --signal=32 0 /bin/true && @",
            False,
            id="f02b-timeout-reserved-signal",
        ),
        pytest.param(
            "env --default-signal=RTMIN+000 /bin/true && @", True, id="f02c-env-rtmin"
        ),
        pytest.param(
            "timeout --signal=RTMIN+000 0 /bin/true && @", True, id="f02d-timeout-rtmin"
        ),
        pytest.param(": 9<&'?' && @", False, id="f03a-quoted-glob"),
        pytest.param("exec 8<<<x; : 9<&'8-' && @", False, id="f03b-quoted-move"),
        pytest.param(
            "exec 8<<<x 9<&-; if true; then read -ru9 x && @; fi 9<&8-",
            True,
            id="f04a-if-redirect-body",
        ),
        pytest.param(
            "exec 8<<<x 9<&-; if true; then :; fi 9<&8-; read -ru8 x && @",
            False,
            id="f04b-if-move-source",
        ),
        pytest.param(
            "exec 8<<<x 9<&-; f() { read -ru9 x && @; } 9<&8; f",
            True,
            id="f05a-function-redirect-body",
        ),
        pytest.param(
            "f() { :; } 9<&8-; exec 8<<<x 9<&-; f; read -ru8 x && @",
            False,
            id="f05b-function-move-source",
        ),
        pytest.param("read -n ' 1' x <<<line && @", True, id="f06a-read-n-whitespace"),
        pytest.param("read -N '1 ' x <<<line && @", True, id="f06b-read-N-whitespace"),
        pytest.param(
            "unset a; read -r 'a[-1]' <<<line || @", True, id="f07a-read-negative-index"
        ),
        pytest.param(
            "unset a; (( a[0]=1, a[-1] )) && @",
            True,
            id="f07b-arithmetic-negative-index",
        ),
        pytest.param("(( a[2+] )) || @", False, id="f08-arithmetic-bad-subscript"),
        pytest.param(
            "shopt -s lastpipe; true | set -n; @", False, id="f09-lastpipe-noexec"
        ),
        pytest.param("/bin/bash -D -c 'if' && @", False, id="f10a-dump-command-syntax"),
        pytest.param(
            "/bin/bash -D -s <<'EOF' || @\nif\nEOF\n", True, id="f10b-dump-stdin-syntax"
        ),
        pytest.param(
            "x=$(false) y=$((1+2)) && @", False, id="f11-arithmetic-substitution-status"
        ),
        pytest.param(
            "<<<$(true) x=$(false) && @", True, id="f12-assignment-before-here-string"
        ),
        pytest.param(
            "x=one; value=$(false) other=${x:=$(true)} && @",
            False,
            id="f13-skip-set-parameter-default",
        ),
        pytest.param("shopt -q nullglob || @", True, id="f14-shopt-disabled-query"),
        pytest.param(
            "timeout ' 0' /bin/true && @", True, id="f15a-timeout-space-duration"
        ),
        pytest.param(
            "timeout --kill-after=-0 0 /bin/true && @",
            True,
            id="f15b-timeout-negative-zero",
        ),
        pytest.param("./ && @", False, id="f16a-relative-directory-command"),
        pytest.param("/bin/true/ || @", True, id="f16b-absolute-directory-command"),
        pytest.param(
            "env --unset= -- /bin/true || @", True, id="f01-invalid-unset-still-fails"
        ),
        pytest.param(
            'env -i -u "" /bin/true && @', True, id="f01-ignore-environment-skips-unset"
        ),
        pytest.param(
            'exec 8<<<x 9<&-; : 9<&8"-" || @', True, id="f03-quoted-move-suffix"
        ),
        pytest.param(
            'exec 8<<<x 9<&-; : 9<&"8"- && @', True, id="f03-literal-move-suffix"
        ),
        pytest.param(
            "value=$(printf text 0<&'0-') || @", True, id="f03-quoted-move-in-printf"
        ),
        pytest.param(
            "exec 8<<<x 9<&-; if true; then :; fi 9<&8-; read -ru9 x || @",
            True,
            id="f04-destination-restored",
        ),
        pytest.param(
            "exec 7<&-; if true; then @; fi 9<&7",
            False,
            id="f04-body-skipped-on-redirect-failure",
        ),
        pytest.param(
            "exec 8<<<x 9<&-; if true; then read -ru9 x && @; fi 9<<EOF\nx\nEOF",
            True,
            id="f04-here-document-feeds-body",
        ),
        pytest.param(
            "f() { :; } 9<&8-; exec 8<<<x 9<&-; f 8<<<y; read -ru8 x && @",
            True,
            id="f05-temporary-source-restored",
        ),
        pytest.param(
            "f() { read -ru9 x && @; } 9<&8; f 8<<<y",
            True,
            id="f05-call-redirect-before-definition-redirect",
        ),
        pytest.param(
            "f() { :; } 9<&8-; exec 8<<<x 9<&-; read -ru8 x && @",
            True,
            id="f05-definition-does-not-move",
        ),
        pytest.param(
            "(( a[3]=1, a[-1] )) && @", True, id="f07-last-index-may-be-sparse"
        ),
        pytest.param(
            "(( a[3]=1 )); unset a; (( a[-1] )) || @",
            True,
            id="f07-unset-clears-indexes",
        ),
        pytest.param(
            "(( 0 && a[2+] )) || @", True, id="f08-skipped-subscript-is-harmless"
        ),
        pytest.param(
            "if (( a[2+] )); then :; else @; fi",
            False,
            id="f08-conditional-aborts-shell",
        ),
        pytest.param(
            "( (( a[2+] )) ) || @", True, id="f08-subshell-failure-is-contained"
        ),
        pytest.param(
            "shopt -s lastpipe; set -m; true | set -n; @",
            True,
            id="f09-job-control-disables-lastpipe",
        ),
        pytest.param(
            "shopt -s lastpipe; true | set -n & wait; @",
            True,
            id="f09-background-disables-lastpipe",
        ),
        pytest.param(
            "shopt -s lastpipe; true | set -n; bash -s <<EOF\n@\nEOF",
            False,
            id="f09-planner-stops-after-lastpipe-noexec",
        ),
        pytest.param(
            '/bin/bash -D -c "if true; then :; fi" && @',
            True,
            id="f10-valid-command-succeeds",
        ),
        pytest.param("/bin/bash -D -s <<<if || @", True, id="f10-here-string-syntax"),
        pytest.param(
            "/bin/bash --dump-strings -s <<EOF && @\nif true; then :; fi\nEOF",
            True,
            id="f10-valid-stdin-succeeds",
        ),
        pytest.param(
            "/bin/bash -D -c 'array=(if then fi)' && @",
            True,
            id="f10-valid-array-syntax",
        ),
        pytest.param(
            "/bin/bash -D -c 'x=$(( $(if) ))' || @",
            True,
            id="f10-invalid-substitution-syntax",
        ),
        pytest.param(
            '/bin/bash -D -s <<EOF || bash -s <<"SCRIPT"\nif\nEOF\n@\nSCRIPT',
            True,
            id="f10-planner-follows-parse-failure",
        ),
        pytest.param(
            "x=$(false) y=$(( $(printf 2)+1 )) && @",
            True,
            id="f11-nested-command-substitution-sets-status",
        ),
        pytest.param(
            "<<<$(false) x=$(true) || @",
            True,
            id="f12-last-redirect-substitution-fails",
        ),
        pytest.param(
            "x=one value=$(false) other=${x:=$(true)} || @",
            True,
            id="f13-prior-assignment-in-same-command",
        ),
        pytest.param(
            "x= value=$(false) other=${x:=$(true)} && @",
            True,
            id="f13-empty-value-expands-default",
        ),
        pytest.param(
            "x=; value=$(false) other=${x=$(true)} || @",
            True,
            id="f13-non-colon-keeps-empty-value",
        ),
        pytest.param(
            "shopt -s nullglob; shopt -q nullglob && @", True, id="f14-enabled-query"
        ),
        pytest.param(
            "shopt -u extquote; shopt -q extquote || @",
            True,
            id="f14-disable-default-option",
        ),
        pytest.param(
            "shopt -s lastpipe; true | shopt -s nullglob; shopt -q nullglob && @",
            True,
            id="f14-lastpipe-propagates-options",
        ),
        pytest.param(
            "timeout --kill-after=-1 0 /bin/true || @",
            True,
            id="f15-negative-duration-still-fails",
        ),
    ],
)
def test_shell_reachability(script: str, expected: bool) -> None:
    command = script.replace("@", f"printf {_MARKER}")
    step = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": command}}]})[0]
    reached = any(
        words[:2] == ["printf", _MARKER]
        for words, _ in iter_shell_commands(step, "/tmp")
    )
    assert reached is expected
