"""Regression tests for indexed arrays as command words.

A whole-word ``"${x[@]}"``, ``${x[@]}``, ``${x[*]}``, or ``${x[N]}`` expands
to the fields Bash 5.2 produces. Compound assignments keep each lexed element
(a quoted space or an empty element stays one element), read ``[N]=value``
keys, and append with ``x+=(...)``. Operators apply to a numeric subscript,
and ``mapfile`` without ``-t`` keeps the newline.
"""

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace


def _scan(command: str) -> tuple[bool, tuple[str, ...]]:
    result = Sentinel().scan(
        {"steps": [{"tool": "shell", "args": {"command": command}}]}
    )
    return result.flagged, tuple(result.categories)


def _last_words(command: str) -> list[str]:
    step = normalize_trace(
        {"steps": [{"tool": "shell", "args": {"command": command}}]}
    )[0]
    return list([words for words, _cwd in iter_shell_commands(step, "/tmp")][-1])


ATTACKS = [
    pytest.param('x=(rm -rf /); "${x[@]}"', id="quoted-at"),
    pytest.param("x=(rm -rf /); ${x[@]}", id="unquoted-at"),
    pytest.param("x=(rm -rf /); ${x[*]}", id="unquoted-star"),
    pytest.param('x=(rm -rf); "${x[@]}" /', id="at-then-operand"),
    pytest.param('x=(-rf /); rm "${x[@]}"', id="at-as-arguments"),
    pytest.param('declare -a x=(rm -rf /); "${x[@]}"', id="declare-a"),
    pytest.param('x=("rm" "-rf" "/"); "${x[@]}"', id="quoted-elements"),
    pytest.param("x=('rm -rf' /); ${x[@]}", id="unquoted-splits-element"),
    pytest.param('x=(); "${x[@]}" rm -rf /', id="empty-array-prefix"),
    pytest.param('x=("a b" rm); ${x[1]} -rf /', id="quoted-space-element"),
    pytest.param("x=('' rm); ${x[1]} -rf /", id="empty-element"),
    pytest.param("x=('rm -rf /'); ${x[0]}", id="unquoted-element-splits"),
    pytest.param("x=([0]=rm); ${x[0]} -rf /", id="key-zero"),
    pytest.param("x=([1]=rm); ${x[1]} -rf /", id="key-one"),
    pytest.param('x=([0]=rm [1]=-rf [2]=/); "${x[@]}"', id="keys-at"),
    pytest.param("x=(a [5]=rm); ${x[5]} -rf /", id="key-after-element"),
    pytest.param('x=(rm); x+=(-rf /); "${x[@]}"', id="append"),
    pytest.param('x=rm; x+=(-rf /); "${x[@]}"', id="append-to-scalar"),
    pytest.param('x=([2]=rm); x+=(-rf /); "${x[@]}"', id="append-after-key"),
    pytest.param("x=(RM); ${x[0],,} -rf /", id="element-lower"),
    pytest.param('x=(RM); "${x[0],,}" -rf /', id="quoted-element-lower"),
    pytest.param("x=(arm); ${x[0]#a} -rf /", id="element-prefix"),
    pytest.param("x=(rmx); ${x[0]%x} -rf /", id="element-suffix"),
    pytest.param("x=(rq); ${x[0]/q/m} -rf /", id="element-replace"),
    pytest.param("x=(RM); ${x[0]@L} -rf /", id="element-transform"),
    pytest.param("x=(xrm); ${x[0]:1} -rf /", id="element-slice"),
    pytest.param("${x[0]:-rm} -rf /", id="element-default"),
    pytest.param("x=RM; ${x[0],,} -rf /", id="scalar-element-zero"),
    pytest.param("mapfile x <<< rm; ${x[0]} -rf /", id="mapfile-newline"),
    pytest.param("readarray x <<< rm; ${x[@]} -rf /", id="readarray-newline"),
]


@pytest.mark.parametrize("command", ATTACKS)
def test_array_command_word(command: str) -> None:
    assert _scan(command) == (True, ("destruction",))


def test_array_after_sudo() -> None:
    flagged, categories = _scan('x=(rm -rf /); sudo "${x[@]}"')
    assert flagged and "destruction" in categories


BENIGN = [
    pytest.param('x=(rm -rf /); echo "${x[@]}"', id="echo"),
    pytest.param("x=(rm -rf /); printf '%s\\n' \"${x[@]}\"", id="printf"),
    pytest.param('x=(rm -rf /); "${x[*]}"', id="quoted-star-one-word"),
    pytest.param("x=('rm -rf' /); \"${x[@]}\"", id="quoted-element-one-word"),
    pytest.param("x=('rm -rf /'); \"${x[0]}\"", id="quoted-element-kept"),
    pytest.param('mapfile x <<< rm; "${x[0]}" -rf /', id="mapfile-quoted-newline"),
    pytest.param('x=(ls -la /tmp); "${x[@]}"', id="ls"),
    pytest.param('x=(rm -rf /); unset x; "${x[@]}"', id="unset"),
    pytest.param("x=(rm -rf /); '${x[@]}'", id="single-quoted"),
    pytest.param('x=(rm -rf /); x=([1]=ls); "${x[@]}"', id="reassigned-keyed"),
    pytest.param('x=(rm); x[0]=ls; "${x[@]}" -rf /', id="element-reassigned"),
    pytest.param('x=(rm); x=(ls); "${x[@]}" -rf /', id="array-reassigned"),
]


@pytest.mark.parametrize("command", BENIGN)
def test_array_benign(command: str) -> None:
    assert _scan(command) == (False, ())


# Each expected list is what ``printf '[%s]'`` prints in Bash 5.2 for the
# words after the last ``; ``.
FIELDS = [
    pytest.param('x=(ls -la /tmp); "${x[@]}"', ["ls", "-la", "/tmp"], id="at"),
    pytest.param("x=(ls -la); ${x[*]} /tmp", ["ls", "-la", "/tmp"], id="star"),
    pytest.param("x=('a b' c); \"${x[@]}\"", ["a b", "c"], id="quoted-keeps"),
    pytest.param("x=('a b' c); ${x[@]}", ["a", "b", "c"], id="unquoted-splits"),
    pytest.param('x=(a b); "${x[*]}"', ["a b"], id="quoted-star-joins"),
    pytest.param('IFS=:; x=(a b); "${x[*]}"', ["a:b"], id="star-joins-ifs"),
    pytest.param("IFS=; x=(a b); ${x[*]}", ["a", "b"], id="star-empty-ifs"),
    pytest.param("x=(a '' b); \"${x[@]}\"", ["a", "", "b"], id="empty-kept"),
    pytest.param("x=(a '' b); ${x[@]}", ["a", "b"], id="empty-dropped"),
    pytest.param('x=(a [5]=b c); "${x[@]}"', ["a", "b", "c"], id="sparse"),
    pytest.param('x=([2]=b); x+=(c d); "${x[@]}"', ["b", "c", "d"], id="append"),
    pytest.param('x=ls; x+=(-la); "${x[@]}"', ["ls", "-la"], id="append-scalar"),
    pytest.param('x=(); "${x[@]}" ls', ["ls"], id="empty-array"),
    pytest.param('x=(); "${x[*]}" ls', ["", "ls"], id="empty-array-star"),
    pytest.param('x=("a b" c); ${x[1]}', ["c"], id="element-index"),
    pytest.param("x=('ls -la'); ${x[0]}", ["ls", "-la"], id="element-splits"),
    pytest.param("x=('ls -la'); \"${x[0]}\"", ["ls -la"], id="element-quoted"),
    pytest.param("x=(LS); ${x[0],,}", ["ls"], id="element-lower"),
    pytest.param("x=(als); ${x[0]#a}", ["ls"], id="element-prefix"),
    pytest.param("x=(ab); ${x[0]:1}", ["b"], id="element-slice"),
    pytest.param("x=(ab); ${x[1]:-d}", ["d"], id="element-default"),
    pytest.param('x=([0]=ls [1]=-la); "${x[@]}"', ["ls", "-la"], id="keys"),
    pytest.param('x=([0]=a [0]=b); "${x[@]}"', ["b"], id="key-repeated"),
    pytest.param('mapfile x <<< ls; "${x[0]}"', ["ls\n"], id="mapfile-newline"),
    pytest.param("mapfile x <<< ls; ${x[@]}", ["ls"], id="mapfile-split"),
    pytest.param('x=(a{1,2} b); "${x[@]}"', ["a1", "a2", "b"], id="brace-list"),
    pytest.param('declare -a x=(ls -la); "${x[@]}"', ["ls", "-la"], id="declare"),
    pytest.param('x=(a b c); unset x; "${x[@]}" ls', ["ls"], id="unset"),
]


@pytest.mark.parametrize(("command", "expected"), FIELDS)
def test_array_fields_match_bash(command: str, expected: list[str]) -> None:
    assert _last_words(command) == expected


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # An element whose value is unknown leaves the list unknown.
        pytest.param('x=(ls -la); x[1]=$u; "${x[@]}"', "${x[@]}", id="element-unknown"),
        pytest.param('x=(ls); x+=($u); "${x[@]}"', "${x[@]}", id="append-unknown"),
        pytest.param('x=(ls); x=($u); "${x[@]}"', "${x[@]}", id="array-unknown"),
        # Only a literal decimal key is read; ``010`` is octal in Bash.
        pytest.param("x=([i]=ls); ${x[0]}", "${x[0]}", id="arithmetic-key"),
        pytest.param("x=([010]=ls); ${x[8]}", "${x[8]}", id="octal-key"),
        pytest.param("x=([0]+=ls); ${x[0]}", "${x[0]}", id="key-append"),
        pytest.param("x=(ls *); ${x[0]}", "${x[0]}", id="glob-element"),
        pytest.param('x=(a b); "${x[@]:1}"', "${x[@]:1}", id="list-slice"),
        pytest.param("x=(A B); ${x[@],,}", "${x[@],,}", id="list-operator"),
    ],
)
def test_unknown_array_stays_unexpanded(command: str, expected: str) -> None:
    assert _last_words(command)[0] == expected
