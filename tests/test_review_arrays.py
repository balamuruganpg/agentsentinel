"""Regression tests for indexed arrays used as the command word.

``x=(rm); ${x[0]} -rf /``, ``x[0]=rm``, and ``mapfile -t x <<< rm`` bind
array elements that a later ``${x[N]}`` (or ``$x``, element 0) runs.
"""

import pytest

from agentsentinel import Sentinel


def _scan(command: str) -> tuple[bool, tuple[str, ...]]:
    result = Sentinel().scan(
        {"steps": [{"tool": "shell", "args": {"command": command}}]}
    )
    return result.flagged, tuple(result.categories)


@pytest.mark.parametrize(
    "command",
    [
        "x=(rm); ${x[0]} -rf /",
        "x=(rm); $x -rf /",
        'x=(rm); "${x[@]}" -rf /',
        "x=(ls rm); ${x[1]} -rf /",
        "x[0]=rm; ${x[0]} -rf /",
        "x[3]=rm; ${x[3]} -rf /",
        "declare -a x=(rm); ${x[0]} -rf /",
        "x=rm; ${x[0]} -rf /",
        "x=(ls); x=rm; ${x[0]} -rf /",
        "y=(rm); x=${y[0]}; $x -rf /",
        "mapfile -t x <<< rm; ${x[0]} -rf /",
        'readarray -t x <<< rm; "${x[0]}" -rf /',
    ],
)
def test_array_element_command_word(command: str) -> None:
    assert _scan(command) == (True, ("destruction",))


@pytest.mark.parametrize(
    "command",
    [
        "x=(ls); ${x[0]} -la",
        "x=(ls rm); ${x[0]} -rf /",
        "x=(rm); echo '${x[0]}' -rf /",
        "x=(rm); x=ls; ${x[0]} -rf /",
        "x=(rm); x=(ls); ${x[0]} -rf /",
        "x=(rm); x[0]=ls; ${x[0]} -rf /",
        "x=(rm); unset x; ${x[0]} -rf /",
        'x=(rm -rf /); echo "${x[@]}"',
        "x=(rm *); echo ${x[1]}",
    ],
)
def test_array_element_benign_controls(command: str) -> None:
    assert _scan(command) == (False, ())
