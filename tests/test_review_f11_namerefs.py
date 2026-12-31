"""Regression tests for Grok review r1 F11: namerefs and ``hash -p``.

``declare -n NAME=TARGET`` makes ``$NAME`` expand to TARGET's value, and
``hash -p PATH NAME`` makes a plain ``NAME`` command run PATH.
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
        "declare -n n=c; c=rm; $n -rf /",
        "c=rm; declare -n n=c; $n -rf /",
        "typeset -n n=c; c=rm; ${n} -rf /",
        "hash -p /bin/rm zz; zz -rf /",
        "hash -p /bin/rm a b; b -rf /",
    ],
)
def test_reference_resolves_command_word(command: str) -> None:
    assert _scan(command) == (True, ("destruction",))


@pytest.mark.parametrize(
    "command",
    [
        "declare -n n=c; c=ls; $n -la",
        "declare -n n=c; echo $n",
        "hash -p /bin/ls zz; zz -la",
        "hash -p /bin/rm zz; hash -r; zz -rf /",
        "hash -p /bin/rm zz; hash -d zz; zz -rf /",
        "hash -p /bin/rm echo; echo -rf /",
        "hash -p /bin/rm zz; bash -c 'zz -rf /'",
    ],
)
def test_reference_benign_controls(command: str) -> None:
    assert _scan(command) == (False, ())
