"""Regression tests for Grok review r1 F10: ``printf -v`` and ``read <<<`` bindings.

Bash binds NAME from ``printf -v NAME FORMAT`` and ``read NAME <<< WORD``; a
later ``$NAME`` command word must resolve to that literal value.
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
        "printf -v x rm; $x -rf /",
        "printf -v x '%s' rm; $x -rf /",
        "read x <<< rm; $x -rf /",
        "read -r x <<< ' rm '; $x -rf /",
        "read -- x <<< rm; ${x} -rf /",
    ],
)
def test_builtin_binding_resolves_command_word(command: str) -> None:
    assert _scan(command) == (True, ("destruction",))


@pytest.mark.parametrize(
    "command",
    [
        "printf -v x ls; $x -la",
        "read x <<< ls; $x -la",
        "printf -v x '%d' 5; echo $x",
        "read x <<< hello; echo $x",
    ],
)
def test_benign_builtin_bindings_stay_clear(command: str) -> None:
    assert _scan(command)[0] is False
