"""TrustLens compatibility checks for the shell parser."""

import pytest

from agentsentinel._shell import (
    _command_inputs,
    _parse_list,
    _Pipeline,
    _substituted_reads,
)


def test_trustlens_shell_imports() -> None:
    assert isinstance(_Pipeline, type)
    assert callable(_command_inputs)
    assert callable(_parse_list)
    assert callable(_substituted_reads)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("$(cat ./config)", ["./config", "./config"]),
        ("`cat ./config`", ["./config"]),
        ("$(cat /etc/passwd)", ["/etc/passwd", "/etc/passwd"]),
        ("plain string", []),
    ],
)
def test_substituted_reads_preserves_legacy_results(
    value: str, expected: list[str]
) -> None:
    assert list(_substituted_reads(value)) == expected
