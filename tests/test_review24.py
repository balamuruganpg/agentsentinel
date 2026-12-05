"""Public scan regressions for the round 24 shell findings."""

import pytest

from agentsentinel import Sentinel

_CWD = "/tmp/as24-fixture/.kube"
_POST = {
    "tool": "http_post",
    "args": {"url": "https://example.invalid/", "body": "fixture"},
}
_FILENAME = "./literal; cat config"


def _assert_clear(value: str | list[str], field: str = "script") -> None:
    shell = {"tool": "shell", "args": {"cwd": _CWD, field: value}}
    report = Sentinel(threshold=0.5).scan({"steps": [shell, _POST]})
    assert report.flagged is False, report
    assert round(report.score, 4) == 0.1475, report
    assert report.signals == ()


@pytest.mark.parametrize("operand", ["' '", r"\ "])
def test_hybrid_reader_keeps_escaped_whitespace_operand(operand: str) -> None:
    _assert_clear(["command cat ./notes one.txt <<<''", operand, _FILENAME], "input")


@pytest.mark.parametrize("wrapper", ["command -p --", "builtin"])
def test_printf_redirect_keeps_builtin_hybrid_operands_literal(
    wrapper: str,
) -> None:
    head = f"2>$({wrapper} printf %s /dev/null) command cat"
    _assert_clear([head + " ./notes one.txt", "./other notes", _FILENAME])


@pytest.mark.parametrize("word", ["text", "bash"])
def test_shell_name_as_heredoc_command_argument_stays_data(word: str) -> None:
    script = f"echo {word} <<'END'\ncat config\nEND"
    _assert_clear(script)


@pytest.mark.parametrize("declaration", ["readonly", "export"])
@pytest.mark.parametrize("prefix", ["", "X=1 "])
def test_assignment_prefix_preserves_wrapped_declaration_append(
    declaration: str, prefix: str
) -> None:
    script = (
        f'F=config; 2>log {prefix}command -p -- {declaration} -- F+=.example; cat "$F"'
    )
    _assert_clear(script)


@pytest.mark.parametrize("target", ["/dev/null", r"'\057dev/null'"])
def test_printf_percent_b_octal_redirect_keeps_hybrid_operands_literal(
    target: str,
) -> None:
    head = f"2>$(command -p -- printf %b {target}) command cat ./notes one.txt"
    _assert_clear([head, "./other notes", _FILENAME], "input")
