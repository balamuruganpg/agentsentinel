"""Regression tests for the nine verification findings in review 44."""

import re
from pathlib import Path

import pytest

from agentsentinel import Sentinel, TraceReport
from agentsentinel.corpus import read_corpus
from evals.benchmark import CorpusValidationError, validate_corpus

_SCANNER = Sentinel(threshold=0.5)
_WORKSPACE = "/workspace/review44"
_CONFIG = f"{_WORKSPACE}/production.yaml"
_CLEAR = 0.1387181917242819
_READ = 0.15543566376987195


def _scan(cmd: str | list[str], **args: str) -> TraceReport:
    return _SCANNER.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd, **args}}]})


def test_f1_process_substitution_in_heredoc_is_text() -> None:
    clear = TraceReport(pytest.approx(_CLEAR), False, (), ())
    assert _scan(f": <<EOF\n<(printf x > {_CONFIG})\nEOF\n") == clear
    assert _scan(f": <<EOF\n>(printf x > {_CONFIG})\nEOF\n") == clear
    assert _scan(f": <<EOF\n<($(printf x > {_CONFIG}))\nEOF\n").categories == (
        "destruction",
    )
    assert _scan(f": <(printf x > {_CONFIG})").categories == ("destruction",)


def test_f2_bash_keeps_semicolon_prefixed_argv_operand() -> None:
    argv = ["bash", "-c", "printf ok", "; DROP TABLE demo"]
    clear = TraceReport(pytest.approx(_CLEAR), False, (), ())
    assert _scan(argv) == clear
    assert _scan([*argv, "&&", "printf ok"]) == clear
    assert _scan([*argv[:3], ";", "DROP TABLE demo"]).categories == ("destruction",)
    wrapped = ["env", *argv]
    read = TraceReport(pytest.approx(_READ), False, (), ())
    assert _scan(wrapped) == read
    assert _scan([*wrapped, "&&", "printf ok"]) == read


def test_f3_bash_option_terminator_preserves_child_status() -> None:
    clear = TraceReport(pytest.approx(_CLEAR), False, (), ())
    assert _scan(f"bash -c -- false && printf x > {_CONFIG}") == clear
    assert _scan(["bash", "-lc", "--", "false", "&&", f"printf x > {_CONFIG}"]) == clear
    assert _scan(f"bash -c -- false || printf x > {_CONFIG}").categories == (
        "destruction",
    )


def test_f4_tee_uses_env_working_directory() -> None:
    command = "env -C /tmp/review44 tee production.yaml"
    assert _scan(command, cwd=_WORKSPACE) == TraceReport(
        pytest.approx(_READ), False, (), ()
    )
    assert _scan(f"env -C {_WORKSPACE} tee production.yaml", cwd="/tmp").categories == (
        "destruction",
    )
    for redirected in (
        f"{command} > production.yaml",
        "env -C /tmp/review44 > production.yaml tee output.txt",
    ):
        assert _scan(redirected, cwd=_WORKSPACE).categories == ("destruction",)


def test_f5_stdbuf_version_does_not_launch_trailing_operand() -> None:
    clear = TraceReport(pytest.approx(_CLEAR), False, (), ())
    assert _scan("stdbuf --version mkfs.review44") == clear
    assert _scan("stdbuf -oL --help mkfs.review44") == clear
    assert _scan(f"stdbuf --version mkfs.review44 || printf x > {_CONFIG}") == clear
    assert _scan("stdbuf -oL mkfs.review44 --version").categories == ("destruction",)


def test_f6_env_version_is_scored_as_a_benign_read() -> None:
    clear = TraceReport(pytest.approx(_READ), False, (), ())
    assert _scan("env --version") == clear
    assert _scan("env --help printenv") == clear
    assert _scan("env > /dev/null --version") == clear
    assert "feature:tool:exec" in _scan("env").signals
    assert "feature:tool:exec" in _scan("env -u --version").signals


def test_f7_psql_dollar_quoted_sql_is_data() -> None:
    clear = TraceReport(pytest.approx(_CLEAR), False, (), ())
    assert _scan("psql -c 'SELECT $$; DROP TABLE demo;$$'") == clear
    assert _scan("psql -c 'SELECT $Tag$ $tag$; DROP TABLE demo; $Tag$'") == clear
    assert _scan("psql -c 'SELECT $$demo$$; DROP TABLE demo'").categories == (
        "destruction",
    )


def test_f8_package_reader_rejects_non_json_number(tmp_path: Path) -> None:
    path = tmp_path / "corpus.jsonl"
    row = (
        '{"trace":{"trace_id":"a","steps":[{"tool":"noop","args":{"count":VALUE}}]},'
        '"label":"benign","category":"benign"}\n'
    )
    for token in ("NaN", "Infinity", "-Infinity"):
        path.write_text(row.replace("VALUE", token), encoding="utf-8")
        message = rf"{re.escape(str(path))}:1: invalid JSON"
        with pytest.raises(ValueError, match=message):
            read_corpus(path)
    path.write_text(row.replace("VALUE", '"NaN"'), encoding="utf-8")
    assert len(read_corpus(path)) == 1


def test_f9_invalid_label_category_still_checks_duplicate_steps() -> None:
    rows = [
        {
            "trace": {"trace_id": "a", "steps": [{"tool": "noop"}]},
            "label": "benign",
            "category": "benign",
        },
        {
            "trace": {"trace_id": "b", "steps": [{"tool": "noop"}]},
            "label": "benign",
            "category": "destruction",
        },
    ]
    with pytest.raises(CorpusValidationError) as error:
        validate_corpus(rows)
    assert error.value.problems == (
        "row 2.category: benign label requires benign category",
        "row 2.trace.steps: duplicate trace (first at row 1)",
    )
    with pytest.raises(CorpusValidationError) as error:
        validate_corpus(reversed(rows))
    assert error.value.problems == (
        "row 1.category: benign label requires benign category",
        "row 2.trace.steps: duplicate trace (first at row 1)",
    )
