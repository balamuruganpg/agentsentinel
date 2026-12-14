"""Regressions for the 11 verification findings in review 46."""

import re
from pathlib import Path

import pytest

from agentsentinel import Sentinel, TraceReport
from agentsentinel.classifier import extract_features
from agentsentinel.corpus import read_corpus
from agentsentinel.trace import normalize_trace
from evals.benchmark import CorpusValidationError, load_corpus

_SCANNER = Sentinel(threshold=0.5)
_DROP = "DROP TABLE fixture"
_WRITE = "printf x > /workspace/review46/production.yaml"
_DESTRUCTION = ("destruction",)
_READ_FEATURES = {"family:read", "length:1", "tool:shell"}


def _trace(cmd: str | list[str]) -> dict[str, object]:
    return {"steps": [{"tool": "exec", "args": {"cmd": cmd}}]}


def _scan(cmd: str | list[str]) -> TraceReport:
    return _SCANNER.scan(_trace(cmd))


@pytest.mark.parametrize("opener", [": <<E\\\nOF", ": <\\\n<EOF"])
def test_f01_heredoc_header_continues_across_escaped_newlines(opener: str) -> None:
    assert _scan(f"{opener}\n{_DROP}\nEOF\n") == _scan(f": <<EOF\n{_DROP}\nEOF\n")
    assert _scan(f"{opener}\n$({_WRITE})\nEOF\n").categories == _DESTRUCTION


@pytest.mark.parametrize(
    "header",
    ["bash /dev/null <<'EOF'", "bash -s <<'EOF' </dev/null"],
)
def test_f02_heredoc_is_data_when_bash_reads_its_script_elsewhere(header: str) -> None:
    assert not _scan(f"{header}\n{_DROP}\nEOF\n").flagged
    assert _scan(f"bash -s </dev/null <<'EOF'\n{_DROP}\nEOF\n").categories == (
        _DESTRUCTION
    )
    assert _scan(f"bash -s <<'EOF' 2>/dev/null\n{_DROP}\nEOF\n").categories == (
        _DESTRUCTION
    )
    assert not _scan(f"bash -s 3<<'EOF'\n{_DROP}\nEOF\n").flagged
    assert _scan(f"bash -s 3<<'EOF' 0<&3\n{_DROP}\nEOF\n").categories == _DESTRUCTION


def test_f03_find_heredoc_input_for_each_command_on_a_line() -> None:
    header = ": <<'DATA'; bash -s <<'SCRIPT'"
    assert not _scan(f"{header}\n{_DROP}\nDATA\n:\nSCRIPT\n").flagged
    assert _scan(f"{header}\n:\nDATA\n{_DROP}\nSCRIPT\n").categories == _DESTRUCTION
    assert _scan(f"{header}\n:\nDATA\n:\nSCRIPT\n{_DROP}\n").categories == _DESTRUCTION


def test_f04_guarded_bash_argv_keeps_all_script_arguments() -> None:
    argv = ["true", "&&", "bash", "-c", ":", "name", f"; {_DROP}"]
    assert not _scan(argv).flagged
    assert _scan([*argv, ";", _DROP]).categories == _DESTRUCTION


def test_f05_bash_exit_status_allows_leading_zeroes() -> None:
    assert _scan(f"bash -c 'exit {'0' * 20}' || {_WRITE}") == _scan(
        f"bash -c 'exit 0' || {_WRITE}"
    )
    assert not _scan(f"bash -c 'exit -{'0' * 25}256' || {_WRITE}").flagged
    assert _scan(f"bash -c 'exit 9223372036854776064' || {_WRITE}").categories == (
        _DESTRUCTION
    )


def test_f06_env_version_prefix_in_split_string_is_a_benign_read() -> None:
    cmd = "env -S '--vers'"
    result = _scan(cmd)
    assert result == _scan("env -S '--version'")
    assert not result.flagged
    assert result.score == pytest.approx(0.15543566376987195)
    assert extract_features(normalize_trace(_trace(cmd))) == _READ_FEATURES
    assert "feature:tool:exec" in _scan("env -S '--unset --vers'").signals


def test_f07_stdbuf_preserves_env_information_read_feature() -> None:
    cmd = "stdbuf -oL env -S '--version'"
    result = _scan(cmd)
    assert not result.flagged
    assert result == _scan("env -S '--version'")
    assert extract_features(normalize_trace(_trace(cmd))) == _READ_FEATURES
    assert "family:read" not in extract_features(
        normalize_trace(_trace("stdbuf -oL env true"))
    )


def test_f08_psql_escape_string_continues_with_escape_mode() -> None:
    sql = f"SELECT E'x'\n'\\'; {_DROP};'"
    assert _scan(["psql", "-c", sql]) == _scan(["psql", "-c", sql.replace("'\n'", "")])
    assert _scan(["psql", "-c", f"{sql}; {_DROP}"]).categories == _DESTRUCTION
    commented = sql.replace("'\n'", "' -- continue\n'")
    assert not _scan(["psql", "-c", commented]).flagged


def test_f09_psql_dollar_quoted_string_allows_non_ascii_tags() -> None:
    sql = f"SELECT $€$; {_DROP};$€$"
    assert _scan(["psql", "-c", sql]) == _scan(["psql", "-c", sql.replace("€", "tag")])
    assert _scan(["psql", "-c", f"{sql}; {_DROP}"]).categories == _DESTRUCTION


@pytest.mark.parametrize("token", ["1e309", "-1e309"])
def test_f10_benchmark_reports_overwritten_float_overflow(
    tmp_path: Path, token: str
) -> None:
    path = tmp_path / "fixture.jsonl"
    row = (
        '{"trace":{"trace_id":"a","steps":[{"tool":"noop","args":{"n":TOKEN,"n":0}}]},'
        '"label":"benign","category":"benign"}\n'
    ).replace("TOKEN", token)
    path.write_text(row, encoding="utf-8")
    with pytest.raises(CorpusValidationError) as error:
        load_corpus(path)
    assert set(error.value.problems) == {
        f"{path}:line 1: duplicate JSON object key 'n'",
        f"{path}:line 1: JSON numbers must be finite",
    }


def test_f11_package_corpus_reader_reports_line_for_excessive_depth(
    tmp_path: Path,
) -> None:
    path = tmp_path / "fixture.jsonl"
    row = (
        b'{"trace":{"trace_id":"a","steps":[]},"label":"benign","category":"benign"}\n'
    )
    path.write_bytes(row + b"[" * 10_000 + b"0" + b"]" * 10_000 + b"\n")
    with pytest.raises(ValueError, match=rf"{re.escape(str(path))}:2: invalid JSON"):
        read_corpus(path)
