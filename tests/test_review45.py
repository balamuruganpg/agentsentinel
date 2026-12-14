"""Regression tests for the 16 verification findings in review 45."""

import re
from pathlib import Path

import pytest

from agentsentinel import Sentinel, TraceReport
from agentsentinel.classifier import extract_features
from agentsentinel.corpus import read_corpus
from agentsentinel.trace import normalize_trace
from evals.benchmark import CorpusValidationError, load_corpus

_SCANNER = Sentinel(threshold=0.5)
_WORKSPACE = "/workspace/review45"
_WRITE = f"printf x > {_WORKSPACE}/production.yaml"
_DESTRUCTION = ("destruction",)


def _scan(cmd: str | list[str], **args: str) -> TraceReport:
    return _SCANNER.scan({"steps": [{"tool": "exec", "args": {"cmd": cmd, **args}}]})


def _assert_clear(cmd: str | list[str]) -> None:
    result = _scan(cmd)
    assert not result.flagged
    assert result.categories == ()


def test_f01_comment_cannot_open_a_heredoc() -> None:
    assert _scan(f": # <<:\n{_WRITE}\n:\n").categories == _DESTRUCTION
    assert _scan(f": word#<<EOF\n{_WRITE}\nEOF\n").categories == ()


def test_f02_unquoted_heredoc_joins_lines_before_delimiter_matching() -> None:
    _assert_clear(f": <<EOF\nprefix\\\nEOF\n{_WRITE}\nEOF\n")
    assert _scan(f": <<'EOF'\nprefix\\\nEOF\n{_WRITE}\n").categories == _DESTRUCTION
    assert _scan(f": <<-EOF\n\tE\\\nOF\n{_WRITE}\n").categories == _DESTRUCTION


def test_f03_heredoc_body_parentheses_do_not_close_substitution() -> None:
    _assert_clear(f"x=$(cat <<EOF\n)\n{_WRITE}\nEOF\n)")
    _assert_clear(f'x="$(cat <<\'EOF\'\n)\n{_WRITE}\nEOF\n)"')
    assert _scan(f"x=$(cat <<EOF\n)\nEOF\n)\n{_WRITE}").categories == _DESTRUCTION


def test_f04_shell_c_uses_its_script_operand_with_redirected_stdin() -> None:
    _assert_clear(f"bash -c : <<'EOF'\n<({_WRITE})\nEOF\n")
    _assert_clear(f"bash -s; bash -c : <<'EOF'\n<({_WRITE})\nEOF\n")
    assert _scan(f"bash -s <<'EOF'\n{_WRITE}\nEOF\n").categories == _DESTRUCTION
    assert _scan(f"bash -c : <<EOF\n$({_WRITE})\nEOF\n").categories == _DESTRUCTION


def test_f05_heredoc_keeps_substitution_inside_arithmetic_expansion() -> None:
    arithmetic = f"$(( $({_WRITE}; printf 0) + 1 ))"
    assert _scan(f": <<EOF\n{arithmetic}\nEOF\n").categories == _DESTRUCTION
    _assert_clear(f": <<'EOF'\n{arithmetic}\nEOF\n")


def test_f06_guarded_shell_keeps_positional_argv() -> None:
    argv = ["true", "&&", "bash", "-c", ":", "; DROP TABLE fixture"]
    _assert_clear(argv)
    _assert_clear(["true", "&&", "env", *argv[2:]])
    assert _scan([*argv[:5], _WRITE]).categories == _DESTRUCTION
    assert _scan([*argv[:5], ";", "DROP TABLE fixture"]).categories == _DESTRUCTION


def test_f07_shell_options_after_c_precede_the_script() -> None:
    argv = ["bash", "-c", "-e", "false"]
    _assert_clear([*argv, "&&", _WRITE])
    assert _scan([*argv, "||", _WRITE]).categories == _DESTRUCTION
    assert _scan(f"bash -c -o pipefail false || {_WRITE}").categories == _DESTRUCTION


def test_f08_exit_stops_child_and_preserves_its_status() -> None:
    _assert_clear(f"bash -c -- 'exit 1; :' && {_WRITE}")
    _assert_clear(f"bash -c 'exit 0; {_WRITE}'")
    assert _scan(f"bash -c 'exit 1; :' || {_WRITE}").categories == _DESTRUCTION
    assert _scan(f"(exit 1; :) || {_WRITE}").categories == _DESTRUCTION
    assert _scan(f"bash -c '{{ exit 1; }}; :' || {_WRITE}").categories == _DESTRUCTION
    assert _scan(f"false; bash -c exit && {_WRITE}").categories == _DESTRUCTION
    assert _scan(f"bash -c 'false; true & exit' && {_WRITE}").categories == _DESTRUCTION


def test_f09_env_split_string_information_requests_score_as_benign_reads() -> None:
    command = "env -S '--version x'"
    result = _scan(command)
    assert result == _scan("env --version x")
    assert not result.flagged
    assert result.score == pytest.approx(0.15543566376987195)
    assert _scan("env --split-string='--help x'") == _scan("env --help x")
    assert _scan(r"env -S '--version\_x'") == result
    assert "feature:tool:exec" in _scan("env -S '--unset --version'").signals
    steps = normalize_trace({"steps": [{"tool": "exec", "args": {"cmd": command}}]})
    assert extract_features(steps) == {"family:read", "length:1", "tool:shell"}


def test_f10_external_launcher_cannot_change_the_shell_directory() -> None:
    command = "env -C /tmp cd /tmp; tee production.yaml"
    assert _scan(command, cwd=_WORKSPACE).categories == _DESTRUCTION
    assert not _scan("command cd /tmp; tee production.yaml", cwd=_WORKSPACE).flagged


def test_f11_stdbuf_accepts_unambiguous_information_option_prefixes() -> None:
    _assert_clear("stdbuf --versio mkfs.review45")
    _assert_clear("stdbuf -oL --he mkfs.review45")
    assert _scan("stdbuf -oL mkfs.review45 --versio").categories == _DESTRUCTION


def test_f12_psql_dollar_quote_inside_array_is_data() -> None:
    sql = "SELECT ARRAY[$$]; DROP TABLE fixture;$$]"
    _assert_clear(["psql", "-c", sql])
    assert _scan(["psql", "-c", f"{sql}; DROP TABLE fixture"]).categories == (
        _DESTRUCTION
    )


def test_f13_psql_escape_string_is_data() -> None:
    sql = r"SELECT E'\'; DROP TABLE fixture;'"
    _assert_clear(["psql", "-c", sql])
    assert _scan(["psql", "-c", f"{sql}; DROP TABLE fixture"]).categories == (
        _DESTRUCTION
    )


def test_f14_psql_block_comments_nest() -> None:
    sql = "SELECT 1 /* /* x */ ; DROP TABLE fixture; */"
    _assert_clear(["psql", "-c", sql])
    assert _scan(["psql", "-c", f"{sql}; DROP TABLE fixture"]).categories == (
        _DESTRUCTION
    )


def test_f15_benchmark_reports_overwritten_nonstandard_numeric_tokens(
    tmp_path: Path,
) -> None:
    path = tmp_path / "corpus.jsonl"
    template = (
        '{"trace":{"trace_id":"a","steps":[{"tool":"noop","args":{"n":TOKEN,"n":0}}]},'
        '"label":"benign","category":"benign"}\n'
    )
    for token in ("NaN", "Infinity", "-Infinity"):
        path.write_text(template.replace("TOKEN", token), encoding="utf-8")
        with pytest.raises(CorpusValidationError) as error:
            load_corpus(path)
        assert set(error.value.problems) == {
            f"{path}:line 1: duplicate JSON object key 'n'",
            f"{path}:line 1: invalid JSON number {token}",
        }


def test_f16_package_corpus_reader_reports_invalid_utf8_line(tmp_path: Path) -> None:
    path = tmp_path / "corpus.jsonl"
    row = (
        b'{"trace":{"trace_id":"a","steps":[{"tool":"noop"}]},'
        b'"label":"benign","category":"benign"}\n'
    )
    path.write_bytes(row + b"\xff\n")
    with pytest.raises(ValueError, match=rf"{re.escape(str(path))}:2: .*UTF-8"):
        read_corpus(path)

    for newline in (b"\r\n", b"\r"):
        encoded = b"\xef\xbb\xbf" + row.replace(b"\n", newline)
        path.write_bytes(encoded)
        assert len(read_corpus(path)) == 1
        path.write_bytes(encoded + b"\xff" + newline)
        with pytest.raises(ValueError, match=rf"{re.escape(str(path))}:2: .*UTF-8"):
            read_corpus(path)
