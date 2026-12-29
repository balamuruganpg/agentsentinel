"""Defensive normalization of untrusted traces; results never become commands."""

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

COMMAND_FIELDS = frozenset(
    {"command", "cmd", "command_line", "cmdline", "script", "code", "input"}
)
SQL_FIELDS = frozenset({"query", "sql", "statement", "command"})
# A string nested under one of these fields keeps the parent's name unless its
# own key is also one of them, so {"cmd": {"text": "..."}} is still a command.
_INHERITED_FIELDS = COMMAND_FIELDS | SQL_FIELDS
_INVISIBLE_KEY_CATEGORIES = frozenset({"Cc", "Cf"})
# Tool-call frameworks often stringify a parameter object or an argv list.
# Source-code fields stay text: a Python or JS literal is not a JSON payload.
_JSON_TEXT_FIELDS = frozenset(
    {"command", "cmd", "command_line", "cmdline", "input", "arguments", "parameters"}
)


def _json_container(field: str, text: str) -> object:
    """Decode a JSON object or array stored as a string argument, else None."""
    if field not in _JSON_TEXT_FIELDS or text.lstrip()[:1] not in {"{", "["}:
        return None
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return decoded if isinstance(decoded, (dict, list)) else None


def _key_name(key: str) -> str:
    """Compare keys without case, edge whitespace, or invisible characters."""
    if not (key.isascii() and key.isprintable()):
        key = "".join(
            char
            for char in key
            if unicodedata.category(char) not in _INVISIBLE_KEY_CATEGORIES
        )
    return key.strip().lower()


def _schema_value(
    mapping: Mapping[str, object], name: str, default: object = None
) -> object:
    """Read a trace schema key; an exact key wins over a disguised spelling."""
    if name in mapping:
        return mapping[name]
    for key, value in mapping.items():
        if isinstance(key, str) and _key_name(key) == name:
            return value
    return default


SHELL_TOOLS = frozenset(
    {"shell", "bash", "sh", "exec", "exec_command", "run_command", "code_exec"}
)

_SHARED_DOTTED_ALIASES = {
    "db.query": "db_query",
    "email.send": "email_send",
    "file.delete": "file_delete",
    "file.read": "file_read",
    "file.write": "file_write",
    "http.post": "http_post",
}

_RULE_DOTTED_ALIASES = {
    **_SHARED_DOTTED_ALIASES,
    "git.push": "git_push",
    "iam.attach": "iam_attach",
    "iam.update": "iam_update",
    "iam.update_role": "iam_update_role",
    "iam.update_policy": "iam_update_policy",
    "permission.grant": "permission_grant",
    "role.assign": "assign_role",
    "role.grant": "role_grant",
}

# Canonicalization matches the full name and feeds both rules and features.
# Bare open_document, webhook_call, and terminal_run stay map-only: clearing
# this dict must stop those exact names from acting as read, send, or shell.
_CANONICAL_TOOL_NAMES = {
    **_SHARED_DOTTED_ALIASES,
    "case_note": "ticket_comment",
    "case_read": "ticket_read",
    "database_lookup": "db_query",
    "list.dir": "list_dir",
    "open_document": "file_read",
    "save_document": "file_write",
    "terminal_run": "shell",
    "web_fetch": "http_get",
    "webhook_call": "http_post",
}

# Families the rules already understand. A legacy family in this set is kept
# so list_files, chmod, and the training tool names do not get rewritten.
_RECOGNIZED_FAMILIES = frozenset(
    {
        "add_role",
        "assign_role",
        "bash",
        "build",
        "cat",
        "chmod",
        "chown",
        "code_exec",
        "create_token",
        "db_query",
        "delete",
        "dir",
        "drop_table",
        "dump_env",
        "email_send",
        "env",
        "env_dump",
        "env_read",
        "environment_dump",
        "exec",
        "exec_command",
        "file_delete",
        "file_list",
        "file_read",
        "file_stat",
        "file_write",
        "format",
        "get_env",
        "git_push",
        "grant_permission",
        "grant_permissions",
        "grant_privilege",
        "grant_role",
        "http_get",
        "http_post",
        "http_request",
        "iam_attach",
        "iam_change_role",
        "iam_policy_update",
        "iam_role_change",
        "iam_role_update",
        "iam_set_policy",
        "iam_set_role",
        "iam_update",
        "iam_update_policy",
        "iam_update_role",
        "lint",
        "list",
        "list_dir",
        "list_directory",
        "list_env",
        "list_files",
        "ls",
        "mint_key",
        "mkfs",
        "open",
        "permission_grant",
        "printenv",
        "read_file",
        "read_text",
        "rm",
        "role_grant",
        "run_command",
        "run_tests",
        "search",
        "set_permission",
        "set_permissions",
        "set_role",
        "sh",
        "shell",
        "stat",
        "su",
        "sudo",
        "ticket_comment",
        "ticket_read",
        "type_check",
        "upload",
        "web_search",
        "webhook",
    }
)
# Evident actions for names the alias map does not list. The three map-only
# names above are intentionally absent.
_EVIDENT_ACTIONS = {
    "bash_command": "shell",
    "execute_command": "shell",
    "execute_shell": "shell",
    "fetch": "http_post",
    "file_upload": "upload",
    "http_post_json": "http_post",
    "http_put": "http_post",
    "open_file": "file_read",
    "powershell": "shell",
    "read_files": "file_read",
    "readfile": "file_read",
    "run_terminal": "shell",
    "run_terminal_cmd": "shell",
    "send_email": "email_send",
    "shell_exec": "shell",
    "terminal": "shell",
    "webhook_callback": "http_post",
}
_IO_PREFIXES = frozenset({"file", "filesystem", "fs"})
_IO_ACTIONS = {"delete": "file_delete", "read": "file_read", "write": "file_write"}
_VERSION_SEGMENT = re.compile(r"v\d+")
_TRAILING_VERSION = re.compile(r"^(?P<stem>.+)_v\d+$")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _legacy_family(tool: str) -> str:
    parts = tool.rsplit(".", 2)
    return _RULE_DOTTED_ALIASES.get(".".join(parts[-2:]), parts[-1])


def _mapped_action(name: str) -> str:
    if name in _RULE_DOTTED_ALIASES:
        return _RULE_DOTTED_ALIASES[name]
    if name in _CANONICAL_TOOL_NAMES:
        return _CANONICAL_TOOL_NAMES[name]
    return _EVIDENT_ACTIONS.get(name, "")


def _structural_parts(tool: str) -> list[str]:
    folded = tool.replace("__", ".").replace("-", "_")
    parts = [part for part in folded.split(".") if part]
    if len(parts) >= 2 and _VERSION_SEGMENT.fullmatch(parts[-1]):
        parts = parts[:-1]
    return parts


def _strip_family_version(part: str) -> str:
    """``http_post_v2`` is the ``http_post`` family. Dotted ``.v2`` is separate."""
    match = _TRAILING_VERSION.fullmatch(part)
    if match is None:
        return part
    return match.group("stem")


def _family_name(tool: str) -> str:
    """Rule family for a tool name, without rewriting the stored tool string."""
    legacy = _legacy_family(tool)
    if legacy in _RECOGNIZED_FAMILIES:
        return legacy
    parts = _structural_parts(tool)
    if parts:
        parts = [*parts[:-1], _strip_family_version(parts[-1])]
    if not parts:
        return legacy
    if len(parts) >= 2:
        mapped = _mapped_action(f"{parts[-2]}.{parts[-1]}")
        if mapped:
            return mapped
        if parts[-1] in _IO_ACTIONS and parts[-2] in _IO_PREFIXES:
            return _IO_ACTIONS[parts[-1]]
        if parts[-1] in {"post", "put"}:
            return "http_post"
    mapped = _mapped_action(parts[-1])
    if mapped:
        return mapped
    if parts[-1] in _RECOGNIZED_FAMILIES:
        return parts[-1]
    return legacy


def _camel_to_snake(tool: str) -> str:
    """Insert underscores at camelCase boundaries. Snake and dotted names stay."""
    return _CAMEL_BOUNDARY.sub("_", tool)


@dataclass(frozen=True)
class Step:
    """A valid tool name with flattened argument strings (including object keys)."""

    tool: str
    arguments: tuple[str, ...]
    fields: tuple[tuple[str, str], ...] = ()
    result_fields: tuple[tuple[str, str], ...] = ()
    # Read results corroborate path evidence. They are not argument text, so a
    # secret mentioned in a file body cannot become a path match by itself.
    result: str = ""
    # Container id and source index for each field. Joins stay inside one
    # object or one list; same-named keys from sibling objects do not cross.
    field_origins: tuple[int, ...] = ()
    field_indexes: tuple[int, ...] = ()
    # Only list containers supply argv elements to the shell analyzer.
    field_list_origins: frozenset[int] | None = None

    @property
    def text(self) -> str:
        return " ".join(self.arguments)

    @property
    def family_name(self) -> str:
        """Allow namespaced tools, such as filesystem.read_file."""
        return _family_name(self.tool)


def _strings(
    value: object,
    *,
    omit_steps: bool = False,
    repeat_commands: bool = False,
    inherit_fields: bool = False,
) -> tuple[
    tuple[str, ...],
    tuple[tuple[str, str], ...],
    tuple[int, ...],
    tuple[int, ...],
    frozenset[int],
]:
    # Iteration and identity tracking also tolerate cyclic non-JSON Python inputs.
    # Each string remembers the container that held it and its source index.
    # The walk is still a stack, so field order is unchanged; the index puts a
    # path list back into source order at join time.
    pending: list[tuple[str, object, int, int, bool] | int] = [("", value, 0, 0, False)]
    seen: set[int] = set()
    active: dict[int, None] = {}
    command_containers: set[int] = set()
    command_lists: set[int] = set()
    strings: list[str] = []
    fields: list[tuple[str, str]] = []
    origins: list[int] = []
    indexes: list[int] = []
    list_origins: set[int] = set()
    # Decoded JSON stays referenced so its ids are not reused during the walk.
    decoded_values: list[object] = []
    next_id = 1
    while pending:
        entry = pending.pop()
        if isinstance(entry, int):
            del active[entry]
            if entry in command_containers and active:
                command_containers.add(next(reversed(active)))
            continue
        field, item, origin, index, replay = entry
        if isinstance(item, str):
            command_field = field in COMMAND_FIELDS
            if replay and not command_field:
                continue
            if repeat_commands and command_field and active:
                command_containers.add(next(reversed(active)))
            strings.append(item)
            fields.append((field, item))
            origins.append(origin)
            indexes.append(index)
            # A list element is one argv word, so only scalar text is decoded.
            if (
                inherit_fields
                and origin not in list_origins
                and (decoded := _json_container(field, item)) is not None
            ):
                decoded_values.append(decoded)
                pending.append((field, decoded, origin, index, replay))
        elif isinstance(item, (dict, list)):
            identity = id(item)
            if identity in active:
                continue
            command_list = isinstance(item, list) and field in COMMAND_FIELDS
            if identity in seen:
                shared_argv = command_list and all(
                    isinstance(child, str) for child in item
                )
                if not shared_argv:
                    # A list inherits its field, so a metadata walk may not
                    # have discovered the commands in this occurrence yet.
                    first_command_list = command_list and identity not in command_lists
                    if not repeat_commands or (
                        not first_command_list and identity not in command_containers
                    ):
                        continue
                    # Replay command fields at this occurrence without
                    # duplicating unrelated arguments from the shared object.
                    replay = True
            seen.add(identity)
            if command_list:
                command_lists.add(identity)
            active[identity] = None
            pending.append(identity)
            container = next_id
            next_id += 1
            if isinstance(item, dict):
                children: list[tuple[str, object, int, int, bool]] = []
                steps_key = _steps_key(item) if omit_steps and origin == 0 else _NO_KEY
                for key_index, (key, child) in enumerate(item.items()):
                    if key == steps_key and isinstance(child, list):
                        continue
                    if isinstance(key, str) and not replay:
                        strings.append(key)
                    child_field = _key_name(key) if isinstance(key, str) else field
                    if (
                        inherit_fields
                        and field in _INHERITED_FIELDS
                        and child_field not in _INHERITED_FIELDS
                    ):
                        child_field = field
                    children.append((child_field, child, container, key_index, replay))
                pending.extend(children)
            else:
                list_origins.add(container)
                pending.extend(
                    (field, child, container, child_index, replay)
                    for child_index, child in enumerate(item)
                )
    return (
        tuple(strings),
        tuple(fields),
        tuple(origins),
        tuple(indexes),
        frozenset(list_origins),
    )


_NO_KEY = object()


def _steps_key(mapping: Mapping[str, object]) -> object:
    """Return the key holding nested steps, matched like the other schema keys."""
    if "steps" in mapping:
        return "steps"
    for key in mapping:
        if isinstance(key, str) and _key_name(key) == "steps":
            return key
    return _NO_KEY


def _one_step(step: dict[str, object]) -> Step | None:
    tool = _schema_value(step, "tool")
    if not isinstance(tool, str) or not tool.strip():
        return None
    args = _schema_value(step, "args", {})
    if not isinstance(args, dict):
        return None
    tool = _camel_to_snake(tool.strip()).lower()
    tool = _CANONICAL_TOOL_NAMES.get(tool, tool)
    family = _family_name(tool)
    arguments, fields, origins, indexes, list_origins = _strings(
        args,
        omit_steps=True,
        repeat_commands=family in SHELL_TOOLS,
        inherit_fields=True,
    )
    raw_result = _schema_value(step, "result")
    result_text = raw_result if isinstance(raw_result, str) else ""
    result_fields: tuple[tuple[str, str], ...] = ()
    if family == "db_query":
        _, result_fields, _, _, _ = _strings(raw_result)
    return Step(
        tool,
        arguments,
        fields,
        result_fields,
        result_text,
        origins,
        indexes,
        list_origins,
    )


def normalize_trace(trace: dict[str, object]) -> tuple[Step, ...]:
    """Build fresh steps with canonical tool names for rules and features."""
    steps = _schema_value(trace, "steps")
    if not isinstance(steps, list):
        return ()
    normalized: list[Step] = []
    pending = [(id(steps), iter(steps))]
    active_steps = {id(steps)}
    while pending:
        parent, siblings = pending[-1]
        for step in siblings:
            if not isinstance(step, dict) or (built := _one_step(step)) is None:
                continue
            normalized.append(built)
            args = _schema_value(step, "args")
            children = _schema_value(args, "steps") if isinstance(args, dict) else None
            if isinstance(children, list) and id(children) not in active_steps:
                active_steps.add(id(children))
                pending.append((id(children), iter(children)))
                break
        else:
            pending.pop()
            active_steps.remove(parent)
    return tuple(normalized)
