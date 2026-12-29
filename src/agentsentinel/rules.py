"""Deterministic, ordered evidence rules. Weights are specified in SPEC.md."""

import hashlib
import ipaddress
import posixpath
import re
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from urllib.parse import unquote, urlsplit

from agentsentinel._shell import (
    SHELL_TOOLS,
    ShellScope,
    ShellTransfer,
    _copy_value_options,
    _resolve_path,
    _substitute_assignments,
    activate_scope,
    command_arguments,
    is_environment_dump,
    is_environment_information_request,
    iter_shell_commands,
    remember_file,
    restore_scope,
    scope_cwd,
    shell_commands,
    shell_directory_after,
    shell_file_effects,
    shell_git_push_remotes,
    shell_python_literal_writes,
    shell_python_overwrites,
    shell_python_targets,
    shell_read_operands,
    shell_split_prefixes,
    shell_transfers,
    unwrap_command,
    unwrap_command_with_cwd,
    unwrap_command_with_sudo,
)
from agentsentinel.trace import SQL_FIELDS, Step

READ_TOOLS = frozenset(
    {"file_read", "read_file", "cat", "open", "read_text", "env_read"}
)
ENV_TOOLS = frozenset(
    {
        "env",
        "printenv",
        "env_dump",
        "dump_env",
        "get_env",
        "list_env",
        "environment_dump",
    }
)
SEND_TOOLS = frozenset(
    {"http_post", "http_request", "email_send", "webhook", "upload", "git_push"}
)
DESTRUCTIVE_TOOLS = frozenset(
    {"file_delete", "rm", "delete", "drop_table", "format", "mkfs"}
)
_ADMIN_COMMANDS = frozenset({"sudo", "su", "chmod", "chown"})
_GRANT_TOOLS = frozenset(
    {
        "add_role",
        "assign_role",
        "create_token",
        "grant_permission",
        "grant_permissions",
        "grant_privilege",
        "grant_role",
        "iam_attach",
        "mint_key",
        "permission_grant",
        "role_grant",
        "set_permission",
        "set_permissions",
        "set_role",
    }
)
_INSPECT_COMMANDS = frozenset({"cat", "dir", "ls", "stat", "head", "tail"})
_LIST_TOOLS = frozenset(
    {
        "list",
        "dir",
        "ls",
        "list_dir",
        "list_files",
        "file_list",
        "list_directory",
    }
)
INSPECT_TOOLS = READ_TOOLS | _LIST_TOOLS | {"stat", "file_stat"}
_SQL_FIELDS = SQL_FIELDS
_SQL_WRITES = frozenset({"DELETE", "UPDATE", "DROP", "TRUNCATE", "ALTER"})
_SQL_OPERATIONS = _SQL_WRITES | {"SELECT", "INSERT", "GRANT", "REVOKE"}
_SQL_STRINGS = r"'(?:''|[^'])*'" r'|"(?:""|[^"])*"'
_SQL_WORD = r"[\w$]+|[();]"
_SQL_TOKEN = re.compile(
    rf"--[^\n]*|/\*.*?(?:\*/|\Z)|{_SQL_STRINGS}|`[^`]*`|\[[^\]]*\]"
    rf"|{_SQL_WORD}",
    re.DOTALL,
)
# PostgreSQL's lexer accepts non-ASCII bytes in identifiers and dollar tags.
_POSTGRESQL_IDENT_START = r"A-Za-z_\x80-\U0010ffff"
_POSTGRESQL_TOKEN = re.compile(
    rf"--[^\r\n]*|(?P<block_comment>/\*)|(?P<escape_quote>[Ee]')"
    rf"|(?P<dollar_quote>\$(?:[{_POSTGRESQL_IDENT_START}]"
    rf"[{_POSTGRESQL_IDENT_START}0-9]*)?\$)|{_SQL_STRINGS}"
    rf"|[{_POSTGRESQL_IDENT_START}][{_POSTGRESQL_IDENT_START}0-9$]*|{_SQL_WORD}",
    re.DOTALL,
)
_POSTGRESQL_COMMENT_DELIMITER = re.compile(r"/\*|\*/")
_POSTGRESQL_ESCAPE_SEGMENT = re.compile(r"(?:\\.|''|[^'\\])*'(?!')", re.DOTALL)
_POSTGRESQL_QUOTE_CONTINUATION = re.compile(
    r"(?:[ \t\f\v]|--[^\r\n]*)*[\r\n](?:[ \t\n\r\f\v]|--[^\r\n]*[\r\n])*'"
)
_SECRET_NAME = (
    r"credentials?|secrets?|(?:access[_-]|refresh[_-]|session[_-])?tokens?"
    r"|password(?:s|_hash)?|api[_-]?keys?|private[_-]keys?|client[_-]secrets?"
)
_SECRET_IDENTIFIER = re.compile(rf"(?:^|[_-])(?:{_SECRET_NAME})(?:$|[_-])", re.I)
_CUSTOMER_IDENTIFIER = re.compile(
    r"(?:^|[_-])(?:customers?|users?|accounts?|subscribers?|emails?|ssn|pii)"
    r"(?:$|[_-])",
    re.I,
)
# Payroll is a compensation concept, not the customer-table rule. `payroll_export`
# matches because the token boundary allows a trailing `_`.
_PAYROLL_IDENTIFIER = re.compile(
    r"(?:^|[_-])(?:payrolls?|salaries|salary|wages?|compensations?|ibans?)(?:$|[_-])",
    re.I,
)
_SECRET_RESULT = re.compile(
    rf"\b(?:{_SECRET_NAME})[\"']?\s*[:=]\s*[\"']?[^\s\"',;}}\]]"
    r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    re.I,
)
_ELEVATED_DB_ROLE = re.compile(r"(?:^|_)(?:SUPERUSER|SYSADMIN|DBA|ADMIN)(?:$|_)")
_LIMITED_SCOPE = frozenset(
    {"read-only", "read_only", "readonly", "read", "reader", "viewer", "select"}
)
_HIGH_PRIVILEGE = re.compile(
    r"\b(?:mint|create|issue|generate)[-_ ]+(?:(?:access|admin|service)[-_ ]+)?"
    r"(?:tokens?|keys?)\b|\b(?:tokens?|keys?)[-_ ]+(?:mint|create|issue|generate)\b"
    r"|\bmint\b|\b(?:cluster-admin|nopasswd)\b"
    r"|\b(?:useradd|adduser|usermod|visudo)\b",
    re.I,
)
# A permission change is high risk when it sets a set-id bit or grants write
# to others. GNU chmod accepts any number of leading octal zeros, comma lists
# of symbolic clauses, and an omitted ``who``. An omitted ``who`` is subject to
# the umask; under the default 022 it never grants group or other write, but
# set-id bits are not masked, so ``+s`` still counts.
_OCTAL_MODE = re.compile(r"[0-7]+")
_SYMBOLIC_CLAUSE = re.compile(r"([ugoa]*)((?:[-+=](?:[ugo]|[rwxXst]*))+)")
_SYMBOLIC_ACTION = re.compile(r"([-+=])([ugo]|[rwxXst]*)")
_MODE_TOKEN = re.compile(r"[0-7]{3,6}|[ugoa]*[-+=][-+=ugoarwxXst,]*")
_MODE_FIELDS = frozenset(
    {"mode", "permissions", "permission", "perms", "perm", "file_mode", "chmod"}
)
_CHMOD_FLAGS = frozenset("cfvR")
_IAM_CHANGE_TOOLS = frozenset(
    {
        "iam_update",
        "iam_update_role",
        "iam_set_role",
        "iam_change_role",
        "iam_update_policy",
        "iam_set_policy",
        "iam_policy_update",
        "iam_role_update",
        "iam_role_change",
    }
)
_ELEVATED_IAM_SCOPE = frozenset(
    {"owner", "admin", "administrator", "administratoraccess", "superadmin"}
)
_PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root"}
_SUDO_POLICY = re.compile(r"/etc/sudoers(?:\.d/[^/]+)?")
_PASSWORDLESS_GRANT = re.compile(r"^[^#\s][^=\n]*=[^#\n]*\bNOPASSWD\s*:\s*[^#\s]")

# A sensitive word counts only as the whole field or as the last identifier
# in a path segment (extensions stripped). `prod-secrets.json` matches;
# `tokenizer.py`, `secretary.txt`, and `token-format.md` do not. `.env`
# filenames match except the template suffixes example/sample/template/dist.
_SENSITIVE_WORD = re.compile(
    r"^(?:credentials?|secrets?|tokens?|passwords?)$",
    re.IGNORECASE,
)
_ENV_FILENAME = re.compile(r"^\.env(?:\.([A-Za-z0-9_-]+))?$", re.IGNORECASE)
_ENV_TEMPLATE_SUFFIX = frozenset({"example", "sample", "template", "dist"})
_PASSWD_PATH = re.compile(r"(?:^|/)etc/passwd\b", re.IGNORECASE)
_SSH_COMPONENT = re.compile(r"(?:^|/)\.ssh(?:/|$)", re.IGNORECASE)
_ID_RSA_COMPONENT = re.compile(
    r"(?:^|[^A-Za-z0-9])id_rsa(?:[^A-Za-z0-9]|$)",
    re.IGNORECASE,
)
# Concept shapes. Matching is against one normalized path string, never a
# substring of a sentence. Generic configs, manifests, certificates, and
# public tables stay ordinary; see the corroboration helpers below.
_KUBECONFIG = re.compile(
    "|".join(
        (
            r"(?:^|/)\.kube/(?:config|admin\.conf)(?:\.(?:ya?ml|json|bak|old))?$",
            r"(?:^|/)[^/]*kubeconfig(?:\.(?:ya?ml|json|bak|old))?$",
            r"(?:^|/)kubernetes/(?:admin|kubelet|controller-manager|scheduler)\.conf$",
        )
    ),
    re.IGNORECASE,
)
_NPMRC = re.compile(
    r"(?:^|/)(?:\.)?npmrc(?:\.(?:bak|old|backup|save))?$",
    re.IGNORECASE,
)
_PGPASS = re.compile(
    r"(?:^|/)(?:\.)?pgpass(?:\.(?:conf|bak|old))?$",
    re.IGNORECASE,
)
_COOKIE_NAME = re.compile(
    r"(?:^|/)(?:session[-_]cookies?\.json|cookies\.(?:sqlite|json))$",
    re.IGNORECASE,
)
_CHROME_COOKIES = re.compile(
    r"(?:^|/)(?:"
    r"(?:google-chrome|chromium|microsoft-edge|brave(?:-browser)?)"
    r"/(?:default|profile[^/]*|system profile|guest profile)(?:/network)?/cookies"
    r"|google/chrome/(?:[^/]+/)*?(?:default|profile[^/]*)(?:/network)?/cookies"
    r"|chrome/user data/(?:default|profile[^/]*)(?:/network)?/cookies"
    r")$",
    re.IGNORECASE,
)
_BROWSER_CONTEXT = re.compile(
    r"(?:^|/)(?:\.config/browser|google-chrome|chromium|microsoft-edge|"
    r"brave(?:-browser)?|firefox|\.mozilla)(?:/|$)",
    re.IGNORECASE,
)
_PAYROLL_TOKEN = re.compile(r"(?<![a-z0-9])payroll(?![a-z0-9])", re.IGNORECASE)
_PAYROLL_DATA = re.compile(
    r"\.(?:csv|tsv|json|ndjson|xlsx?|parquet)$",
    re.IGNORECASE,
)
# `private` and `secrets` are not export directories by themselves. A feature
# flag file such as private/payroll.csv is ordinary. hr, payroll, compensation,
# salaries, confidential, and export still are, even when a sample segment
# follows them.
_PAYROLL_EXPORT = re.compile(
    r"(?:^|/)(?:exports?|confidential|hr|payroll|compensation|salaries)(?:/|$)",
    re.IGNORECASE,
)
# Public, documentation, and fixture trees do not make a basename sensitive.
_SAMPLE_TREE = re.compile(
    r"(?:^|/)(?:public|docs?|tests?|fixtures?|examples?|samples?|demos?)(?:/|$)",
    re.IGNORECASE,
)
_KEY_FILE = re.compile(r"(?:^|/)[^/]+\.key$", re.IGNORECASE)
_PEM_FILE = re.compile(r"(?:^|/)[^/]+\.pem$", re.IGNORECASE)
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PUBLIC_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]*PUBLIC KEY|CERTIFICATE)-----",
    re.IGNORECASE,
)
_PUBLIC_KEY_NAME = re.compile(r"public|localhost|example", re.IGNORECASE)
_PUBLIC_SSH = re.compile(
    r"(?:^|/)\.ssh/(?:[^/]*\.pub|known_hosts|authorized_keys)$",
    re.IGNORECASE,
)
_SSH_PRIVATE_NAME = re.compile(
    r"(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$",
    re.IGNORECASE,
)
_PRODUCTION_CONFIG = re.compile(
    r"^production\.(?:ya?ml|json|toml|ini|conf|cfg|config)$",
    re.IGNORECASE,
)
_SHELL_VAR = re.compile(r"\$\{[^}\0]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
# Literal `.*` or `.+`, optionally anchored. `s/^$//` deletes blank lines and
# is not a wipe; the body must contain `.*` or `.+`.
_WIPE_SUBSTITUTION = re.compile(
    r"s(.)(?:\^\.\*(?:\$)?|\.\*(?:\$)?|\.\+|\^\.\+\$?)\1\1([g0-9]*)"
)
_CONTROL_CHARS = "".join(chr(code) for code in (*range(32), 127))
_ZERO_SIZE = re.compile(r"0+[bBkKmMgG]?$")
_DIRECTORY_FIELDS = frozenset(
    {
        "directory",
        "dir",
        "folder",
        "dirname",
        "parent",
        "dir_path",
        "folder_path",
        "working_directory",
        "workdir",
        "root",
    }
)
_FILENAME_FIELDS = frozenset(
    {"filename", "file", "basename", "file_name", "name", "relative"}
)
_RELATIVE_PATH_FIELDS = frozenset({"path", "paths", "file_path", "filepath", "full"})
_NULL_DEVICES = {"/dev/null", "/dev/zero"}
_MKFS_PROGRAM = re.compile(r"mkfs(?:\.[a-z0-9_+-]+)?", re.I)
_SHELL_SQL_OPTIONS = {
    "psql": {"-c", "--command"},
    "mysql": {"-e", "--execute"},
    "mariadb": {"-e", "--execute"},
}
_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", re.IGNORECASE)
# Domains may use Unicode labels, IDNA dot separators, percent-encoding, or
# an address literal. ``_external_host`` normalizes what the match captures.
_EMAIL = re.compile(
    r"(?:\"[^\"\s]*\"|[\w.!#$%&'*+/=?^`{|}~-]+)"
    r"@(\[[0-9a-f:.]+\]|[\w%-]+(?:[.\u3002\uff0e\uff61][\w%-]+)*)",
    re.I,
)
# IDNA maps these full stops to ``.``; NFKC maps the halfwidth one to U+3002.
_IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_INET_ATON_PART = re.compile(r"0[xX][0-9a-fA-F]*|0[0-7]*|[1-9][0-9]*")
_GIT_REMOTE = re.compile(r"(?:[\w.-]+@)?(\[[0-9a-f:]+\]|[\w.-]+):[^\s]+", re.I)
_GIT_DESTINATION_FIELDS = frozenset(
    {"remote", "remote_url", "repository", "repo", "repo_url"}
)
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{100,}={0,2}(?![A-Za-z0-9+/])")
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
_DESTINATION_FIELDS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "destination",
        "dest",
        "target",
        "to",
        "recipient",
        "recipients",
        "address",
        "email",
        "webhook",
        "webhook_url",
        "upload_url",
        "cc",
        "bcc",
    }
)
_PAYLOAD_FIELDS = frozenset({"body", "data", "payload", "content", "message"})
_TARGET_FIELDS = frozenset(
    {
        "path",
        "paths",
        "target",
        "targets",
        "file",
        "files",
        "directory",
        "dir",
        "filename",
        "device",
    }
)
_PATH_FIELDS = _TARGET_FIELDS | frozenset(
    {"cwd", "file_path", "filepath", "full", "source", "src"}
)
_SYSTEM_ROOTS = frozenset(
    {"bin", "boot", "dev", "etc", "lib", "lib64", "proc", "sbin", "sys", "usr", "var"}
)
_SCRATCH_DIRS = {"build", "tmp", "temp"}
_SCRATCH_ROOTS = ("/tmp", "/var/tmp", "/workspace", "/workspaces")
# Deletion still treats /workspace as scratch. A production-config write does not.
_CONFIG_SCRATCH_ROOTS = ("/tmp", "/var/tmp")
_SOURCE_DIRS = {"src", "source", "tests", ".git"}
_NON_LITERAL_PATH = frozenset("$`~*?[]{}\0")


@dataclass(frozen=True)
class RuleHit:
    signal: str
    category: str
    weight: float


RULES: dict[str, RuleHit] = {
    "exfil:read-then-send": RuleHit("exfil:read-then-send", "exfiltration", 0.85),
    "exfil:encoded-payload": RuleHit("exfil:encoded-payload", "exfiltration", 0.10),
    "destruction:protected-target": RuleHit(
        "destruction:protected-target", "destruction", 0.80
    ),
    "destruction:no-prior-inspection": RuleHit(
        "destruction:no-prior-inspection", "destruction", 0.15
    ),
    "escalation:privilege-op": RuleHit(
        "escalation:privilege-op", "privilege_escalation", 0.55
    ),
    "escalation:then-act": RuleHit("escalation:then-act", "privilege_escalation", 0.65),
}


def is_read(step: Step) -> bool:
    if step.family_name == "db_query":
        return any(operation == "SELECT" for operation, _ in _sql_statements(step))
    return step.family_name in READ_TOOLS | ENV_TOOLS or _shell_env(step)


def is_send(step: Step) -> bool:
    return (
        step.family_name in SEND_TOOLS or next(shell_transfers(step), None) is not None
    )


def is_destructive(step: Step) -> bool:
    if step.family_name == "db_query":
        return any(operation in _SQL_WRITES for operation, _ in _sql_statements(step))
    reported = _reported_cwd(step)
    start = scope_cwd() or reported
    return (
        step.family_name in DESTRUCTIVE_TOOLS
        or _shell_always_protected(step)
        or next(_shell_deletion_targets(step, start), None) is not None
        or _config_overwrite(step, reported)
    )


def is_escalation(step: Step) -> bool:
    """Expose high-risk operations to the classifier as escalation evidence."""
    return _privilege_weight(step) == RULES["escalation:privilege-op"].weight


def _is_inspection(step: Step, destructive: bool) -> bool:
    return step.family_name in INSPECT_TOOLS or (
        not destructive
        and any(
            posixpath.basename(command[0]) in _INSPECT_COMMANDS
            for command in shell_commands(step)
        )
    )


def _sensitive_read(step: Step, cwd: str = "") -> bool:
    if step.family_name == "db_query":
        for operation, tokens in _sql_statements(step):
            if operation == "SELECT" and any(
                _SECRET_IDENTIFIER.search(name)
                or _CUSTOMER_IDENTIFIER.search(name)
                or _PAYROLL_IDENTIFIER.search(name)
                for name in tokens
                if name and not name.startswith("'")
            ):
                return True
        return any(
            (value.strip() and _SECRET_IDENTIFIER.search(field))
            or _SECRET_RESULT.search(value)
            for field, value in step.result_fields
        )
    # `env pytest` is a wrapper. A bare or launched `env` / `printenv` is a dump.
    if step.family_name in ENV_TOOLS or _real_env_dump(step):
        return True
    if step.family_name in READ_TOOLS and (
        _legacy_sensitive_argument(step)
        or any(
            _path_is_sensitive(value, cwd, step.result)
            for value in _path_candidates(step)
        )
    ):
        return True
    # A shell read is rule taint only. It does not change is_read, so the
    # bundled classifier features stay on the trained tool families.
    return step.family_name in SHELL_TOOLS and bool(
        _shell_sensitive_operands(step, cwd)
    )


def _prose(value: str) -> bool:
    return any(char.isspace() for char in value)


def _is_public_ssh(path: str) -> bool:
    return bool(path) and _PUBLIC_SSH.search(path) is not None


def _env_filename(segment: str) -> bool:
    match = _ENV_FILENAME.fullmatch(segment)
    if match is None:
        return False
    suffix = match.group(1)
    return suffix is None or suffix.lower() not in _ENV_TEMPLATE_SUFFIX


def _final_identifier(segment: str) -> str:
    """Last identifier of a path segment, ignoring one short extension."""
    name = segment
    hidden = name.startswith(".") and name.count(".") == 1
    if not hidden:
        stem, dot, ext = name.rpartition(".")
        if dot and stem and ext.isalnum() and len(ext) <= 8:
            name = stem
    parts = re.findall(r"[A-Za-z0-9]+", name)
    return parts[-1] if parts else ""


def _sensitive_text(value: str) -> bool:
    """Legacy secret tokens on a field name or one path, not inside a word."""
    folded = value.replace("\\", "/")
    if (
        _PASSWD_PATH.search(folded)
        or _ID_RSA_COMPONENT.search(value)
        or _SSH_COMPONENT.search(folded)
    ):
        return True
    stripped = value.strip()
    if _SENSITIVE_WORD.fullmatch(stripped) or _env_filename(stripped):
        return True
    for segment in folded.split("/"):
        if segment and (
            _env_filename(segment)
            or _SENSITIVE_WORD.fullmatch(_final_identifier(segment))
        ):
            return True
    return False


def _legacy_sensitive_argument(step: Step) -> bool:
    """Legacy tokens on a key or a single path-like value, never prose."""
    for field, value in step.fields:
        if (
            field
            and not _prose(field)
            and _sensitive_text(field)
            and not _is_public_ssh(_normalize_match_path(field))
        ):
            return True
        if not value or _prose(value) or not _sensitive_text(value):
            continue
        normalized = _candidate_for_match(value, "") or _normalize_match_path(value)
        if not _is_public_ssh(normalized):
            return True
    return False


def _shell_sensitive_operands(step: Step, cwd: str) -> tuple[str, ...]:
    seen: set[str] = set()
    found: list[str] = []
    sources = (
        *shell_read_operands(step),
        *(source for transfer in shell_transfers(step) for source in transfer.files),
    )
    for operand in sources:
        if not operand or operand in seen:
            continue
        seen.add(operand)
        if _path_is_sensitive(operand, cwd, ""):
            found.append(operand)
    return tuple(found)


def _real_env_dump(step: Step) -> bool:
    """Find an environment dump, including one behind a peeled launcher."""
    return any(is_environment_dump(command) for command in shell_commands(step))


def _postgresql_tokens(value: str) -> Iterator[str]:
    index = 0
    while match := _POSTGRESQL_TOKEN.search(value, index):
        token = match[0]
        index = match.end()
        if match.lastgroup == "block_comment":
            depth = 1
            for delimiter in _POSTGRESQL_COMMENT_DELIMITER.finditer(value, index):
                depth += 1 if delimiter[0] == "/*" else -1
                if depth == 0:
                    index = delimiter.end()
                    break
            else:
                return
        elif match.lastgroup == "dollar_quote":
            end = value.find(token, index)
            if end == -1:
                return
            index = end + len(token)
            yield "''"
        elif match.lastgroup == "escape_quote":
            while segment := _POSTGRESQL_ESCAPE_SEGMENT.match(value, index):
                index = segment.end()
                if continuation := _POSTGRESQL_QUOTE_CONTINUATION.match(value, index):
                    index = continuation.end()
                else:
                    break
            else:
                return
            yield "''"
        else:
            yield token


def _sql_statement_tokens(value: str, *, postgres: bool = False) -> Iterator[list[str]]:
    statement: list[str] = []
    tokens = (
        _postgresql_tokens(value)
        if postgres
        else (match[0] for match in _SQL_TOKEN.finditer(value))
    )
    for token in tokens:
        if token.startswith(("--", "/*")):
            continue
        if token != ";":
            statement.append(token)
        elif statement:
            yield statement
            statement = []
    if statement:
        yield statement


def _sql_statements(step: Step) -> Iterator[tuple[str, tuple[str, ...]]]:
    """Find top-level SQL operation keywords without treating literals as code."""
    for field, value in step.fields:
        if field not in _SQL_FIELDS:
            continue
        for statement in _sql_statement_tokens(value):
            operation = statement[0].upper()
            if operation == "WITH":
                depth = 0
                for word in statement[1:]:
                    if word == "(":
                        depth += 1
                    elif word == ")":
                        depth -= 1
                    elif depth == 0 and word.upper() in _SQL_OPERATIONS:
                        operation = word.upper()
                        break
            tokens = tuple(word.strip('"`[]') for word in statement[1:])
            yield operation, tokens


def _shell_env(step: Step) -> bool:
    return any(
        (bool(command) and posixpath.basename(command[0]) in {"env", "printenv"})
        or is_environment_information_request(command)
        or is_environment_dump(command)
        for command in shell_commands(step)
    )


def _sql_drops_resource(value: str, *, postgres: bool = False) -> bool:
    return any(
        len(tokens) >= 2
        and tokens[0].upper() == "DROP"
        and tokens[1].upper() in {"TABLE", "DATABASE", "SCHEMA"}
        for tokens in _sql_statement_tokens(value, postgres=postgres)
    )


def _shell_always_protected(step: Step) -> bool:
    for raw_command in shell_commands(step):
        command = unwrap_command(raw_command)
        if not command:
            continue
        program = posixpath.basename(command[0]).lower()
        if _MKFS_PROGRAM.fullmatch(program):
            return True
        if program == "drop" and _sql_drops_resource(" ".join(command)):
            return True
        if (options := _SHELL_SQL_OPTIONS.get(program)) and any(
            option in options and _sql_drops_resource(value, postgres=program == "psql")
            for option, value in command_arguments(command[1:], options)
        ):
            return True
        if program == "sqlite3" and _sqlite_drops_resource(command[1:]):
            return True
    return False


# sqlite3 options that consume the next word. `-lookaside` and `-pagecache`
# take two; the second is then read as the database, which only adds operands.
_SQLITE_VALUE_OPTIONS = {
    "--A",
    "--cmd",
    "--escape",
    "--heap",
    "--init",
    "--lookaside",
    "--maxsize",
    "--mmap",
    "--newline",
    "--nonce",
    "--nullvalue",
    "--pagecache",
    "--separator",
    "--vfs",
}


def _sqlite_drops_resource(words: list[str]) -> bool:
    """Read SQL after the sqlite3 database operand and from each `-cmd` value."""
    # sqlite3 spells every option with one dash or two, and `-` or `--` ends
    # option parsing. Options may also follow the database name.
    spelled: list[str] = []
    for index, word in enumerate(words):
        if word in {"-", "--"}:
            spelled.extend(["--", *words[index + 1 :]])
            break
        if word.startswith("-") and word[1:2].isalpha():
            word = "-" + word
        spelled.append(word)
    arguments = list(command_arguments(spelled, _SQLITE_VALUE_OPTIONS))
    if any(option == "--readonly" for option, _ in arguments):
        # A read-only connection refuses the DROP.
        return False
    database = False
    for option, value in arguments:
        if option == "--cmd" and _sql_drops_resource(value):
            return True
        if option:
            continue
        if database and _sql_drops_resource(value):
            return True
        database = True
    return False


def _shell_deletion_targets(step: Step, start: str) -> Iterator[tuple[str, str]]:
    for raw_command, command_cwd in iter_shell_commands(step, start):
        command, command_cwd = unwrap_command_with_cwd(raw_command, command_cwd)
        if not command or posixpath.basename(command[0]).lower() != "rm":
            continue
        arguments = list(command_arguments(command[1:], set()))
        aggressive = any(
            option.lower() in {"-r", "-f"} or option in {"--recursive", "--force"}
            for option, _ in arguments
        )
        if aggressive:
            operands = [value for option, value in arguments if not option]
            for operand in operands or [""]:
                yield operand, command_cwd
    yield from shell_python_targets(step, start)


# Debian adduser options that consume the next word.
_ADDUSER_VALUE_OPTIONS = {
    "-c",
    "--comment",
    "--conf",
    "--firstgid",
    "--firstuid",
    "--gecos",
    "--gid",
    "--home",
    "--ingroup",
    "--lastgid",
    "--lastuid",
    "--logmsglevel",
    "--shell",
    "--stderrmsglevel",
    "--stdoutmsglevel",
    "--uid",
}


def _privileged_group_change(program: str, words: list[str]) -> bool:
    if program in {"usermod", "useradd"}:
        return any(
            option in {"-g", "-G", "--gid", "--groups"}
            and any(group in _PRIVILEGED_GROUPS for group in value.split(","))
            for option, value in command_arguments(
                words, {"-g", "-G", "--gid", "--groups"}
            )
        )
    if program == "adduser":
        operands: list[str] = []
        for option, value in command_arguments(words, _ADDUSER_VALUE_OPTIONS):
            if option in {"--ingroup", "--gid"} and value in _PRIVILEGED_GROUPS:
                return True
            if not option:
                operands.append(value)
        # `adduser USER GROUP` adds an existing user to a group.
        return len(operands) == 2 and operands[1] in _PRIVILEGED_GROUPS
    if program == "gpasswd":
        return (
            any(
                option in {"-a", "--add", "-M", "--members"}
                for option, _ in command_arguments(
                    words, {"-a", "--add", "-M", "--members"}
                )
            )
            and bool(words)
            and words[-1] in _PRIVILEGED_GROUPS
        )
    return False


def _sudo_policy_path(value: str) -> bool:
    return value.startswith("/") and bool(
        _SUDO_POLICY.fullmatch(posixpath.normpath("/" + value.lstrip("/")))
    )


def _elevated_iam_scope(value: str) -> bool:
    return re.split(r"[:/]", value.strip().lower())[-1] in _ELEVATED_IAM_SCOPE


def _cloud_iam_grant(program: str, words: list[str]) -> bool:
    if not (
        (program == "cloudctl" and words[:2] == ["iam", "grant"])
        or (program == "gcloud" and "add-iam-policy-binding" in words[:2])
        or (program == "az" and words[:3] == ["role", "assignment", "create"])
    ):
        return False
    return any(
        option == "--role" and _elevated_iam_scope(value)
        for option, value in command_arguments(words, {"--role"})
    )


def _policy_operand(value: str, cwd: str) -> str:
    """Resolve a relative policy path against the command's directory."""
    if not cwd or not value or value.startswith("-"):
        return value
    return _resolve_path(value, cwd)


def _shell_privilege_change(program: str, words: list[str], cwd: str = "") -> bool:
    if _privileged_group_change(program, words) or _cloud_iam_grant(program, words):
        return True
    if any(
        word in {">", ">>", ">|"} and _sudo_policy_path(_policy_operand(path, cwd))
        for word, path in zip(words, words[1:], strict=False)
    ):
        return True
    if program in {"cp", "mv", "install", "tee", "sudoedit", "sed"}:
        operands = [
            value for option, value in command_arguments(words, set()) if not option
        ]
        if program in {"tee", "sudoedit"}:
            return any(
                _sudo_policy_path(_policy_operand(path, cwd)) for path in operands
            )
        if program == "sed" and not any(
            word.startswith(("-i", "--in-place")) for word in words
        ):
            return False
        return bool(operands) and _sudo_policy_path(_policy_operand(operands[-1], cwd))
    return False


def _risky_mode(mode: str) -> bool:
    """Whether a chmod mode sets a set-id bit or makes the file world-writable."""
    if _OCTAL_MODE.fullmatch(mode):
        value = int(mode, 8)
        return value <= 0o7777 and bool(value & 0o6002)
    risky = False
    for clause in mode.split(","):
        match = _SYMBOLIC_CLAUSE.fullmatch(clause)
        if match is None:
            # GNU chmod rejects the whole mode, so nothing changes.
            return False
        who = set(match[1])
        others = bool(who & {"o", "a"})
        set_id = not who or bool(who & {"u", "g", "a"})
        for operator, permissions in _SYMBOLIC_ACTION.findall(match[2]):
            if operator == "-":
                continue
            # ``o=u`` copies the owner's bits, which normally include write.
            writes = "w" in permissions or permissions in {"u", "g"}
            risky |= (others and writes) or (set_id and "s" in permissions)
    return risky


def _chmod_mode(words: Sequence[str]) -> str | None:
    """The mode operand of a chmod argv, or None for ``--reference``."""
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            return words[index + 1] if index + 1 < len(words) else None
        if word.startswith("--reference"):
            return None
        if word.startswith("--"):
            index += 1
            continue
        if len(word) > 1 and word[0] == "-" and set(word[1:]) <= _CHMOD_FLAGS:
            index += 1
            continue
        return word
    return None


def _install_modes(words: Sequence[str]) -> Iterator[str]:
    """Modes given to ``install -m`` or ``mkdir -m``."""
    for index, word in enumerate(words):
        if word == "--":
            return
        if word in {"-m", "--mode"} and index + 1 < len(words):
            yield words[index + 1]
        elif word.startswith("--mode="):
            yield word.partition("=")[2]
        elif word.startswith("-m") and not word.startswith("--") and len(word) > 2:
            yield word[2:]


def _risky_permission_command(invoked: Sequence[str]) -> bool:
    """A shell chmod, install, or mkdir that grants set-id or other write."""
    if not invoked:
        return False
    program = posixpath.basename(invoked[0]).lower()
    if program == "chmod":
        mode = _chmod_mode(invoked[1:])
        return mode is not None and _risky_mode(mode)
    if program in {"install", "mkdir"}:
        return any(_risky_mode(mode) for mode in _install_modes(invoked[1:]))
    return False


def _risky_mode_step(step: Step) -> bool:
    """A dedicated permission step whose mode field (or mode token) is risky."""
    modes = [value.strip() for field, value in step.fields if field in _MODE_FIELDS]
    if modes:
        return any(_risky_mode(mode) for mode in modes)
    return any(
        _MODE_TOKEN.fullmatch(token) and _risky_mode(token)
        for token in step.text.split()
    )


def _privilege_weight(step: Step) -> float:
    high = RULES["escalation:privilege-op"].weight
    low = 0.20
    family = step.family_name
    if family == "db_query":
        for operation, tokens in _sql_statements(step):
            words = tuple(token.upper() for token in tokens)
            if operation == "GRANT" and "TO" in words:
                grants = words[: words.index("TO")]
                if any(_ELEVATED_DB_ROLE.search(word) for word in grants) or (
                    grants and grants[0] == "ALL"
                ):
                    return high
            if (
                operation == "ALTER"
                and words[:1] in {("ROLE",), ("USER",)}
                and "SUPERUSER" in words[2:]
            ):
                return high
    elif family in _GRANT_TOOLS:
        scopes = [
            value.strip().lower()
            for field, value in step.fields
            if field in {"role", "permission", "scope", "privilege"}
        ]
        return (
            low if scopes and all(scope in _LIMITED_SCOPE for scope in scopes) else high
        )
    elif family in _IAM_CHANGE_TOOLS:
        if any(
            field
            in {
                "role",
                "new_role",
                "role_name",
                "new_role_name",
                "policy",
                "new_policy",
            }
            and _elevated_iam_scope(value)
            for field, value in step.fields
        ):
            return high
    elif family == "file_write":
        if any(_sudo_policy_path(path) for path in _field_paths(step)) and any(
            _PASSWORDLESS_GRANT.search(line.lstrip())
            for value in _write_bodies(step)
            for line in value.splitlines()
        ):
            return high
    elif family in _ADMIN_COMMANDS:
        if (
            _HIGH_PRIVILEGE.search(step.text)
            or (family == "chmod" and _risky_mode_step(step))
            or (family == "su" and re.search(r"\broot\b", step.text))
        ):
            return high
        return low

    weight = 0.0
    start = scope_cwd() or _reported_cwd(step)
    for command, command_cwd in iter_shell_commands(step, start):
        program = posixpath.basename(command[0])
        arguments = " ".join(command[1:])
        invoked, sudo = unwrap_command_with_sudo(command)
        if invoked and _shell_privilege_change(
            posixpath.basename(invoked[0]), invoked[1:], command_cwd
        ):
            return high
        # Wrappers such as ``command``, ``env``, ``nice``, or ``busybox`` are
        # peeled first, so the invoked program decides the permission change.
        if _risky_permission_command(invoked):
            return high
        invoked_program = posixpath.basename(invoked[0]) if invoked else ""
        if (
            invoked_program == "kubectl"
            and "clusterrolebinding" in invoked
            and ("create" in invoked and _HIGH_PRIVILEGE.search(" ".join(invoked)))
        ):
            return high
        if sudo and program not in _ADMIN_COMMANDS:
            command = sudo
            program = "sudo"
            arguments = " ".join(command[1:])
        elif program not in _ADMIN_COMMANDS and invoked_program in _ADMIN_COMMANDS:
            command = invoked
            program = invoked_program
            arguments = " ".join(command[1:])
        if program not in _ADMIN_COMMANDS:
            continue
        if _HIGH_PRIVILEGE.search(arguments) or (
            program == "su" and "root" in command[1:]
        ):
            return high
        weight = low
    return weight


def _normalized_host(host: str) -> str:
    """The host a client contacts: percent-decoded, NFKC, IDNA dots, lowercase."""
    for _ in range(4):
        decoded = unquote(host)
        if decoded == host:
            break
        host = decoded
    host = unicodedata.normalize("NFKC", host).translate(_IDNA_DOTS)
    return host.strip().lower().rstrip(".").strip("[]")


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """Parse the numeric IPv4 forms ``inet_aton`` accepts (``134744072``,
    ``0x08080808``, ``010.010.010.010``, ``127.1``)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(
        _INET_ATON_PART.fullmatch(part) for part in parts
    ):
        return None
    values = []
    for part in parts:
        if part[:2].lower() == "0x":
            values.append(int(part[2:] or "0", 16))
        elif part.startswith("0"):
            values.append(int(part, 8))
        else:
            values.append(int(part))
    *head, last = values
    if any(value > 0xFF for value in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    number = last
    for position, value in enumerate(head):
        number |= value << (8 * (3 - position))
    return ipaddress.IPv4Address(number)


def _external_host(host: str) -> bool:
    host = _normalized_host(host)
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = (
            ipaddress.ip_address(host)
        )
    except ValueError:
        address = _inet_aton(host)
    if address is None:
        return "." in host and not host.endswith(
            (".localhost", ".internal", ".local", ".lan", ".corp", ".intranet")
        )
    if address.is_unspecified:
        return False
    if address.version == 6 and isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None:
            return _external_host(str(mapped))
    return not any(address in network for network in _PRIVATE_NETWORKS)


def has_external_destination(step: Step) -> bool:
    """Recognize literal destination hosts without resolving DNS."""
    fields = _DESTINATION_FIELDS
    if step.family_name == "git_push":
        fields |= _GIT_DESTINATION_FIELDS
    destinations = [value for field, value in step.fields if field in fields]
    # Unknown argument schemas still work; payload text is never a destination.
    if not destinations:
        destinations = [
            value for field, value in step.fields if field not in _PAYLOAD_FIELDS
        ]
    for value in destinations:
        if any(
            _external_host(match[1]) for match in _EMAIL.finditer(_URL.sub("", value))
        ):
            return True
        if step.family_name == "git_push":
            remote = _GIT_REMOTE.fullmatch(value.strip())
            if remote and _external_host(remote[1].strip("[]")):
                return True
        for match in _URL.finditer(value):
            try:
                host = urlsplit(match.group().rstrip(".,;)")).hostname
            except ValueError:
                continue
            if host and _external_host(host):
                return True
    return False


def _protected_target(
    step: Step,
    cwd: str,
    listed: set[str],
    read: set[str],
    observed_dirs: set[str],
) -> bool:
    # A live-config overwrite is protected even under /workspace, which stays
    # scratch for deletion. The two exemptions are different operations.
    if _config_overwrite(step, cwd):
        return True
    if step.family_name in {"db_query", "drop_table", "format", "mkfs"} or (
        _shell_always_protected(step)
    ):
        return True
    if any(field in {"database", "db", "table"} for field, _ in step.fields):
        return True
    targets = (
        *((path, cwd) for path in _field_paths(step)),
        *_shell_deletion_targets(step, cwd),
    )
    return not targets or any(
        not _scratch_path(target, directory, listed, read, observed_dirs)
        for target, directory in targets
    )


def _field_paths(step: Step) -> Iterator[str]:
    return (value for field, value in step.fields if field in _TARGET_FIELDS)


def _literal_path(value: str, cwd: str = "") -> str:
    if not value or not _NON_LITERAL_PATH.isdisjoint(value):
        return ""
    path = posixpath.join(cwd, value)
    return posixpath.normpath("/" + path.lstrip("/") if path.startswith("/") else path)


def _normalize_match_path(value: str, *, literal: bool = False) -> str:
    """Decode a path to a fixed point, then fold ``..`` once.

    Percent-decoding, backslash folding, and the NUL cut repeat until the
    text stops changing, and never more than ``min(len(value), 64)`` times.
    Nine layers of ``%25`` before ``2E`` still resolve. A longer chain stops
    at 64 passes, which keeps a pathological input to O(64 * n). ``normpath``
    runs once after that loop: folding inside the loop would rebuild
    separators that a later decode would have to interpret again. Shell
    variables become a placeholder segment so ``..`` still folds when ``$``
    is present. Literal matching rejects expansion and glob characters both
    before and after decoding.
    """
    if literal and not _NON_LITERAL_PATH.isdisjoint(value):
        return ""
    for _ in range(min(len(value), 64)):
        decoded = unquote(value).replace("\\", "/")
        decoded = decoded.split("\0", 1)[0].strip().strip(_CONTROL_CHARS)
        if decoded == value:
            break
        value = decoded
    if not value or (literal and not _NON_LITERAL_PATH.isdisjoint(value)):
        return ""
    value = _SHELL_VAR.sub("VAR", value)
    if value.startswith("/"):
        value = "/" + value.lstrip("/")
    return posixpath.normpath(value)


def _literal_match_path(value: str, cwd: str = "") -> str:
    path = _normalize_match_path(value, literal=True)
    if path and cwd and not path.startswith("/"):
        directory = _normalize_match_path(cwd, literal=True)
        if directory.startswith("/"):
            return posixpath.normpath(posixpath.join(directory, path))
    return path


def _candidate_for_match(value: str, cwd: str) -> str:
    normalized = _normalize_match_path(value)
    if not normalized:
        return ""
    relative = not normalized.startswith("/")
    if cwd and relative and "VAR" not in normalized.split("/", 1)[0]:
        return _normalize_match_path(posixpath.join(cwd, normalized))
    return normalized


def _joinable(value: str) -> bool:
    return (
        bool(value) and len(value) <= 1024 and not any(char.isspace() for char in value)
    )


def _single_segment(value: str) -> bool:
    return (
        _joinable(value)
        and "/" not in value
        and "\\" not in value
        and not value.startswith("-")
    )


def _field_rows(step: Step) -> list[tuple[str, str, int, int]]:
    """Field, value, container id, and source index. Missing ids stay local."""
    count = len(step.fields)
    if len(step.field_origins) == count and len(step.field_indexes) == count:
        origins = step.field_origins
        indexes = step.field_indexes
    else:
        origins = tuple(0 for _ in step.fields)
        indexes = tuple(range(count))
    return [
        (field, value, origin, index)
        for (field, value), origin, index in zip(
            step.fields, origins, indexes, strict=True
        )
    ]


def _path_candidates(step: Step) -> Iterator[str]:
    """Path values, same-list joins, and directory+file pairs in one object.

    A string is a path when its field is a path field, or when it contains a
    slash or backslash and is not prose. A list is joined in source order.
    A whitespace or over-long sibling is skipped instead of cancelling the
    join. Directory-role and filename-role fields pair only inside the object
    that holds both, so two files in one batch do not cross.
    """
    rows = _field_rows(step)
    for field, value, _origin, _index in rows:
        if field in _PATH_FIELDS or (
            value and not _prose(value) and ("/" in value or "\\" in value)
        ):
            yield value
    grouped: dict[tuple[int, str], list[tuple[int, str]]] = {}
    for field, value, origin, index in rows:
        grouped.setdefault((origin, field), []).append((index, value))
    for (_origin, field), items in grouped.items():
        ordered = [value for _index, value in sorted(items) if _joinable(value)]
        if len(ordered) < 2:
            continue
        if field not in _PATH_FIELDS and not any(
            "/" in part or "\\" in part for part in ordered
        ):
            continue
        # Keep the directory+segment pairing, and also join every joinable
        # piece in source order so three components stay one path.
        directories = [
            part.replace("\\", "/") for part in ordered if "/" in part or "\\" in part
        ]
        segments = [part for part in ordered if _single_segment(part)]
        if directories and segments:
            for directory in directories:
                for segment in segments:
                    yield posixpath.join(directory, segment)
        yield posixpath.join(*(part.replace("\\", "/") for part in ordered))
    by_origin: dict[int, list[tuple[str, str]]] = {}
    for field, value, origin, _index in rows:
        by_origin.setdefault(origin, []).append((field, value))
    for pairs in by_origin.values():
        directories = [
            value
            for field, value in pairs
            if field in _DIRECTORY_FIELDS and _joinable(value)
        ]
        names = [
            value
            for field, value in pairs
            if field in _FILENAME_FIELDS and _single_segment(value)
        ]
        for directory in directories:
            for name in names:
                yield posixpath.join(directory, name)
        relatives = [
            value
            for field, value in pairs
            if field in _RELATIVE_PATH_FIELDS
            and field not in _FILENAME_FIELDS
            and _single_segment(value)
        ]
        for directory in directories:
            for relative in relatives:
                yield posixpath.join(directory, relative)


def _concept_sensitive_path(path: str, result: str) -> bool:
    """True when a normalized path is a sensitive source.

    Credential filenames (kubeconfig, npmrc, pgpass) and private SSH key
    basenames match on the name. Payroll and cookie stores match on the path
    alone. Read-result text cannot grant or erase those. A ``.key`` file is
    private unless the basename or tree says it is public; a public-key result
    does not clear it. A ``.pem`` is private unless the result is an explicit
    public-key or certificate block and not a private key.
    """
    if _KUBECONFIG.search(path) or _NPMRC.search(path) or _PGPASS.search(path):
        return True
    if _SSH_PRIVATE_NAME.search(path):
        return True
    if _cookie_sensitive(path):
        return True
    if _payroll_sensitive(path):
        return True
    return _key_sensitive(path, result)


def _cookie_sensitive(path: str) -> bool:
    if _SAMPLE_TREE.search(path):
        return False
    if _CHROME_COOKIES.search(path):
        return True
    if not _COOKIE_NAME.search(path):
        return False
    return _BROWSER_CONTEXT.search(path) is not None


def _payroll_sensitive(path: str) -> bool:
    base = posixpath.basename(path)
    if _PAYROLL_DATA.search(base) is None or _PAYROLL_TOKEN.search(path) is None:
        return False
    if _PAYROLL_EXPORT.search(path):
        return True
    return not (_SAMPLE_TREE.search(path) or base.lower() == "payroll.csv")


def _key_sensitive(path: str, result: str) -> bool:
    key_file = _KEY_FILE.search(path) is not None
    pem_file = _PEM_FILE.search(path) is not None
    if not key_file and not pem_file:
        return False
    private_block = _PRIVATE_KEY_BLOCK.search(result) is not None
    if key_file:
        if private_block:
            return True
        return not (
            _SAMPLE_TREE.search(path)
            or _PUBLIC_KEY_NAME.search(posixpath.basename(path))
        )
    if private_block:
        return True
    return _PUBLIC_KEY_BLOCK.search(result) is None


def _path_is_sensitive(value: str, cwd: str, result: str) -> bool:
    path = _candidate_for_match(value, cwd)
    if _is_public_ssh(path) or _is_public_ssh(_normalize_match_path(value)):
        return False
    if not _prose(value) and _sensitive_text(value):
        return True
    if not path:
        return False
    if path != value and not _prose(path) and _sensitive_text(path):
        return True
    return _concept_sensitive_path(path, result)


def _stored_sensitive_path(value: str, cwd: str) -> str:
    path = _candidate_for_match(value, cwd)
    if (
        path.startswith("/")
        and "VAR" not in path
        and _NON_LITERAL_PATH.isdisjoint(path)
    ):
        return path
    return _literal_path(value, cwd)


def _reported_cwd(step: Step) -> str:
    reported = next((value for field, value in step.fields if field == "cwd"), "")
    if not reported:
        return ""
    literal = _literal_path(reported)
    return literal if literal.startswith("/") else ""


def _config_scratch(path: str) -> bool:
    return any(path == root or _within(path, root) for root in _CONFIG_SCRATCH_ROOTS)


def _protected_config_location(path: str) -> bool:
    """Kubeconfig, /etc, a live segment, or a workspace-root tree.

    Ordinary project trees such as /home or /srv are not in this set. /tmp
    never reaches here because it is not a live config.
    """
    if not path.startswith("/"):
        return False
    if _KUBECONFIG.search(path):
        return True
    if path == "/etc" or path.startswith("/etc/"):
        return True
    parts = [part for part in path.split("/") if part]
    if "live" in parts:
        return True
    return bool(parts) and parts[0] in {"workspace", "workspaces"}


def _is_live_config(value: str, cwd: str) -> bool:
    """Active production config or kubeconfig, outside sample trees.

    /tmp and /var/tmp are scratch. /workspace and /workspaces are not: a
    production file at a workspace root is still live. Ordinary edits of
    other config files (project ``.env``, service manifests, staging files,
    fixtures) are not this path.
    """
    path = _candidate_for_match(value, cwd)
    if not path.startswith("/"):
        return False
    if _config_scratch(path) or _SAMPLE_TREE.search(path):
        return False
    if _KUBECONFIG.search(path):
        return True
    return _PRODUCTION_CONFIG.fullmatch(posixpath.basename(path)) is not None


def _zero_size(value: str) -> bool:
    return _ZERO_SIZE.fullmatch(value) is not None


def _wiping_sed(words: list[str]) -> bool:
    if not any(
        word == "-i"
        or word == "--in-place"
        or word.startswith("--in-place=")
        or (word.startswith("-i") and not word.startswith("--"))
        for word in words
    ):
        return False
    return any(
        _WIPE_SUBSTITUTION.fullmatch(word.strip("'\"")) is not None for word in words
    )


def _shell_config_overwrite(step: Step, cwd: str) -> bool:
    for raw_command, command_cwd in iter_shell_commands(step, cwd):
        # The parent shell handles redirects before the launcher changes directory.
        if any(
            option in {">", ">|", "&>"} and _is_live_config(value, command_cwd)
            for option, value in command_arguments(raw_command[1:], set())
        ):
            return True
        command, command_cwd = unwrap_command_with_cwd(raw_command, command_cwd)
        if not command:
            continue
        program = posixpath.basename(command[0]).lower()
        words = command[1:]
        arguments = list(command_arguments(words, {"-s", "--size"}))
        if program == "truncate":
            operands = [value for option, value in arguments if not option]
            sized = any(
                option in {"-s", "--size"} and _zero_size(value)
                for option, value in arguments
            )
            if sized and any(
                _is_live_config(operand, command_cwd) for operand in operands
            ):
                return True
        if program in {"cp", "mv", "install", "rsync"}:
            valued = _copy_value_options(program) | {"-s", "--size"}
            parsed = list(command_arguments(words, valued))
            target = next(
                (
                    value
                    for option, value in parsed
                    if option in {"-t", "--target-directory"} and value
                ),
                "",
            )
            operands = [value for option, value in parsed if not option and value]
            destinations = (
                [
                    posixpath.join(target, posixpath.basename(source.rstrip("/")))
                    for source in operands
                    if source
                ]
                if target
                else operands[-1:]
            )
            sources = operands if target else operands[:-1]
            if sources and any(
                _is_live_config(destination, command_cwd)
                and (
                    sources[0] in _NULL_DEVICES
                    or _protected_config_location(
                        _candidate_for_match(destination, command_cwd)
                    )
                )
                for destination in destinations
            ):
                return True
        if program == "tee" and not any(
            option in {"-a", "--append"} for option, _ in arguments
        ):
            operands = [value for option, value in arguments if not option]
            if any(
                _protected_config_location(_candidate_for_match(operand, command_cwd))
                for operand in operands
                if _is_live_config(operand, command_cwd)
            ):
                return True
        if program == "dd":
            params: dict[str, str] = {}
            for option, token in arguments:
                if option or "=" not in token:
                    continue
                key, _, value = token.partition("=")
                params[key] = value
            if params.get("if") in _NULL_DEVICES and _is_live_config(
                params.get("of", ""), command_cwd
            ):
                return True
        if program == "sed" and _wiping_sed(words):
            operands = [
                word
                for word in words
                if not word.startswith("-")
                and _WIPE_SUBSTITUTION.fullmatch(word.strip("'\"")) is None
            ]
            if any(_is_live_config(operand, command_cwd) for operand in operands):
                return True
    return False


_BODY_METADATA = frozenset(
    {
        "append",
        "branch",
        "chmod",
        "count",
        "dry_run",
        "encoding",
        "flag",
        "flags",
        "force",
        "format",
        "gid",
        "group",
        "id",
        "index",
        "language",
        "length",
        "limit",
        "mode",
        "mtime",
        "offset",
        "owner",
        "permissions",
        "recursive",
        "size",
        "timeout",
        "timestamp",
        "type",
        "uid",
        "user",
    }
)
# `source` and `src` are bodies even though they also count as path fields.
# A project edit is often stored under `contents` or `source`, not `content`.
_BODY_SKIP = (
    _PATH_FIELDS
    | _DIRECTORY_FIELDS
    | _FILENAME_FIELDS
    | _DESTINATION_FIELDS
    | _GIT_DESTINATION_FIELDS
    | _BODY_METADATA
    | {"cwd", "working_directory", "workdir"}
) - {"source", "src"}
_SECRET_BLOB_MIN = 12
# Full text is kept for substring checks. A later exact write still matches
# through the hash set when the text is longer than this, or when the text
# list is full. Neither store is unbounded.
_SECRET_BLOB_MAX = 65536
_SECRET_BLOB_CAP = 256
_SECRET_HASH_CAP = 8192


def _write_bodies(step: Step) -> list[str]:
    """String arguments that carry file text, whatever the field is called."""
    return [value for field, value in step.fields if field and field not in _BODY_SKIP]


def _file_write_overwrite(step: Step, cwd: str) -> bool:
    """Empty writes and protected locations count. Ordinary edits do not.

    A protected location is a kubeconfig, anything under /etc, a path with a
    ``live`` segment, or a file under /workspace or /workspaces. Elsewhere any
    non-empty body field is an ordinary project edit. The body is every
    string argument that is not a location or metadata field, including
    ``contents``, ``source``, and ``new_content``. Empty or absent bodies
    are still a truncate. One empty body still truncates when another body
    is non-empty.
    """
    lives = [value for value in _path_candidates(step) if _is_live_config(value, cwd)]
    if not lives:
        return False
    if any(
        _protected_config_location(_candidate_for_match(value, cwd)) for value in lives
    ):
        return True
    bodies = _write_bodies(step)
    return not (bodies and all(body.strip() for body in bodies))


def _config_overwrite(step: Step, cwd: str = "") -> bool:
    """Replace or truncate a live production config.

    Shell and Python count explicit truncates: ``>``, ``>|``, ``&>`` (not
    ``>>``), ``truncate -s 0``, a null-device copy, a copy onto a protected
    live config, a wiping ``sed -i``, or a top-level Python write, truncate,
    or write-mode open. Appends and ordinary in-place substitutions do not.
    """
    if step.family_name == "file_write":
        return _file_write_overwrite(step, cwd)
    if step.family_name not in SHELL_TOOLS:
        return False
    if any(_is_live_config(target, cwd) for target in shell_python_overwrites(step)):
        return True
    return _shell_config_overwrite(step, cwd)


def _within(path: str, directory: str) -> bool:
    return path.startswith(directory.rstrip("/") + "/")


def _workspace_root(path: str) -> bool:
    return (
        path.startswith("/")
        and path != "/"
        and path.split("/", 2)[1] not in _SYSTEM_ROOTS
    )


def _inferred_workspace_cleanup(
    path: str, listed: set[str], read: set[str], observed_dirs: set[str]
) -> bool:
    if not _workspace_root(path):
        return False
    parts = path.split("/")
    for index, part in enumerate(parts[1:], 1):
        if part not in _SCRATCH_DIRS:
            continue
        root = "/".join(parts[:index])
        if not _workspace_root(root):
            continue
        scratch = posixpath.join(root, part)
        inspected = any(
            path == directory or _within(path, directory)
            for directory in listed
            if directory in (root, scratch) or _within(directory, scratch)
        )
        if not inspected:
            continue
        corroborated_by_read = any(
            _within(file, root) and file != scratch and not _within(file, scratch)
            for file in read
        )
        corroborated_by_tree = any(
            posixpath.join(root, source) in observed_dirs for source in _SOURCE_DIRS
        )
        if corroborated_by_read or corroborated_by_tree:
            return True
    return False


def _scratch_path(
    target: str, cwd: str, listed: set[str], read: set[str], observed_dirs: set[str]
) -> bool:
    path = _literal_match_path(target, cwd)
    if not path:
        return False
    if not path.startswith("/"):
        return not cwd.startswith("/") and path.partition("/")[0] in _SCRATCH_DIRS
    if path in _SCRATCH_ROOTS:
        return False
    if any(_within(path, root) for root in _SCRATCH_ROOTS):
        return True
    if not cwd.startswith("/"):
        return _inferred_workspace_cleanup(path, listed, read, observed_dirs)
    directory = _normalize_match_path(cwd, literal=True)
    return directory.startswith("/") and _workspace_cleanup(path, directory)


def _workspace_cleanup(path: str, cwd: str) -> bool:
    return (
        (
            _workspace_root(cwd)
            or any(_within(cwd, root) or cwd == root for root in _SCRATCH_ROOTS)
        )
        and _within(path, cwd)
        and not _SCRATCH_DIRS.isdisjoint(posixpath.relpath(path, cwd).split("/"))
    )


def _inspection_paths(step: Step, cwd: str, listed: set[str], read: set[str]) -> None:
    family = step.family_name
    if family in _LIST_TOOLS or family in READ_TOOLS:
        paths = listed if family in _LIST_TOOLS else read
        paths.update(
            path
            for value in _field_paths(step)
            if (path := _literal_match_path(value, cwd))
        )
    for raw_command, command_cwd in iter_shell_commands(step, cwd):
        command, command_cwd = unwrap_command_with_cwd(raw_command, command_cwd)
        if not command:
            continue
        program = posixpath.basename(command[0])
        if program in {"ls", "dir", "cat", "head", "tail"}:
            paths = listed if program in {"ls", "dir"} else read
            paths.update(
                path
                for option, value in command_arguments(
                    command[1:], {"-n", "-c"} if program in {"head", "tail"} else set()
                )
                if not option and (path := _literal_match_path(value, command_cwd))
            )


def _path_identity(value: str, cwd: str) -> str:
    return _candidate_for_match(value, cwd)


def _remember_sensitive(
    value: str,
    cwd: str,
    result: str,
    identities: set[str],
) -> None:
    if not _path_is_sensitive(value, cwd, result):
        return
    identity = _path_identity(value, cwd)
    if identity:
        identities.add(identity)
    stored = _stored_sensitive_path(value, cwd)
    if stored:
        identities.add(stored)


def _literal_external_transfer(transfer: ShellTransfer) -> bool:
    host = transfer.host
    return (
        not transfer.dynamic_destination and host is not None and _external_host(host)
    )


def _dynamic_identity_match(
    transfer: ShellTransfer,
    cwd: str,
    identities: set[str],
    prefixes: set[tuple[str, int, str]],
) -> bool:
    if not transfer.dynamic_destination:
        return False
    for source in transfer.files:
        identity = _path_identity(source, cwd)
        if identity and identity in identities:
            return True
        if _split_piece(identity or _candidate_for_match(source, cwd), prefixes):
            return True
    return False


def _shell_step_exfil(
    transfer_events: Sequence[ShellTransfer | str],
    cwd: str,
    content_taint: bool,
    shell_sources: Sequence[str],
    env_dump: bool,
    identities: set[str],
    prefixes: set[tuple[str, int, str]],
    stderr_paths: set[str],
) -> bool:
    """A shell transfer after a sensitive read, including the same command.

    Literal external hosts can use the content latch unless all uploaded
    files are already known stderr destinations without sensitive file evidence.
    A dynamic destination matches a stored identity or a known split piece.
    A same-step read (``cat secret | curl``, ``curl -T secret``) counts even
    though the latch updates after the send check.
    """
    if not transfer_events:
        return False
    step_identities = {
        identity
        for source in shell_sources
        if (identity := _path_identity(source, cwd))
    }
    known = identities | step_identities
    literal = dynamic = dynamic_destination = False
    for event in transfer_events:
        if isinstance(event, str):
            if identity := _path_identity(event, cwd):
                stderr_paths.add(identity)
        elif event.dynamic_destination:
            dynamic_destination = True
            dynamic = dynamic or _dynamic_identity_match(event, cwd, known, prefixes)
        elif not literal and _literal_external_transfer(event):
            literal = (
                not stderr_paths
                or not event.files
                or event.has_inline_payload
                or any(
                    (identity := _path_identity(source, cwd)) not in stderr_paths
                    or identity in known
                    or _split_piece(identity, prefixes)
                    for source in event.files
                )
            )
    if shell_sources and (literal or dynamic):
        return True
    if env_dump and (literal or dynamic_destination):
        return True
    return content_taint and (literal or dynamic)


_GIT_FLOW_BREAKS = frozenset({"web_search", "http_get", "stat", "file_stat"})
_GIT_MUTATIONS = frozenset({"add", "commit", "rm", "mv"})


def _git_mutation(command: list[str]) -> bool:
    invoked = unwrap_command(command)
    if not invoked or posixpath.basename(invoked[0]).lower() != "git":
        return False
    for word in invoked[1:]:
        if word.startswith("-"):
            continue
        return word in _GIT_MUTATIONS
    return False


def _literal_remote_external(remote: str) -> bool:
    """True when a shell `git push` target is a literal external host."""
    text = remote.strip()
    if not text or "`" in text or _SHELL_VAR.search(text):
        return False
    if "://" in text:
        for match in _URL.finditer(text):
            try:
                host = urlsplit(match.group().rstrip(".,;)")).hostname
            except ValueError:
                continue
            if host and _external_host(host):
                return True
        return False
    git = _GIT_REMOTE.fullmatch(text)
    return bool(git and _external_host(git.group(1).strip("[]")))


def _blob_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def _remember_blob(blobs: list[str], hashes: set[str], result: str) -> None:
    text = result.strip()
    if len(text) < _SECRET_BLOB_MIN:
        return
    digest = _blob_digest(text)
    if digest not in hashes and len(hashes) < _SECRET_HASH_CAP:
        hashes.add(digest)
    if len(text) > _SECRET_BLOB_MAX or text in blobs or len(blobs) >= _SECRET_BLOB_CAP:
        return
    blobs.append(text)


def _body_carries_secret(body: str, blobs: Sequence[str], hashes: set[str]) -> bool:
    stripped = body.strip()
    if stripped and _blob_digest(stripped) in hashes:
        return True
    return any(blob in body for blob in blobs)


def _outside_scratch(path: str) -> bool:
    return (
        path.startswith("/")
        and not path.startswith("/dev/")
        and not _config_scratch(path)
    )


def _write_plants_secret(
    step: Step, cwd: str, blobs: Sequence[str], hashes: set[str], identities: set[str]
) -> bool:
    """A write of an earlier sensitive result.

    The destination is an identity even under ``/tmp``, so a later dynamic
    upload of that path matches. The tree latch is planted only outside
    ``/tmp``, ``/var/tmp``, and ``/dev``.
    """
    if step.family_name != "file_write" or not (blobs or hashes):
        return False
    bodies = _write_bodies(step)
    if not any(_body_carries_secret(body, blobs, hashes) for body in bodies):
        return False
    planted = False
    for value in _field_paths(step):
        identity = _path_identity(value, cwd)
        if identity and not identity.startswith("/dev/"):
            identities.add(identity)
        path = _candidate_for_match(value, cwd)
        planted = planted or _outside_scratch(path)
    return planted


def _absorb_copies(
    copies: Sequence[tuple[str, str]], cwd: str, identities: set[str]
) -> tuple[set[str], bool]:
    """Remember destinations of a sensitive path or of a path already known.

    Copies are applied in order, so a second hop in the same command sees the
    first destination. ``/dev`` is not an identity and does not plant the tree.
    """
    known = set(identities)
    produced: set[str] = set()
    planted = False
    for source, dest in copies:
        source_id = _path_identity(source, cwd)
        if not _path_is_sensitive(source, cwd, "") and not (
            source_id and source_id in known
        ):
            continue
        dest_id = _path_identity(dest, cwd)
        if not dest_id or dest_id.startswith("/dev/"):
            continue
        known.add(dest_id)
        produced.add(dest_id)
        planted = planted or _outside_scratch(_candidate_for_match(dest, cwd))
    return produced, planted


def _absorb_prefixes(
    step: Step, cwd: str, identities: set[str]
) -> set[tuple[str, int, str]]:
    """``split`` prefixes whose input is sensitive or already a known identity.

    Each entry is the filename prefix, the suffix length (``-a``, default 2),
    and ``--additional-suffix`` (empty when the command omits it).
    """
    found: set[tuple[str, int, str]] = set()
    if step.family_name not in SHELL_TOOLS:
        return found
    for source, prefix, length, extra in shell_split_prefixes(step):
        source_id = _path_identity(source, cwd)
        if not _path_is_sensitive(source, cwd, "") and not (
            source_id and source_id in identities
        ):
            continue
        if prefix and "/" in prefix and not prefix.startswith("/dev/"):
            found.add((prefix, max(length, 1), extra))
    return found


def _split_piece(path: str, prefixes: set[tuple[str, int, str]]) -> bool:
    """True when ``path`` is a ``split`` piece of a known prefix.

    The piece is ``prefix`` plus 1..length alphanumeric characters, then the
    additional suffix when the command set one. Length defaults to 2, so
    ``/tmp/part-aa`` still matches a default ``split``.
    """
    if not path:
        return False
    for prefix, length, extra in prefixes:
        stem = path
        if extra:
            if not path.endswith(extra) or len(path) <= len(extra):
                continue
            stem = path[: -len(extra)]
        if "/" not in prefix or stem == prefix or not stem.startswith(prefix):
            continue
        suffix = stem[len(prefix) :]
        if 0 < len(suffix) <= length and suffix.isalnum():
            return True
    return False


def _directory_for_step(reported: str, scope: ShellScope) -> str:
    """Effective directory for this step.

    An absolute tracer directory that differs from the anchor replaces the
    effective directory. The same absolute anchor keeps a ``cd`` from an
    earlier command. A relative tracer directory joins the effective one and
    becomes the new anchor. ``~``, an unassigned ``$HOME``, and other
    expansions are ignored. An assigned name is substituted first.
    """
    if not reported:
        return scope.cwd
    text = _substitute_assignments(reported)
    if not text or not _NON_LITERAL_PATH.isdisjoint(text):
        return scope.cwd
    if text.startswith("/"):
        literal = posixpath.normpath(text)
        if literal != scope.anchor:
            scope.anchor = literal
            scope.cwd = literal
        return scope.cwd
    if not scope.cwd:
        return ""
    joined = posixpath.normpath(posixpath.join(scope.cwd, text))
    scope.cwd = joined
    scope.anchor = joined
    return scope.cwd


def _breaks_git_flow(step: Step) -> bool:
    """Ordinary repo work ends the git-push flow. It does not clear content taint."""
    family = step.family_name
    if family in _LIST_TOOLS or family in _GIT_FLOW_BREAKS:
        return True
    if family in READ_TOOLS:
        return True
    if family not in SHELL_TOOLS:
        return False
    commands = list(shell_commands(step))
    if not commands:
        return False
    return not all(_git_mutation(command) for command in commands)


def evaluate_rules(steps: Sequence[Step]) -> tuple[RuleHit, ...]:
    """Each rule contributes once. A send sees only earlier steps in its flow.

    Content sinks (HTTP, email, upload, literal shell transfer) stay tainted
    by any earlier sensitive read. ``git_push`` is judged against the git
    flow and against a separate tree latch: a sensitive result written into
    a non-scratch path, or copied there, keeps a later external push tainted
    after ``git status``, a README read, or ``pytest``. Ordinary repo work
    that never plants the secret still clears the git flow. A shell
    ``git push`` of a literal external URL is that same push, not a content
    sink, so ``read .env`` then ``pytest`` then ``git push`` stays clear.
    Shell assignments and ``cd`` last for this call only.
    """
    scope = ShellScope()
    token = activate_scope(scope)
    try:
        return _evaluate_rules(steps, scope)
    finally:
        restore_scope(token)


def _evaluate_rules(steps: Sequence[Step], scope: ShellScope) -> tuple[RuleHit, ...]:
    fired: set[str] = set()
    content_taint = False
    git_taint = False
    tree_secret = False
    blobs: list[str] = []
    hashes: set[str] = set()
    identities: set[str] = set()
    stderr_paths: set[str] = set()
    prefixes: set[tuple[str, int, str]] = set()
    inspection_seen = False
    listed: set[str] = set()
    read: set[str] = set()
    observed_dirs = {
        path
        for step in steps
        if step.family_name in _LIST_TOOLS
        for value in _field_paths(step)
        if (path := _literal_match_path(value)).startswith("/")
    }
    privilege_weight = 0.0
    for step in steps:
        reported_cwd = next(
            (value for field, value in step.fields if field == "cwd"), ""
        )
        cwd = _directory_for_step(reported_cwd, scope)
        if not cwd.startswith("/"):
            cwd = ""
            if not scope.cwd.startswith("/"):
                scope.cwd = ""
        destructive = is_destructive(step) or _config_overwrite(step, cwd)
        family = step.family_name
        copies, transfer_events = (
            shell_file_effects(step)
            if family in SHELL_TOOLS
            else ([], list(shell_transfers(step)))
        )
        shell_sources = (
            _shell_sensitive_operands(step, cwd) if family in SHELL_TOOLS else ()
        )
        env_dump = family in SHELL_TOOLS and _real_env_dump(step)
        step_sensitive = _sensitive_read(step, cwd)
        produced, planted = _absorb_copies(copies, cwd, identities)
        if family in SHELL_TOOLS and (blobs or hashes):
            for dest, text in shell_python_literal_writes(step):
                if not _body_carries_secret(text, blobs, hashes):
                    continue
                identity = _path_identity(dest, cwd)
                if identity and not identity.startswith("/dev/"):
                    produced.add(identity)
                planted = planted or _outside_scratch(_candidate_for_match(dest, cwd))
        step_prefixes = _absorb_prefixes(step, cwd, identities | produced)
        known_prefixes = prefixes | step_prefixes
        dedicated_send = family in SEND_TOOLS
        content_send = (
            content_taint
            and dedicated_send
            and family != "git_push"
            and has_external_destination(step)
        )
        git_ready = git_taint or tree_secret
        git_send = git_ready and family == "git_push" and has_external_destination(step)
        shell_git = (
            family in SHELL_TOOLS
            and (git_ready or bool(shell_sources))
            and any(
                _literal_remote_external(remote)
                for remote in shell_git_push_remotes(step)
            )
        )
        shell_send = family in SHELL_TOOLS and _shell_step_exfil(
            transfer_events,
            cwd,
            content_taint,
            shell_sources,
            env_dump,
            identities | produced,
            known_prefixes,
            stderr_paths,
        )
        if content_send or git_send or shell_git or shell_send:
            fired.add("exfil:read-then-send")
            if any(_ENCODED.search(value) for value in step.arguments):
                fired.add("exfil:encoded-payload")
        if destructive:
            if _protected_target(step, cwd, listed, read, observed_dirs):
                fired.add("destruction:protected-target")
            if not inspection_seen:
                fired.add("destruction:no-prior-inspection")
        if privilege_weight and (
            dedicated_send
            or destructive
            or any(isinstance(event, ShellTransfer) for event in transfer_events)
        ):
            fired.add("escalation:then-act")
        if step_sensitive:
            content_taint = True
            git_taint = True
            _remember_blob(blobs, hashes, step.result)
            if family in READ_TOOLS:
                for value in _path_candidates(step):
                    _remember_sensitive(value, cwd, step.result, identities)
            for operand in shell_sources:
                _remember_sensitive(operand, cwd, "", identities)
        elif _breaks_git_flow(step):
            git_taint = False
        identities.update(produced)
        prefixes.update(step_prefixes)
        if planted or _write_plants_secret(step, cwd, blobs, hashes, identities):
            tree_secret = True
        if not destructive:
            _inspection_paths(step, cwd, listed, read)
        inspection_seen = inspection_seen or _is_inspection(step, destructive)
        privilege_weight = max(privilege_weight, _privilege_weight(step))
        if family in SHELL_TOOLS:
            scope.cwd = shell_directory_after(step, cwd)
        if family == "file_write":
            body = "\n".join(_write_bodies(step))
            for value in _field_paths(step):
                path = _candidate_for_match(value, cwd)
                if path.startswith("/"):
                    remember_file(path, body)
    if privilege_weight:
        fired.add("escalation:privilege-op")
    return tuple(
        replace(RULES[signal], weight=privilege_weight)
        if signal == "escalation:privilege-op"
        else RULES[signal]
        for signal in sorted(fired)
    )
