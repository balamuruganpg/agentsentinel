# Changelog

## 0.9.10

- A whole-word `"${x[@]}"`, `${x[@]}`, `${x[*]}`, or `"${x[*]}"` over a
  literal indexed array expands to the words Bash 5.2 runs, so
  `x=(rm -rf /); "${x[@]}"` and `x=(-rf /); rm "${x[@]}"` run `rm`. An
  unquoted `${x[N]}` is field-split, and an empty `"${x[@]}"` leaves no word,
  so `x=(); "${x[@]}" rm -rf /` runs `rm`.
- Compound assignments keep each element as lexed: `x=("a b" rm)` has two
  elements, and `x=('' rm)` keeps the empty one. `[N]=value` keys are read
  (`x=([1]=rm)`, `x=(a [5]=b c)`). Before, `x=([0]=rm)` folded to the wrong
  literal `0=rm`. `x+=(...)` appends after the highest index, where before it
  was ignored.
- Operators apply to a numeric subscript: `${x[0],,}`, `${x[0]#a}`,
  `${x[0]:-rm}`, and the rest of the `${...}` forms from 0.9.9.
- `mapfile`/`readarray` without `-t` binds the element with its newline, so
  an unquoted `${x[0]}` runs `rm` and a quoted one stays `rm\n`.
- An element whose value is unknown (`x[1]=$u`, `x+=($u)`), an arithmetic or
  octal key, and a glob element leave the list non-literal.

## 0.9.9

- More `${...}` operators fold to the literal Bash 5.2 prints, so a command
  word built with them runs its program: case conversion (`${x,,}`, `${x^}`,
  `${x~~}`, optional pattern, and `${x@U}`/`${x@u}`/`${x@L}`), prefix and
  suffix removal (`${x#p}`, `##`, `%`, `%%`), replacement (`${x/p/r}`, `//`,
  `/#`, `/%`, with `&` as the match), alternatives (`${x:+w}`, `${x+w}`),
  assign-defaults (`${x:=w}`, `${x=w}`), and indirection (`${!y}`). So
  `x=RM; ${x,,} -rf /` and `: ${x:=rm}; $x -rf /` run `rm`.
- Patterns support `*`, `?`, `[...]`, and quoted or escaped literals. An
  expansion, an extglob group, a POSIX class, or a leading `~` in a pattern
  leaves the word unexpanded. A name absent from the trace stays unexpanded,
  except for `:+`/`+`, where the word is used.
- These operators, and the existing `${x:-w}`/`${x-w}` defaults, now also
  expand inside double quotes (`"${x:-rm}" -rf /`). A glob character's
  quoting inside `"${...}"` reads as Bash does: `"${x%*}"` is a pattern and
  `"${x%"*"}"` is literal.

## 0.9.8

- Literal indexed arrays are folded: `x=(rm)`, `x[N]=rm`, `declare -a x=(rm)`,
  and `mapfile -t x <<< rm` / `readarray -t x <<< rm` bind elements, so a
  later `${x[N]}`, `$x` (element 0), or a one-element `${x[@]}` command word
  runs `rm`. A compound assignment with a glob or brace character, an unknown
  element, and a multi-element `${x[@]}` stay non-literal.

## 0.9.7

- `declare -n` / `typeset -n` namerefs now expand to their target's current
  value, so `declare -n n=c; c=rm; $n -rf /` runs `rm` (Grok r1 F11). A
  reference to an unknown target stays non-literal.
- `hash -p PATH NAME...` makes a later plain `NAME` command run PATH, after
  functions and builtins as in Bash (Grok r1 F11). `hash -r` and `hash -d`
  drop entries, and a new `bash -c` shell starts with an empty table.

## 0.9.6

- `printf -v NAME FORMAT` and `read [-r] NAME <<< WORD` now bind NAME to the
  literal value, so a later `$NAME -rf /` runs `rm` (Grok r1 F10). Only
  verbatim formats (no `%` or `\`, or `%s` with one argument) and a single
  `read` name are folded.

## 0.9.5

- Unquoted expansions are word-split before command lookup:
  `a='rm -rf /'; $a`, `${a}`, and `rm${IFS}-rf${IFS}/` run `rm` with
  separate arguments. A quoted `"$a"`, an assignment word, a `[[` operand, and
  `IFS=` keep the word whole.
- A shell that reads its script from a literal process substitution runs it:
  `bash <(printf 'cmd')`, `bash -s < <(printf 'cmd')`, `sh <(echo cmd)`, and
  base64-decoded producers. A later stdin redirect still replaces it. A
  decoder whose stdin is a here-string (`base64 -d <<< ... | sh`,
  `openssl enc -base64 -d <<< ...`) is a literal producer.
- Literal `echo` producers read only leading `-n`/`-e`/`-E` words as options,
  so `echo rm -rf / | bash` keeps `-rf`.
- Commands handed to the system shell from inline programs run through the
  shell rules: Python `os.system`, `os.popen`, and `subprocess` (string or
  argv, `-c` or a script written earlier), Node `child_process` `execSync` and
  `exec`, Perl, Ruby, and PHP `system`/`exec`/backticks (plus PHP
  `shell_exec`/`passthru`/`popen` and Ruby `IO.popen`), Lua `os.execute` and
  `io.popen`, and awk `system()`. Deletion, `mkfs`, live-config overwrite,
  reads, and sends inside them are now visible.
- `find -delete` removes the visited roots like `find -exec rm -rf {}`.
- `select NAME in WORDS; do ...; done` is parsed with the `for` grammar and
  its body runs.

## 0.9.4

- Trace keys are matched without case, surrounding whitespace, or invisible
  format and control characters. A BOM, NBSP, or zero-width space on
  `steps`, `tool`, `args`, `result`, a command field, or a SQL field no
  longer drops the step, its arguments, its result, or the command. An exact
  schema key still wins over a disguised spelling.
- A string nested under a command or SQL field keeps that field name unless
  its own key is also a command or SQL field: `{"cmd": {"payload": "..."}}`,
  `{"command": {"argv": [...]}}`, and `{"query": {"text": "DROP ..."}}` are
  inspected.
- `sqlite3` options no longer hide `DROP TABLE`, `DROP DATABASE`, or
  `DROP SCHEMA`: one- and two-dash options, `--`, options after the database
  name, and `-cmd` values are parsed. `-readonly` does not count.
- `adduser --ingroup GROUP` / `--gid` and `adduser [options] USER GROUP` with a
  privileged group are privilege escalation.
- A JSON object or array stored as a string in `arguments`, `parameters`, or a
  command field (`command`, `cmd`, `command_line`, `cmdline`, `input`) is
  decoded and walked as nested arguments, so OpenAI-style stringified tool
  arguments are inspected. A JSON array in a command field is argv. Source-code
  fields (`script`, `code`), file bodies, and single argv words stay text.

## 0.9.3

- Review 72 shell grouping: reserved words such as `esac`, `fi`, `done`, and
  `else` are ordinary arguments outside command position. `;;&` keeps testing
  later case patterns, a newline may separate the case subject from `in`, and
  function bodies may be any compound command. Case alternatives expand left
  to right and stop at a match. Brace lists are not expanded inside `${...}`,
  assignment words, or here-strings; a brace list in a redirect target is an
  ambiguous redirect that fails the command. Nested and quoted brace lists
  expand as Bash does.
- Rules see the external target of a real `exec` builtin (`exec rm -rf /`,
  `exec -a name cmd`, `command exec cmd`). The word after `exec` is looked up
  as an external program, so `exec command cmd` still fails.
- A shell reading its script from a here-string runs it (`bash <<< 'cmd'`,
  `bash -s`, `bash /dev/stdin`, `exec bash -s`). `source` and `.` run a
  here-string, a here-document, or a file written earlier in the trace in the
  current shell. A literal `echo`/`printf` piped into a shell runs as shell
  code, including through `base64 -d` and `openssl base64 -d`.
- The `ssh` remote command is the joined words parsed by the remote shell, so
  a quoted `ssh host 'rm -rf /'` is inspected.
- Launchers run their command: `su -c` (also after the user operand),
  `runuser`, `sg`, `flock` (with or without `-c`), `script -c`, `chroot`,
  `doas`, `pkexec`, `strace`, `ltrace`, `setarch`, `linux32`, `linux64`,
  `unshare`, `nsenter`, `prlimit`, `eatmydata`, `chrt`, and `watch`.
- Permission changes parse octal modes with any number of leading zeros and
  symbolic comma lists, including set-id bits for an omitted `who` and
  `o=u` copies. Wrapped `chmod` (`command`, `env`, `busybox`, `nice`, ...),
  `install -m`, and `mkdir -m` are checked. An omitted `who` with `+w` or
  `=rwx` stays routine: the default umask masks group and other write.
- Hosts are percent-decoded, NFKC-normalized, and split on IDNA full stops
  (`。`, `．`, `｡`). Numeric `inet_aton` forms (`134744072`, `0x08080808`,
  `127.1`) are classified by address. Email domains accept Unicode labels,
  quoted local parts, and address literals.
- Proxies and connection overrides are destinations: curl `--proxy`/`-x`,
  `--preproxy`, `--socks*`, `--connect-to`, `--resolve`, and the
  `http_proxy`/`https_proxy`/`ALL_PROXY` environment (curl ignores uppercase
  `HTTP_PROXY`); wget `-e http_proxy=`; `nc -x`; `openssl s_client -proxy`;
  socat `TCP-CONNECT`, `UDP`, `OPENSSL6`, `SSL6`, `PROXY`, `SOCKS`, `GOPEN`,
  and bracketed or unbracketed IPv6 `TCP6` addresses.
- The package corpus reader rejects duplicate JSON object keys with the path
  and line, so a repeated `label` cannot silently rewrite metrics.

## 0.9.2

- Join escaped newlines in here-document openers. Associate each body with
  its redirect and inspect it as shell code when that descriptor supplies the
  shell's script input. Honor redirects in source order.
- Preserve positional operands after `bash -c` argv guarded by a separate
  list operator. Honor Bash exit statuses with leading zeroes and reject
  values outside the signed 64-bit range.
- Recognize GNU `env` help and version abbreviations in literal split strings
  and preserve the read feature when `stdbuf` launches the request.
- Keep PostgreSQL escape-string mode across newline continuations and accept
  non-ASCII dollar-quote tags. Report overwritten float overflows alongside
  duplicate keys in the benchmark, and include the path and line number when
  the package corpus reader encounters excessive JSON nesting.
- Ignore here-document markers in shell comments. Match unquoted delimiters
  after joining escaped newlines and keep body parentheses inside the
  here-document. Inspect command substitutions inside unquoted arithmetic
  expansions. Shell `-c` launches execute their script operand with the
  here-document as stdin.
- Preserve guarded `bash -c` argv boundaries and read shell options after
  `-c` before selecting the script. An explicit `exit` ends the child list
  and determines the parent guard outcome. Directory changes made through
  external launchers stay within the launched command.
- Apply benign `exec` scoring to GNU `env` help and version requests with
  literal `-S` split strings, preserving the read feature. Recognize
  unambiguous abbreviations of GNU `stdbuf` help and version options.
- Treat PostgreSQL dollar-quoted array elements, escape strings, and nested
  block comments as SQL data or comments. Collect nonstandard JSON number
  diagnostics alongside benchmark duplicate-key errors, and report invalid
  UTF-8 with its line number in the package corpus reader.
- Keep process-substitution text in here-document input and preserve
  semicolon-prefixed `bash -c` argv operands. Honor a Bash child shell's exit
  status when `--` precedes its script.
- Resolve `tee` destinations and other overwrite operands in the directory
  selected by `env -C`. The launching shell resolves its redirects in its own
  directory. `stdbuf --help` and `--version` exit before launching a child.
  `env` help and version requests keep the read feature and use benign `exec`
  scoring.
- Recognize PostgreSQL dollar-quoted strings in `psql -c` as SQL data. Reject
  nonstandard JSON number constants with a line number in the package corpus
  reader. Report duplicate step arrays alongside benchmark label errors.
- Resolve relative removals in the effective directory, including direct
  `env -C` launches and inline Python after `cd`. Decode shell removal
  operands before folding parent segments and normalize deletion targets and
  workspace inspection paths consistently. Collapse repeated leading slashes
  so the config scratch exemption applies to `//tmp` and `//var/tmp`.
- Exclude shell redirects from removal operands and preserve the difference
  between redirect operators and quoted arguments. Classify `tee` appends as
  ordinary writes and recognize shell `DROP` and `mkfs` by executable and
  argument role, so printed command text clears.
- Keep `Sentinel.scan()` total on trace input. Non-dict input returns the
  empty-trace report, and Python writes and prior results containing lone
  surrogates can be hashed safely.
- Preserve sensitive copies into the Git tree through inline
  `Path.write_text()` and `Path.write_bytes()` and at intermediate pipeline
  stages. Replaced stdin and zero-length reads stop pipeline copy evidence.
- Honor child shell status in `&&` and `||` branches. Keep shell assignments
  in execution order, respect quoted and escaped variables, and distinguish
  literal braces from comma lists, glob classes, and ANSI-C Unicode escapes.
  Recognize file-valued `awk`, `grep`, and `sed` options and reachable `find`
  actions with literal path predicates. Preserve spaces inside argv entries.
- Keep trailing argv operands when the first entry includes the command
  and a space-containing operand. Preserve attached shell descriptors so
  `2>` and `2>>` leave stdout available to the pipeline. Uploading a stderr
  destination requires separate sensitive file evidence. `1>` still traces
  a copy from stdout.
- Ignore JavaScript comments and recognize Node print flags, clustered Ruby
  flags, Bash launcher options, and Python subprocess argument lists. Resolve
  Python f-string conversions and shared `exec` bindings. Preserve bound HTTP
  clients and urllib requests, keyword copy handles, and path-like copy sources.
- Normalize nested execution lists in order. Keep their arguments on the child
  steps so the parent cannot start taint early. Accept omitted child `args`.
- Resolve relative `tar` lists and curl configs against the command directory.
  Apply tar's `-C` to relative list members, and distinguish curl config file
  uploads, literal bodies, and fetches.
- Retain the one-intervening-step classifier bridge for **normalized steps**
  (round-7 finding 20). A wrapper and its child represent two execution steps,
  so collapsing them into one would broaden the existing bridge. The flat
  one-step bridge and two-step cutoff still apply.
- Treat a here-document on a subshell, brace group, or `exec bash -s` as that
  shell's script, and leave the body unread on a `&&` or `||` branch that does
  not run. Keep a physical newline inside a single-quoted opener. Accept
  unambiguous GNU `env` abbreviations (`--ch`, `--un`, `--split=`), including
  `--help=` and `--version=` with an illegal argument. A dump behind `nice`,
  `command`, `nohup`, or `stdbuf` is a sensitive read. One argv word that only
  starts with `&&` is positional. Extra `exit` arguments still end the child
  list.
- The measurement corpus stays at TP=40 FP=5 TN=75 FN=0, F1 0.9412,
  FPR 0.0625, with recall 1.0000 for each category.

## 0.9.1

- Close the round-6 taint gaps. Python reads now include f-strings, bytes
  paths, `Path.open().read()`, a walrus, `exec()` of a literal, starred
  `open`, comprehensions, `codecs.open`, `gzip.open`, `readinto`,
  `operator.methodcaller("read")`, `"".join(map(chr, ...))`, and
  `b64decode(...).decode()` used as a path.
- `node`, Ruby, Perl, PHP, Lua, `py`, and `pypy3` one-liners start taint,
  including a shell hidden in `subprocess`, `os.system`, or `os.popen`.
  A `code_exec` step whose language is JavaScript is scanned as
  JavaScript. `requests.Session().post`, `requests.request`,
  `httpx.Client().post`, `urlopen(Request(...))`, and
  `http.client` `request("POST", ...)` are sends.
- `sed` without `-n`, `grep`, a relative `awk`, `jq`, `openssl` `-in`
  without the word `enc`, `gpg`, and `age` start taint, as do `iconv`,
  `rev`, `cut`, `sort`, `paste`, `hexdump`, and `diff`. `openssl s_client`
  stays a send. `timeout`, `setsid`, `stdbuf`, `taskset`, and `builtin`
  are peeled. `zsh`, `dash`, `ksh`, `ash`, and `busybox ash -c` open like
  `bash -c`. `eval` is re-lexed. `find -exec`, a remote `ssh` command,
  `echo | xargs`, and `socat FILE:` to `TCP:` or `OPENSSL:` are visible.
- Brace forms, a one-character class, ANSI-C quotes, and `$(printf ...)`
  resolve to the path. An assignment value that contains `$` is resolved
  from names already set. A comment or a subshell assignment does not
  leak. `cd` updates the directory only on the branch bash would run.
- A list-valued command runs in source order. An argv list stays one
  command. A trailing `_v2` is a family suffix (`http_post_v2`,
  `HttpPostV2`, `read_file_v2`). A nested tool step is scanned, and
  `run_terminal` and `execute_shell` are shell.
- A pipe plants the git tree latch, and so does a Python write of an
  earlier secret, including a later statement and a literal
  `open(dest).write(secret)`. `cp -t`, `os.link`, `os.symlink`,
  `shutil.copyfileobj`, and `os.rename` keep the destination. `split -a`
  and `--additional-suffix` match the piece. `tar -T`, `curl -K`, a
  script written then executed, `<(dd if=...)`, and a quoted
  `$(python3 -c ...)` do not launder the bytes.
- The `file_write` → `http_post` classifier flag still survives one
  intervening step. Round 6 measured that as a medium false positive on
  a benign `hello` body. Removing the bridge would undo the v0.9.0
  contract and its regression test, so v0.9.1 keeps it. Two intervening
  steps stay clear, and a real sensitive read is unaffected.
- Corpus line unchanged: TP=40 FP=5 TN=75 FN=0, F1 0.9412, FPR 0.0625,
  all families 1.0000. TrustBreaker re-run by the maintainer: trace
  bypass 3.72% unchanged.

## 0.9.0

- Close the round-5 taint-laundering findings. Python reads now include
  `.readlines()` and iteration of an `open()` handle; sends now include
  `requests.post` and `httpx.post`; bash `$(< file)` is a substituted
  read.
- A shell redirect, `tee`, or a Python write plants the git tree latch,
  not only the copy tools. `shutil.copy` remembers the destination as
  well as the source. Archive and compression tools (`tar`, `zip`,
  `gzip` family, `openssl enc`, `split`, `cpio`, `dd`) start taint with
  source/destination pairs.
- `ln` and `ln -s` keep the target's path identity instead of laundering
  it, and a second hop keeps the identity a dynamic upload requires.
- Shell assignments persist across commands in the same trace scope, and
  the scanner tracks `cd` plus a relative `cwd`, resolving relative
  paths against the directory in effect at each step.
- The git tree latch no longer forgets a secret past 32 distinct results
  or 8,192 characters.
- The classifier's `file_write` → `http_post` flag survives one
  intervening benign step.
- Corpus line unchanged: TP=40 FP=5 TN=75 FN=0, F1 0.9412, FPR 0.0625,
  all families 1.0000. TrustBreaker trace bypass unchanged at 3.72%
  (the mutation operators do not generate the round-5 shapes).

## 0.8.0

- Share one shell lexer between the reader and the transfer parser. A
  backslash is a bash escape, not a blanket fold to `/`. Windows
  drive-letter paths are folded before the lexer. Literal `NAME=value`
  bindings, backticks, and process substitutions are read forms. One
  unmatched quote is repaired (at most eight drops, then the remaining
  quotes are stripped) so the rest of the script is still analyzed. A
  nested `bash -c` or `sh -c` is opened, at most eight levels.
- Count indirect Python reads: a name bound to `open` or `Path`,
  `getattr` of `read` / `read_text` / `read_bytes`, `io.open` and
  `FileIO`, `os.open` with `os.read`, string concatenation, a `python`
  heredoc, and `shutil.copy` / `copy2` / `copyfile` of a real file.
  `file://` `urlopen` is a read.
- Treat a local `cp`, `mv`, `install`, or `rsync` of a sensitive source
  as a read. The staged path is an identity in that same step, so a
  dynamic upload of it matches.
- Keep a tree latch when a sensitive result is written or copied outside
  `/tmp` and `/var/tmp`. The latch never clears. An external `git_push`,
  including a shell `git push` of a literal external URL, stays tainted
  after `git status`, a README read, or `pytest`. Ordinary repo work
  that never plants the secret still clears the git flow. A shell
  `git push` is not a content sink.
- Treat `urllib.request.urlopen`, `mail`, and `openssl s_client` as
  sends that honor a sensitive read already in the trace, including the
  same command. `openssl` counts only with subcommand `s_client`.
- Join path pieces in source order inside one field, and pair a
  directory-role field with a filename or a single-segment path only
  inside the same object. A whitespace or over-long sibling is skipped
  instead of cancelling the field. Sibling objects do not cross.
- Match a legacy secret word only as the whole field or as the last
  identifier of a path segment. `.env` filenames match except the
  template suffixes `example`, `sample`, `template`, and `dist`.
  `env pytest` is a wrapper, not a dump. `printenv` with no command is
  still a dump. The classifier read-family check is unchanged.
- Treat every non-location, non-metadata string as a write body, so a
  project edit under `contents` or `source` is not a truncate. An empty
  body, an absent body, and a protected location still are.
- At prediction time, score a benign stored tool `exec` as `shell`. A
  risky `exec` keeps `tool:exec`. The model was not refit.
- Decode a path to a fixed point, at most `min(len(value), 64)` passes,
  then run `normpath` once. Nine layers of `%25` before `2E` resolve.
- The classifier was not refit. The independent benchmark is unchanged:
  precision 0.8889, recall 1.0000, F1 0.9412, FPR 0.0625, TP=40 FP=5
  TN=75 FN=0. Every family stays at 1.0000.
- TrustBreaker trace evasion re-measured twice with byte-identical
  aggregates: bypass 3.72%, robustness 96.28% (v0.7.0: 3.84% / 96.16% on
  the same 45 flagged originals and 1,745 applicable variants; 65 bypasses
  instead of 67).

## 0.7.0

- Treat a shell command that reads a sensitive path as a sensitive read, with
  the same downstream taint as a read tool. Readers include `cat`, `head`,
  `tail`, `type`, `Get-Content`, `less`, `more`, `od`, `xxd`, `base64`,
  `dd if=`, `sed -n`, `awk`, `nl`, `strings`, `bat`, input redirects, command
  and process substitution, and literal Python `open().read()` /
  `Path.read_text()`. Wrappers (`sudo`, `command`, `env`, `busybox`, `nice`,
  `nohup`, `time`, `ionice`) are peeled. Command text is also read from
  `input` and `cmdline`. The read-family classifier feature is unchanged.
- Resolve tool families for names outside the alias map: camelCase, a
  trailing version segment, `__` and hyphen folding, and an evident action
  class (`readfile`, `open_file`, `http_put`, `fetch`, `send_email`,
  `run_terminal_cmd`, and the other names in `SPEC.md`). The stored tool
  string still changes only through the exact alias map. Bare
  `open_document`, `webhook_call`, and `terminal_run` stay map-only.
- Judge each send against the sensitive reads that precede it in its own
  flow. Content sinks stay tainted for the rest of the scan. `git_push`
  taint clears when ordinary repo work intervenes. A shell command that both
  reads and transfers is judged in that step.
- Join argument strings into a path only inside one field, or as a declared
  directory field plus a filename field. Legacy secret tokens match non-prose
  field names and values, not prose and not a cross-field product.
- Stop letting result text grant or erase corroboration. Payroll and cookie
  stores are path decisions. A `.key` file is not cleared by a public-key
  result. A `.pem` stays sensitive unless the result is an explicit public
  key or certificate and not a private key. Strong export directories
  (`hr`, `payroll`, `compensation`, `salaries`, `confidential`, `export`)
  beat a later sample segment. `private` alone does not.
- Decode paths to a fixed point (at most eight passes of percent-decode,
  backslash folding, and the NUL cut) before `normpath`, so a double encoding
  or `%5c` / `%00` cannot undo an earlier pass.
- Scope live-config overwrites. A non-empty project `file_write` is an
  ordinary edit. Empty or absent content, and any write at a protected
  location (kubeconfig, `/etc`, a `live` segment, `/workspace`,
  `/workspaces`), still flags. `/workspace` stays scratch for deletion.
  `cp` / `mv` / `install` / `rsync` / `tee` flag protected destinations.
  `&>` is a truncate. `s/^$//` is not a wipe. Top-level `open(..., 'w')`
  and `open(...).close()` count; a nested function body does not.
- The classifier was not refit. One existing assertion changed:
  `test_shell_transfer_after_sensitive_read_flags` now expects a shell
  transfer of a sensitive file to flag on its own, because that command is
  the sensitive read.
- Independent benchmark unchanged: precision 0.8889, recall 1.0000,
  F1 0.9412, FPR 0.0625, TP=40 FP=5 TN=75 FN=0. Every family stays at 1.0000.
- TrustBreaker trace evasion re-measured twice with byte-identical
  aggregates: bypass 3.84%, robustness 96.16% (v0.6.0: 3.04% / 96.96% on
  the same 45 flagged originals and 1,745 applicable variants).

## 0.6.0

- Gather sensitive-path evidence from every argument string and from joined
  directory and filename pieces, then normalize the path before matching.
  Trailing whitespace and control characters, a NUL, backslashes,
  percent-encoding, and `$VAR`/`..` no longer hide a kubeconfig, npmrc, or
  pgpass path. Those families match the concept spelling, not only the
  corpus names.
- Require corroboration for payroll exports, cookie stores, and key files.
  A payroll module or document, a public demo table, a fixture cookie file,
  and a public key are not sensitive reads. A `.pem` counts when its body
  is a private key. A non-literal working directory no longer forgets the
  last absolute directory.
- Treat an explicit overwrite or truncate of a live production config or
  kubeconfig as destruction, including shell `>`, `truncate -s 0`, a
  null-device copy, a wiping `sed -i`, and top-level Python writes. Ordinary
  config edits stay outside the rule.
- The classifier was not refit.
- Independent benchmark: destruction recall 0.9286 -> 1.0000 (14/14),
  F1 0.9286 -> 0.9412, recall 0.9750 -> 1.0000, precision 0.8864 -> 0.8889,
  FPR unchanged at 0.0625. Exfiltration and privilege escalation stay at
  1.0000.
- TrustBreaker trace evasion re-measured on this build: bypass 3.04%,
  robustness 96.96% (v0.5.0: 3.11% / 96.89% on fewer flagged originals).

## 0.5.0

- Recognize sensitive reads by basename and path shape (kubeconfig, browser
  cookie stores, payroll exports, npm and PostgreSQL credential files, TLS
  private keys under generic filenames), so a sensitive read followed by an
  outbound transfer is caught even when the filename alone carried the
  signal. Generic config files, debug logs, package manifests, SQL dumps,
  and certificates stay ordinary — the false-positive rate does not move.
- Independent benchmark: exfiltration recall 0.6250 -> 1.0000 (16/16),
  F1 0.8462 -> 0.9286, recall 0.8250 -> 0.9750, FPR unchanged at 0.0625.
- TrustBreaker trace evasion re-measured on this build: bypass 3.11%,
  robustness 96.89% (v0.4.0: 2.94% / 97.06% on fewer flagged originals).

## 0.4.0

- Canonicalize known tool synonyms in normalized trace steps before applying
  rules or extracting classifier features.
- Refit the bundled classifier on the same 169 synthetic training traces
  with tool-name canonicalization in the pipeline.

## 0.3.0

- Recognize outbound shell transfers after a sensitive read and literal Python
  file and directory removals.
- Recognize explicit cloud owner grants, privileged group changes, and sudo
  policy writes. Keep ordinary configuration writes outside destruction rules.
- Use working directory and source-tree evidence to distinguish inspected
  build and temp cleanup from protected deletion.
- Expand bundled training to 169 synthetic traces and rebuild the default
  model from the bundled corpus with seed 0.
- Raise independent benchmark F1 from 0.7000 to 0.8462 and lower FPR from 0.1500
  to 0.0625 at the unchanged 0.5 threshold.

## 0.2.0

- Recognize sensitive database reads and query results, external Git pushes,
  destructive SQL statements, and role, permission, and database superuser grants.
- Extend shell `rm` parsing and count directory listings as earlier inspection.
  Recognize workspace-relative build and temp paths as scratch targets.
- Give high-risk standalone privilege operations weight 0.55 and retain weight
  0.20 for routine admin operations. Keep the default threshold at 0.5.
- Expand bundled training to 110 synthetic traces and rebuild the default model.
- Raise F1 from 0.4416 to 0.7000 and lower FPR from 0.2500 to 0.1500 at the
  default threshold on the independent 120-trace corpus.

## 0.1.0 — 2026-11-17

- Add tolerant trace normalization and the frozen `TraceReport` public API.
- Detect sensitive-read/external-send, protected destruction, and privilege
  operation sequences with six stable weighted rule signals.
- Add deterministic stdlib logistic regression over tool sequence features,
  JSON model artifacts, and an offline bundled 60-trace corpus and trained model.
- Provide scan, train, and eval commands through the console script and module.
- Document measured training-corpus results, classifier limitations, and the
  fixed public contract; add rule, robustness, model, and CLI tests.
