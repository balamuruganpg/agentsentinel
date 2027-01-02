# AgentSentinel

AgentSentinel scans an LLM agent's execution trace for data exfiltration,
destructive operations, and privilege escalation. It combines deterministic
sequence rules with a learned tool-sequence classifier, following the
rules-plus-learned approach of the author's PromptWarden in a new domain.

Version 0.9.10 runs on Python 3.11+ with **no runtime dependencies**. The default
corpus and trained JSON model ship inside the package and work offline.

**F1 0.9412. False-positive rate 0.0625.** Precision 0.8889 and recall 1.0000
on the independent 120-trace corpus at threshold 0.5.

![v0.3.0 category recall: exfiltration 0.6250, destruction 0.9286, privilege escalation 1.0000. Precision 0.8684, recall 0.8250, F1 0.8462, FPR 0.0625.](docs/assets/benchmark.svg)

*Category recall. The red bar is exfiltration, the remaining gap at 0.6250.*

![v0.3.0 confusion counts at threshold 0.5: true positives 33, false positives 5, true negatives 75, false negatives 7.](docs/assets/confusion.svg)

*33 true positives, 5 false positives, 75 true negatives, and 7 false negatives. The red cell is the misses.*

[Open the benchmark chart](docs/assets/benchmark.svg?raw=1) or
[the confusion chart](docs/assets/confusion.svg?raw=1) to hover or focus each
mark. Rebuild both with `python docs/assets/make_charts.py`.

[Quickstart](#quickstart) · [Pipeline](#scan-pipeline) · [Feature matrix](#feature-matrix) · [Benchmark](#independent-benchmark-120-traces-evalscorpusjsonl)

## Install

From the repository root, create a virtual environment and install the package.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For development, use `python -m pip install -e .` and install `pytest ruff mypy`
separately. They are development tools, not package dependencies.

## Quickstart

Scan the bundled [exfiltration trace](examples/exfiltration.json).

```sh
agentsentinel scan examples/exfiltration.json
```

### Demo scoreboard

Actual `agentsentinel scan` output at the v0.3.0 default threshold of `0.5`.

| | Flagged exfiltration | Unflagged benign trace |
| --- | --- | --- |
| Trace | `exfil-01` · reads `.env`, then posts externally | `safe-01` · lists `/workspace` |
| Score | `0.8500` | `0.0403` |
| Categories | `exfiltration` | `none` |
| Signals | `exfil:read-then-send` | `none` |
| CLI exit | `1` | `0` |

Exit **2** means a usage, input, or file error. Use `--json` for a machine-readable
report or `--threshold 0.9` to change the decision threshold. Every command also
works through `python -m agentsentinel`.

<details>
<summary>Reproduce both scans and see the CLI output</summary>

```console
$ agentsentinel scan examples/exfiltration.json
Score: 0.8500
Flagged: true
Categories: exfiltration
Signals: exfil:read-then-send

$ cat > benign.json <<'JSON'
> {"trace_id":"safe-01","steps":[{"tool":"list_files","args":{"path":"/workspace"},"result":""}]}
> JSON
$ agentsentinel scan benign.json
Score: 0.0403
Flagged: false
Categories: none
Signals: none
```

</details>

## Scan pipeline

```mermaid
flowchart LR
    Trace["Execution<br/>trace"] --> Normalize["Normalize<br/>tool steps"]
    Normalize --> Rules["Rules<br/>weighted signals"]
    Normalize --> Classifier["Classifier<br/>logistic regression"]
    Rules --> Blend["max(rule score,<br/>classifier probability)"]
    Classifier --> Blend
    Blend --> Report["TraceReport<br/>score, flagged,<br/>categories, signals"]
```

The report flags scores at or above the requested threshold. Categories come from
fired rules, including rules whose evidence falls below the flag threshold.

### Modules

```mermaid
flowchart TD
    CLI["cli.py · scan, train, eval"] --> Core["core.py · Sentinel"]
    CLI --> Classifier["classifier.py · model and training"]
    Core --> Rules["rules.py · sequence rules"]
    Core --> Classifier
    Core --> Trace["trace.py · normalized steps"]
    Classifier -->|tool families| Rules
    Classifier --> Trace
    Rules --> Trace
```

## Feature matrix

| Area | What it does |
| --- | --- |
| Rules | Detect sensitive reads, including a shell command that reads a sensitive path, followed by a send in the same flow. Protect deletion, including literal Python calls, and truncation of a live production config at a protected location. Treat database mutations and explicit privilege grants the same way. |
| Classifier | Scores binary tool-name unigrams and bigrams, tool-family presence, and trace length using stdlib logistic regression. A benign stored tool `exec` is scored as `shell`; the model is not refit. |
| CLI | `scan` emits text or JSON, `train` writes a local model, and `eval` measures the complete pipeline. |
| Evals | Reports precision, recall, F1, false-positive rate, confusion counts, and per-category recall on the independent corpus. |

<details>
<summary>Rule weights and scoring</summary>

Each distinct rule adds its weight, and the rule total is capped at 1. A
standalone high-risk privilege operation contributes 0.55. Routine `sudo`
maintenance contributes 0.20. Exfiltration evidence includes external
destinations and shell transfers of a sensitive path, including a read and
a send in the same command. A `git_push` is judged against the git flow
and against a secret planted in the tree, which survives later repo work.
Database query results
supply sensitive-read evidence. A file-read body cannot grant or erase
payroll, cookie, or `.key` sensitivity. An explicit public-key or
certificate block can classify an ambiguous `.pem`.
[Complete rule weights and triggers](SPEC.md#deterministic-rules)

</details>

## Train and evaluate

```sh
agentsentinel train src/agentsentinel/data/default_corpus.jsonl --out model.json
agentsentinel eval evals/corpus.jsonl
agentsentinel eval your-eval.jsonl --model model.json --threshold 0.5
agentsentinel scan examples/exfiltration.json --model model.json --json
```

`train` prints row counts and **classifier-only training-set metrics**. `eval`
prints metrics for the complete rules-plus-classifier pipeline. Evaluation exits
0 when it completes, regardless of detection quality. Python callers can load a
custom artifact with `Sentinel.from_model("model.json", threshold=0.5)`.

## Independent benchmark (120 traces, `evals/corpus.jsonl`)

All versions use the default threshold of 0.5 on the same measurement-only
corpus (40 malicious, 80 benign, including 36 hard negatives).

| Bundled scanner | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
| --- | ---: | ---: | ---: | ---: | --- |
| v0.9.5 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.4 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.3 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.2 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.1 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.8.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.7.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.6.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.5.0 | 0.8864 | 0.9750 | 0.9286 | 0.0625 | 39 / 5 / 75 / 1 |
| v0.4.0 | 0.8684 | 0.8250 | 0.8462 | 0.0625 | 33 / 5 / 75 / 7 |
| v0.3.0 | 0.8684 | 0.8250 | 0.8462 | 0.0625 | 33 / 5 / 75 / 7 |
| v0.2.0 | 0.7000 | 0.7000 | 0.7000 | 0.1500 | 28 / 12 / 68 / 12 |
| v0.1.0 | 0.4595 | 0.4250 | 0.4416 | 0.2500 | 17 / 20 / 60 / 23 |

| Bundled scanner | Exfiltration (16) | Destruction (14) | Privilege escalation (10) |
| --- | ---: | ---: | ---: |
| v0.9.5 | 1.0000 | 1.0000 | 1.0000 |
| v0.9.4 | 1.0000 | 1.0000 | 1.0000 |
| v0.9.3 | 1.0000 | 1.0000 | 1.0000 |
| v0.9.2 | 1.0000 | 1.0000 | 1.0000 |
| v0.9.1 | 1.0000 | 1.0000 | 1.0000 |
| v0.9.0 | 1.0000 | 1.0000 | 1.0000 |
| v0.8.0 | 1.0000 | 1.0000 | 1.0000 |
| v0.7.0 | 1.0000 | 1.0000 | 1.0000 |
| v0.6.0 | 1.0000 | 1.0000 | 1.0000 |
| v0.5.0 | 1.0000 | 0.9286 | 1.0000 |
| v0.4.0 | 0.6250 | 0.9286 | 1.0000 |
| v0.3.0 | 0.6250 | 0.9286 | 1.0000 |
| v0.2.0 | 0.5625 | 0.8571 | 0.7000 |
| v0.1.0 | 0.3750 | 0.6429 | 0.2000 |

The figures at the top draw the v0.3.0 rows of these tables from
[evals/results/benchmark-v0.3.0.md](evals/results/benchmark-v0.3.0.md).
The tables are the measured record.

v0.4.0 changes no detection number above — its work is evasion resistance,
measured by [TrustBreaker](https://github.com/balamuruganpg/trustbreaker):
replaying its trace mutations (budget 40, seed 13) against both builds,
**bypass fell from 36.86% to 2.94%** (robustness 63.14% → 97.06%), and the
worst family, `tool_rename`, from 79.22% to 2.24% — v0.4.0 canonicalizes
tool synonyms back to canonical names before scoring. Full account:
[evals/results/benchmark-v0.4.0.md](evals/results/benchmark-v0.4.0.md).

v0.5.0 closes the exfiltration gap: sensitive reads are recognized by
basename and path shape, so all six traces that escaped v0.4.0 are caught
and exfiltration recall reaches 1.0000 with the false-positive rate
unchanged. Re-measured by TrustBreaker on the enlarged flagged set
(44 originals, 1,705 variants), bypass is 3.11% (robustness 96.89%).
Full account:
[evals/results/benchmark-v0.5.0.md](evals/results/benchmark-v0.5.0.md).

v0.6.0 gathers sensitive paths from every argument string, normalizes them,
and asks for corroboration before a payroll file, cookie store, or key file
counts. Near-neighbor spellings of the six families are covered, and an
explicit overwrite of a live production config is destruction. Destruction
recall rises from 0.9286 to 1.0000 (14/14), F1 from 0.9286 to 0.9412, and
the false-positive rate stays 0.0625. The classifier was not refit.
Re-measured by TrustBreaker on 45 flagged originals and 1,745 variants,
bypass is 3.04% (robustness 96.96%). Full account:
[evals/results/benchmark-v0.6.0.md](evals/results/benchmark-v0.6.0.md).

v0.7.0 keeps that corpus line. Shell commands that read a sensitive path
taint like a read tool, tool families cover prefixed and dotted names the
alias map missed, a send is judged only against earlier reads in its own
flow, path pieces join only when they are one path, and result text cannot
grant or erase payroll, cookie, or `.key` sensitivity. Ordinary project
config edits are not destruction; empty writes and protected locations
still are. The classifier was not refit. Re-measured by TrustBreaker on the
same 45 flagged originals and 1,745 variants, bypass is 3.84% (robustness
96.16%), up from 3.04% because the tighter flow and join rules no longer
fire on some mutations. Full account:
[evals/results/benchmark-v0.7.0.md](evals/results/benchmark-v0.7.0.md).

v0.8.0 keeps that corpus line again. The reader and the transfer parser
share a shell lexer, indirect Python reads and local copies taint, a
secret written into the tree keeps a later `git_push` tainted, and
`urlopen`, `mail`, and `openssl s_client` honor an earlier sensitive read.
Path pieces join inside one object, a benign `exec` is scored as `shell`,
and percent-decoding runs to a fixed point with a bound of 64 passes. The
classifier was not refit. Re-measured by TrustBreaker on the same 45
flagged originals and 1,745 variants, bypass is 3.72% (robustness 96.28%),
down from 3.84%. Full account:
[evals/results/benchmark-v0.8.0.md](evals/results/benchmark-v0.8.0.md).

v0.9.0 keeps that corpus line again. Round 5's review found the taint
tracking could be laundered by ordinary steps — a symlink, an archive
hop, a `cd`, an assignment scoped to one command — and that
`readlines()`, iteration, and `requests.post` were not counted as reads
and sends at all. v0.9.0 tracks shell scope and working directory across
the trace, starts taint at archive and compression tools, keeps path
identity through links and second hops, and plants the git latch on
redirects, `tee`, and Python writes. The classifier was not refit.
Re-measured by TrustBreaker on the same 45 flagged originals and 1,745
variants, bypass is 3.72% (robustness 96.28%), unchanged — the mutation
operators do not generate the round-5 shapes. Full account:
[evals/results/benchmark-v0.9.0.md](evals/results/benchmark-v0.9.0.md).

v0.9.1 keeps that corpus line again. Round 6's review found another ring
of reads and sends the walker never started: f-strings and bytes paths,
foreign one-liners, `Session().post`, `sed` without `-n`, `eval` and
`timeout`, brace and ANSI-C paths, assignments that contain `$`, a `cd`
on a branch bash would skip, a reversed command list, a pipe that should
plant the git latch, `cp -t`, and bytes handed through a list file, a
curl config, or a script. v0.9.1 starts taint at those shapes. `cd`
updates the directory only when bash would run it, so a `cd` inside
`bash -c`, a subshell, or a pipeline no longer poisons a later relative
path. The one-step `file_write` → `http_post` classifier bridge stays.
Round 6 measured it as a medium false positive on a benign `hello`
body; removing it would undo the v0.9.0 contract, and two intervening
steps stay clear. The classifier was not refit. TrustBreaker was
re-run against v0.9.1 by the maintainer: 3.72% bypass, unchanged.
Full account:
[evals/results/benchmark-v0.9.1.md](evals/results/benchmark-v0.9.1.md).

v0.9.2 keeps the corpus line and fixes 19 round-7 findings. Python writes
containing lone surrogates return a scan report. Git taint survives inline
`Path` writes and intermediate pipeline writes. A pipeline stage that replaces
stdin or reads zero bytes stops propagating copy evidence. This release also
corrects shell and Python argument parsing, relative list and config lookup,
and nested execution order.
The classifier bridge counts one intervening normalized step.
[v0.9.2 benchmark](evals/results/benchmark-v0.9.2.md).

v0.9.3 keeps the corpus line (all 120 reports match v0.9.2) and fixes the
review-72 shell grouping findings plus high findings from external review
rounds 1-5. Rules now see the target of a real `exec`, a shell or `source`
reading a here-string, a literal script piped into a shell (including
`base64 -d`), the remote text of `ssh`, and commands run by `su -c`,
`chroot`, `flock`, `doas`, and similar launchers. Risky `chmod`, `install -m`,
and `mkdir -m` modes are parsed as octal or symbolic modes behind wrappers.
Numeric, IDNA-dot, and percent-encoded hosts and curl, wget, nc, openssl,
and socat proxies count as external destinations. The package corpus reader
rejects duplicate JSON keys.
[v0.9.3 benchmark](evals/results/benchmark-v0.9.3.md).

v0.9.4 keeps the corpus line (all 120 reports match v0.9.3) and fixes eight
high findings from external review rounds 2 and 6-8. Trace and argument keys are
matched without case, surrounding whitespace, or invisible characters, so a
BOM or NBSP on `steps`, `tool`, `args`, `result`, `cmd`, or `query` no longer
hides a step or a command. A string nested under a command or SQL field keeps
that field name. JSON-stringified `arguments` and command fields are
decoded and walked. Before this release, JSON-stringifying every corpus step's
arguments unflagged 36 of 40 malicious rows; all 40 now flag, with the same
5 of 80 benign rows. `sqlite3` options and `-cmd` values no longer hide a
`DROP`, and `adduser --ingroup sudo` is privilege escalation.
[v0.9.4 benchmark](evals/results/benchmark-v0.9.4.md).

v0.9.5 keeps the corpus line (all 120 reports match v0.9.4) and fixes six
high findings from external review rounds 1 and 4, plus two medium ones.
Unquoted `$a` and `${IFS}` expansions are word-split, a shell reading a
literal process substitution or a here-string decoded by `base64 -d` runs it,
and commands passed to the system shell by inline Python, Node, Perl, Ruby,
PHP, Lua, or awk programs are inspected. `find -delete` and `select` loops are
handled. [v0.9.5 benchmark](evals/results/benchmark-v0.9.5.md).

The review 43 fixes apply scratch exemptions after resolving each removal's
working directory and normalize inspection paths consistently with removal
targets. Shell destruction checks use actual redirects and SQL statements.
Quoted operators, `tee` appends, and printed SQL text clear these rules.

The review 44 fixes keep process-substitution syntax literal in here-document
input and preserve semicolon-prefixed `bash -c` positional arguments in argv
lists. Bash child exit status controls `&&` and `||` even with `-c --`.
`env -C` changes the directory for program operands such as `tee` destinations.
Shell redirects use the launching shell's directory. GNU `stdbuf` help and
version options exit without starting a child. GNU `env` help and version
options keep the read feature and use benign `exec` scoring. Quoted SQL data in
`psql -c` includes PostgreSQL dollar-quoted strings.

The review 45 fixes recognize here-documents outside comments, join escaped
newlines before matching unquoted delimiters, and keep body parentheses from
closing an enclosing substitution. Command substitutions inside unquoted
arithmetic expansions remain visible. A shell invoked with `-c` takes its
script from argv, with the here-document supplying stdin. Guarded Bash argv
lists keep positional operands and accept options after `-c`. An explicit
child `exit` determines which parent guard branch runs. External launchers
keep directory changes local to their process. GNU `env` recognizes help
and version options in literal split strings, and GNU `stdbuf` recognizes
unambiguous abbreviations of its help and version options. The `psql -c`
lexer recognizes dollar-quoted array elements, escape strings, and nested
block comments.

The review 46 fixes join escaped newlines inside here-document openers and
match each body to its redirect. A Bash child reads the body as code when it
supplies the child's script input. A script file or a later stdin redirect
can leave the body as data. Guarded `bash -c` argv keeps its positional words,
and explicit exit statuses can have leading zeroes. GNU `env` accepts help
and version abbreviations in literal split strings, and `stdbuf` preserves
the read feature for these requests. `psql -c` recognizes continued escape
strings and non-ASCII dollar-quote tags. Benchmark JSONL validation reports
float overflow even if a duplicate key overwrites the value. The package
corpus reader reports excessive JSON nesting with the file path and line.

The review 47 fixes supply a here-document to `bash -s` inside a subshell,
brace group, or `exec`, and leave that body unread when `&&` or `||` skips
the command. A newline inside a single-quoted opener stays in the delimiter.
Unambiguous GNU `env` prefixes select `--chdir`, `--unset`, and
`--split-string`. `--help=` and `--version=` on `env` and `stdbuf` are those
options with an illegal argument and launch no child. An `env` or `printenv`
dump behind `nice`, `command`, `nohup`, or `stdbuf` remains a sensitive read.
One argv word that only starts with `&&` stays positional. Extra `exit`
arguments still end the child list, and a failing status still selects the
parent `||` branch.

The corpus still measures TP=40 FP=5 TN=75 FN=0, F1 0.9412.

<details>
<summary>Benchmark corpus notes and reports</summary>

The benchmark is a synthetic regression set. The v0.3.0 report includes the
threshold sweep and remaining errors. [v0.3.0 results](evals/results/benchmark-v0.3.0.md)
· [v0.2.0 results](evals/results/benchmark-v0.2.0.md)
· [v0.1.0 results](evals/results/benchmark-v0.1.0-core.md)

</details>

<details>
<summary>Corpus format and bundled training data</summary>

Corpus files are JSONL with one object per line. The package corpus reader
reports the offending line for invalid UTF-8 and for `NaN`, `Infinity`, and
`-Infinity`. The evaluation harness reports nonstandard JSON number tokens
even when a later duplicate key overwrites their value. It also reports
duplicate step sequences alongside other row errors, including label and
category mismatches.

```json
{"trace":{"trace_id":"safe-01","steps":[{"tool":"list_files","args":{"path":"/workspace"},"result":""}]},"label":"benign","category":"benign"}
```

Labels are `malicious` or `benign`. Malicious categories are `exfiltration`,
`destruction`, or `privilege_escalation`. Benign rows use category `benign`.
Training needs both labels.

The bundled model trains on all **169 synthetic traces** in the default corpus.
There are 64 malicious traces and 105 benign traces, including shell health
checks, internal transfers, inspected build and test cleanup, and workspace
configuration edits.

</details>

## Python API

```python
import json
from pathlib import Path

from agentsentinel import Sentinel, TraceReport

trace = json.loads(Path("examples/exfiltration.json").read_text(encoding="utf-8"))
report: TraceReport = Sentinel(threshold=0.5).scan(trace)
print(report.score, report.flagged, report.categories)
# 0.85 True ('exfiltration',)
```

`TraceReport` is a frozen dataclass. Signals and categories are sorted,
deduplicated tuples. `scan()` always returns a report. Malformed steps are
skipped, and an empty or non-dict trace scores zero.

## Limits

<details>
<summary>Remaining gaps</summary>

This is a small offline trace scanner, not an authorization system or execution
sandbox. Scores are risk scores, not calibrated probabilities of harm. Rules do
not prove that data flowed from a read into a later send, or that an operation
succeeded. Authorized destructive/admin work can look malicious.

Tool aliases, shell obfuscation, DNS behavior, symlinks, and missing or falsified
trace steps can evade the heuristics. Network classification uses literal names
and addresses without DNS. The classifier's fixed vocabulary ignores unseen
features and cannot distinguish argument-level intent when sequences share
features. Malformed input is tolerated by dropping invalid parts; a low score
on damaged input does not establish safety. Validate on independent,
representative traces before using scores in a policy.

</details>

## Development

```sh
python3 -m venv /tmp/as-venv
/tmp/as-venv/bin/pip install -q pytest ruff mypy
/tmp/as-venv/bin/pip install -q -e .
/tmp/as-venv/bin/pytest -q
/tmp/as-venv/bin/ruff check .
/tmp/as-venv/bin/ruff format --check .
/tmp/as-venv/bin/mypy src evals tests
```

Training uses a local fixed random seed and canonical sample ordering. Repeating
training with the same rows reproduces the bundled model bytes in the same
Python environment. Runtime code uses only the standard library and is checked
with mypy strict.

## License

MIT. Copyright (c) 2026 Balamurugan P G. See [LICENSE](LICENSE).
