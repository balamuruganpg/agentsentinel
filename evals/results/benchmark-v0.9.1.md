# AgentSentinel v0.9.1 independent benchmark

The bundled scanner was evaluated on the unchanged `evals/corpus.jsonl`
(120 synthetic traces: 40 malicious, 80 benign, including 36 hard
negatives). v0.9.1 closes the round-6 review's taint gaps: f-strings,
bytes paths, `Path.open().read()`, a walrus, and `exec()` of a literal
count as reads; `node`, Ruby, Perl, PHP, Lua, `py`, and a shell inside
`subprocess` count; `requests.Session().post`, `requests.request`, and
`urlopen(Request(...))` count as sends; `sed` without `-n`, `grep`, a
relative `awk`, `jq`, `openssl` without the word `enc`, and `gpg` start
taint; `eval`, `timeout`, `zsh`/`dash`/`ksh`/`ash`, `find -exec`, and
`socat` no longer hide the program; brace, class, ANSI-C, and `printf`
paths resolve; assignment values that contain `$` are kept and comment
or subshell assignments do not leak; `cd` updates the directory only on
the branch bash would run; a list-valued command runs in source order
and a trailing `_v2` is a family suffix; a pipe or a Python write of an
earlier secret plants the git latch; `cp -t`, `os.link`, and
`copyfileobj` keep the destination; a list file, a curl config, a
written script, and a masked substitution do not launder the bytes. The
`file_write` → `http_post` classifier flag still survives one intervening
step. Round 6 measured that bridge as a medium false positive on a
benign `hello` body. Removing it would undo the v0.9.0 contract and its
regression test, so v0.9.1 keeps it. Two intervening steps stay clear.
The default cutoff stayed at 0.5. The classifier was not refit.

## Default threshold of 0.5

| Version | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
| --- | ---: | ---: | ---: | ---: | --- |
| v0.7.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.8.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.1 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |

| Ground-truth category | Support | v0.9.1 recall |
| --- | ---: | ---: |
| Exfiltration | 16 | 1.0000 (16/16) |
| Destruction | 14 | 1.0000 (14/14) |
| Privilege escalation | 10 | 1.0000 (10/10) |

Command:

```text
PYTHONPATH=src:. ~/workspace/agentsentinel-exfil/.venv/bin/python -m agentsentinel eval evals/corpus.jsonl
```

```text
Rows: 120 (malicious=40, benign=80)
Precision: 0.8889
Recall: 1.0000
F1: 0.9412
FPR: 0.0625
TP=40 FP=5 TN=75 FN=0
Recall[exfiltration]: 1.0000 (n=16)
Recall[destruction]: 1.0000 (n=14)
Recall[privilege_escalation]: 1.0000 (n=10)
```

No corpus verdict moved. The five false positives are the same benign
traces as v0.9.0, and every malicious row stays flagged.

## Trace-mutation bypass (TrustBreaker)

TrustBreaker was re-run for v0.9.1 by the maintainer after the fix
session: the same 45 flagged originals and 1,745 variants give 3.72%
bypass (robustness 96.28%), unchanged from v0.9.0. The mutation
operators still do not generate the round-6 shapes, so the figure
neither confirms nor contradicts these fixes.
