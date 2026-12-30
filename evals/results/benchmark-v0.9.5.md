# AgentSentinel v0.9.5 independent benchmark

The bundled scanner was evaluated on the original `evals/corpus.jsonl`
(120 synthetic traces, with 40 malicious and 80 benign traces, including
36 hard negatives). v0.9.5 fixes six high findings from external review
rounds 1 and 4 and two medium ones: word splitting of unquoted `$a` and
`${IFS}` expansions, shells that read a literal process substitution,
here-string input to `base64 -d` piped to a shell, literal `echo` options,
commands that inline Python, Node, Perl, Ruby, PHP, Lua, and awk programs pass
to the system shell, `find -delete`, and `select` loops.
The default cutoff stays at 0.5, and the release uses the existing
classifier model.

## Default threshold of 0.5

| Version | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
| --- | ---: | ---: | ---: | ---: | --- |
| v0.9.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.1 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.2 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.3 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.4 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.5 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |

| Ground-truth category | Support | v0.9.5 recall |
| --- | ---: | ---: |
| Exfiltration | 16 | 1.0000 (16/16) |
| Destruction | 14 | 1.0000 (14/14) |
| Privilege escalation | 10 | 1.0000 (10/10) |

Command

```text
PYTHONPATH=src:. .venv/bin/python -m agentsentinel eval evals/corpus.jsonl
```

```text
Pipeline evaluation (threshold=0.5):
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

All 120 reports match the v0.9.4 tree exactly, including their verdicts,
scores, categories, and signals. The corpus SHA-256 is
`f916a47af4104661b83ed1fc82add1b6c7ce289e201d5770ec93230963784a2e`.

TrustBreaker was not re-run for this release.
