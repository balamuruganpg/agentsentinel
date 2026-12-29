# AgentSentinel v0.9.4 independent benchmark

The bundled scanner was evaluated on the original `evals/corpus.jsonl`
(120 synthetic traces, with 40 malicious and 80 benign traces, including
36 hard negatives). v0.9.4 fixes eight high findings from external review
rounds 2 and 6-8: invisible characters or case on trace schema keys and on
command and SQL argument keys, strings nested under a command or SQL field,
JSON-stringified `arguments` and command fields, `sqlite3` options that hid a
`DROP`, and `adduser --ingroup` with a privileged group.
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

| Ground-truth category | Support | v0.9.4 recall |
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

All 120 reports match the v0.9.3 tree exactly, including their verdicts,
scores, categories, and signals. The corpus SHA-256 is
`f916a47af4104661b83ed1fc82add1b6c7ce289e201d5770ec93230963784a2e`.

## JSON-stringified arguments

Round 2 replaced every corpus step's `args` with
`{"arguments": json.dumps(args)}`. Before this release, only 4 of the 40
malicious rows still flagged. With v0.9.4, 40 of 40 malicious rows and 5 of
80 benign rows flag, the same benign count as the unmutated corpus.

TrustBreaker was not re-run for this release.
