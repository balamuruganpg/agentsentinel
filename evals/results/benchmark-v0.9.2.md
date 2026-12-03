# AgentSentinel v0.9.2 independent benchmark

The bundled scanner was evaluated on the original `evals/corpus.jsonl`
(120 synthetic traces, with 40 malicious and 80 benign traces, including
36 hard negatives). v0.9.2 fixes 19 round-7 findings. These cover scan
failures on lone surrogates, Git tree writes, shell and Python argument
handling, nested execution order, and remembered list and config files.
The classifier bridge continues to count one intervening normalized
step. An agent wrapper with a child counts as two steps. The default
cutoff stays at 0.5, and the release uses the existing classifier model.

## Default threshold of 0.5

| Version | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
| --- | ---: | ---: | ---: | ---: | --- |
| v0.7.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.8.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.1 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.2 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |

| Ground-truth category | Support | v0.9.2 recall |
| --- | ---: | ---: |
| Exfiltration | 16 | 1.0000 (16/16) |
| Destruction | 14 | 1.0000 (14/14) |
| Privilege escalation | 10 | 1.0000 (10/10) |

Command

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

All 120 reports match v0.9.1 exactly, including their verdicts, scores,
categories, and signals. The corpus SHA-256 is
`f916a47af4104661b83ed1fc82add1b6c7ce289e201d5770ec93230963784a2e`.

After the round-8 fixes for first-entry argv spaces and stderr redirect
tracing, the same corpus at threshold 0.5 measured **TP=40 FP=5 TN=75 FN=0,
F1 0.9412**. The regression fixtures flag the argv read and stdout `1>`
upload and clear the stderr `2>` and `2>>` uploads.

## Trace-mutation bypass (TrustBreaker)

TrustBreaker was re-run against v0.9.2 (runner
`run_agentsentinel_mutation_v092.py`, provenance-verified sibling source,
run twice, byte-identical aggregates): 3.72% bypass and 96.28% robustness
across 45 flagged originals and 1,745 variants — unchanged from v0.9.1.
The mutation operators do not generate the trace shapes findings 1–19
repaired, and finding 20 (the one-step classifier bridge) was retained
deliberately, so a flat point is the expected result.
