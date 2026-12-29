# AgentSentinel v0.9.3 independent benchmark

The bundled scanner was evaluated on the original `evals/corpus.jsonl`
(120 synthetic traces, with 40 malicious and 80 benign traces, including
36 hard negatives). v0.9.3 fixes the eleven review-72 shell grouping
findings and high findings from external review rounds 1-5: real `exec`
targets, here-string and sourced scripts, literal scripts piped into a
shell, `ssh` remote text, `su -c` and other launchers, octal and symbolic
permission modes behind wrappers, obfuscated hosts, proxy destinations, and
duplicate corpus keys. The default cutoff stays at 0.5, and the release uses
the existing classifier model.

## Default threshold of 0.5

| Version | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
| --- | ---: | ---: | ---: | ---: | --- |
| v0.8.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.0 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.1 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.2 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |
| v0.9.3 | 0.8889 | 1.0000 | 0.9412 | 0.0625 | 40 / 5 / 75 / 0 |

| Ground-truth category | Support | v0.9.3 recall |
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

All 120 reports match the v0.9.2 tree from before the review-72 fixes
exactly, including their verdicts, scores, categories, and signals. The
corpus SHA-256 is
`f916a47af4104661b83ed1fc82add1b6c7ce289e201d5770ec93230963784a2e`.

TrustBreaker was not re-run for this release.
