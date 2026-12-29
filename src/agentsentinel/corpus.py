"""Strict JSONL training/evaluation rows, separate from tolerant trace scanning."""

import json
from dataclasses import dataclass
from pathlib import Path

CATEGORIES = ("exfiltration", "destruction", "privilege_escalation")


@dataclass(frozen=True)
class CorpusRow:
    trace: dict[str, object]
    label: str
    category: str


def _reject_constant(value: str) -> None:
    raise ValueError(f"{value} is not a JSON number")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate keys: a later ``label`` must not silently win."""
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON object key {key!r}")
        value[key] = item
    return value


def read_corpus(path: str | Path) -> tuple[CorpusRow, ...]:
    rows: list[CorpusRow] = []
    with Path(path).open("rb") as source:
        # Split CR and CRLF as well as LF, matching text-mode line iteration.
        lines = (line for chunk in source for line in chunk.splitlines())
        for number, raw_line in enumerate(lines, 1):
            try:
                line = raw_line.decode("utf-8-sig" if number == 1 else "utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"{path}:{number}: not valid UTF-8") from exc
            if not line.strip():
                continue
            try:
                value: object = json.loads(
                    line,
                    parse_constant=_reject_constant,
                    object_pairs_hook=_unique_object,
                )
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{path}:{number}: invalid JSON: {exc}") from exc
            if not isinstance(value, dict) or not isinstance(value.get("trace"), dict):
                raise ValueError(f"{path}:{number}: row must contain a trace object")
            label = value.get("label")
            category = value.get("category")
            if label not in ("malicious", "benign") or not isinstance(category, str):
                raise ValueError(f"{path}:{number}: invalid label/category")
            if (label == "benign" and category != "benign") or (
                label == "malicious" and category not in CATEGORIES
            ):
                raise ValueError(f"{path}:{number}: label/category mismatch")
            # Explicitly narrow label for the type checker, too.
            assert isinstance(label, str)
            rows.append(CorpusRow(value["trace"], label, category))
    if not rows:
        raise ValueError(f"{path}: corpus contains no rows")
    return tuple(rows)
