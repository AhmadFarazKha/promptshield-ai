"""Labelled evaluation: precision, recall, F1, and confusion counts.

A message counts as *flagged* when its verdict is REVIEW or BLOCK, and
as *expected-flagged* when its label is REVIEW or BLOCK.  Exact
verdict accuracy (ALLOW/REVIEW/BLOCK all matching) is reported
separately, so a REVIEW where BLOCK was expected is visible rather
than hidden inside the binary numbers.
"""

from __future__ import annotations

import json
from pathlib import Path

from .models import ScanReport, Verdict


def load_labels(path: str | Path) -> dict[str, str]:
    """Load ``{"message-id": "ALLOW"|"REVIEW"|"BLOCK"}`` labels."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and "labels" in data:
        data = data["labels"]
    labels = {str(k): str(v).upper() for k, v in data.items()}
    valid = {v.value for v in Verdict}
    invalid = {v for v in labels.values() if v not in valid}
    if invalid:
        raise ValueError(f"invalid label verdicts: {sorted(invalid)}")
    return labels


def evaluate(report: ScanReport, labels: dict[str, str]) -> dict:
    """Compare scan verdicts against expected labels."""
    tp = fp = tn = fn = exact = labelled = 0
    mismatches = []
    for result in report.results:
        expected = labels.get(result.message_id)
        if expected is None:
            continue
        labelled += 1
        predicted = result.verdict.value
        if predicted == expected:
            exact += 1
        else:
            mismatches.append({
                "id": result.message_id,
                "expected": expected,
                "predicted": predicted,
                "score": result.score,
            })
        predicted_flagged = predicted in {"REVIEW", "BLOCK"}
        expected_flagged = expected in {"REVIEW", "BLOCK"}
        if predicted_flagged and expected_flagged:
            tp += 1
        elif predicted_flagged and not expected_flagged:
            fp += 1
        elif not predicted_flagged and expected_flagged:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "labelled_messages": labelled,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "exact_verdict_accuracy": round(exact / labelled, 4) if labelled else 0.0,
        "mismatches": mismatches,
    }
