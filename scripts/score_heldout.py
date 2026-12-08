#!/usr/bin/env python3
"""Score detection rules against the held-out evaluation dataset (data/p6_heldout/).

Prints per-rule and overall precision, recall, and F1.

Usage:
    python scripts/score_heldout.py
"""

from __future__ import annotations

import json
from pathlib import Path

from sentinelforge.cli.main import _build_registry
from sentinelforge.ingestion.normalizer import normalize

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HELDOUT_DIR = PROJECT_ROOT / "data" / "p6_heldout"


def load_heldout() -> tuple[list, list[dict]]:
    """Load held-out events and ground truth."""
    with open(HELDOUT_DIR / "events.jsonl") as fh:
        events = [normalize(json.loads(line), source="jsonl") for line in fh if line.strip()]
    with open(HELDOUT_DIR / "ground_truth.json") as fh:
        gt = json.load(fh)
    return events, gt["entries"]


def score() -> None:
    events, entries = load_heldout()

    # Build lookup: event_id -> classification
    classification_by_id = {e["event_id"]: e["classification"] for e in entries}

    registry = _build_registry()

    total_tp = 0
    total_fp = 0
    total_fn = 0

    print("Held-out evaluation results:")
    print(f"{'Rule':<55} {'TP':>4} {'FP':>4} {'FN':>4} {'Precision':>10} {'Recall':>8} {'F1':>8}")
    print("-" * 90)

    for entry in registry.catalog.entries():
        rule = registry.get(entry.rule_id)
        if rule is None:
            continue

        # Short rule name for matching against expected_categories
        rule_short = entry.rule_id.split(".")[-1]

        # Find suspicious events for this rule
        suspicious_event_ids = {
            e["event_id"]
            for e in entries
            if e["classification"] == "suspicious"
            and rule_short in e.get("expected_detection_categories", [])
        }

        # Find benign events (all benign events are candidates for FP)
        benign_events = [
            ev for ev in events
            if classification_by_id.get(ev.event_id) == "benign"
        ]

        # Evaluate rule on all events
        results = rule.evaluate(events)
        alerted_event_ids = set()
        for r in results:
            for ev in r.evidence:
                alerted_event_ids.add(ev.event_id)

        # TP: suspicious events that were alerted
        tp = len(suspicious_event_ids & alerted_event_ids)
        # FP: benign events that were alerted
        fp = sum(1 for eid in alerted_event_ids if classification_by_id.get(eid) == "benign")
        # FN: suspicious events not alerted
        fn = len(suspicious_event_ids - alerted_event_ids)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

        total_tp += tp
        total_fp += fp
        total_fn += fn

        print(
            f"{entry.rule_id:<55} {tp:>4} {fp:>4} {fn:>4} "
            f"{precision:>10.4f} {recall:>8.4f} {f1:>8.4f}"
        )

    overall_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    overall_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0
    overall_f1 = (
        2 * overall_precision * overall_recall / (overall_precision + overall_recall)
        if (overall_precision + overall_recall) > 0
        else 0.0
    )

    print("-" * 90)
    print(
        f"{'OVERALL':<55} {total_tp:>4} {total_fp:>4} {total_fn:>4} "
        f"{overall_precision:>10.4f} {overall_recall:>8.4f} {overall_f1:>8.4f}"
    )


if __name__ == "__main__":
    score()
