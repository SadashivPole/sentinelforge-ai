"""Reproduce the existing detection evaluation metrics (baseline).

Runs all five detection rules against the canonical generated dataset
(``data/generated/*.jsonl`` with ``data/generated/event_ground_truth.json``)
through :func:`sentinelforge.datasets.evaluation.evaluate_detections` and
compares the reproduced metrics against the historical report
``data/generated/m8_1_evaluation_report.json``.

This script ONLY READS ``data/generated/`` — it never writes to it.
All outputs are written under ``data/p5_1_dev/``.

Usage:
    python3 data/p5_1_dev/reproduce_baseline_metrics.py
"""

from __future__ import annotations

import json
from pathlib import Path

from sentinelforge.detection.base import RuleRegistry
from sentinelforge.detection.beacon import C2BeaconRule
from sentinelforge.detection.failed_logins import FailedLoginBurstRule
from sentinelforge.detection.password_spray import PasswordSprayRule
from sentinelforge.detection.powershell import SuspiciousPowerShellRule
from sentinelforge.detection.processtree import SuspiciousProcessTreeRule
from sentinelforge.datasets.evaluation import evaluate_detections
from sentinelforge.ingestion.normalizer import normalize

DATA_DIR = Path("data/generated")
DEV_DIR = Path("data/p5_1_dev")
GT_PATH = DATA_DIR / "event_ground_truth.json"
REPORT_PATH = DATA_DIR / "m8_1_evaluation_report.json"


def load_events() -> list:
    events: list = []
    for jsonl in sorted(DATA_DIR.glob("*.jsonl")):
        with jsonl.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                events.append(normalize(raw, source="json"))
    return events


def main() -> int:
    DEV_DIR.mkdir(parents=True, exist_ok=True)

    events = load_events()
    print(f"Loaded {len(events)} normalized events from {DATA_DIR}")

    with GT_PATH.open("r", encoding="utf-8") as fh:
        ground_truth = json.load(fh)
    entries = ground_truth.get("entries", ground_truth)
    print(f"Loaded {len(entries)} ground truth entries from {GT_PATH}")

    registry = RuleRegistry()
    registry.register(C2BeaconRule())
    registry.register(FailedLoginBurstRule())
    registry.register(PasswordSprayRule())
    registry.register(SuspiciousPowerShellRule())
    registry.register(SuspiciousProcessTreeRule())

    detection_results = registry.evaluate_all(events)
    print(f"Produced {len(detection_results)} detection alerts")

    results = evaluate_detections(
        dataset_id="sentinelforge-ds-001",
        detection_results=detection_results,
        event_ground_truth=ground_truth,
    )

    al = results.alert_level
    el = results.event_level

    lines: list[str] = []
    lines.append("BASELINE METRICS REPRODUCTION")
    lines.append("=" * 60)
    lines.append(f"Total events normalized: {len(events)}")
    lines.append(f"Ground truth entries: {len(entries)}")
    lines.append(f"  suspicious={results.suspicious_events} benign={results.benign_events} unlabeled={results.unlabeled_events}")
    lines.append(f"Detection alerts produced: {len(detection_results)}")
    lines.append("")
    lines.append("ALERT-LEVEL (reproduced):")
    lines.append(f"  total_alerts={al.total_alerts}")
    lines.append(f"  true_positive_alerts={al.true_positive_alerts}")
    lines.append(f"  false_positive_alerts={al.false_positive_alerts}")
    lines.append(f"  attribution_error_alerts={al.attribution_error_alerts}")
    lines.append(f"  unassessed_alerts={al.unassessed_alerts}")
    lines.append(f"  assessed_alerts={al.assessed_alerts}")
    lines.append(f"  precision={al.precision:.4f}")
    lines.append(f"  assessment_coverage={al.assessment_coverage:.4f}")
    lines.append("")
    lines.append("EVENT-LEVEL (reproduced):")
    lines.append(f"  total_suspicious_events={el.total_suspicious_events}")
    lines.append(f"  detected_suspicious_events={el.detected_suspicious_events}")
    lines.append(f"  undetected_suspicious_events={el.undetected_suspicious_events}")
    lines.append(f"  recall={el.recall:.4f}")
    lines.append("")
    lines.append("RULE-LEVEL ALERT METRICS (reproduced):")
    for rm in results.rule_alert_metrics:
        lines.append(
            f"  {rm.rule_id} ({rm.rule_name}): "
            f"total={rm.total_alerts} tp={rm.true_positive_alerts} "
            f"fp={rm.false_positive_alerts} attr_err={rm.attribution_error_alerts} "
            f"unassessed={rm.unassessed_alerts} assessed={rm.assessed_alerts} "
            f"precision={rm.precision:.4f}"
        )
    lines.append("")
    lines.append("RULE-LEVEL EVENT METRICS (reproduced):")
    for rm in results.rule_event_metrics:
        lines.append(
            f"  {rm.rule_id} ({rm.rule_name}): "
            f"expected={rm.expected_events} detected={rm.detected_events} "
            f"missed={rm.missed_events} recall={rm.recall:.4f}"
        )

    report_text = "\n".join(lines)
    print(report_text)

    # Write reproduction artifact.
    out = {
        "reproduced_from": str(DATA_DIR),
        "total_events": len(events),
        "ground_truth_entries": len(entries),
        "alert_level": {
            "total_alerts": al.total_alerts,
            "true_positive_alerts": al.true_positive_alerts,
            "false_positive_alerts": al.false_positive_alerts,
            "attribution_error_alerts": al.attribution_error_alerts,
            "unassessed_alerts": al.unassessed_alerts,
            "assessed_alerts": al.assessed_alerts,
            "precision": al.precision,
            "assessment_coverage": al.assessment_coverage,
        },
        "event_level": {
            "total_suspicious_events": el.total_suspicious_events,
            "detected_suspicious_events": el.detected_suspicious_events,
            "undetected_suspicious_events": el.undetected_suspicious_events,
            "recall": el.recall,
        },
        "rule_alert_metrics": [
            {
                "rule_id": rm.rule_id,
                "rule_name": rm.rule_name,
                "total_alerts": rm.total_alerts,
                "true_positive_alerts": rm.true_positive_alerts,
                "false_positive_alerts": rm.false_positive_alerts,
                "attribution_error_alerts": rm.attribution_error_alerts,
                "unassessed_alerts": rm.unassessed_alerts,
                "assessed_alerts": rm.assessed_alerts,
                "precision": rm.precision,
            }
            for rm in results.rule_alert_metrics
        ],
        "rule_event_metrics": [
            {
                "rule_id": rm.rule_id,
                "rule_name": rm.rule_name,
                "expected_events": rm.expected_events,
                "detected_events": rm.detected_events,
                "missed_events": rm.missed_events,
                "recall": rm.recall,
            }
            for rm in results.rule_event_metrics
        ],
    }
    out_path = DEV_DIR / "baseline_metrics_reproduced.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nReproduced metrics written to {out_path}")

    # Compare against historical m8_1 report.
    with REPORT_PATH.open("r", encoding="utf-8") as fh:
        historical = json.load(fh)
    hist_det = historical["detection_evaluation"]
    hist_al = hist_det["alert_level"]
    hist_el = hist_det["event_level"]

    print("\nCOMPARISON vs historical m8_1_evaluation_report.json:")
    checks = [
        ("alert total_alerts", al.total_alerts, hist_al["total_alerts"]),
        ("alert tp", al.true_positive_alerts, hist_al["true_positive_alerts"]),
        ("alert fp", al.false_positive_alerts, hist_al["false_positive_alerts"]),
        ("alert attribution_error", al.attribution_error_alerts, hist_al["attribution_error_alerts"]),
        ("alert unassessed", al.unassessed_alerts, hist_al["unassessed_alerts"]),
        ("alert assessed", al.assessed_alerts, hist_al["assessed_alerts"]),
        ("alert precision", round(al.precision, 4), hist_al["precision"]),
        ("event total_suspicious", el.total_suspicious_events, hist_el["total_suspicious_events"]),
        ("event detected", el.detected_suspicious_events, hist_el["detected_suspicious_events"]),
        ("event recall", round(el.recall, 4), hist_el["recall"]),
    ]
    all_match = True
    for name, got, want in checks:
        match = got == want
        all_match = all_match and match
        print(f"  {'OK ' if match else 'DIFF'} {name}: reproduced={got} historical={want}")
    print(f"\nBASELINE REPRODUCTION {'MATCHED' if all_match else 'DIFFERED'} vs historical report.")
    return 0 if all_match else 1


if __name__ == "__main__":
    raise SystemExit(main())
