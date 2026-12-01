"""Independent development evaluation for T1059.003 Windows Command Shell rule.

Reads scenarios from ground_truth.json, runs the detection rule,
and reports event-level and alert-level metrics.

These are synthetic development metrics. They do not claim production
effectiveness or represent an improvement over a different holdout dataset.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sentinelforge.detection.windows_command_shell import WindowsCommandShellRule
from sentinelforge.ingestion.normalizer import NormalizedEvent, ProcessInfo


def _event_from_scenario(proc: dict) -> NormalizedEvent:
    raw = {
        "event_id": proc["event_id"],
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "process.create",
        "user": "user-1",
        "host": proc["host"],
        "process": {
            "name": proc["name"],
            "command_line": proc["command_line"],
            "ppid": proc.get("ppid"),
            "pid": proc["pid"],
        },
    }
    if proc.get("process_guid"):
        raw["process"]["ProcessGuid"] = proc["process_guid"]
    if proc.get("parent_process_guid"):
        raw["process"]["ParentProcessGuid"] = proc["parent_process_guid"]

    return NormalizedEvent(
        event_id=proc["event_id"],
        timestamp=raw["timestamp"],
        source="jsonl",
        raw=raw,
        event_type="process.create",
        user="user-1",
        host=proc["host"],
        process=ProcessInfo(
            name=proc["name"],
            command_line=proc["command_line"],
            ppid=proc.get("ppid"),
            pid=proc["pid"],
            user="user-1",
            process_guid=proc.get("process_guid"),
            parent_process_guid=proc.get("parent_process_guid"),
        ),
    )


def main() -> None:
    base = Path(__file__).resolve().parent
    with open(base / "ground_truth.json", "r", encoding="utf-8") as fh:
        gt = json.load(fh)

    rule = WindowsCommandShellRule()
    events: list[NormalizedEvent] = []
    expected_suspicious_event_ids: set[str] = set()
    scenario_by_event_id: dict[str, dict] = {}

    # Build events from all scenarios
    all_scenarios = gt["suspicious_scenarios"] + gt["benign_scenarios"]
    for sc in all_scenarios:
        child = _event_from_scenario(sc["child"])
        events.append(child)
        parent = sc.get("parent")
        if parent is not None:
            parent_event = _event_from_scenario(parent)
            events.append(parent_event)

        child_event_id = sc["child"]["event_id"]
        scenario_by_event_id[child_event_id] = sc
        if sc.get("expected_alert"):
            expected_suspicious_event_ids.add(child_event_id)

    # Run detection
    results = rule.evaluate(events)

    # ------------------------------------------------------------------
    # Alert-level metrics
    #   TP: alert matched to an expected suspicious scenario (unique event).
    #   FP: alert matched to a benign scenario or to no scenario.
    #   Unassessed: alert that cannot be matched to any known event.
    # ------------------------------------------------------------------
    alerts = results
    tp = 0
    fp = 0
    unassessed = 0

    # Track which expected events were detected (deduplicated by event_id)
    detected_child_event_ids: set[str] = set()
    # Track which alert evidence event_ids we've already counted
    counted_alert_event_ids: set[str] = set()

    for r in alerts:
        # Extract exact child event identity from evidence.
        # Evidence contains both parent and child events; try each evidence
        # entry's event_id against ground truth scenario event_ids.
        child_event_id = None
        for ev in r.evidence:
            if ev.event_id in scenario_by_event_id:
                child_event_id = ev.event_id
                break
        if child_event_id is None:
            # No evidence event matches any ground truth event — unknown alert.
            unassessed += 1
            continue

        # Duplicate alert for an already-counted event — skip to avoid
        # inflating counts.
        if child_event_id in counted_alert_event_ids:
            continue
        counted_alert_event_ids.add(child_event_id)

        scenario = scenario_by_event_id.get(child_event_id)
        if scenario is None:
            # Alert references an event not in ground truth — unknown alert.
            unassessed += 1
            continue

        if scenario.get("expected_alert"):
            tp += 1
            detected_child_event_ids.add(child_event_id)
        else:
            fp += 1

    # ------------------------------------------------------------------
    # Event-level recall
    #   Counts only expected suspicious event IDs that were actually detected.
    #   Benign detections, alert-level TPs on non-suspicious events,
    #   duplicate alerts, and reused host/PID combinations cannot inflate
    #   recall because we match by exact child event identity from evidence.
    # ------------------------------------------------------------------
    missed_event_ids = expected_suspicious_event_ids - detected_child_event_ids
    event_level_recall = (
        len(detected_child_event_ids) / len(expected_suspicious_event_ids)
        if expected_suspicious_event_ids
        else 0.0
    )

    alert_precision = tp / len(alerts) if alerts else 0.0

    report = {
        "dataset_id": gt["dataset_id"],
        "total_events": len(events),
        "expected_suspicious_events": len(expected_suspicious_event_ids),
        "detected_events": len(detected_child_event_ids),
        "missed_events": len(missed_event_ids),
        "missed_event_ids": sorted(missed_event_ids),
        "alert_count": len(alerts),
        "true_positives": tp,
        "false_positives": fp,
        "unassessed_alerts": unassessed,
        "alert_precision": round(alert_precision, 4),
        "event_level_recall": round(event_level_recall, 4),
        "evidence_quality": "full_raw_events_preserved",
        "metric_note": "Synthetic development metrics — not production effectiveness",
        "metric_definitions": {
            "event_level_recall": "detected expected suspicious child event IDs / total expected suspicious child event IDs (matched by exact event identity from evidence)",
            "alert_precision": "true positive alerts / total alerts",
            "unassessed_alerts": "alerts that could not be matched to any ground truth scenario",
            "duplicate_handling": "duplicate alerts for the same event_id are counted once",
        },
    }

    out_path = base / "evaluation_report.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
