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
    expected_child_map: dict[tuple[str, int], str] = {}
    scenario_results: list[dict] = []

    # Build events from all scenarios
    all_scenarios = gt["suspicious_scenarios"] + gt["benign_scenarios"]
    for sc in all_scenarios:
        child = _event_from_scenario(sc["child"])
        events.append(child)
        parent = sc.get("parent")
        if parent is not None:
            parent_event = _event_from_scenario(parent)
            events.append(parent_event)

        child_key = (sc["child"]["host"], sc["child"]["pid"])
        expected_child_map[child_key] = sc["child"]["event_id"]
        if sc.get("expected_alert"):
            expected_suspicious_event_ids.add(sc["child"]["event_id"])

    # Run detection
    results = rule.evaluate(events)

    # ------------------------------------------------------------------
    # Event-level metrics
    #   Expected suspicious child event IDs come from scenarios with
    #   expected_alert: true. Detected child event IDs come from matching
    #   alert metadata (child_host + child_pid) to those expected events.
    # ------------------------------------------------------------------
    detected_child_event_ids: set[str] = set()

    # ------------------------------------------------------------------
    # Alert-level metrics
    #   TP: alert matched to an expected suspicious scenario.
    #   FP: alert matched to a benign scenario or to no scenario.
    #   Unassessed: alert that cannot be matched to any known event.
    # ------------------------------------------------------------------
    alerts = results
    tp = 0
    fp = 0
    unassessed = 0

    for r in alerts:
        key = (r.metadata.get("child_host"), r.metadata.get("child_pid"))
        if key in expected_child_map:
            detected_child_event_ids.add(expected_child_map[key])
            # Classify as TP only if the scenario expected an alert.
            for s in all_scenarios:
                if s["child"]["event_id"] == expected_child_map[key]:
                    if s.get("expected_alert"):
                        tp += 1
                    else:
                        fp += 1
                    break
        else:
            unassessed += 1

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
        "alert_count": len(alerts),
        "true_positives": tp,
        "false_positives": fp,
        "unassessed_alerts": unassessed,
        "alert_precision": round(alert_precision, 4),
        "event_level_recall": round(event_level_recall, 4),
        "evidence_quality": "full_raw_events_preserved",
        "metric_note": "Synthetic development metrics — not production effectiveness",
        "metric_definitions": {
            "event_level_recall": "detected expected suspicious child event IDs / total expected suspicious child event IDs",
            "alert_precision": "true positive alerts / total alerts",
            "unassessed_alerts": "alerts that could not be matched to any ground truth scenario",
        },
    }

    out_path = base / "evaluation_report.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
