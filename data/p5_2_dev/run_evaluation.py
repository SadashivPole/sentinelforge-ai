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
    expected_suspicious = 0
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

        if sc.get("expected_alert"):
            expected_suspicious += 1

    # Run detection
    results = rule.evaluate(events)

    # Count metrics
    detected_event_ids = set()
    for r in results:
        child_pid = r.metadata.get("child_pid")
        host = r.metadata.get("child_host")
        if child_pid is not None and host is not None:
            detected_event_ids.add((host, child_pid))

    # Alert-level metrics
    alerts = results
    tp = 0  # true positive alerts (matched expected suspicious scenario)
    fp = 0  # false positive alerts
    unassessed = 0

    # Map each alert to its scenario
    alert_scenario_map: dict[tuple[str, int], dict] = {}
    for sc in all_scenarios:
        if sc.get("expected_alert") and sc["parent"] is not None:
            key = (sc["child"]["host"], sc["child"]["pid"])
            alert_scenario_map[key] = sc

    for r in alerts:
        key = (r.metadata.get("child_host"), r.metadata.get("child_pid"))
        if key in alert_scenario_map:
            tp += 1
        else:
            fp += 1

    # Missed events (expected suspicious but not detected)
    missed = expected_suspicious - tp

    # Event-level metrics
    event_level_recall = tp / expected_suspicious if expected_suspicious > 0 else 0.0
    alert_precision = tp / len(alerts) if alerts else 0.0

    report = {
        "dataset_id": gt["dataset_id"],
        "total_events": len(events),
        "expected_suspicious_events": expected_suspicious,
        "detected_events": len(detected_event_ids),
        "missed_events": missed,
        "alert_count": len(alerts),
        "true_positives": tp,
        "false_positives": fp,
        "unassessed_alerts": unassessed,
        "alert_precision": round(alert_precision, 4),
        "event_level_recall": round(event_level_recall, 4),
        "evidence_quality": "full_raw_events_preserved",
        "metric_note": "Synthetic development metrics — not production effectiveness",
    }

    out_path = base / "evaluation_report.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
