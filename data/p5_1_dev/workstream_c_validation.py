"""Workstream C validation — failed_login_burst miss separation.

Separates the 142 missed expected failed_login_burst events into:
1. Group-level detection success (group produced a burst alert)
   a. Events INCLUDED in the selected burst window (detected at event level = TP)
   b. Events OUTSIDE the selected burst window (missed at event level = FN)
2. Genuine threshold misses (group never reached threshold = FN)

Mirrors FailedLoginBurstRule._find_burst exactly so the selected window slice
and grouping match the rule's output. Read-only on data/generated/; writes only
to data/p5_1_dev/.

Does NOT claim window-slice events were detected at event level — they are
reported as group-detected but event-level missed, matching the evaluator's
evidence (only the densest window's events are cited as evidence).
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelforge.detection.failed_logins import FailedLoginBurstRule
from sentinelforge.ingestion.normalizer import normalize

DATA_DIR = Path("data/generated")
DEV_DIR = Path("data/p5_1_dev")
DETAIL_DIR = DEV_DIR / "detail"
GT_PATH = DATA_DIR / "event_ground_truth.json"

THRESHOLD = 5  # failed_login_threshold default (frozen, never changed)
WINDOW_SECONDS = 300  # failed_login_window_seconds default (frozen, never changed)

# Committed artifact path (compact summary, no raw payloads).
SUMMARY_PATH = DEV_DIR / "failed_login_miss_separation.json"
# Full per-event separation output — regenerable, not committed as audit evidence.
DETAIL_PATH = DETAIL_DIR / "failed_login_miss_separation_detail.json"


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def load_events() -> list:
    events: list = []
    for jsonl in sorted(DATA_DIR.glob("*.jsonl")):
        with jsonl.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    events.append(normalize(json.loads(line), source="json"))
    return events


def max_window_count(sorted_ts: list[datetime], window_seconds: int) -> int:
    best = 0
    j = 0
    n = len(sorted_ts)
    for i in range(n):
        j = max(j, i)
        while j < n and (sorted_ts[j] - sorted_ts[i]).total_seconds() <= window_seconds:
            j += 1
        best = max(best, j - i)
    return best


def find_burst_slice(group_events: list[tuple], threshold: int, window_seconds: int):
    """Replicate FailedLoginBurstRule._find_burst: return the densest-window
    slice (list of (event, ts)) or None. Events must be sorted by ts."""
    n = len(group_events)
    if n < threshold:
        return None
    best_slice = None
    best_count = 0
    j = 0
    for i in range(n):
        j = max(j, i)
        while (
            j < n
            and (group_events[j][1] - group_events[i][1]).total_seconds()
            <= window_seconds
        ):
            j += 1
        count = j - i
        if count >= threshold and count > best_count:
            best_count = count
            best_slice = group_events[i:j]
    return best_slice


def main(output_dir: Path | None = None) -> int:
    out_dir = output_dir or DEV_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    # Output paths: use output_dir when provided (e.g. pytest tmp_path),
    # otherwise fall back to the committed DEV_DIR location.
    summary_path = out_dir / "failed_login_miss_separation.json"
    detail_dir = out_dir / "detail"
    detail_path = detail_dir / "failed_login_miss_separation_detail.json"

    events = load_events()
    print(f"Loaded {len(events)} normalized events from {DATA_DIR}")

    with GT_PATH.open("r", encoding="utf-8") as fh:
        ground_truth = json.load(fh)
    gt_entries = ground_truth.get("entries", ground_truth)

    # Expected failed_login_burst suspicious events from ground truth.
    expected_flb = [
        e
        for e in gt_entries
        if e.get("classification") == "suspicious"
        and "failed_login_burst" in (e.get("expected_detection_categories") or [])
    ]
    print(f"Expected failed_login_burst suspicious events: {len(expected_flb)}")

    # Build failure-event records grouped exactly as the rule does.
    failures: list[tuple] = []
    for event in events:
        auth = event.authentication
        if auth is None:
            continue
        if auth.outcome is None or str(auth.outcome).strip().lower() != "failure":
            continue
        ts = _parse_ts(event.timestamp)
        if ts is None:
            continue
        failures.append((event, ts))

    groups: dict[tuple[str | None, str | None, str | None], list[tuple]] = defaultdict(
        list
    )
    for event, ts in failures:
        auth = event.authentication
        key = (
            auth.source_address if auth else None,
            auth.username if auth else None,
            event.host,
        )
        groups[key].append((event, ts))

    # Run the rule to get detected alert event IDs and the set of group keys
    # that produced an alert. Reconstruct each alert's group key by looking up
    # its evidence events in the failure records (Evidence carries
    # source_address/host but not auth.username, so we join on event_id).
    event_to_key: dict[str, Any] = {}
    for key, group_events in groups.items():
        for ev, _ts in group_events:
            event_to_key[ev.event_id] = key

    from sentinelforge.detection.base import RuleRegistry

    registry = RuleRegistry()
    registry.register(FailedLoginBurstRule())
    alerts = registry.evaluate_all(events)

    detected_ids: set[str] = set()
    alert_group_keys: set[str] = set()
    for alert in alerts:
        if alert.rule_id != "sentinelforge.detection.failed_login_burst":
            continue
        for ev in alert.evidence:
            detected_ids.add(ev.event_id)
            alert_key = event_to_key.get(ev.event_id)
            if alert_key is not None:
                alert_group_keys.add(str(alert_key))

    # Classify each expected event.
    detected_event_level = []  # in selected burst window
    group_detected_event_missed = []  # group alerted, event outside window
    threshold_misses = []  # group never reached threshold
    unclassified = []

    alert_group_key_set = alert_group_keys  # set of str keys

    for entry in expected_flb:
        eid = entry["event_id"]
        # Find the failure event record.
        fevent = None
        fkey: tuple[str | None, str | None, str | None] | None = None
        for key, group_events in groups.items():
            for ev, ts in group_events:
                if ev.event_id == eid:
                    fevent = ev
                    fkey = key
                    break
            if fevent:
                break

        if fevent is None:
            unclassified.append(entry)
            continue
        assert fkey is not None

        group_events = groups[fkey]
        group_size = len(group_events)
        group_has_alert = str(fkey) in alert_group_key_set
        selected_slice = find_burst_slice(group_events, THRESHOLD, WINDOW_SECONDS)
        slice_size = len(selected_slice) if selected_slice else 0
        slice_event_ids = (
            {ev.event_id for ev, _ in selected_slice} if selected_slice else set()
        )

        if not group_has_alert:
            # Group never produced a burst alert -> genuine threshold miss.
            threshold_misses.append(
                {
                    "event_id": eid,
                    "scenario_id": entry.get("scenario_id"),
                    "reason": "threshold",
                    "group_size": group_size,
                    "threshold": THRESHOLD,
                    "explanation": (
                        f"Group ({fkey}) has {group_size} failures < threshold "
                        f"{THRESHOLD}; no burst alert produced."
                    ),
                }
            )
        elif eid in slice_event_ids:
            # Group alerted AND event is in the selected burst window -> detected at event level.
            detected_event_level.append(
                {
                    "event_id": eid,
                    "scenario_id": entry.get("scenario_id"),
                    "reason": "detected",
                    "group_size": group_size,
                    "slice_size": slice_size,
                    "threshold": THRESHOLD,
                    "explanation": (
                        f"Group ({fkey}) burst alert covers event {eid} in "
                        f"selected window ({slice_size} events)."
                    ),
                }
            )
        else:
            # Group alerted but event outside the selected window -> event-level miss.
            group_detected_event_missed.append(
                {
                    "event_id": eid,
                    "scenario_id": entry.get("scenario_id"),
                    "reason": "window-slice",
                    "group_size": group_size,
                    "slice_size": slice_size,
                    "max_window_count": slice_size,
                    "threshold": THRESHOLD,
                    "explanation": (
                        f"Group ({fkey}) produced burst alert "
                        f"({len(selected_slice)} events in densest window) but "
                        f"event {eid} is outside the selected window slice; "
                        f"NOT detected at event level."
                    ),
                }
            )

    total_expected = len(expected_flb)
    total_detected_el = len(detected_event_level)
    total_group_detected_el_missed = len(group_detected_event_missed)
    total_threshold_misses = len(threshold_misses)
    total_unclassified = len(unclassified)

    # ---- Compact committed summary (no raw payloads, no repeated explanations) ----
    detected_id_list = [d["event_id"] for d in detected_event_level]
    window_slice_id_list = [d["event_id"] for d in group_detected_event_missed]
    threshold_miss_id_list = [d["event_id"] for d in threshold_misses]
    summary: dict[str, object] = {
        "rule_id": "sentinelforge.detection.failed_login_burst",
        "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "expected_events": total_expected,
        "detected_at_event_level": total_detected_el,
        "group_detected_but_event_missed": total_group_detected_el_missed,
        "threshold_misses_count": total_threshold_misses,
        "unclassified": total_unclassified,
        "check_sum": total_detected_el
        + total_group_detected_el_missed
        + total_threshold_misses
        + total_unclassified,
        "detected_event_ids": sorted(detected_id_list),
        "window_slice_missed_ids": sorted(window_slice_id_list),
        "threshold_miss_ids": sorted(threshold_miss_id_list),
        "source_script": "data/p5_1_dev/workstream_c_validation.py",
        "detail_output": str(detail_path),
        "dataset_provenance": "data/generated/event_ground_truth.json (read-only holdout)",
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # ---- Full per-event separation detail (regenerable; committed separately from summary) ----
    detail_dir.mkdir(parents=True, exist_ok=True)
    detail: dict[str, object] = {
        "rule_id": summary["rule_id"],
        "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "expected_events": total_expected,
        "detected_at_event_level": total_detected_el,
        "group_detected_but_event_missed": total_group_detected_el_missed,
        "threshold_misses_count": total_threshold_misses,
        "unclassified": total_unclassified,
        "check_sum": summary["check_sum"],
        "detected_event_level": detected_event_level,
        "group_detected_event_missed": group_detected_event_missed,
        "threshold_misses": threshold_misses,
    }
    detail_path.write_text(json.dumps(detail, indent=2), encoding="utf-8")

    print("\n=== Workstream C miss separation ===")
    print(f"Expected events:            {total_expected}")
    print(f"Detected at event level:    {total_detected_el}")
    print(f"Group-detected, event miss: {total_group_detected_el_missed}")
    print(f"Genuine threshold misses:   {total_threshold_misses}")
    print(f"Unclassified:               {total_unclassified}")
    print(f"Check sum:                  {summary['check_sum']}")
    print(
        f"\nIMPORTANT: window-slice events ({total_group_detected_el_missed}) are "
        f"GROUP-detected but EVENT-level MISSED. They are NOT counted as detected "
        f"at event level because the evaluator's evidence cites only the "
        f"densest-window events."
    )
    print(f"Summary artifact written to {summary_path}")
    print(f"Full-detail artifact written to {detail_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
