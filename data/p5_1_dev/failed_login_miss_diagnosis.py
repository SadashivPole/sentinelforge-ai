"""Workstream C — per-event miss diagnosis for `failed_login_burst` (read-only).

Baseline: ``suspicious_powershell`` detected 8/11 suspicious PowerShell events,
but ``failed_login_burst`` detected only 69/211 suspicious failed-login-burst
events (recall 0.3270, 142 missed) on the original ``_find_burst`` implementation.
After the fix to find ALL non-overlapping bursts per group, recall improves to
208/211 (0.9858, 3 missed).

Nothing under ``data/generated/`` is modified. All artifacts are written under
``data/p5_1_dev/``.

Diagnostic reason categories:
- threshold: the event's (source, user, host) group has fewer than
  ``threshold`` total failures, so no burst can ever fire.
- time-window: the group has >= ``threshold`` failures but no sliding window
  of ``window_seconds`` contains ``threshold`` of them.
- missing-field: source_address / username / host is None, so the event is
  grouped on a sparse None key.
- window-slice: the group produced a burst alert, but this event fell outside
  the detected window slice (the rule reports the densest window only).
- category-attribution: the event is labeled suspicious but not specifically
  failed_login_burst (not a detection miss for this rule).

Confidence: high when the grouping/window arithmetic is unambiguous;
medium when a None grouping key is involved; low otherwise.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from sentinelforge.detection.failed_logins import FailedLoginBurstRule
from sentinelforge.ingestion.normalizer import normalize

DATA_DIR = Path("data/generated")
DEV_DIR = Path("data/p5_1_dev")
DETAIL_DIR = DEV_DIR / "detail"
GT_PATH = DATA_DIR / "event_ground_truth.json"

THRESHOLD = 5  # failed_login_threshold default (frozen, never changed)
WINDOW_SECONDS = 300  # failed_login_window_seconds default (frozen, never changed)

# Committed artifact path (compact summary, no raw payloads).
SUMMARY_PATH = DEV_DIR / "failed_login_miss_diagnosis.json"
# Full per-event diagnostic output — regenerable, not committed as audit evidence.
DETAIL_DIR = DEV_DIR / "detail"
DETAIL_PATH = DETAIL_DIR / "failed_login_miss_diagnosis_detail.json"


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
    """Max number of events in any sliding window of window_seconds."""
    best = 0
    j = 0
    n = len(sorted_ts)
    for i in range(n):
        j = max(j, i)
        while j < n and (sorted_ts[j] - sorted_ts[i]).total_seconds() <= window_seconds:
            j += 1
        best = max(best, j - i)
    return best


def main(output_dir: Path | None = None) -> int:
    out_dir = output_dir or DEV_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    events = load_events()
    print(f"Loaded {len(events)} normalized events from {DATA_DIR}")

    with GT_PATH.open("r", encoding="utf-8") as fh:
        ground_truth = json.load(fh)
    gt_entries = ground_truth.get("entries", ground_truth)
    print(f"Loaded {len(gt_entries)} ground truth entries")

    # Run the rule to get the real detected set.
    from sentinelforge.detection.base import RuleRegistry

    registry = RuleRegistry()
    registry.register(FailedLoginBurstRule())
    alerts = registry.evaluate_all(events)

    detected_ids: set[str] = set()
    for alert in alerts:
        if alert.rule_id != "sentinelforge.detection.failed_login_burst":
            continue
        for ev in alert.evidence:
            detected_ids.add(ev.event_id)

    # Expected failed_login_burst suspicious events from ground truth.
    expected_flb: list[dict] = []
    for entry in gt_entries:
        if entry.get("classification") != "suspicious":
            continue
        cats = entry.get("expected_detection_categories", []) or []
        if "failed_login_burst" not in cats:
            continue
        expected_flb.append(entry)
    print(f"Expected failed_login_burst suspicious events: {len(expected_flb)}")

    missed = [e for e in expected_flb if e["event_id"] not in detected_ids]
    print(f"Missed failed_login_burst events: {len(missed)}")
    print(f"Detected failed_login_burst events: {len(expected_flb) - len(missed)}")

    # Build failure-event lookup keyed by event_id, plus grouping for diagnosis.
    failures: list[tuple] = []  # (event, datetime)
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

    # Group failures exactly as the rule does: (source_address, username, host).
    groups: dict[tuple, list[tuple]] = defaultdict(list)
    for event, ts in failures:
        auth = event.authentication
        key = (
            auth.source_address if auth else None,
            auth.username if auth else None,
            event.host,
        )
        groups[key].append((event, ts))

    # Diagnose each missed event.
    diagnostics: list[dict] = []
    for entry in missed:
        eid = entry["event_id"]
        # Find the failure event record.
        fevent = None
        for event, ts in failures:
            if event.event_id == eid:
                fevent = event
                break
        auth = fevent.authentication if fevent else None
        key = (
            (
                auth.source_address if auth else None,
                auth.username if auth else None,
                fevent.host if fevent else None,
            )
            if fevent
            else (None, None, None)
        )

        group_events = groups.get(key, [])
        group_size = len(group_events)
        group_ts = sorted(ts for _, ts in group_events)
        max_wc = max_window_count(group_ts, WINDOW_SECONDS) if group_ts else 0
        time_span = (
            (group_ts[-1] - group_ts[0]).total_seconds() if len(group_ts) > 1 else 0.0
        )

        has_none_key = any(k is None for k in key)

        # Determine reason.
        if fevent is None:
            reason = "category-attribution"
            confidence = "low"
            explanation = "Event not found among normalized failure records."
        elif group_size < THRESHOLD:
            reason = "threshold"
            confidence = "high"
            explanation = (
                f"Group ({key}) has {group_size} failures < threshold {THRESHOLD}; "
                "no burst can fire."
            )
        elif max_wc < THRESHOLD:
            reason = "time-window"
            confidence = "high"
            explanation = (
                f"Group ({key}) has {group_size} failures but max {max_wc} in any "
                f"{WINDOW_SECONDS}s window < threshold {THRESHOLD}; events too "
                f"spread out (span {time_span:.0f}s)."
            )
        elif has_none_key:
            reason = "missing-field"
            confidence = "medium"
            explanation = (
                f"Group key has None field(s) ({key}); sparse None grouping "
                f"prevents burst detection (group_size={group_size})."
            )
        else:
            # Group produced a burst but this event is outside the detected slice.
            reason = "window-slice"
            confidence = "medium"
            explanation = (
                f"Group ({key}) produced a burst alert ({max_wc} in a "
                f"{WINDOW_SECONDS}s window) but event {eid} fell outside the "
                f"detected window slice (rule reports densest window only)."
            )

        diagnostics.append(
            {
                "event_id": eid,
                "scenario_id": entry.get("scenario_id"),
                "reason": reason,
                "confidence": confidence,
                "explanation": explanation,
                "group_key": [str(k) if k is not None else None for k in key],
                "group_size": group_size,
                "threshold": THRESHOLD,
                "max_window_count": max_wc,
                "window_seconds": WINDOW_SECONDS,
                "time_span_seconds": round(time_span, 2),
                "has_none_grouping_key": has_none_key,
                "evidence": {
                    "timestamp": fevent.timestamp if fevent else None,
                    "source": fevent.source if fevent else None,
                    "event_type": fevent.event_type if fevent else None,
                    "host": fevent.host if fevent else None,
                    "user": fevent.user if fevent else None,
                    "source_address": auth.source_address if auth else None,
                    "username": auth.username if auth else None,
                    "raw": fevent.raw if fevent else {},
                },
            }
        )

    # Output paths: use output_dir when provided (e.g. pytest tmp_path),
    # otherwise fall back to the committed DEV_DIR location.
    summary_path = out_dir / "failed_login_miss_diagnosis.json"
    detail_dir = out_dir / "detail"
    detail_path = detail_dir / "failed_login_miss_diagnosis_detail.json"

    # Summary counts.
    reason_counts: dict[str, int] = defaultdict(int)
    for d in diagnostics:
        reason_counts[d["reason"]] += 1

    # ---- Compact committed summary (no raw payloads, no repeated explanations) ----
    missed_ids = [d["event_id"] for d in diagnostics]
    summary: dict[str, object] = {
        "rule_id": "sentinelforge.detection.failed_login_burst",
        "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "expected_failed_login_burst_events": len(expected_flb),
        "detected_events": len(expected_flb) - len(missed),
        "missed_events": len(missed),
        "baseline_recall": round(
            (len(expected_flb) - len(missed)) / len(expected_flb), 4
        ),
        "miss_reason_counts": dict(reason_counts),
        "missed_event_ids": sorted(missed_ids),
        "source_script": "data/p5_1_dev/failed_login_miss_diagnosis.py",
        "detail_output": str(detail_path),
        "dataset_provenance": "data/generated/event_ground_truth.json (read-only holdout)",
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # ---- Full per-event detail (regenerable; committed separately from summary) ----
    detail_dir.mkdir(parents=True, exist_ok=True)
    detail: dict[str, object] = {
        "rule_id": summary["rule_id"],
        "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "expected_failed_login_burst_events": len(expected_flb),
        "detected_events": len(expected_flb) - len(missed),
        "missed_events": len(missed),
        "baseline_recall": summary["baseline_recall"],
        "miss_reason_counts": dict(reason_counts),
        "diagnostics": diagnostics,
    }
    detail_path.write_text(json.dumps(detail, indent=2), encoding="utf-8")

    print("\n=== Miss reason breakdown ===")
    for reason, count in sorted(reason_counts.items(), key=lambda x: -x[1]):
        print(f"  {reason}: {count}")
    print(f"\nTotal diagnosed: {len(diagnostics)}")
    print(f"Summary artifact written to {SUMMARY_PATH}")
    print(f"Full-detail artifact written to {DETAIL_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
