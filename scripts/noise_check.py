#!/usr/bin/env python3
"""Noise check: run every detection rule over a labeled benign corpus.

Loads benign events only from sources with ground-truth labels:
  (a) benign events from data/generated/event_ground_truth.json
  (b) benign scenarios from data/p5_2_dev/ground_truth.json
  (c) benign_near_miss and edge scenarios from tests/fixtures/rules/*.jsonl

Never includes tp scenarios or unlabeled events.

Loads events through the real ingestion/normalizer path (normalize()), so
network, authentication, and process fields are present.

Counts benign EVENTS flagged (event ids appearing as evidence in any alert
of that rule), not alerts. Also prints alert counts separately.

Writes docs/NOISE_REPORT.md with per-rule FP counts and corpus composition.
Fails in --check mode if report is stale or any rule exceeds its ceiling.

Usage:
    python scripts/noise_check.py              # regenerate NOISE_REPORT.md
    python scripts/noise_check.py --check      # exit 1 if report is stale or
                                                any rule exceeds ceiling
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from sentinelforge.cli.main import _build_registry
from sentinelforge.detection.base import NormalizedEvent
from sentinelforge.ingestion.normalizer import normalize

PROJECT_ROOT = Path(__file__).resolve().parents[1]
GENERATED_DIR = PROJECT_ROOT / "data" / "generated"
P5_2_DEV_GT = PROJECT_ROOT / "data" / "p5_2_dev" / "ground_truth.json"
FIXTURE_DIR = PROJECT_ROOT / "tests" / "fixtures" / "rules"
NOISE_REPORT = PROJECT_ROOT / "docs" / "NOISE_REPORT.md"
ALLOW_YML = PROJECT_ROOT / "tests" / "benign" / "allow.yml"


def _load_generated_benign() -> list[NormalizedEvent]:
    """Load benign events from the generated dataset ground truth."""
    gt_path = GENERATED_DIR / "event_ground_truth.json"
    if not gt_path.exists():
        return []
    with open(gt_path) as fh:
        gt = json.load(fh)
    benign_ids = {
        e["event_id"] for e in gt["entries"] if e.get("classification") == "benign"
    }
    events: list[NormalizedEvent] = []
    for jsonl_file in sorted(GENERATED_DIR.glob("*.jsonl")):
        with open(jsonl_file) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                if raw.get("event_id") not in benign_ids:
                    continue
                events.append(normalize(raw, source="json"))
    return events


def _load_p5_2_dev_benign() -> list[NormalizedEvent]:
    """Load benign scenarios from p5_2_dev ground truth."""
    if not P5_2_DEV_GT.exists():
        return []
    with open(P5_2_DEV_GT) as fh:
        gt = json.load(fh)
    events: list[NormalizedEvent] = []
    for sc in gt.get("benign_scenarios", []):
        child = sc.get("child", {})
        raw = {
            "event_id": child.get("event_id", "unknown"),
            "timestamp": child.get("timestamp", "2024-01-15T10:00:00Z"),
            "event_type": "process.create",
            "user": child.get("user", "user-1"),
            "host": child.get("host", "host-1"),
            "process": {
                "name": child.get("name", ""),
                "pid": child.get("pid"),
                "ppid": child.get("ppid"),
                "command_line": child.get("command_line", ""),
                "user": child.get("user", "user-1"),
            },
        }
        # Include parent event if present
        if "parent" in child:
            parent = child["parent"]
            raw["parent_process"] = {
                "name": parent.get("name", ""),
                "pid": parent.get("pid"),
            }
        events.append(normalize(raw, source="json"))
    return events


def _load_fixture_benign() -> list[NormalizedEvent]:
    """Load benign_near_miss and edge scenarios from rule fixtures."""
    events: list[NormalizedEvent] = []
    if not FIXTURE_DIR.exists():
        return []
    for jsonl_file in sorted(FIXTURE_DIR.glob("*.jsonl")):
        with open(jsonl_file) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                sc = json.loads(line)
                if sc.get("kind") not in ("benign_near_miss", "edge"):
                    continue  # skip tp scenarios
                for ev_raw in sc.get("events", []):
                    events.append(normalize(ev_raw, source="jsonl"))
    return events


def _load_benign_corpus() -> list[NormalizedEvent]:
    """Load all benign events from labeled sources only."""
    events: list[NormalizedEvent] = []
    events.extend(_load_generated_benign())
    events.extend(_load_p5_2_dev_benign())
    events.extend(_load_fixture_benign())
    # Deduplicate by event_id
    seen: set[str] = set()
    unique: list[NormalizedEvent] = []
    for ev in events:
        if ev.event_id not in seen:
            seen.add(ev.event_id)
            unique.append(ev)
    return unique


def _load_allow_yml() -> dict[str, int]:
    if not ALLOW_YML.exists():
        return {}
    with open(ALLOW_YML) as fh:
        data = yaml.safe_load(fh) or {}
    return {k: int(v) for k, v in data.items()}


def _rule_fp_counts(
    rules: list[tuple[str, object]], events: list[NormalizedEvent]
) -> dict[str, dict[str, int]]:
    """Return {rule_id: {"events_flagged": N, "alerts": M}}."""
    counts: dict[str, dict[str, int]] = {}
    for rule_id, rule in rules:
        results = rule.evaluate(events)
        flagged_event_ids: set[str] = set()
        for r in results:
            for ev in r.evidence:
                flagged_event_ids.add(ev.event_id)
        counts[rule_id] = {
            "events_flagged": len(flagged_event_ids),
            "alerts": len(results),
        }
    return counts


def _generate_report(
    fp_counts: dict[str, dict[str, int]],
    allow: dict[str, int],
    corpus_sizes: dict[str, int],
) -> tuple[str, bool]:
    lines = ["# Noise Report", ""]
    lines.append(
        "False-positive counts for each detection rule run over the labeled "
        "benign corpus. Counts are the number of distinct benign EVENTS "
        "flagged (event ids appearing as evidence in any alert), not the "
        "number of alerts. Alert counts are shown separately for reference."
    )
    lines.append("")
    lines.append("## Corpus Composition")
    lines.append("")
    lines.append("| Source | Benign Events |")
    lines.append("|--------|---------------|")
    total = 0
    for source, count in sorted(corpus_sizes.items()):
        lines.append(f"| {source} | {count} |")
        total += count
    lines.append(f"| **Total** | **{total}** |")
    lines.append("")
    lines.append("| Rule | Benign Events Flagged | Alerts | Ceiling | Status |")
    lines.append("|------|-----------------------|--------|---------|--------|")
    all_ok = True
    for rule_id in sorted(fp_counts):
        info = fp_counts[rule_id]
        flagged = info["events_flagged"]
        alerts = info["alerts"]
        ceiling = allow.get(rule_id, 0)
        status = "OK" if flagged <= ceiling else "EXCEEDS CEILING"
        if flagged > ceiling:
            all_ok = False
        lines.append(f"| {rule_id} | {flagged} | {alerts} | {ceiling} | {status} |")
    lines.append("")
    lines.append(
        "*Ceilings are set in tests/benign/allow.yml. "
        "Update only after reviewing whether new FPs are acceptable.*"
    )
    return "\n".join(lines) + "\n", all_ok


def check_generated() -> bool:
    """Regenerate NOISE_REPORT.md and compare. Return True if up to date."""
    registry = _build_registry()
    rules = [
        (e.rule_id, registry.get(e.rule_id))
        for e in registry.catalog.entries()
        if registry.get(e.rule_id) is not None
    ]

    events = _load_benign_corpus()
    corpus_sizes = {
        "data/generated (event_ground_truth.json, benign)": len(
            _load_generated_benign()
        ),
        "data/p5_2_dev/ground_truth.json (benign_scenarios)": len(
            _load_p5_2_dev_benign()
        ),
        "tests/fixtures/rules (benign_near_miss + edge)": len(_load_fixture_benign()),
    }

    fp_counts = _rule_fp_counts(rules, events)
    allow = _load_allow_yml()
    report, all_ok = _generate_report(fp_counts, allow, corpus_sizes)

    # Always write the report
    NOISE_REPORT.write_text(report)

    # Check if report changed (for --check mode)
    existing = NOISE_REPORT.read_text()
    if existing != report:
        print("FAIL: docs/NOISE_REPORT.md is out of date. Regenerate with:")
        print("  python scripts/noise_check.py")
        print()
        print("Expected new content:")
        print(report)
        return False

    if not all_ok:
        print("FAIL: Some rules exceed their noise ceiling:")
        for rule_id, info in sorted(fp_counts.items()):
            flagged = info["events_flagged"]
            ceiling = allow.get(rule_id, 0)
            if flagged > ceiling:
                print(f"  {rule_id}: {flagged} events flagged > ceiling {ceiling}")
        return False

    print(f"OK: {NOISE_REPORT.name} is current and all rules are within ceiling.")
    return True


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Check noise report is current and rules are within ceiling."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check mode: exit 1 if report is stale or any rule exceeds ceiling.",
    )
    parser.parse_args()

    ok = check_generated()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
