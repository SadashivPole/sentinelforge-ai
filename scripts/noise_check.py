#!/usr/bin/env python3
"""Noise check: run every detection rule over a benign corpus and report FP counts.

Scans benign events from existing generated datasets and tests, runs each
registered detection rule over them, and writes per-rule false-positive counts
to docs/NOISE_REPORT.md. Fails if any rule exceeds its ceiling in
tests/benign/allow.yml, or if docs/NOISE_REPORT.md is not the regenerated
version (use --check).

Usage:
    python scripts/noise_check.py              # regenerate NOISE_REPORT.md
    python scripts/noise_check.py --check      # exit 1 if report is stale or
                                                any rule exceeds ceiling
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import yaml

from sentinelforge.cli.main import _build_registry
from sentinelforge.detection.base import NormalizedEvent

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIRS = [
    PROJECT_ROOT / "data" / "generated",
    PROJECT_ROOT / "tests" / "fixtures" / "rules",
]
NOISE_REPORT = PROJECT_ROOT / "docs" / "NOISE_REPORT.md"
ALLOW_YML = PROJECT_ROOT / "tests" / "benign" / "allow.yml"


def _load_benign_corpus() -> list[NormalizedEvent]:
    """Load benign events from existing generated datasets."""
    events: list[NormalizedEvent] = []
    for corpus_dir in CORPUS_DIRS:
        if not corpus_dir.exists():
            continue
        for jsonl_file in sorted(corpus_dir.glob("*.jsonl")):
            with open(jsonl_file) as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    raw = obj.get("event", obj)
                    proc = raw.get("process", {})
                    from sentinelforge.ingestion.normalizer import (
                        NormalizedEvent,
                        ProcessInfo,
                    )
                    events.append(
                        NormalizedEvent(
                            event_id=raw.get("event_id", "unknown"),
                            timestamp=raw.get("timestamp", ""),
                            source="jsonl",
                            raw=raw,
                            event_type=raw.get("event_type", "process.create"),
                            user=raw.get("user", "user-1"),
                            host=raw.get("host", "host-1"),
                            process=ProcessInfo(
                                name=proc.get("name", ""),
                                command_line=proc.get("command_line", ""),
                                ppid=proc.get("ppid"),
                                pid=proc.get("pid"),
                                user=proc.get("user", "user-1"),
                            ),
                        )
                    )
    return events


def _load_allow_yml() -> dict[str, int]:
    if not ALLOW_YML.exists():
        return {}
    with open(ALLOW_YML) as fh:
        data = yaml.safe_load(fh) or {}
    return {k: int(v) for k, v in data.items()}


def _rule_fp_counts(
    rules: list[tuple[str, object]], events: list[NormalizedEvent]
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for rule_id, rule in rules:
        results = rule.evaluate(events)
        counts[rule_id] = len(results)
    return counts


def _generate_report(fp_counts: dict[str, int], allow: dict[str, int]) -> str:
    lines = ["# Noise Report", ""]
    lines.append(
        "False-positive counts for each detection rule run over the benign "
        "corpus (generated datasets + rule fixtures). Counts are the number of "
        "benign events that triggered each rule."
    )
    lines.append("")
    lines.append("| Rule | Benign FP Count | Ceiling | Status |")
    lines.append("|------|-----------------|---------|--------|")
    all_ok = True
    for rule_id in sorted(fp_counts):
        count = fp_counts[rule_id]
        ceiling = allow.get(rule_id, 0)
        status = "OK" if count <= ceiling else "EXCEEDS CEILING"
        if count > ceiling:
            all_ok = False
        lines.append(
            f"| {rule_id} | {count} | {ceiling} | {status} |"
        )
    lines.append("")
    lines.append(
        "*Ceilings are set in tests/benign/allow.yml. "
        "Update only after reviewing whether new FPs are acceptable.*"
    )
    return "\n".join(lines) + "\n", all_ok


def check_generated() -> bool:
    """Regenerate NOISE_REPORT.md and compare. Return True if up to date."""
    from sentinelforge.cli.main import _build_registry

    registry = _build_registry()
    rules = [
        (e.rule_id, registry.get(e.rule_id))
        for e in registry.catalog.entries()
        if registry.get(e.rule_id) is not None
    ]

    events = _load_benign_corpus()
    fp_counts = _rule_fp_counts(rules, events)
    allow = _load_allow_yml()
    report, all_ok = _generate_report(fp_counts, allow)

    # Always write the report
    NOISE_REPORT.write_text(report)

    if NOISE_REPORT.exists():
        existing = NOISE_REPORT.read_text()
    else:
        existing = None

    if existing != report:
        print("FAIL: docs/NOISE_REPORT.md is out of date. Regenerate with:")
        print("  python scripts/noise_check.py")
        print()
        print("Expected new content:")
        print(report)
        return False

    if not all_ok:
        print("FAIL: Some rules exceed their noise ceiling:")
        for rule_id, count in sorted(fp_counts.items()):
            ceiling = allow.get(rule_id, 0)
            if count > ceiling:
                print(f"  {rule_id}: {count} FPs > ceiling {ceiling}")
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
    args = parser.parse_args()

    ok = check_generated()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
