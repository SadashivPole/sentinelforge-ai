# Adding a Detection Rule

This guide walks through adding a new detection rule to SentinelForge AI, end to end.

## Prerequisites

- Python 3.11+
- The repository cloned and a virtualenv activated
- `pip install -e ".[analyst-mcp]"` and `pip install -r requirements-dev.txt`

## Step 1: Choose an ATT&CK technique that is NOT revoked

Pick a MITRE ATT&CK Enterprise v20.1 technique that is **not revoked or deprecated**.
Check `sentinelforge/attack/catalogue.json` for the `revoked` flag:

```bash
# Verify a candidate technique is not revoked
python -c "
import json
with open('sentinelforge/attack/catalogue.json') as f:
    cat = json.load(f)
for entry in cat['entries']:
    if entry['technique_id'] == 'T1234.567':
        print(f'revoked={entry.get(\"revoked\")}, revoked_by={entry.get(\"revoked_by\")}')
"
```

If the technique is revoked, use its replacement (the `revoked_by` target) instead.
Do **not** map to revoked IDs — the guard test `test_no_revoked_technique_mapping` will fail.

## Step 2: Create the rule class

Create `sentinelforge/detection/<rule_name>.py` following the pattern of existing rules:

```python
"""Short description of the rule."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinelforge.detection.base import (
    DetectionResult,
    DetectionRule,
    Evidence,
    RuleCatalogEntry,
    Severity,
)
from sentinelforge.ingestion.normalizer import NormalizedEvent


@dataclass
class <RuleName>Rule(DetectionRule):
    rule_id: str = "sentinelforge.detection.<rule_name>"
    name: str = "<Human Readable Name>"
    description: str = "What the rule detects"
    severity: Severity = Severity.MEDIUM
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.metadata is None:
            self.metadata = {}
        self.metadata = dict(self.metadata)

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionResult]:
        results: list[DetectionResult] = []
        # Your detection logic here
        return results


CATALOG_ENTRY = RuleCatalogEntry(
    rule_id="sentinelforge.detection.<rule_name>",
    name="<Human Readable Name>",
    version="1.0.0",
    objective="What the rule aims to detect",
    category="<category>",
    severity=Severity.MEDIUM,
    attack_tactic="<Tactic Name>",
    attack_tactic_id="<TAxxxx>",
    attack_technique="<Txxxx.xxx>",
    attack_technique_id=None,
    required_data_source="<data source>",
    required_fields=["event_type", "process_name", ...],
    threshold="<description>",
    time_window_seconds="<N seconds>",
    false_positive_conditions=["<condition>"],
)
```

Key points:
- `rule_id` must follow the `sentinelforge.detection.<snake_case>` pattern
- `attack_technique` must be a non-revoked ATT&CK v20.1 ID
- `evaluate()` takes a list of `NormalizedEvent` and returns `DetectionResult` objects
- Each `DetectionResult` must include `Evidence` citing the original event(s)

## Step 3: Register the rule

Add the rule to `sentinelforge/attack/catalogue.json` with:
- `rule_id` matching the rule class
- `implemented: true`
- `attack_technique` set to the non-revoked ATT&CK ID
- `revoked: false` (or absent)

Run the catalogue validation test:

```bash
python -m pytest tests/test_attack_catalogue.py -q
```

## Step 4: Create scenario fixtures

Create `tests/fixtures/rules/<rule_id>.jsonl` with scenarios in the new format:

Each line is a JSON object:
- `scenario_id`: unique id
- `kind`: `"tp"`, `"benign_near_miss"`, or `"edge"`
- `expected_alert`: `true` or `false`
- `events`: list of raw event dicts that belong together

Requirements per rule:
- >= 3 `tp` scenarios (true positives — should trigger the rule)
- >= 3 `benign_near_miss` scenarios (benign activity that should NOT trigger)
- >= 1 `edge` scenario (missing fields, odd casing, etc.)

Example:

```json
{"scenario_id": "<rule_name>-tp-0", "kind": "tp", "expected_alert": true, "events": [...]}
{"scenario_id": "<rule_name>-benign-0", "kind": "benign_near_miss", "expected_alert": false, "events": [...]}
{"scenario_id": "<rule_name>-edge-0", "kind": "edge", "expected_alert": false, "events": [...]}
```

## Step 5: Add a noise ceiling

Add the rule to `tests/benign/allow.yml` with a ceiling (current measured count) and a reason:

```yaml
sentinelforge.detection.<rule_name>: 0  # no benign events flagged; tracked for accuracy PR
```

Run the noise check to measure the current count:

```bash
python scripts/noise_check.py
```

Then set the ceiling to the measured count.

## Step 6: Update Sigma export

If the rule maps to a Sigma-compatible detection, add it to `sentinelforge/detection/sigma_export.py` and regenerate:

```bash
python -m sentinelforge.detection.sigma_export
```

Verify the Sigma output validates:

```bash
sigma-cli --help  # or however sigma validation is run
```

## Step 7: Update docs/site counts

If the rule changes the detection count, update:
- `README.md` detection table
- `docs/SENTINELFORGE_PROJECT_OVERVIEW.md` rule count
- `docs/INDEX.md` if it lists rules
- Any other docs that cite the rule count

## Step 8: Run the generated files check

If any generated files changed (coverage JSON, Navigator layers, etc.), regenerate and verify:

```bash
python scripts/check_generated.py --check
```

## Step 9: Run the full test suite

```bash
python -m pytest tests/ -q
```

All tests must pass, including the fixture policy test (`tests/test_rule_fixture_policy.py`) which checks that every registered rule has fixtures meeting the minimum counts.

## Step 10: Run lint and type checks

```bash
ruff check sentinelforge/ tests/
ruff format --check sentinelforge/ tests/
mypy sentinelforge/
bandit -r sentinelforge/
```

## Verification checklist

Before submitting a PR:

- [ ] Rule class created in `sentinelforge/detection/`
- [ ] Rule registered in `sentinelforge/attack/catalogue.json`
- [ ] ATT&CK technique ID is not revoked in v20.1
- [ ] Fixture file created with >=3 tp, >=3 benign_near_miss, >=1 edge
- [ ] Noise ceiling added to `tests/benign/allow.yml`
- [ ] `tests/test_rule_fixture_policy.py` passes for the new rule
- [ ] Sigma export updated (if applicable)
- [ ] Docs updated with new rule count (if changed)
- [ ] `scripts/check_generated.py --check` passes
- [ ] Full pytest suite passes
- [ ] `ruff check`, `ruff format --check`, `mypy`, `bandit` all clean
- [ ] Both evaluations unchanged (baseline and extended)

## Rules and correlation

When adding a new detection rule, consider whether its alerts should participate in correlation:

- The correlation layer (`sentinelforge/correlation/engine.py`) groups alerts into incidents when at least 3 distinct ATT&CK **tactics** fire on the same host within the configured window (default 15 minutes).
- For a rule's alerts to correlate, the rule's metadata must include the ATT&CK tactic ID (`mitre_attack_tactic_id`) in its `metadata` dict. The correlation engine reads this from each alert's metadata.
- The tactic must exist in the ATT&CK Enterprise v20.1 catalogue and not be revoked. Check `sentinelforge/attack/catalogue.json` before choosing a tactic ID.
- Evidence IDs from the rule's alerts become part of the incident's `related_event_ids` and `related_alert_ids`, and remain resolvable in the database.
- If a rule detects a single tactic only (most rules), it does not correlate by itself — it needs alerts from 2+ other tactics on the same host to form an incident.
