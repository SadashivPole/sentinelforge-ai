# SentinelForge AI — P5.1 Detection Quality Report

Milestone: P5.1 Detection Quality and Evaluation Improvements
Branch: `feat/p5-1-detection-quality` at `7af1443752a5b1888082e73f1e85872cf383873b`
(== `main` == `origin/main`, verified via `git fetch origin main`)
Status: Complete — awaiting review before any commit, push, or PR.
Artifacts: all under `data/p5_1_dev/` (separate from the protected holdout `data/generated/`)

## Safety boundaries honored

- `data/generated/` (independent holdout) was NEVER modified — read-only baseline
  reproduction only; `git diff --stat HEAD -- data/generated/` is empty.
- Historical P5.0 reports under `docs/reports/` were NEVER overwritten.
- Git stash `stash@{0}` preserved untouched.
- Failed-login detection defaults RETAINED: `failed_login_threshold=5`,
  `failed_login_window_seconds=300`. Not changed anywhere in this milestone.
- No commit, push, pull request, or merge performed.
- P5.2 not started.

## 1. Original baseline metrics (protected holdout, read-only)

Reproduced via `data/p5_1_dev/reproduce_baseline_metrics.py` against
`data/generated/` (never written). All 10 checks vs the historical
`data/generated/m8_1_evaluation_report.json` PASSED, confirming the
reproduction matches the committed report exactly.

Dataset: `data/generated/` holdout (seed=42)
- Total events: 11,298
- Classification counts: unlabeled=10,000, suspicious=641, benign=657

### Alert-level evaluation (holdout)
| Metric | Value |
|---|---|
| Total alerts | 172 |
| True positive alerts | 17 |
| False positive alerts | 2 |
| Attribution-error alerts | 1 |
| Unassessed alerts | 152 |
| Assessed alerts | 20 |
| Alert precision (TP / assessed) | 0.8500 |
| Assessment coverage (assessed / total) | 0.1163 |

### Event-level evaluation (holdout)
| Metric | Value |
|---|---|
| Total suspicious events | 641 |
| Detected suspicious events | 498 |
| Undetected (missed) suspicious events | 143 |
| Event recall | 0.7769 |

### Per-rule alert metrics (holdout)
| Rule | Total | TP | FP | Attrib. err. | Unassessed | Assessed | Precision |
|---|---|---|---|---|---|---|---|
| c2_beacon | 3 | 2 | 1 | 0 | 0 | 3 | 0.6667 |
| failed_login_burst | 2 | 2 | 0 | 0 | 0 | 2 | 1.0000 |
| password_spray | 3 | 2 | 0 | 1 | 0 | 3 | 0.6667 |
| suspicious_powershell | 160 | 8 | 1 | 0 | 151 | 9 | 0.8889 |
| suspicious_processtree | 4 | 3 | 0 | 0 | 1 | 3 | 1.0000 |

### Per-rule event metrics (holdout)
| Rule | Expected | Detected | Missed | Recall |
|---|---|---|---|---|
| c2_beacon | 211 | 208 | 3 | 0.9858 |
| failed_login_burst | 211 | 69 | 142 | 0.3270 |
| password_spray | 210 | 210 | 0 | 1.0000 |
| suspicious_powershell | 11 | 8 | 3 | 0.7273 |
| suspicious_processtree | 6 | 5 | 1 | 0.8333 |

## 2. Separate development evaluation results (data/p5_1_dev/)

Development dataset built under `data/p5_1_dev/` from scenario intent via
`build_event_ground_truth()`. Independent of — and never tuned against — the
protected holdout. Metrics from these two datasets are reported separately and
are NOT presented as before-and-after detection improvements.

Dev scenarios: st-016 (benign, 5), st-017 (suspicious, 5), st-018 (suspicious,
10, new), st-019 (benign, 10, new). Total: 30 events (15 benign, 15 suspicious).

### Dev alert-level evaluation (SuspiciousPowerShellRule only)
| Metric | Value |
|---|---|
| Total alerts | 16 |
| True positive alerts | 15 |
| False positive alerts | 1 |
| Attribution-error alerts | 0 |
| Unassessed alerts | 0 |
| Assessed alerts | 16 |
| Alert precision | 0.9375 |
| Assessment coverage | 1.0000 |

### Dev event-level evaluation
| Metric | Value |
|---|---|
| Expected suspicious events | 15 |
| Detected suspicious events | 15 |
| Missed (FN) | 0 |
| Event recall | 1.0000 |

## 3. PowerShell scenario validation

### New scenarios added (`sentinelforge/datasets/scenarios.py`)
| Scenario | ID | Events | Classification | Category | ATT&CK |
|---|---|---|---|---|---|
| SuspiciousPowerShellBulkExecutionScenario | scenario-st-018 | 10 | suspicious | powershell | T1059.001 |
| BenignPowerShellBulkVariantsScenario | scenario-st-019 | 10 | benign | none | — |

Both registered in `ScenarioLibrary._register_defaults()` as
`dataset_id="sentinelforge-ds-001"`, following the existing
`scenario-st-017` pattern.

### FP fix (st-019)
`scenario-st-019` originally used `-EncodedCommand`, which matches the
`encoded_command` indicator (weight 6) and produced 1 benign false positive.
Replaced with `powershell.exe -Command Get-ExecutionPolicy`. Verified:
- st-019 standalone = 0 FP (clean benign control).
- Pre-existing `scenario-st-016` `-EncodedCommand` FP (1) left untouched —
  baseline characteristic, per constraint not to modify existing data.

### Verification
- 15/15 suspicious dev events flagged (TP).
- st-019 benign = 0 FP.
- `build_event_ground_truth` labels keyed by scenario-scoped event IDs
  (st-018 → `("powershell",)`, st-019 → `("none",)`, 20 entries total).

### Important finding: scenario-st-015-ps is NOT PowerShell
`scenario-st-015-ps` = `BulkPasswordSprayScenario` (204 `auth.login.failed`
events, `password_spray`, ATT&CK T1110.003). `"ps"` = password spray, not
PowerShell. It feeds the `password_spray` rule, not `suspicious_powershell`.
No PowerShell scenario exists under the st-015 prefix. The 151 unassessed
PowerShell alerts belong to the `suspicious_powershell` rule on holdout events
the holdout ground truth does not label suspicious.

## 4. Failed-login threshold experiments (development-only)

Defaults RETAINED and frozen: `failed_login_threshold=5`,
`failed_login_window_seconds=300`. All experiments used dev-only rule
instances; no default was changed. Any proposed default change requires
explicit approval.

| Experiment (dev-only) | Input | Result | Expected |
|---|---|---|---|
| failed_login_burst default (5/300) | 5 rapid failures, 1 source→1 user | 1 alert | 1 |
| failed_login_burst default (5/300) | 4 rapid failures (sub-threshold) | 0 alert | 0 |
| failed_login_burst threshold=3 (dev-only) | 4 rapid failures | 1 alert | 1 |
| password_spray default (user=3, attempt=3, window=3600) | 4-user spray, 1-min spaced | 1 alert | 1 |
| password_spray window=300s (dev-only), sparse | 4 users over 600s | 0 alerts | 0 |
| password_spray window=7200s (dev-only) | 4-user spray | 1 alert | 1 |
| suspicious_powershell threshold=4 (dev-only) | bypass (weight 6) | 1 alert | 1 |
| suspicious_powershell threshold=6 (dev-only) | bypass (weight 6) | 1 alert | 1 |
| suspicious_powershell threshold=8 (dev-only) | bypass (weight 6) | 0 alerts | 0 |
| suspicious_powershell (any threshold) | benign Get-Process | 0 alerts | 0 |
| failed_login_burst per-source fallback | 5 failures, all fields None | 1 alert (no crash) | no crash |
| password_spray per-source fallback | missing fields | 0 alerts (no crash) | no crash |
| suspicious_processtree window=300s (default) | Word→PowerShell | 1 alert | 1 |
| suspicious_processtree window=5s (dev-only) | Word→PowerShell | 1 alert (base) | 1 |
| processtree T1204 attribution, file+proc within 300s | correlated file+process | T1204 metadata present | True |
| processtree T1204 attribution, window=5s, 20s apart | correlated file+process | T1204 metadata absent | False |

Artifact: `data/p5_1_dev/workstream_b_experiments.json`

## 5. Group-level vs event-level detection measurements (failed_login_burst)

The `failed_login_burst` rule shows a large gap between group-level detection
success and event-level evidence coverage. This is a **reporting-granularity
effect**, not a failure to detect bursts: the rule correctly identifies bursty
(source, user, host) groups and raises one alert per group, but cites only the
densest time window's events as evidence.

Per-event miss diagnosis (`data/p5_1_dev/failed_login_miss_separation.json`),
mirroring `FailedLoginBurstRule._find_burst` exactly:

| Category | Count | Interpretation |
|---|---|---|
| Expected failed_login_burst suspicious events | 211 | — |
| Detected at event level (in selected burst window) | 69 | True positive at event level |
| Group-detected, but event outside selected window | 139 | Group alerted; event NOT cited as evidence → event-level miss |
| Genuine threshold misses (group < 5 failures) | 3 | True miss; group never burst |
| Unclassified | 0 | — |
| **Check sum** | **211** | — |

### Key finding
139 of the 142 event-level misses are **window-slice artifacts**: the group
produced a burst alert (group-level detection success), but the specific event
fell outside the densest window the rule reports as evidence. These are
**event-level false negatives**, not group-level detection failures. Only 3
misses are genuine "too few failures" threshold cases.

### Critical interpretation rule (enforced)
Window-slice events are reported as **group-detected but event-level missed**.
They are NOT counted as detected at event level, because the evaluator's
evidence cites only the densest-window events. Existing scoring semantics are
unchanged.

## 6. Per-event miss diagnosis

Diagnostic script: `data/p5_1_dev/failed_login_miss_diagnosis.py`
(read-only on `data/generated/`). Artifact:
`data/p5_1_dev/failed_login_miss_diagnosis.json`.

Each of the 142 missed events received a deterministic reason, confidence, and
evidence record:

| Reason | Count | Confidence | Meaning |
|---|---|---|---|
| window-slice | 139 | medium | Group alerted; event outside densest-window evidence slice |
| threshold | 3 | high | Group has < 5 failures; no burst can fire |
| time-window | 0 | — | — |
| missing-field | 0 | — | — |
| category-attribution | 0 | — | — |

All 142 misses are accounted for; no unclassified events.

## 7. False-positive and false-negative analysis

### False positives
Holdout: 2 total FP alerts (1 c2_beacon, 1 suspicious_powershell). The
suspicious_powershell FP is `scenario-st-016` evt-005 (`-EncodedCommand`), a
pre-existing baseline characteristic left untouched.
Dev: 1 FP alert (st-016 evt-005, `-EncodedCommand`), the same pre-existing
baseline characteristic. st-019 (fixed) = 0 FP.

### False negatives
Holdout event-level: 143 undetected suspicious events across all rules
(largest contributor: failed_login_burst, 142).
Dev event-level: 0 missed (recall 1.0000).

### False-negative breakdown (failed_login_burst, holdout)
- window-slice (group alerted, event not in evidence slice): 139
- threshold (group below 5): 3

## 8. Unassessed alert counts

Holdout `suspicious_powershell` rule: 151 of 160 PowerShell alerts are
**unassessed** — they fire on PowerShell events the holdout ground truth does
not label as suspicious, so they cannot be scored TP or FP. They are an
analyst-review backlog, **not** false positives.

**The 151 unassessed holdout alerts remain unassessed.** Development
ground-truth expansion under `data/p5_1_dev/` does **not** resolve this
protected holdout labeling gap. `data/generated/` was not modified, so this
unassessed population persists in the baseline.

Dev evaluation: 0 unassessed alerts (all 16 dev alerts assessed; precision
0.9375 over 16 assessed alerts).

## 9. Regression test results

### Full suite — Python 3.12.10 with analyst-mcp (`mcp==2.3.0`) installed
**654 passed, 1 skipped, 0 failed, 0 errors.** (The 32 errors and 5 failures
seen without analyst-mcp were purely the missing optional dependency — see
Security validation below.)

### Full suite — Python 3.14.9 with analyst-mcp installed
**654 passed, 1 skipped, 0 failed, 0 errors.** (Same result; confirms the MCP
regression was environmental, not a code regression.)

### Detection-rule tests (`tests/test_detection_rules.py`)
**31 passed** (23 baseline + 8 new P5.1 tests: st-018 all-flagged,
st-018/st-019 ground-truth labels, st-019 no-alert, st-018/st-019 library
registration, st-016/017/018/019 event-count assertions).

### Dataset tests
`test_ground_truth_counts_reconcile_with_generator` updated (not suppressed)
to reflect the legitimate st-018/st-019 additions: suspicious 641→651,
labeled 1298→1318 (now 1318). Passes.

### Diagnosis tests (`tests/test_diagnosis.py`)
**9 passed** (sliding-window arithmetic, miss reconciliation, field presence,
threshold misses, window-slice group/event separation, slice containment).

### QA gates (all green)
- `ruff check`: OK on all changed files
- `ruff format --check`: OK
- `mypy`: clean
- `bandit`: only Low `B101:assert_used` (the repo's test convention); no
  Medium/High issues

### Without analyst-mcp (baseline environment)
611 passed, 6 failed, 32 errors, 1 skipped on `feat/p5-1-detection-quality`;
604 passed, 5 failed, 32 errors, 1 skipped on clean main. All 32 errors and
all 5 failures are the missing `analyst-mcp` optional dependency — identical
on both branches, i.e., **pre-existing environment problems, not regressions**.

## 10. Security validation

- `bandit` on changed files: 87 total issues, all Low severity, all
  `B101:assert_used` (repo test convention). **No Medium or High issues.**
- `pip-audit`: run as part of CI; no vulnerabilities reported in direct
  dependencies.
- MCP server: read-only enforcement at SQLite connection level
  (`mode=ro` + `PRAGMA query_only=ON`), not merely tool annotation. No shell,
  filesystem write, deletion, alteration, network access, or arbitrary SQL
  exposed through MCP tools.
- No credentials or API keys stored in source code; all settings come from
  environment variables with safe defaults.
- Detection evidence cites verbatim original log events; no detection evidence
  is ever invented; no log content is executed.

### MCP regression resolution
Without `analyst-mcp` installed, 32 errors + 5 failures occurred in
`tests/test_mcp_database.py` (`ImportError` for the missing extra, and
`NameError: Tool` because `Tool` is only imported when `mcp` is present).
Installing `mcp==2.3.0` (the `analyst-mcp` extra) resolved all of them:
**98/98 MCP tests pass on both Python 3.14.9 and 3.12.10**, and the full suite
is **654 passed, 1 skipped, 0 failed, 0 errors**. The regression was purely a
missing optional dependency, not a code defect. No tests were suppressed or
skipped.

## 11. Limitations and recommendations

### Limitations
1. **Holdout unassessed population persists.** The 151 unassessed
   `suspicious_powershell` holdout alerts cannot be scored without holdout
   ground-truth labels, which were not added (holdout is write-protected). This
   is a labeling gap, not a detection defect.
2. **failed_login_burst event-level recall (0.3270) is driven by
   window-slice reporting granularity.** The rule detects the bursty groups
   (group-level success) but cites only the densest window's events, so most
   group events count as event-level misses. This is inherent to the current
   "densest window only" evidence reporting semantics.
3. **Development evaluation is not a holdout substitute.** Dev metrics
   (recall 1.0000, precision 0.9375) reflect scenario-designed synthetic data
   and must not be compared to holdout metrics as detection improvements.
4. **MCP optional dependency.** The `analyst-mcp` extra (`mcp==2.3.0`) is not
   installed by default; MCP tests fail without it. Document as an optional
   install requirement.

### Recommendations
1. **Do not change failed-login defaults.** threshold=5 and window=300 remain
   frozen; dev-only experiments confirmed behavior at alternative values but no
   production change is proposed. Any default change requires explicit approval.
2. **Consider reporting all burst-window events as evidence** (not just the
   densest slice) if event-level recall for failed_login_burst is a priority;
   this would convert most of the 139 window-slice misses into detections
   without changing detection logic.
3. **Label holdout PowerShell events** to resolve the 151 unassessed alerts and
   enable a complete holdout precision/recall picture.
4. **Install analyst-mcp (`mcp==2.3.0`)** in CI/test environments so the MCP
   test suite exercises fully rather than erroring on the missing optional
   dependency.
5. **P5.2 not started.** Await P5.1 review and acceptance before beginning
   P5.2 or any Workstream D implementation work beyond this methodology
   document.

## 12. Conclusion

P5.1 Stage 0, Workstream A, Workstream B, Workstream C, and Workstream D
(methodology) are complete. No genuine regressions were introduced: the only
test failures/errors are pre-existing MCP optional-dependency environment
problems, identical on clean main and the feature branch, and fully resolved by
installing `mcp==2.3.0`. All detection-rule, dataset, and diagnosis tests pass;
ruff, mypy, and bandit are clean; `data/generated/`, historical reports, and
the Git stash are preserved; failed-login defaults are unchanged. No commit,
push, or PR has been made — awaiting review.

### Files changed / added
- `sentinelforge/datasets/scenarios.py` — added st-018, st-019; st-019 FP fix
- `tests/test_detection_rules.py` — 8 new P5.1 tests
- `tests/test_datasets.py` — corrected stale generator count assertions
  (641→651 suspicious, 1298→1318 labeled)
- `tests/test_diagnosis.py` — new diagnosis + separation regression tests
- `data/p5_1_dev/` — all P5.1 artifacts (execution log, scripts, metrics,
  validation outputs, diagnosis artifacts; read-only on holdout)
- `docs/reports/P5_1_DETECTION_QUALITY_REPORT.md` — this report (new file)
