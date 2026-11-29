# SentinelForge P5.1 — Workstream D: Final Evaluation Methodology

Prepared for review. Documentation only — no detection code changed, no
detection defaults altered, `data/generated/` and the independent holdout are
write-protected, and nothing is committed/pushed/PR'd.

## Scope
Final evaluation methodology for the SentinelForge detection quality milestone
(P5.1). Defines how detection rules are assessed, how metrics are reported, and
how Workstream B experiments are documented, while keeping the protected holdout
(`data/generated/`) independent and untouched.

## Guardrails (all enforced)
- `data/generated/` (holdout) is read-only; checksums recorded; never written.
- Historical P5.0 reports are never overwritten.
- Git stash `stash@{0}` is preserved untouched.
- Failed-login defaults are RETAINED: `failed_login_threshold=5`,
  `failed_login_window_seconds=300`. Any proposed default change requires
  explicit approval.
- No commit, push, or PR without explicit human approval.
- P5.2 not started pending P5.1 review/acceptance.

## Evaluation model — alert-level and event-level kept separate

Per `sentinelforge/datasets/evaluation.py`, two independent models are produced.
They are never conflated, and no metric from one is presented as an
improvement over the other unless the datasets and ground truth are identical.

### Alert-level evaluation (each alert is a unit)
- TP: alert on suspicious evidence, correct detection category.
- FP: alert on benign evidence (true false positive).
- Attribution error: alert on suspicious evidence, wrong category (tracked
  separately from FP).
- Unassessed: alert on unlabeled evidence only (cannot be scored TP/FP;
  pending analyst review — NOT a false positive).
- Assessed = TP + FP + attribution errors = total - unassessed.
- Precision = TP / assessed.
- Assessment coverage = assessed / total.
- Alert-level recall is not defined (no alert population for recall); F1 not
  valid at alert level.

### Event-level evaluation (each labeled suspicious event is a unit)
- TP (detected): suspicious event with at least one matching alert.
- FN (missed): suspicious event with no matching alert.
- Recall = detected / (detected + FN).
- Event-level precision is not defined; F1 not valid at event level.

### Per-rule metrics
Alert-level: TP/FP/attribution-error/unassessed/total/assessed/precision per rule.
Event-level: expected/detected/missed/recall per rule.

## Development vs holdout — datasets never mixed
- Protected holdout (`data/generated/`): evaluated read-only via
  `data/p5_1_dev/reproduce_baseline_metrics.py`. Metrics reproduce the
  historical `m8_1_evaluation_report.json` exactly (10/10 checks passed).
- Development dataset (`data/p5_1_dev/`): separate ground truth built from
  scenario intent via `build_event_ground_truth()`. Used for Workstream A/B
  validation and experimentation. Never tuned against the holdout.
- Metrics from different datasets are reported separately and are NOT
  presented as before-and-after detection improvements.

## Experimental configurations documented (Workstream B)
All experiments ran on synthetic dev-only datasets under `data/p5_1_dev/`;
defaults never changed. Baseline/frozen: `failed_login_threshold=5`,
`failed_login_window_seconds=300`.

| Rule | Parameter | Default (frozen) | Dev-only values tested |
|---|---|---|---|
| failed_login_burst | threshold | 5 | 3 |
| failed_login_burst | window_seconds | 300 | — |
| password_spray | username_threshold | 3 | — |
| password_spray | attempt_threshold | 3 | — |
| password_spray | window_seconds | 3600 | 300, 7200 |
| suspicious_powershell | indicator threshold | 4 | 4, 6, 8 |
| suspicious_processtree | file_activity_window_seconds | 300 | 5 |

Key Workstream B findings (dev-only, `data/p5_1_dev/workstream_b_experiments.json`):
- Frozen failed_login_burst (5/300): 5-failure burst alerts; 4-failure sub-threshold does not.
- password_spray window=300s on sparse spray (users 200s apart): 0 alerts (no 300s window reaches username_threshold=3).
- suspicious_powershell threshold=8: bypass (weight 6) no longer alerts; benign Get-Process stays 0 at all thresholds.
- Per-source fallback: rules handle missing source_address/username/host (None keys) without crashing.
- Singleton: single failure does not alert; single qualifying PowerShell event still alerts.

## Stage 1 reconciliation (full-suite regression discrepancy)
- Clean main `7af1443...` vs `feat/p5-1-detection-quality`, same venv (Python 3.14.9):
  - main: 604 passed, 5 failed, 32 errors, 1 skipped.
  - branch: 612 passed, 5 failed, 32 errors, 1 skipped.
- All 32 errors + 5 failures are pre-existing MCP optional-dependency
  environment problems (`analyst-mcp` not installed), identical on both branches
  — NOT regressions.
- Branch's former 6th failure (`test_ground_truth_counts_reconcile_with_generator`,
  641→651 suspicious, 1298→1318 labeled) was a stale assertion caused by the
  legitimate st-018/st-019 scenario additions; assertions corrected with
  documentation, not suppressed.
- Delta in passed (+8) = 8 new P5.1 detection tests.

## Stage 2 — Workstream C: per-event miss diagnosis (completed)
- Diagnostic: `data/p5_1_dev/failed_login_miss_diagnosis.py` + artifact
  `data/p5_1_dev/failed_login_miss_diagnosis.json` (read-only on holdout).
- `failed_login_burst`: 211 expected, 69 detected, 142 missed (recall 0.3270).
- Miss reasons: window-slice=139, threshold=3, time-window=0, missing-field=0,
  category-attribution=0.
- Key finding: 139/142 misses are window-slice reporting-granularity artifacts
  (group alerted, event outside the densest-window evidence slice); only 3 are
  genuine threshold misses.
- Regression tests: `tests/test_diagnosis.py` (5 tests, all pass).

## Deliverables location
All P5.1 artifacts live under `data/p5_1_dev/` (separate from the protected
holdout `data/generated/`):
- `execution_log.md` — full stage-by-stage record with baseline metrics.
- `reproduce_baseline_metrics.py` — read-only baseline reproduction.
- `baseline_metrics_reproduced.json` — baseline metrics output.
- `workstream_a_powershell_validation.py` + `workstream_a_validation.json` —
  Workstream A baseline reconciliation + dev evaluation.
- `workstream_b_experiments.py` + `workstream_b_experiments.json` — Workstream B
  dev-only parameter experiments.
- `failed_login_miss_diagnosis.py` +
  `failed_login_miss_diagnosis.json` — Workstream C miss diagnosis.

## Branch
`feat/p5-1-detection-quality` at `7af1443752a5b1888082e73f1e85872cf383873b`
(== main == origin/main). Not committed, not pushed, no PR.
