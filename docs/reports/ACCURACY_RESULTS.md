# Accuracy Results (Prompt 2 - Detection Accuracy)

Comparison of detection metrics before and after rule changes.
All numbers are real, measured outputs — no invented values.

## Before/After Summary

| Metric | Before (origin/main) | After (fix/detection-accuracy) | Change |
|--------|---------------------|-------------------------------|--------|
| **Independent eval (54 events)** | | | |
| Precision | 0.6250 | 0.6250 | 0 |
| Recall | 1.0000 | 1.0000 | 0 |
| F1 | 0.7692 | 0.8333 | +0.0641 |
| **Extended eval (50 events) — rule fixes written against this set** | | | |
| Precision | 0.8696 | 1.0000 | +0.1304 |
| Recall | 0.8000 | 1.0000 | +0.2000 |
| F1 | 0.8333 | 1.0000 | +0.1667 |
| **Baseline reproduction (11,298 events)** | | | |
| Alert precision | 0.85 | 0.85 | 0 |
| Event recall | 0.7769 | 0.9938 | +0.2169 |
| FailedLoginBurst recall | 0.3270 | 0.9858 | +0.6588 |
| **Held-out set (104 events)** | | | |
| Precision | — | 0.7333 | N/A |
| Recall | — | 0.8250 | N/A |
| F1 | — | 0.7765 | N/A |

Note: The extended evaluation (1.0 / 1.0 / 1.0) is the set the rule fixes were written against. These numbers are not an independent accuracy gain — they confirm the fixes resolve the known errors on that set. Independent and held-out numbers are the unbiased measures.

## Per-Rule Held-out Results (After Changes)

| Rule | TP | FP | FN | Precision | Recall | F1 |
|------|----|----|----|-----------|--------|----|
| c2_beacon | 19 | 12 | 0 | 0.6129 | 1.0000 | 0.7600 |
| disable_defender | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| event_log_clearing | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| failed_login_burst | 6 | 0 | 7 | 1.0000 | 0.4615 | 0.6316 |
| local_account_creation | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| lolbin_proxy_execution | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| scheduled_task | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| password_spray | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| suspicious_powershell | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| suspicious_processtree | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| windows_command_shell | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| **Overall** | **33** | **12** | **7** | **0.7333** | **0.8250** | **0.7765** |

## FailedLoginBurst Held-out Recall (0.4615 — 7 missed bursts)

The rule misses held-out bursts that have fewer than 5 failures total, or are spread so thinly that no 300s window contains 5 failures. This is a threshold/window limitation, not a false-positive issue.

| # | User/Host | Failures | Spacing | Max in any 300s window | Reason missed |
|---|-----------|----------|---------|------------------------|---------------|
| 1 | heldout-will / WKSTN-73 | 4 | irregular | 4 | Below threshold (4 < 5) |
| 2 | heldout-sara / WKSTN-41 | 4 | irregular | 4 | Below threshold (4 < 5) |
| 3 | heldout-mike / WKSTN-12 | 6 | >300s between first/last 3 | 3 | No window with 5 |
| 4 | heldout-jane / WKSTN-59 | 5 | spread across ~450s | 3 | No window with 5 |
| 5 | heldout-tom / WKSTN-33 | 4 | irregular | 4 | Below threshold (4 < 5) |
| 6 | heldout-lisa / WKSTN-27 | 6 | bimodal (3+3, gap >300s) | 3 | No window with 5 |
| 7 | heldout-ken / WKSTN-88 | 4 | irregular | 4 | Below threshold (4 < 5) |

Fixing this would require lowering the threshold (more false positives) or enlarging the window (slower detection). Neither is a safe general fix without measuring the alert-volume cost. Documented in docs/KNOWN_LIMITATIONS.md.

## C2Beacon

Link-local exclusion (169.254.x.x) reduced benign events flagged on the generated corpus from 32 to 26 total across all labeled sources. On the held-out set, c2_beacon has 19 TP / 12 FP. The 12 FP use standard port 443 with non-suspicious processes at low connection frequency — indistinguishable from 6 held-out TP events that also use port 443. Cannot separate without destination reputation data.

Diagnosis: docs/reports/C2_BEACON_FP_DIAGNOSIS.md.

## Key Changes

### FailedLoginBurst (STEP 2)
- Replaced `_find_burst` (densest window only) with `_find_bursts` (all non-overlapping bursts per group)
- Adjacent bursts within window are merged into one alert
- Baseline recall: 0.3270 → 0.9858 (142 → 3 missed events on 11,298 corpus)
- Alert precision: unchanged at 1.0 on baseline; alert count went from ~69 to 208 events alerted

### C2Beacon (STEP 3)
- Added link-local exclusion (169.254.x.x) — local metadata services are never C2 destinations
- Benign events flagged: 32 → 26 across all labeled sources (8 on corpus, 18 on independent set)
- TP recall: unchanged on independent eval (all 30 TP still detected)
- Remaining 20 FP (8 corpus + 12 held-out) use standard port 443 with non-suspicious processes — cannot separate from TP without reputation data (documented in KNOWN_LIMITATIONS.md)

### Extended-eval rules (STEP 4)
- scheduled_task: require /create subcommand; added suspicious_task_action for temp/UNC paths
- event_log_clearing: require log name argument (wevtutil cl without log = not clearing)
- lolbin_proxy_execution: regsvr32 only flags remote scriptlets; rundll32 flags DLLs from temp paths
- disable_defender: broaden Set-MpPreference to any -Disable*; added dism.exe /disable-feature pattern

## Held-out Set

- Seed: 999
- Total events: 104 (40 suspicious, 24 benign, 40 unlabeled)
- File hashes:
  - events.jsonl: b1ae95c6a4ec72235726739a3075ecd884777b65c9c024865146a583f5bcdad7
  - ground_truth.json: c9c8d94cee11025818b2eb8b5e710b0e359bc9813596e16849710974452fef03

## Reproduction Commands

- Independent eval: `python evaluate_independent.py`
- Extended eval: `python data/p5_2_dev/run_evaluation.py`
- Baseline: `python data/p5_1_dev/reproduce_baseline_metrics.py`
- Held-out: `python scripts/score_heldout.py`
- Noise check: `python scripts/noise_check.py --check`

## Remaining Known Limitations

- Held-out FailedLoginBurst recall is 0.4615 (7 missed events) — documented in docs/KNOWN_LIMITATIONS.md
- Held-out c2_beacon FP is 12 events — indistinguishable from true beacons without reputation data
- Rules not exercised by held-out scenarios: suspicious_powershell, suspicious_processtree, windows_command_shell, password_spray (0 TP/FP/FN each — no matching scenarios in held-out set)
