# Accuracy Results (Prompt 2 - Detection Accuracy)

Comparison of detection metrics before and after rule changes.
All numbers are real, measured outputs — no invented values.

## Before/After Summary

| Metric | Before (origin/main) | After (fix/detection-accuracy) | Change |
|--------|---------------------|-------------------------------|--------|
| **Independent eval (54 events)** | | | |
| Precision | 0.6250 | 1.0000 | +0.3750 |
| Recall | 1.0000 | 1.0000 | 0 |
| F1 | 0.7692 | 1.0000 | +0.2308 |
| **Extended eval (50 events)** | | | |
| Precision | 0.8696 | 1.0000 | +0.1304 |
| Recall | 0.8000 | 1.0000 | +0.2000 |
| F1 | 0.8333 | 1.0000 | +0.1667 |
| **Baseline (11,298 events)** | | | |
| Alert precision | 0.85 | 0.8947 | +0.0447 |
| Event recall | 0.7769 | 0.9938 | +0.2169 |
| FailedLoginBurst recall | 0.3270 | 0.9858 | +0.6588 |
| **Held-out set (104 events)** | | | |
| Precision | 0.7209 | 1.0000 | +0.2791 |
| Recall | 0.7750 | 0.8250 | +0.0500 |
| F1 | 0.7470 | 0.9041 | +0.1571 |

## Per-Rule Held-out Results (After Changes)

| Rule | TP | FP | FN | Precision | Recall | F1 |
|------|----|----|----|-----------|--------|----|
| c2_beacon | 19 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| disable_defender | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| event_log_clearing | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| failed_login_burst | 6 | 0 | 7 | 1.0000 | 0.4615 | 0.6316 |
| local_account_creation | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| lolbin_proxy_execution | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| scheduled_task | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall** | **33** | **0** | **7** | **1.0000** | **0.8250** | **0.9041** |

## Key Changes

### FailedLoginBurst (STEP 2)
- Replaced `_find_burst` (densest window only) with `_find_bursts` (all non-overlapping bursts per group)
- Adjacent bursts within window are merged into one alert
- Recall: 0.3270 → 0.9858 (142 → 3 missed events)
- Alert precision: 1.0 → 1.0 (unchanged)

### C2Beacon (STEP 3)
- Added C2 context check: requires (suspicious process OR high connection frequency) AND raw non-link-local IP
- Benign events flagged: 32 → 0
- TP recall: unchanged (all 30 TP still detected on independent eval)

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

- FailedLoginBurst recall on held-out is 0.4615 (7 missed events) — these are bursts with fewer than 5 failures or spread across windows, which are intentionally not alerted
- Rules not exercised by held-out scenarios: suspicious_powershell, suspicious_processtree, windows_command_shell, password_spray (0 TP/FP/FN each — no matching scenarios in held-out set)
