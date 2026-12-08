# Accuracy Baseline (before any rule changes)

Saved from origin/main (commit f7c3f01) on branch fix/detection-accuracy.
Rule files in sentinelforge/detection/*.py are at origin/main state.

## Independent evaluation (evaluate_independent.py)

```
Independent evaluation dataset: 54 events
  Suspicious (ground truth): 30
  Benign (ground truth): 24

Detections: 8
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=short_interval, mitre=T1071
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=short_interval, mitre=N/A
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=medium_interval, mitre=T1071
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=long_interval, mitre=T1071
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=long_interval, mitre=T1071
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=medium_interval, mitre=N/A
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=medium_interval, mitre=N/A
  sentinelforge.detection.c2_beacon: 6 evidence events, pattern_tier=long_interval, mitre=N/A

INDEPENDENT EVALUATION — OVERALL METRICS
Total suspicious (GT): 30
Total benign (GT): 24
Total detected: 48
Overall True Positives: 30
Overall False Positives: 18
Overall False Negatives: 0
Overall Precision: 0.6250 (30/48)
Overall Recall: 1.0000 (30/30)
Overall F1: 0.7692
False Positive Rate: 0.7500 (18/24)
False Negative Rate: 0.0000 (0/30)
```

Reproduction: `python evaluate_independent.py`

## Extended evaluation (data/p5_2_dev/run_evaluation.py)

```
Precision: 0.8696 (20/23)
Recall: 0.8000 (20/25)
F1: 0.8333
TP=20, FP=3, FN=5
```

Reproduction: `python data/p5_2_dev/run_evaluation.py`

## Baseline reproduction (data/p5_1_dev/reproduce_baseline_metrics.py)

```
Alert precision: 0.85
Event recall: 0.7769
FailedLoginBurst recall: 0.3270 (69/211 detected)
FailedLoginBurst alert precision: 1.0 (2/2 alerts)
```

Reproduction: `python data/p5_1_dev/reproduce_baseline_metrics.py`

## Noise check (scripts/noise_check.py --check)

c2_beacon flags 32 benign events on the labeled corpus (ceiling 32).

Reproduction: `python scripts/noise_check.py --check`

## Held-out evaluation (scripts/score_heldout.py - baseline, unchanged rules)

```
Held-out evaluation results:
Rule                                                      TP   FP   FN  Precision   Recall       F1
------------------------------------------------------------------------------------------
sentinelforge.detection.c2_beacon                         19   12    0     0.6129   1.0000   0.7600
sentinelforge.detection.disable_defender                   2    0    1     1.0000   0.6667   0.8000
sentinelforge.detection.event_log_clearing                 1    0    0     1.0000   1.0000   1.0000
sentinelforge.detection.failed_login_burst                 6    0    7     1.0000   0.4615   0.6316
sentinelforge.detection.local_account_creation             1    0    0     1.0000   1.0000   1.0000
sentinelforge.detection.lolbin_proxy_execution             1    0    1     1.0000   0.5000   0.6667
sentinelforge.detection.password_spray                     0    0    0     0.0000   0.0000   0.0000
sentinelforge.detection.scheduled_task                     1    0    0     1.0000   1.0000   1.0000
sentinelforge.detection.suspicious_powershell              0    0    0     0.0000   0.0000   0.0000
sentinelforge.detection.suspicious_processtree             0    0    0     0.0000   0.0000   0.0000
sentinelforge.detection.windows_command_shell              0    0    0     0.0000   0.0000   0.0000
------------------------------------------------------------------------------------------
OVERALL                                                    31   12    9     0.7209   0.7750   0.7470
```

Reproduction: `python scripts/score_heldout.py`

Seed: 999
File hashes:
- events.jsonl: b1ae95c6a4ec72235726739a3075ecd884777b65c9c024865146a583f5bcdad7
- ground_truth.json: c9c8d94cee11025818b2eb8b5e710b0e359bc9813596e16849710974452fef03

## Baselines to compare against after changes

| Metric | Before (origin/main) | After |
|--------|---------------------|-------|
| Independent eval precision | 0.6250 | |
| Independent eval recall | 1.0000 | |
| Independent eval F1 | 0.7692 | |
| Extended eval precision | 0.8696 | |
| Extended eval recall | 0.8000 | |
| Extended eval F1 | 0.8333 | |
| Baseline alert precision | 0.85 | |
| Baseline event recall | 0.7769 | |
| Baseline FailedLoginBurst recall | 0.3270 | |
| c2_beacon benign events flagged | 32 | |
| Held-out overall precision | 0.7209 | |
| Held-out overall recall | 0.7750 | |
| Held-out overall F1 | 0.7470 | |
