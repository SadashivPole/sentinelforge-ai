# Prompt 3 Results — Agentic Attack Detection + Correlation + MCP Tools

## Before / After — Existing Evaluations (unchanged)

| Evaluation | Precision | Recall | F1 | Notes |
|---|---|---|---|---|
| Independent (54 events) | 0.6250 | 1.0000 | 0.7692 | Unchanged — C2 beacon rule only (no Prompt 3 rules evaluated) |
| Extended (50 events) | 1.0000 | 1.0000 | 1.0000 | Unchanged — rule fixes from Prompt 2 only |
| Held-out p6 | 0.7333 | 0.8250 | 0.7765 | Unchanged — Prompt 2 baseline held-out set |

All existing evaluation numbers are verified unchanged by re-running each script on the current branch head. No rule logic, thresholds, or published metrics were modified by Prompt 3 work.

## Prompt 3 Held-Out Results (data/p7_heldout/)

The p7 held-out set was generated **before** any Prompt 3 rule code was written (STEP 2), with a recorded seed and file hashes. It contains automated discovery bursts, human-paced discovery, admin maintenance scripts, multi-tactic correlation scenarios, two-tactic scenarios, split-host scenarios, and alert storms.

### Per-rule precision/recall/F1

| Rule | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| automated_discovery_burst | 14 | 5 | 0 | 0.7368 | 1.0000 | 0.8485 |
| failed_login_burst | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| password_spray | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| suspicious_powershell | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| suspicious_processtree | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| windows_command_shell | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| c2_beacon | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| scheduled_task | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| local_account_creation | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| event_log_clearing | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| disable_defender | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| lolbin_proxy_execution | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| **OVERALL** | **21** | **5** | **0** | **0.8077** | **1.0000** | **0.8936** |

### False positives — automated_discovery_burst (5)

The discovery burst rule flags 5 benign events on the p7 held-out set. These are admin maintenance scripts that run several discovery commands within the burst window (e.g., `whoami`, `net user`, `systeminfo` in a maintenance script). Per the design decision in STEP 1, these are labeled honestly as false positives — the rule cannot distinguish scripted admin discovery from adversarial discovery without additional context (process reputation, user context, time-of-day). See docs/KNOWN_LIMITATIONS.md.

### False negatives — automated_discovery_burst (0)

All 14 suspicious discovery bursts in the p7 held-out set are detected with recall 1.0000.

### Correlation results

| Scenario | Expected incidents | Actual incidents | Match |
|---|---|---|---|
| p7-s3-multi-tactic-host (3+ tactics, 1 host, 15 min) | 1 | 1 | yes |
| p7-s6-two-tactic (2 tactics) | 0 | 0 | yes |
| p7-s7-multi-tactic-split-hosts (3+ tactics, 2 hosts) | 0 | 0 | yes |
| p7-s8-alert-storm-one-tactic (many alerts, 1 tactic) | 0 | 0 | yes |

Correlation: TP=1, FP=0, FN=0, Precision=1.0000, Recall=1.0000, F1=1.0000.

Total incidents produced (all alerts): 1.

## Method

`scripts/score_p7.py` loads `data/p7_heldout/events.jsonl` and `data/p7_heldout/ground_truth.json`, normalizes events, evaluates every registered rule, and scores per-rule TP/FP/FN. Correlation scoring checks that multi-tactic scenarios on one host produce exactly one incident, and that two-tactic, split-host, and single-tactic-storm scenarios produce zero incidents.

The p7 held-out set is labeled a **validation set**, not a blind test — it was examined during rule and correlation design, consistent with the held-out set from Prompt 2 (p6).
