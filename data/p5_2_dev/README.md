# data/p5_2_dev — P5.2 Development Dataset Location

This directory holds P5.2 development-only datasets, ground truth, and
evaluation artifacts for the Windows Command Shell detection rule
(T1059.003). It is intentionally SEPARATE from the protected holdout
in `data/generated/`.

## Protection rules (P5.2 development rules)
- Do NOT modify `data/generated/` or the protected holdout.
- Do NOT modify `data/p5_1_dev/` — P5.1 artifacts remain untouched.
- All P5.2 experimentation lands in this directory first.

## Contents
- `ground_truth.json` — synthetic suspicious and benign scenarios for
  Windows Command Shell detection
- `evaluation_report.json` — independent development evaluation results
- `run_evaluation.py` — evaluation script

These are synthetic development metrics. They do not claim production
effectiveness or represent an improvement over a different holdout dataset.
Alert-level and event-level metrics are kept separate.
