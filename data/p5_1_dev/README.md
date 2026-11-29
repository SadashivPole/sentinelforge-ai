# data/p5_1_dev — P5.1 Development Dataset Location

This directory holds P5.1 development-only datasets, ground truth, and
evaluation artifacts. It is intentionally SEPARATE from the protected holdout
in `data/generated/`.

## Protection rules (P5.1 development rules)
- Do NOT modify `data/generated/` or the protected holdout without an
  explicitly approved data-management plan.
- `data/generated/event_ground_truth.json`, `m8_1_evaluation_report.json`,
  and `sentinelforge_eval.db` are the holdout; they are reference-only here.
- All P5.1 experimentation (threshold sweeps, ground-truth expansion, new
  scenarios) lands in this directory first.
- Final holdout evaluation happens only against `data/generated/` after
  development results are verified.

## Contents
- `execution_log.md` — stage-by-stage P5.1 execution record with baseline metrics
- Dev datasets / ground truth / reports for P5.1 workstreams (added as work progresses)

## Relationship to holdout
The holdout dataset (`data/generated/`, seed=42, 11298 events) remains the
independent evaluation target. Development work here must never tune against
it. Separate development experimentation from final holdout evaluation.