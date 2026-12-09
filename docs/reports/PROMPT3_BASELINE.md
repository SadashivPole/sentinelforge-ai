# Prompt 3 Baseline (captured before any rule/correlation code)

## Source
origin/main at 7d0d85a (Prompt 2 merged). Branch: feat/agentic-correlation.

## Evaluations (unchanged baseline)

### Independent evaluation (54 events)
- Precision: 0.6250 (30/48)
- Recall: 1.0000 (30/30)
- F1: 0.7692

### Extended evaluation (50 events)
- Precision: 1.0
- Recall: 1.0
- F1: 1.0

### Baseline reproduction (11,298 events)
- Alert precision: 0.8500
- Event recall: 0.9938
- FailedLoginBurst recall: 0.9858

### Held-out set p6 (104 events)
- Precision: 0.7333
- Recall: 0.8250
- F1: 0.7765

## Gate checks (all pass)
- noise_check.py --check: OK (all rules within ceiling)
- check_generated.py --check: OK (all generated files up to date)
- validate_website.py: ALL WEBSITE VALIDATION CHECKS PASSED

## pytest
........................................................................ [ 94%]
................................................                         [100%]
839 passed, 1 skipped in 202.72s (0:03:22)
