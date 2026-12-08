# Held-out Evaluation Dataset (p7_heldout)

## Seed: 7742

This dataset is used ONLY for scoring Prompt 3 detection and correlation
changes. It is NOT consulted while making rule changes, to avoid tuning
against the score.

## Composition

- Total events: 62
- Suspicious: 20
- Benign: 9
- Unlabeled: 33

## Hosts (different from all other datasets)

    WKSTN-90
    WKSTN-91
    WKSTN-92
    SRV-90
    SRV-91
    LAPTOP-90
    DC-90
    SRV-92

## Users (different from all other datasets)

    heldout-apa
    heldout-bob
    heldout-cal
    heldout-dia
    heldout-efa
    heldout-gab
    heldout-hal
    heldout-iva

## Time base

2025-07-01T08:00:00+00:00

## File hashes

- events.jsonl: 943bd321a1821c8123c79b9f50f362c647e414b11592fc4927ee027788fd7b03
- ground_truth.json: 6415eb6c394b0adb50de329ad6673bcec5cc0024e3b73c9ff1e3537553e4940f

## Scenarios

S1 - Suspicious: automated discovery burst (powershell parent), 5 distinct
     discovery commands in ~60s -> Rule A fires.
S2 - Suspicious: automated discovery burst (cmd parent), 5 distinct discovery
     commands in ~80s, different command set/ordering -> Rule A fires.
S3 - Suspicious: multi-tactic host (discovery + failed login burst +
     disable defender within 15 min) -> should correlate.
S4 - Benign: human-paced discovery (same commands as S1, spaced 90s apart) ->
     must NOT fire Rule A.
S5 - Benign: admin maintenance script running several discovery commands ->
     labeled benign (honest FP if rule fires; tests rule restraint).
S6 - Unlabeled: two-tactic scenario (discovery + credential access on one
     host) -> must NOT correlate (only 2 tactics).
S7 - Unlabeled: multi-tactic across 2 hosts (discovery+cred access on host A,
     defense impairment on host B) -> must NOT correlate (split hosts).
S8 - Unlabeled: alert storm of one tactic (many discovery bursts on one host,
     all T1087) -> must NOT correlate (only 1 tactic).

At least 30% of cases are patterns not used when writing the rules.
