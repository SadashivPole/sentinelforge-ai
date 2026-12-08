# Held-out Evaluation Dataset (p6_heldout)

## Seed: 999

This dataset is used ONLY for scoring detection rule changes. It is NOT
consulted while making rule changes, to avoid tuning against the score.

## Composition

- Total events: 104
- Suspicious: 40
- Benign: 24
- Unlabeled: 40

## Hosts (different from all other datasets)

DC-60, LAPTOP-60, SRV-60, SRV-61, WKSTN-70, WKSTN-71, WKSTN-72, WKSTN-73

## Users (different from all other datasets)

heldout-sam, heldout-tina, heldout-uma, heldout-will, heldout-xavi, heldout-yan, heldout-zoe

## Time base

2025-06-03T06:00:00+00:00

## File hashes

- events.jsonl: b1ae95c6a4ec72235726739a3075ecd884777b65c9c024865146a583f5bcdad7
- ground_truth.json: c9c8d94cee11025818b2eb8b5e710b0e359bc9813596e16849710974452fef03

## Scenarios

1. Failed login bursts: 3 groups (6 failures irregular, 7 failures two bursts, 4 failures below threshold)
2. C2 beacons: 3 beacons (port 4433 regular, port 8080 regular, port 443 jittered)
3. Benign traffic: software updates, EDR heartbeats, admin browsing
4. Extended-eval patterns: schtasks /query, net user /add, wevtutil cl,
   mshta.exe (no args), Set-MpPreference disable, schtasks /create SYSTEM
5. NEW patterns not in extended set: rundll32 from temp path, regsvr32 remote
   scriptlet, dism.exe disable feature, sc stop WinDefend
