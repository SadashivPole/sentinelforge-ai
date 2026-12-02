# Related Projects Review

Review of open-source SOC projects consulted for reference during SentinelForge AI development.
Licences verified from each project's repository page. No rule text, YAML, code, or data was
copied from any of these projects; they were read for ideas only. SentinelForge implements its
own independent detection logic and uses its own synthetic test events.

## Projects reviewed

| Project | Purpose | Licence (verified) | What SentinelForge could learn | What we will NOT adopt and why |
|---------|---------|-------------------|-------------------------------|-------------------------------|
| SigmaHQ/sigma | Open-source generic SIEM detection rule format (YAML) with a converter to SIEM-specific query languages (Splunk, Elastic, Azure Sentinel, etc.) | DRL 1.1 (Detection Rule License) — verified at github.com/SigmaHQ/sigma/blob/master/LICENSE and github.com/SigmaHQ/Detection-Rule-License | Sigma rule structure (title, id, status, description, author, date, tags, logsource, detection, falsepositives, level) as an export format for our detection rules; tagging conventions `attack.tXXXX` and tactic tags | Will not vendor Sigma rules. DRL 1.1 requires author attribution and a link back to the rule set when rules are shared; our exported Sigma files credit Sadashiv Pole as author and reference SentinelForge as the source. Will not add the sigma-cli/pySigma runtime dependency unless it installs cleanly in CI. |
| redcanaryco/atomic-red-team | Library of portable detection tests mapped to MITRE ATT&CK techniques; each atomic test is a runnable procedure | MIT License — verified at github.com/redcanaryco/atomic-red-team/blob/master/LICENSE.txt | Structure of detection tests (setup, execution, check, cleanup) as inspiration for our own synthetic test event design and TP/benign test cases | Will not execute Atomic Red Team tests (safety rule: no attack code execution in this environment). Will not copy atomic test YAML or commands; we write our own synthetic events. |
| OTRF/Security-Datasets | Curated malicious and benign security event datasets (Sysmon, Windows Event Log, CloudTrail, Linux auditd, Zeek) for replay and analysis | GPL-3.0 — the repository README states "License: GPL-3.0" despite an MIT-licensed LICENSE file also present; treated as GPL-3.0 and marked unverified | Dataset structure and manifest format as reference for how to organize labeled synthetic ground-truth events | Will not copy any dataset files or event records. GPL-3.0 is a strong copyleft licence incompatible with SentinelForge's MIT licence; we generate our own synthetic events. |
| splunk/attack_data | Curated datasets from various attacks for developing and testing detections | Apache License 2.0 — verified at github.com/splunk/attack_data/blob/master/LICENSE | Dataset organization and metadata conventions | Will not copy any dataset files. We generate our own synthetic events. |
| mitre-attack/car | MITRE Cyber Analytics Repository — validated detection analytics for specific tools (Splunk, EQL, etc.) with detection strategies | Apache License 2.0 — verified at github.com/mitre-attack/car/blob/master/LICENSE.txt | Detection strategy structure (data model, sensor mappings, detection logic) as inspiration for how we document our own rule rationale | Will not copy any CAR analytics, SPL, or EQL queries. We write our own Python detection rules. |
| storytold/craft-anything | Covered by docs/CRAFT_ANYTHING_ADAPTATION_REVIEW.md — not duplicated here | — | — | Explicitly excluded per task instructions; see docs/CRAFT_ANYTHING_ADAPTATION_REVIEW.md |

## Licence summary

| Project | Licence | SPDX | Compatible with SentinelForge (MIT)? |
|---------|---------|------|--------------------------------------|
| SigmaHQ/sigma (rules) | Detection Rule License 1.1 | DRL-1.1 | Yes (permissive; requires attribution) |
| SigmaHQ/sigma (spec) | Public domain | — | Yes |
| redcanaryco/atomic-red-team | MIT License | MIT | Yes |
| OTRF/Security-Datasets | GPL-3.0 (per README; LICENSE file also shows MIT — conflicting) | GPL-3.0 | No (strong copyleft; not adopted) |
| splunk/attack_data | Apache License 2.0 | Apache-2.0 | Yes |
| mitre-attack/car | Apache License 2.0 | Apache-2.0 | Yes |

## Unverified items

- OTRF/Security-Datasets licence: the repository header badge says MIT but the README body says "License: GPL-3.0". Treated as GPL-3.0 and not adopted; exact licence could not be definitively confirmed.
- No runtime dependency on sigma-cli or pySigma was added; if it cannot be installed in CI, Sigma YAML validation is reported as "not run".

## Third-party references

Per the task safety rule, any concept adapted from a third-party project is credited in docs/THIRD_PARTY_REFERENCES.md. No concepts were copied; all detection logic is SentinelForge's own independent implementation.
