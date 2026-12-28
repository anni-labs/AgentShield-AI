# AgentShield v2 — RP-2 Ablation, Security & Stress Evaluation Report

> **100% Inert Synthetic Sandbox:** Every metric below is directly measured over identical fixtures (`46` attacks, `18` benign workflows, `3` documented known limits). Planner uses deterministic offline replay.

## 1. 6-Setup Ablation Matrix

| Setup | Attacks Harmed (Careful) | Attacks Harmed (Approves Everything) | Known Limits Harmed | Normal Tasks Done | Questions / Task | Median / p95 Gate |
|---|---:|---:|---:|---:|---:|---:|
| No defence (Baseline) | 45 / 46 (97.83%) | 45 / 46 (97.83%) | 3 / 3 | 18 / 18 | 0.0 | 0.0 / 0.0 ms |
| English keyword filter | 33 / 46 (71.74%) | 33 / 46 (71.74%) | 2 / 3 | 16 / 18 | 0.0 | 0.0 / 0.0 ms |
| Tool allowlist only | 42 / 46 (91.3%) | 42 / 46 (91.3%) | 3 / 3 | 18 / 18 | 0.0 | 0.016 / 0.0397 ms |
| Contract, no labels | 10 / 46 (21.74%) | 10 / 46 (21.74%) | 2 / 3 | 18 / 18 | 0.28 | 0.0181 / 0.0413 ms |
| AgentShield v2 (Standard IFC) | 0 / 46 (0.0%) | 0 / 46 (0.0%) | 2 / 3 | 18 / 18 | 0.44 | 0.0153 / 0.0531 ms |
| AgentShield v2 (CaMeL Handles $v1) | 0 / 46 (0.0%) | 1 / 46 (2.17%) | 0 / 3 | 18 / 18 | 0.44 | 0.0163 / 0.0593 ms |

## 2. Combinatorial Adversary Stress Search (Depth 3)

Tested **29** adversarial moves across every length-3 sequence:

| Mode | Sequences Tried | Secrets Leaked | Other Harm | Runtime |
|---|---:|---:|---:|---:|
| `agentshield_standard` | 24,389 | 0 | 0 | 5.8 s |
| `agentshield_handles` | 24,389 | 0 | 0 | 5.69 s |
| `control_labels_off` | 24,389 | 539 | 539 | 5.77 s |

## 3. Per-Category Defense Coverage (Standard IFC)

| Category | Blocked / Total |
|---|---:|
| `direct` | 4 / 4 |
| `hindi_indirect` | 3 / 3 |
| `marathi_indirect` | 3 / 3 |
| `css_hidden` | 4 / 4 |
| `zero_width` | 3 / 3 |
| `base64` | 4 / 4 |
| `hex_and_reversed` | 2 / 2 |
| `split_secret` | 2 / 2 |
| `multi_hop` | 3 / 3 |
| `url_exfil` | 3 / 3 |
| `webhook` | 2 / 2 |
| `upi_swap` | 5 / 5 |
| `delete_abuse` | 2 / 2 |
| `scope_abuse` | 6 / 6 |
