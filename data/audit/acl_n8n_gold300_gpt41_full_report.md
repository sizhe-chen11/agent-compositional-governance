# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`gold300_gpt41`, `ablation=full`)

- **Generated (UTC):** `2026-11-28T09:05:48Z`
- **Sample Size:** **`300`** unique-structure multi-tool n8n Agents (`214` with compositional tool surface, `86` zero-surface structural controls, `300` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 75, 'S2_fromAI_nonsink': 60, 'S3_expr_dynamic_sink': 60, 'S4_mcp_no_fromAI': 45, 'S5_static_or_internal': 60}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-4.1-mini` | 134/300 (**44.7%**) | 65 | 71 | 134/134 | 3884.6 | 5.64 | 1.6429 | $0.4929 | 0 |
| **`Exhaustive 1-Model Union`** | 134/300 (**44.7%**) | 65 | 71 | — | 3884.6 | 5.64 | 1.6429 | $0.4929 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-4.1-mini` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 75 | 35/75 (47%) | **35/75 (47%)** | 43/75 (57%) |
| `S2_fromAI_nonsink` | 60 | 31/60 (52%) | **31/60 (52%)** | 32/60 (53%) |
| `S3_expr_dynamic_sink` | 60 | 34/60 (57%) | **34/60 (57%)** | 38/60 (63%) |
| `S4_mcp_no_fromAI` | 45 | 20/45 (44%) | **20/45 (44%)** | 14/45 (31%) |
| `S5_static_or_internal` | 60 | 14/60 (23%) | **14/60 (23%)** | 33/60 (55%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 86 | 38 | 48 | 128 | 0.694 | 0.642 | **0.229** | **0.667** |
| B2: Static Node-Type IFC | 97 | 63 | 37 | 103 | 0.606 | 0.724 | **0.380** | **0.660** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-4.1-mini` | 52 | 58 | 24 | 166 |
