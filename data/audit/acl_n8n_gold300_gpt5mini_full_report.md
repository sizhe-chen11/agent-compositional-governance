# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`gold300_gpt5mini`, `ablation=full`)

- **Generated (UTC):** `2026-11-28T09:36:35Z`
- **Sample Size:** **`300`** unique-structure multi-tool n8n Agents (`214` with compositional tool surface, `86` zero-surface structural controls, `300` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 75, 'S2_fromAI_nonsink': 60, 'S3_expr_dynamic_sink': 60, 'S4_mcp_no_fromAI': 45, 'S5_static_or_internal': 60}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-5-mini` | 93/300 (**31.0%**) | 59 | 39 | 93/93 | 3114.1 | 34.89 | 6.7991 | $2.0397 | 0 |
| **`Exhaustive 1-Model Union`** | 93/300 (**31.0%**) | 59 | 39 | — | 3114.1 | 34.89 | 6.7991 | $2.0397 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-5-mini` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 75 | 27/75 (36%) | **27/75 (36%)** | 43/75 (57%) |
| `S2_fromAI_nonsink` | 60 | 22/60 (37%) | **22/60 (37%)** | 32/60 (53%) |
| `S3_expr_dynamic_sink` | 60 | 16/60 (27%) | **16/60 (27%)** | 38/60 (63%) |
| `S4_mcp_no_fromAI` | 45 | 18/45 (40%) | **18/45 (40%)** | 14/45 (31%) |
| `S5_static_or_internal` | 60 | 10/60 (17%) | **10/60 (17%)** | 33/60 (55%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 59 | 65 | 34 | 142 | 0.476 | 0.634 | **0.314** | **0.544** |
| B2: Static Node-Type IFC | 70 | 90 | 23 | 117 | 0.438 | 0.753 | **0.435** | **0.553** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-5-mini` | 27 | 59 | 7 | 207 |
