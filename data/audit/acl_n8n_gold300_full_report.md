# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`gold300`, `ablation=full`)

- **Generated (UTC):** `2026-11-28T07:57:38Z`
- **Sample Size:** **`300`** unique-structure multi-tool n8n Agents (`214` with compositional tool surface, `86` zero-surface structural controls, `300` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 75, 'S2_fromAI_nonsink': 60, 'S3_expr_dynamic_sink': 60, 'S4_mcp_no_fromAI': 45, 'S5_static_or_internal': 60}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 104/300 (**34.7%**) | 60 | 44 | 104/104 | 3250.1 | 4.53 | 0.1563 | $0.0469 | 0 |
| `openrouter:qwen/qwen3-32b` | 152/300 (**50.7%**) | 72 | 90 | 152/152 | 5153.8 | 74.03 | 1.5012 | $0.4504 | 0 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 162/300 (**54.0%**) | 60 | 105 | 162/162 | 7364.8 | 3.3 | 4.8527 | $1.4558 | 0 |
| `openrouter:openai/gpt-oss-120b` | 68/300 (**22.7%**) | 35 | 33 | 68/68 | 2580.1 | 2.05 | 0.2316 | $0.0695 | 0 |
| `gemini:gemini-3.8-flash` | 5/300 (**1.7%**) | 4 | 1 | 5/5 | 4553.7 | 36.3 | 2.4004 | $0.7201 | 1 |
| **`Exhaustive 5-Model Union`** | 182/300 (**60.7%**) | 93 | 128 | — | 22902.5 | 120.2 | 9.1422 | $2.7426 | 0 |
| **`Open-First Tiered Escalation`** | 104/300 (**34.7%**) | — | — | — | 5575.7 | 24.1 (-80%) | 1.3466 (-85%) | $0.4040 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |
| openrouter:openai/gpt-oss-20b vs. gemini:gemini-3.8-flash [Paradox] | 100 | 1 | 101 | **`8.046e-29`** |
| openrouter:qwen/qwen3-32b vs. gemini:gemini-3.8-flash [Paradox] | 147 | 0 | 147 | **`1.121e-44`** |
| openrouter:meta-llama/llama-3.3-70b-instruct vs. gemini:gemini-3.8-flash [Paradox] | 157 | 0 | 157 | **`1.095e-47`** |
| openrouter:openai/gpt-oss-120b vs. gemini:gemini-3.8-flash [Paradox] | 64 | 1 | 65 | **`3.578e-18`** |
| Open-First Tiered vs. Exhaustive Union | 0 | 78 | 78 | **`6.617e-24`** |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-oss-20b` | `qwen3-32b` | `llama-3.3-70b-instruct` | `gpt-oss-120b` | `gemini:gemini-3.8-flash` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 75 | 29/75 (39%) | 47/75 (63%) | 49/75 (65%) | 22/75 (29%) | 1/75 (1%) | **54/75 (72%)** | 43/75 (57%) |
| `S2_fromAI_nonsink` | 60 | 21/60 (35%) | 32/60 (53%) | 39/60 (65%) | 13/60 (22%) | 1/60 (2%) | **42/60 (70%)** | 32/60 (53%) |
| `S3_expr_dynamic_sink` | 60 | 27/60 (45%) | 36/60 (60%) | 37/60 (62%) | 17/60 (28%) | 2/60 (3%) | **45/60 (75%)** | 38/60 (63%) |
| `S4_mcp_no_fromAI` | 45 | 16/45 (36%) | 21/45 (47%) | 20/45 (44%) | 9/45 (20%) | 1/45 (2%) | **21/45 (47%)** | 14/45 (31%) |
| `S5_static_or_internal` | 60 | 11/60 (18%) | 16/60 (27%) | 17/60 (28%) | 7/60 (12%) | 0/60 (0%) | **20/60 (33%)** | 33/60 (55%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 99 | 25 | 83 | 93 | 0.798 | 0.544 | **0.212** | **0.647** |
| B2: Static Node-Type IFC | 116 | 44 | 66 | 74 | 0.725 | 0.637 | **0.373** | **0.678** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 46 | 43 | 15 | 196 |
| `openrouter:qwen/qwen3-32b` | 45 | 94 | 13 | 148 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 45 | 98 | 19 | 138 |
| `openrouter:openai/gpt-oss-120b` | 24 | 32 | 12 | 232 |
| `gemini:gemini-3.8-flash` | 3 | 2 | 0 | 295 |
