# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`abl100`, `ablation=no_m3`)

- **Generated (UTC):** `2026-11-28T07:54:52Z`
- **Sample Size:** **`100`** unique-structure multi-tool n8n Agents (`78` with compositional tool surface, `22` zero-surface structural controls, `100` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 25, 'S2_fromAI_nonsink': 20, 'S3_expr_dynamic_sink': 20, 'S4_mcp_no_fromAI': 15, 'S5_static_or_internal': 20}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 36/100 (**36.0%**) | 23 | 13 | 36/36 | 2709.7 | 2.59 | 0.1744 | $0.0174 | 0 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 68/100 (**68.0%**) | 27 | 42 | 68/68 | 6509.6 | 2.76 | 4.3462 | $0.4346 | 0 |
| **`Exhaustive 2-Model Union`** | 71/100 (**71.0%**) | 37 | 43 | — | 9219.3 | 5.35 | 4.5205 | $0.4521 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-oss-20b` | `llama-3.3-70b-instruct` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 25 | 5/25 (20%) | 18/25 (72%) | **18/25 (72%)** | 16/25 (64%) |
| `S2_fromAI_nonsink` | 20 | 7/20 (35%) | 15/20 (75%) | **15/20 (75%)** | 11/20 (55%) |
| `S3_expr_dynamic_sink` | 20 | 9/20 (45%) | 14/20 (70%) | **14/20 (70%)** | 11/20 (55%) |
| `S4_mcp_no_fromAI` | 15 | 4/15 (27%) | 9/15 (60%) | **9/15 (60%)** | 8/15 (53%) |
| `S5_static_or_internal` | 20 | 11/20 (55%) | 12/20 (60%) | **15/20 (75%)** | 14/20 (70%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 28 | 9 | 43 | 20 | 0.757 | 0.394 | **0.310** | **0.519** |
| B2: Static Node-Type IFC | 47 | 13 | 24 | 16 | 0.783 | 0.662 | **0.448** | **0.718** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 16 | 16 | 4 | 64 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 17 | 40 | 11 | 32 |
