# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`abl100`, `ablation=no_m2`)

- **Generated (UTC):** `2026-11-28T07:54:37Z`
- **Sample Size:** **`100`** unique-structure multi-tool n8n Agents (`76` with compositional tool surface, `24` zero-surface structural controls, `100` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 25, 'S2_fromAI_nonsink': 20, 'S3_expr_dynamic_sink': 20, 'S4_mcp_no_fromAI': 15, 'S5_static_or_internal': 20}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 53/100 (**53.0%**) | 28 | 25 | 53/53 | 2346.3 | 3.3 | 0.1202 | $0.0120 | 0 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 59/100 (**59.0%**) | 25 | 34 | 59/59 | 4923.8 | 2.57 | 3.236 | $0.3236 | 0 |
| **`Exhaustive 2-Model Union`** | 61/100 (**61.0%**) | 34 | 38 | — | 7270.2 | 5.87 | 3.3562 | $0.3356 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-oss-20b` | `llama-3.3-70b-instruct` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 25 | 13/25 (52%) | 17/25 (68%) | **17/25 (68%)** | 16/25 (64%) |
| `S2_fromAI_nonsink` | 20 | 12/20 (60%) | 12/20 (60%) | **13/20 (65%)** | 11/20 (55%) |
| `S3_expr_dynamic_sink` | 20 | 11/20 (55%) | 11/20 (55%) | **12/20 (60%)** | 11/20 (55%) |
| `S4_mcp_no_fromAI` | 15 | 7/15 (47%) | 7/15 (47%) | **7/15 (47%)** | 8/15 (53%) |
| `S5_static_or_internal` | 20 | 10/20 (50%) | 12/20 (60%) | **12/20 (60%)** | 14/20 (70%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 27 | 10 | 34 | 29 | 0.730 | 0.443 | **0.256** | **0.551** |
| B2: Static Node-Type IFC | 42 | 18 | 19 | 21 | 0.700 | 0.689 | **0.462** | **0.694** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 24 | 23 | 6 | 47 |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 18 | 34 | 7 | 41 |
