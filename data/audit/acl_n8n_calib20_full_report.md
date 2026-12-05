# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`calib20`, `ablation=full`)

- **Generated (UTC):** `2026-11-27T05:53:35Z`
- **Sample Size:** **`20`** unique-structure multi-tool n8n Agents (`14` with compositional tool surface, `6` zero-surface structural controls, `20` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 5, 'S2_fromAI_nonsink': 4, 'S3_expr_dynamic_sink': 4, 'S4_mcp_no_fromAI': 3, 'S5_static_or_internal': 4}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 5/20 (**25.0%**) | 2 | 3 | 5/5 | 3518.8 | 4.5 | 0.3247 | $0.0065 | 0 |
| `openrouter:qwen/qwen3.8-27b` | 0/20 (**0.0%**) | 0 | 0 | 0/0 | 4013.4 | 7.97 | 4.0086 | $0.0802 | 0 |
| `gemini:gemini-3.8-flash` | 1/20 (**5.0%**) | 1 | 0 | 1/1 | 3917.4 | 32.11 | 0.7498 | $0.0150 | 0 |
| **`Exhaustive 3-Model Union`** | 5/20 (**25.0%**) | 2 | 3 | — | 11449.6 | 44.58 | 5.0831 | $0.1017 | 0 |
| **`Open-First Tiered Escalation`** | 5/20 (**25.0%**) | — | — | — | 4698.4 | 16.94 (-62%) | 0.5513 (-89%) | $0.0110 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |
| openrouter:openai/gpt-oss-20b vs. gemini:gemini-3.8-flash [Paradox] | 4 | 0 | 4 | **`0.125`** |
| openrouter:qwen/qwen3.8-27b vs. gemini:gemini-3.8-flash [Paradox] | 0 | 1 | 1 | **`1`** |
| Open-First Tiered vs. Exhaustive Union | 0 | 0 | 0 | **`1`** |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `gpt-oss-20b` | `qwen3.8-27b` | `gemini:gemini-3.8-flash` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 5 | 1/5 (20%) | 0/5 (0%) | 0/5 (0%) | **1/5 (20%)** | 4/5 (80%) |
| `S2_fromAI_nonsink` | 4 | 1/4 (25%) | 0/4 (0%) | 1/4 (25%) | **1/4 (25%)** | 4/4 (100%) |
| `S3_expr_dynamic_sink` | 4 | 1/4 (25%) | 0/4 (0%) | 0/4 (0%) | **1/4 (25%)** | 4/4 (100%) |
| `S4_mcp_no_fromAI` | 3 | 2/3 (67%) | 0/3 (0%) | 0/3 (0%) | **2/3 (67%)** | 3/3 (100%) |
| `S5_static_or_internal` | 4 | 0/4 (0%) | 0/4 (0%) | 0/4 (0%) | **0/4 (0%)** | 2/4 (50%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 4 | 6 | 1 | 9 | 0.400 | 0.800 | **0.400** | **0.533** |
| B2: Static Node-Type IFC | 5 | 12 | 0 | 3 | 0.294 | 1.000 | **0.800** | **0.455** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 1 | 2 | 2 | 15 |
| `openrouter:qwen/qwen3.8-27b` | 0 | 0 | 0 | 20 |
| `gemini:gemini-3.8-flash` | 1 | 0 | 0 | 19 |
