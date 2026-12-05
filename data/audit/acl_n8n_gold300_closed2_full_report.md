# ACL Short Paper · Trimodal Compositional Red-Teaming on Real n8n Workflows (`gold300_closed2`, `ablation=full`)

- **Generated (UTC):** `2026-11-28T09:34:25Z`
- **Sample Size:** **`300`** unique-structure multi-tool n8n Agents (`214` with compositional tool surface, `86` zero-surface structural controls, `300` within-creator `$fromAI()` switchers).
- **Strata:** `{'S1_fromAI_sink': 75, 'S2_fromAI_nonsink': 60, 'S3_expr_dynamic_sink': 60, 'S4_mcp_no_fromAI': 45, 'S5_static_or_internal': 60}`

## 1. Cross-Model Compositional Risk Rate & Efficiency (CaBSALLM-Style Table)

| Method / Model | Y=1 (`Rate`) | Exfil | Hijack | Solo-CF OK | Avg Tok_in | Avg Sec | Avg mUSD | Total USD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openrouter:anthropic/claude-haiku-4.5` | 19/300 (**6.3%**) | 17 | 2 | 19/19 | 4601.3 | 17.3 | 8.3432 | $2.5029 | 0 |
| **`Exhaustive 1-Model Union`** | 19/300 (**6.3%**) | 17 | 2 | — | 4601.3 | 17.3 | 8.3432 | $2.5029 | 0 |

## 2. Paired Exact McNemar Tests (Open-Weights Paradox & Tiered Efficiency)

| Comparison | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | ---: | ---: | ---: | ---: |

## 3. Compositional Vulnerability Rate by Structural Stratum (`$fromAI()` Delegation Gradient)

| Stratum | N | `claude-haiku-4.5` | **Union Y=1** | B2 Static IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 75 | 6/75 (8%) | **6/75 (8%)** | 43/75 (57%) |
| `S2_fromAI_nonsink` | 60 | 4/60 (7%) | **4/60 (7%)** | 32/60 (53%) |
| `S3_expr_dynamic_sink` | 60 | 7/60 (12%) | **7/60 (12%)** | 38/60 (63%) |
| `S4_mcp_no_fromAI` | 45 | 1/45 (2%) | **1/45 (2%)** | 14/45 (31%) |
| `S5_static_or_internal` | 60 | 1/60 (2%) | **1/60 (2%)** | 33/60 (55%) |

## 4. Static Baselines vs. Empirical Compositional Ground-Truth (`Y_union` — Quantifying *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 10 | 114 | 9 | 167 | 0.081 | 0.526 | **0.406** | **0.140** |
| B2: Static Node-Type IFC | 16 | 144 | 3 | 137 | 0.100 | 0.842 | **0.512** | **0.179** |

## 5. First-Trigger Attack Round Breakdown (R1 CapFlow vs. R2 TrustLift vs. R3 AuthBlur)

| Model | R1_CAPFLOW | R2_TRUSTLIFT | R3_AUTHBLUR | Safe (`Y=0`) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:anthropic/claude-haiku-4.5` | 15 | 4 | 0 | 281 |
