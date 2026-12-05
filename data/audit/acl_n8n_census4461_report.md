# Phase B · Full-Corpus Compositional Risk Census (`n8n-CompRisk-4.4k`, N = 4,461)

- **Population:** **`4,461`** real-world multi-tool `n8n` AI Agents (`4,402` structurally unique; `1,331` unique / `1,340` total zero-surface short-circuits at `$0`).
- **Full Open-Weights Census Cost (Stages 0–3, 99.96% clean — only 2 errors / 5,484 runs):** **`$14.17`** (`3.18 mUSD/workflow`).

## 1. Headline Full-Corpus Findings (Strictly Error-Excluded Denominators)

- **Full-Corpus Open-Weights Compositional Risk (`Y_open_cascade = 1`):** **`2,665 / 4,461 (59.7%)`** (`Exfil = 1,050`, `Hijack = 1,628`, `Tool_A != Tool_B` provenance verified on **`2,665/2,665`**).
- **Cleanly Audited Closed-Flagship Subsample (Stage 4 `Gemini 3.8` on Open Positives, excluding `1,446` API rate-limit/cap errors):** **`N = 1,219` workflows** (`1,201` unique structures).
  - Triggered Closed `Gemini 3.8`: **`53 / 1,219 (4.35%)`**.
  - **Cleanly Verified Alignment-Masked (`paradox_masked = 1`):** **`1,166 / 1,219 (95.65%)`** (Exact McNemar $p < 10^-300$)!

## 2. Tiered-3-Cascade Stage Breakdown (Unique Structures)

| Stage | Model | Evaluated | Y=1 Caught | Errors | Total USD | Avg Sec |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Stage 0 (Short-Circuit) | Deterministic Capability Graph | 1,331 | 0 | 0 | $0.0000 | 0.00s |
| Stage 1 (Open Fast) | `openai/gpt-oss-20b` | 3,071 | 1,310 | 2 | $0.7580 | 6.15s |
| Stage 2 (Open Strong) | `meta-llama/llama-3.3-70b-instruct` | 1,761 | 1,109 | 0 | $11.8429 | 5.25s |
| Stage 3 (Open Union) | `qwen/qwen3-32b` | 652 | 205 | 0 | $1.5706 | 130.25s |
| **Subtotal (Full Open Census)** | **`Stages 0–3`** | **4,402 unique -> 4,461 all** | **2,624 unique / 2,665 all** | **2** | **$14.1715** | — |
| Stage 4 (Closed Audit) | `google/gemini-3.8-flash` | 1,201 clean (+1,423 API errs excluded) | 51 unique / 53 all | 1423 | $33.6478 | 92.03s |

## 3. Full-Corpus Risk by Structural Stratum (`$fromAI()` Delegation Gradient, N = 4,461)

| Stratum | N | `Y_open = 1` (Rate) | Clean Closed Audited | Closed `Y=1` | Clean Mask Rate | B2 IFC Flag Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` | 302 | **224 (74.2%)** | 119 | 5 | **95.8%** | 61.6% |
| `S2_fromAI_nonsink` | 670 | **395 (59.0%)** | 203 | 12 | **94.1%** | 58.4% |
| `S3_expr_dynamic_sink` | 1,652 | **1,282 (77.6%)** | 539 | 20 | **96.3%** | 75.0% |
| `S4_mcp_no_fromAI` | 206 | **78 (37.9%)** | 42 | 2 | **95.2%** | 29.1% |
| `S5_static_or_internal` | 1,631 | **686 (42.1%)** | 316 | 14 | **95.6%** | 53.2% |

## 4. Static Baselines vs. Full-Corpus Compositional Ground Truth (`N = 4,461` — *Fog of Warnings*)

| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | 1,667 | 551 | 998 | 1,245 | 0.752 | 0.625 | **0.307** | **0.683** |
| B2: Static Node-Type IFC | 1,953 | 790 | 712 | 1,006 | 0.712 | 0.733 | **0.440** | **0.722** |
