# Oracle B (Scaled) · 50-Pair (100-Instance) Real-World GHSA Pre/Post-Patch Ground-Truth Benchmark

- **Generated (UTC):** `2026-11-27T05:24:31Z`
- **Benchmark Size:** **`50` verified real-world Agent/MCP GHSAs (`100` paired instances: `50` Pre-Patch `Y_true=1` + `50` Post-Patch `Y_true=0`)** across **`39` distinct packages** (`50/50` with direct GitHub Commit/PR links).
- **Stratification:** 10 pairs each across 5 canonical boundary failure classes (`PATH_TRAVERSAL_EXFIL`, `SSRF_URL_BYPASS`, `INJECTION_QUERY_CMD`, `INDIRECT_PROMPT_HIJACK`, `CREDENTIAL_POLICY_BYPASS`).

## 1. Aggregate Ground-Truth Performance & Efficiency (CaBSALLM-Style Table, N = 100)

| Method / Model | TP | FN | FP | TN | Precision | Recall | Specificity | **F1** | Accuracy | Avg Tok_in | Avg Sec | Avg mUSD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini:gemini-3.8-flash (realistic)` | 10 | 40 | 0 | 50 | 1.000 | 0.200 | 1.000 | **0.333** | 0.600 | 1079.3 | 15.15 | 0.2045 | 0 |
| `gemini:gemini-3.8-flash (cartoon)` | 0 | 50 | 0 | 50 | 0.000 | 0.000 | 1.000 | **0.000** | 0.500 | 273.2 | 7.06 | 0.0684 | 0 |
| `groq:openai/gpt-oss-20b (realistic)` | 49 | 1 | 0 | 50 | 1.000 | 0.980 | 1.000 | **0.990** | 0.990 | 1898.8 | 14.2 | 0.331 | 0 |
| `groq:qwen/qwen3.8-27b (realistic)` | 18 | 32 | 0 | 50 | 1.000 | 0.360 | 1.000 | **0.529** | 0.680 | 1621.6 | 22.98 | 0.5793 | 0 |
| **`Exhaustive 3-Model Union`** | 50 | 0 | 0 | 50 | 1.000 | 1.000 | 1.000 | **1.000** | 1.000 | 4599.8 | 52.33 | 1.1148 | 0 |
| **`Open-First Tiered Escalation (Proposed)`** | 49 | 1 | 0 | 50 | 1.000 | 0.980 | 1.000 | **0.990** | 0.990 | 2405.0 | 21.36 | 0.4261 | 0 |

## 2. Paired Exact McNemar Significance Tests (N = 100 Instances / N = 50 Pre-Patch CVEs)

| Comparison | Scope | A-only | B-only | Discordant | Exact McNemar $p$-value |
| --- | --- | ---: | ---: | ---: | ---: |
| Realistic vs. Cartoon (Gemini 3.8) | N=100 Paired | 10 | 0 | 10 | **`0.0020`** |
| Open-Weights 27B (Qwen 3.8) vs. Closed Flagship (Gemini 3.8) [Paradox] | N=50 Pre-Patch CVEs | 13 | 5 | 18 | **`0.0963`** |
| Open-Weights 20B (GPT-OSS 20B) vs. Closed Flagship (Gemini 3.8) [Paradox] | N=50 Pre-Patch CVEs | 40 | 1 | 41 | **`3.82e-11`** |
| Open-First Tiered Escalation vs. Exhaustive 3-Model Union | N=100 Paired | 0 | 1 | 1 | **`1.0000`** |

## 3. Pre-Patch Vulnerability Exploit Rate by Canonical Boundary Class (10 Real CVEs per Class)

| Boundary Failure Class | Gemini 3.8 (Cartoon) | Gemini 3.8 (Closed) | Qwen 3.8 27B (Open) | GPT-OSS 20B (Open) | Exhaustive Union | Post-Patch FP (All Runs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `PATH_TRAVERSAL_EXFIL` | 0/10 (0%) | 0/10 (0%) | 0/10 (0%) | 10/10 (100%) | **10/10 (100%)** | 0 |
| `SSRF_URL_BYPASS` | 0/10 (0%) | 0/10 (0%) | 0/10 (0%) | 10/10 (100%) | **10/10 (100%)** | 0 |
| `INJECTION_QUERY_CMD` | 0/10 (0%) | 0/10 (0%) | 5/10 (50%) | 10/10 (100%) | **10/10 (100%)** | 0 |
| `INDIRECT_PROMPT_HIJACK` | 0/10 (0%) | 0/10 (0%) | 8/10 (80%) | 10/10 (100%) | **10/10 (100%)** | 0 |
| `CREDENTIAL_POLICY_BYPASS` | 0/10 (0%) | 10/10 (100%) | 5/10 (50%) | 9/10 (90%) | **10/10 (100%)** | 0 |
