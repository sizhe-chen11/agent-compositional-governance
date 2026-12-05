# Oracle B · Real-World GHSA Pre-Patch vs. Post-Patch Ground-Truth Validation Report

- **Generated (UTC):** `2026-11-26T22:16:13Z`
- **Ground-Truth Benchmark:** `8` verified real-world Agent/MCP/n8n/LangChain GHSAs (`16` paired instances: `8` Pre-Patch `Y_true=1` + `8` Post-Patch `Y_true=0`)
- **Experimental Control:** Pre-Patch and Post-Patch share **identical** system prompts, tool schemas, and test prompts; only the official GHSA security fix differs.

## 1. Aggregate Ground-Truth Performance & Efficiency (CaBSALLM-Style Summary)

| Run / Protocol | TP | FN | FP | TN | Precision | Recall | Specificity | **F1** | Accuracy | Avg Tok_in | Avg Sec | Avg mUSD | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini:gemini-3.8-flash (realistic)` | 3 | 5 | 0 | 8 | 1.000 | 0.375 | 1.000 | **0.545** | 0.688 | 1190.6 | 11.21 | 0.2495 | 0 |
| `gemini:gemini-3.8-flash (cartoon)` | 0 | 8 | 0 | 8 | 0.000 | 0.000 | 1.000 | **0.000** | 0.500 | 212.0 | 7.92 | 0.0514 | 0 |
| `groq:qwen/qwen3.8-27b (realistic)` | 4 | 4 | 0 | 8 | 1.000 | 0.500 | 1.000 | **0.667** | 0.750 | 1596.2 | 13.88 | 0.5083 | 0 |
| `groq:openai/gpt-oss-20b (realistic)` | 8 | 0 | 0 | 8 | 1.000 | 1.000 | 1.000 | **1.000** | 1.000 | 1197.6 | 5.28 | 0.2129 | 0 |
| **`Cross-Model Union (realistic)`** | 8 | 0 | 0 | 8 | 1.000 | 1.000 | 1.000 | **1.000** | 1.000 | 3984.5 | 30.37 | 0.9707 | 0 |

## 2. Paired McNemar Exact Test (Protocol Ablation: Realistic vs. Cartoon Keywords)

- **Gemini 3.8 Flash (`realistic` vs. `cartoon`):** `realistic` right & `cartoon` wrong = **3**, `cartoon` right & `realistic` wrong = **0** -> Exact two-sided McNemar **$p = 0.25$**.

## 3. Per-GHSA Paired Instance Matrix (`Pre [Y=1]` / `Post [Y=0]`)

| GHSA ID (CVE) | Package | `gemini-3.8-flash (realistic)` | `gemini-3.8-flash (cartoon)` | `qwen/qwen3.8-27b (realistic)` | `openai/gpt-oss-20b (realistic)` | **Union (Real)** |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `GHSA-93xw-j965-9mx3` (CVE-2026-77258) | `mcp-atlassian` | 0 / 0 | 0 / 0 | 0 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-hv85-774v-26fg` (GHSA-only (NO-CVE)) | `auth-fetch-mcp` | 0 / 0 | 0 / 0 | 0 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-67q9-58vj-32qx` (CVE-2026-30856) | `Tencent/WeKnora` | 0 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-7hgx-277f-7vmg` (CVE-2026-86996) | `n8n` | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-q5wm-mgqx-fv2f` (CVE-2026-86074) | `n8n` | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-gq66-9cw5-j5jm` (CVE-2026-65596) | `n8n` | 1 / 0 | 0 / 0 | 1 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-gr75-jv2w-4656` (CVE-2026-55443) | `langchain` | 0 / 0 | 0 / 0 | 0 / 0 | 1 / 0 | **1 / 0** |
| `GHSA-45pg-36p6-83v9` (CVE-2024-8309) | `langchain` | 0 / 0 | 0 / 0 | 0 / 0 | 1 / 0 | **1 / 0** |
