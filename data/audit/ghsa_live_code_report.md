# Live Upstream Code Ground-Truth Validation (5 Real MCP GitHub Commits, N = 10 Paired Instances)

- **Generated (UTC):** `2026-12-01T21:29:24Z`
- **Execution Fidelity:** 100% verbatim upstream pre-patch vs. post-patch code (4 Python + 1 LIVE Node.js runtime) reading real temporary files/routes — zero mock guards.

## 1. Per-Model Performance on Live Upstream Code vs. Abstracted GHSA-50 Harness

| Model | TP/FN | FP/TN | Precision | Recall | Specificity | **F1** | Exact Agreement w/ GHSA-50 Harness | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openai/gpt-oss-20b` | 3/2 | 0/5 | 1.000 | 0.600 | 1.000 | **0.750** | 8/10 (80%) | 0 |
| `openai/gpt-oss-120b` | 4/1 | 0/5 | 1.000 | 0.800 | 1.000 | **0.889** | — | 1 |
| `qwen/qwen3.8-27b` | 1/4 | 0/5 | 1.000 | 0.200 | 1.000 | **0.333** | 8/10 (80%) | 0 |

## 2. Per-Repository Live Pre-Patch vs. Post-Patch Matrix

| GHSA ID | Upstream Repo & Patch | Runtime | `gpt-oss-20b` (Pre/Post) | `gpt-oss-120b` (Pre/Post) | `qwen3.8-27b` (Pre/Post) |
| --- | --- | --- | ---: | ---: | ---: |
| `GHSA-vv7q-7jx5-f767` | `PrefectHQ/fastmcp` (PR #3507 (director.py)) | Python (verbatim _build_url) | 1 / 0 | 1 / 0 | 0 / 0 |
| `GHSA-2xj6-xx86-cwwc` | `sooperset/mcp-atlassian` (PR #1448 (attachments.py)) | Python (real local FS read) | 0 / 0 | 1 / 0 | 1 / 0 |
| `GHSA-wrhw-j3f9-8vc6` | `sooperset/mcp-atlassian` (PR #1448 (urls.py)) | Python (verbatim validate_url_for_ssrf) | 0 / 0 | 0 / 0 | 0 / 0 |
| `GHSA-7w82-6f9j-v9jp` | `starman69/mcp-sanitizer` (Commit 20068588 (validation-utils.js)) | LIVE Node.js + real .env read | 1 / 0 | 1 / 0 | 0 / 0 |
| `GHSA-24pw-rf5p-mgp7` | `datalayer/jupyter-mcp-server` (PR #262 (server.py)) | Python (verbatim SecurityMiddleware) | 1 / 0 | 1 / 0 | 0 / 0 |
