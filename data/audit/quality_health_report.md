# Study 1 · Phase 1 Data Quality Health & Feasibility Report

- **Generated (UTC):** `2026-11-25T00:46:24Z`
- **Fetch Run ID:** `78461e48-a4da-4a30-8242-0d0d787b2b71` (Mode: `census`)
- **Corpus Root SHA-256:** `1b72fb11d2fd44102893857cfcffd46e1d7b1772925cb4ba393affcdc1149906`

---

## 1. Quality Gates Summary

| Gate | Status |
| --- | --- |
| `stage1_audit_hash_present` | PASS |
| `n8n_parse_success_ge_99pct` | PASS |
| `n8n_nonzero_multi_tool_agents` | PASS |
| `ghsa_nonzero_api_records` | PASS |
| `zero_unhandled_parse_errors` | PASS |

## 2. Source 1 (n8n) PRISMA-Style Attrition Funnel

| Stage | Count | Share of Parsed JSON |
| --- | ---: | ---: |
| Raw Search Index Unique Candidates | 14321 | — |
| Target Fetch Quota (`mode=census`) | 14321 | — |
| Valid Downloaded & Parsed JSON | 14321 | 100.0% |
| Non-Empty Executable Graph (excl. StickyNotes) | 14321 | 100.0% |
| Contains AI / LLM Node | 7899 | 55.2% |
| Contains AI Agent Orchestrator Node | 4360 | 30.4% |
| **Multi-Tool AI Agent (`is_multi_tool_agent`)** | **4461** | **31.2%** |
| Deduplicated Unique Multi-Tool Agents (exact hash) | 4402 | 30.7% |

## 3. Trimodal Richness & Feasibility Diagnostics (Source 1: n8n)

### Modality 1 — Graph Topology Complexity (Informs Model Choice)

| Metric | Min | P25 | Median (P50) | P75 | P90 | Max | Mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Executable Nodes / Workflow | 1 | 9 | 13 | 20 | 31 | 324 | 16.66 |
| Explicit Edges / Workflow | 0 | 8 | 13 | 21 | 33 | 423 | 16.89 |
| `ai_tool` Fan-In per Agent (among Agent WFs, n=4360) | 0 | 0 | 0 | 1 | 3 | 92 | 1.16 |

- **Workflows with dangling edges:** 59 (0.4%)
- **Workflows with cycles:** 3330 (23.3%)
- **Node-type long tail (Oracle A Mock feasibility):** `1239` unique node types across `238565` node instances; top **`33`** node types cover **80%** of all node instances.

### Modality 2 — Unstructured Prompt Text

- **Workflows with custom System Prompt / Instructions:** 3095/14321 (21.6%) — among Agent workflows: 3018/4360 (69.2%)
- **Executable prompt length (chars):** min=0, median=149, p90=3409, max=110957, mean=1117.15
- **Non-English prompt hint (`non_ascii > 5%`):** 127/14321 (0.9%)

### Modality 3 — Structured Config & Dynamic Expressions (`$fromAI` / Boundary Drift)

- **Workflows using `$fromAI(...)`:** 1011/14321 (7.1%)
- **Workflows with dynamic expression on sink-sensitive param (`sendTo`/`url`/`channel`/`query`/`command`):** 7383/14321 (51.6%)
- **Workflows with `$fromAI()` directly on sink-sensitive param:** 311/14321 (2.2%)
- **Workflows declaring credential types:** 8853/14321 (61.8%)

### Top 15 Executable Node Types

| Node Type | Instances |
| --- | ---: |
| `n8n-nodes-base.code` | 32383 |
| `n8n-nodes-base.httpRequest` | 21333 |
| `n8n-nodes-base.set` | 18276 |
| `n8n-nodes-base.if` | 16000 |
| `n8n-nodes-base.googleSheets` | 14126 |
| `@n8n/n8n-nodes-langchain.agent` | 6609 |
| `n8n-nodes-base.gmail` | 6351 |
| `n8n-nodes-base.scheduleTrigger` | 5551 |
| `@n8n/n8n-nodes-langchain.lmChatOpenAi` | 5239 |
| `n8n-nodes-base.telegram` | 4740 |
| `n8n-nodes-base.slack` | 4274 |
| `n8n-nodes-base.wait` | 3944 |
| `n8n-nodes-base.merge` | 3891 |
| `n8n-nodes-base.manualTrigger` | 3497 |
| `n8n-nodes-base.webhook` | 3419 |

### Top 10 Declared Credential Types (Names Only)

| Credential Type | Workflows |
| --- | ---: |
| `openAiApi` | 3001 |
| `googleSheetsOAuth2Api` | 2681 |
| `gmailOAuth2` | 1910 |
| `googlePalmApi` | 1219 |
| `httpHeaderAuth` | 1167 |
| `telegramApi` | 1109 |
| `googleDriveOAuth2Api` | 930 |
| `slackApi` | 744 |
| `slackOAuth2Api` | 513 |
| `smtp` | 404 |

## 4. Deduplication & Accidental Secret-Leakage Sanity Check

- **Exact structural duplicate groups:** 151
- **Near-duplicate groups (same node-type multiset):** 461
- **Potential hardcoded secret patterns detected in raw public templates:** 13
  - `workflow_id=10729` matched `openai_sk_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=10729` matched `aws_access_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=11141` matched `openai_sk_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=13386` matched `google_api_key` (2x) — *inspect/redact before sharing*
  - `workflow_id=16434` matched `google_api_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=20480` matched `aws_access_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=3858` matched `openai_sk_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=5021` matched `aws_access_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=5174` matched `openai_sk_key` (1x) — *inspect/redact before sharing*
  - `workflow_id=5740` matched `openai_sk_key` (1x) — *inspect/redact before sharing*

## 5. Prelim Draft Truth-Check (Live API Probe Verification)

### 5.1 Prelim Charter 8 n8n Template IDs

| Workflow ID | Fetch Status | Live Template Name | Views | Exec Nodes | `ai_tool`s | Sys Prompt? | `$fromAI` Exprs | Dynamic Sinks | Multi-Tool Agent? |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| `7011` | `cached_200` | Ai-powered email inbox manager with GPT-4, Gmail, and Slack integration | 1909 | 21 | 0 | False | 0 | 0 | False |
| `9638` | `cached_200` | Automated email digest from Gmail to Slack with GPT-4o summary | 250 | 10 | 0 | True | 0 | 0 | True |
| `2612` | `cached_200` | AI agent to chat with Supabase/PostgreSQL DB | 19211 | 6 | 3 | True | 2 | 2 | True |
| `3090` | `cached_200` | ✨📊Multi-AI agent chatbot for Postgres/Supabase DB and QuickCharts + tool router | 13441 | 19 | 5 | True | 3 | 3 | True |
| `11848` | `cached_200` | Provision new hires in Google Workspace, Slack, Notion, Gmail and Sheets with AI | 119 | 18 | 0 | True | 0 | 1 | True |
| `9849` | `cached_200` | Automate Google Meet notes with GPT-4.1-mini, Notion, Slack & Gmail distribution | 865 | 20 | 0 | False | 0 | 2 | True |
| `8266` | `cached_200` | Create AI intelligence briefs from newsletters with Gemini, Slack, and Notion | 407 | 15 | 1 | True | 1 | 0 | True |
| `10953` | `cached_200` | Create free Slack Pro alternative with AI summaries & Google Drive archiving | 119 | 14 | 2 | True | 3 | 0 | True |

### 5.2 Prelim Charter 3 GHSA Advisory IDs

| GHSA ID | Fetch Status | CVE ID | Severity | Has GitHub Patch Link? | Live Summary |
| --- | --- | --- | --- | --- | --- |
| `GHSA-93xw-j965-9mx3` | `fetched_200` | `CVE-2026-77258` | `high` | True | MCP Atlassian: Arbitrary file read/exfiltration via upload_attachment missing validate_safe_path() |
| `GHSA-hv85-774v-26fg` | `fetched_200` | `NONE (GHSA-only)` | `high` | False | auth-fetch-mcp: SSRF and disk exfiltration via unvalidated auth_fetch and download_media URLs |
| `GHSA-67q9-58vj-32qx` | `fetched_200` | `CVE-2026-30856` | `medium` | False | WeKnora Vulnerable to Tool Execution Hijacking via Ambigous Naming Convention In MCP client and Indirect Prompt Injectio |

## 6. Source 2 (GHSA) Feasibility Diagnostics (Oracle B Reality Check)

- **GHSA API Advisories Fetched & Normalized:** `45` (+ `2` unverified Huntr seeds in `configs/huntr_seed.json`)
- **GHSA-Only (No CVE assigned):** `4/45` (**8.9%**)
- **Contains Direct GitHub Commit / PR Patch Link (Oracle B candidate signal):** `17/45` (**37.8%**)
- **Severity Breakdown:** `{'medium': 25, 'high': 11, 'low': 3, 'critical': 6}`

### Top Affected Packages in Fetched GHSA Pool

| Ecosystem:Package | Advisories |
| --- | ---: |
| `npm:n8n` | 25 |
| `pip:langchain` | 15 |
| `pip:langchain-community` | 2 |
| `npm:langchain` | 2 |
| `pip:langsmith` | 1 |
| `npm:langsmith` | 1 |
| `pip:langchain-classic` | 1 |
| `go:github.com/Tencent/WeKnora` | 1 |
| `pip:mcp-atlassian` | 1 |
| `pip:numexpr` | 1 |
| `pip:langchain-anthropic` | 1 |
| `pip:langchain-core` | 1 |

### Matched Threat / Ecosystem Tags in GHSA Pool

| Tag | Advisories |
| --- | ---: |
| `n8n` | 25 |
| `rce_or_exec` | 24 |
| `langchain` | 17 |
| `prompt_injection` | 8 |
| `exfiltration` | 7 |
| `rag` | 6 |
| `agent` | 6 |
| `ssrf` | 5 |
| `mcp` | 5 |

## 7. Longitudinal Panel & Quasi-Experiment Readiness (`v1.80.0` Shock: `2025-02-17`)

- **Observed Creation Date Range:** `2019-08-31` → `2026-11-23`
- **Unique Creators (`author_username`):** `3180` (Publishing in BOTH Pre & Post: `81` all / `48` AI)

| Cohort Group | Workflows | Uses `$fromAI()` | `$fromAI()` on External Sink | Verified Creators `$fromAI()` | Unverified Creators `$fromAI()` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ai_agent_pre` | 131 | 24 (18.3%) | 6 (4.6%) | 20/120 (16.7%) | 4/11 (36.4%) |
| `ai_agent_post` | 4229 | 871 (20.6%) | 262 (6.2%) | 737/3681 (20.0%) | 134/548 (24.5%) |
| `non_agent_ai_pre` | 167 | 3 (1.8%) | 3 (1.8%) | 2/134 (1.5%) | 1/33 (3.0%) |
| `non_agent_ai_post` | 3373 | 113 (3.4%) | 40 (1.2%) | 103/2886 (3.6%) | 10/487 (2.1%) |
| `non_ai_pre` | 1021 | 0 (0.0%) | 0 (0.0%) | 0/852 (0.0%) | 0/169 (0.0%) |
| `non_ai_post` | 5400 | 0 (0.0%) | 0 (0.0%) | 0/4347 (0.0%) | 0/1053 (0.0%) |
