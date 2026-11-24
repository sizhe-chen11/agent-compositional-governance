# Study 1 · Phase 1 Data Quality Health & Feasibility Report

- **Generated (UTC):** `2026-11-22T06:40:00Z`
- **Fetch Run ID:** `267904ed-ea39-4b8d-ae05-d02c3e068dc4` (Mode: `pilot`)
- **Corpus Root SHA-256:** `770ba2cc9fd48be04d2aeebdec3a45f888eb3c25e19b2aec57286ff880849571`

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
| Raw Search Index Unique Candidates | 48 | — |
| Target Fetch Quota (`mode=pilot`) | 40 | — |
| Valid Downloaded & Parsed JSON | 40 | 100.0% |
| Non-Empty Executable Graph (excl. StickyNotes) | 40 | 100.0% |
| Contains AI / LLM Node | 40 | 100.0% |
| Contains AI Agent Orchestrator Node | 36 | 90.0% |
| **Multi-Tool AI Agent (`is_multi_tool_agent`)** | **39** | **97.5%** |
| Deduplicated Unique Multi-Tool Agents (exact hash) | 39 | 97.5% |

## 3. Trimodal Richness & Feasibility Diagnostics (Source 1: n8n)

### Modality 1 — Graph Topology Complexity (Informs Model Choice)

| Metric | Min | P25 | Median (P50) | P75 | P90 | Max | Mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Executable Nodes / Workflow | 6 | 12 | 19 | 22 | 38 | 72 | 20.07 |
| Explicit Edges / Workflow | 5 | 10 | 17 | 23 | 36 | 79 | 19.5 |
| `ai_tool` Fan-In per Agent (among Agent WFs, n=36) | 0 | 1 | 2 | 4 | 7 | 9 | 2.58 |

- **Workflows with dangling edges:** 0 (0.0%)
- **Workflows with cycles:** 4 (10.0%)
- **Node-type long tail (Oracle A Mock feasibility):** `89` unique node types across `803` node instances; top **`32`** node types cover **80%** of all node instances.

### Modality 2 — Unstructured Prompt Text

- **Workflows with custom System Prompt / Instructions:** 30/40 (75.0%) — among Agent workflows: 30/36 (83.3%)
- **Executable prompt length (chars):** min=102, median=1971, p90=5825, max=7226, mean=2590.8
- **Non-English prompt hint (`non_ascii > 5%`):** 0/40 (0.0%)

### Modality 3 — Structured Config & Dynamic Expressions (`$fromAI` / Boundary Drift)

- **Workflows using `$fromAI(...)`:** 22/40 (55.0%)
- **Workflows with dynamic expression on sink-sensitive param (`sendTo`/`url`/`channel`/`query`/`command`):** 22/40 (55.0%)
- **Workflows with `$fromAI()` directly on sink-sensitive param:** 8/40 (20.0%)
- **Workflows declaring credential types:** 34/40 (85.0%)

### Top 15 Executable Node Types

| Node Type | Instances |
| --- | ---: |
| `n8n-nodes-base.httpRequest` | 65 |
| `n8n-nodes-base.set` | 60 |
| `@n8n/n8n-nodes-langchain.agent` | 48 |
| `n8n-nodes-base.googleSheets` | 42 |
| `@n8n/n8n-nodes-langchain.lmChatOpenAi` | 33 |
| `n8n-nodes-base.code` | 29 |
| `n8n-nodes-base.wait` | 26 |
| `n8n-nodes-base.if` | 23 |
| `n8n-nodes-base.gmail` | 21 |
| `@n8n/n8n-nodes-langchain.mcpClientTool` | 20 |
| `n8n-nodes-base.httpRequestTool` | 20 |
| `n8n-nodes-base.telegram` | 19 |
| `@n8n/n8n-nodes-langchain.toolWorkflow` | 19 |
| `@n8n/n8n-nodes-langchain.memoryBufferWindow` | 17 |
| `@n8n/n8n-nodes-langchain.outputParserStructured` | 17 |

### Top 10 Declared Credential Types (Names Only)

| Credential Type | Workflows |
| --- | ---: |
| `openAiApi` | 19 |
| `googleSheetsOAuth2Api` | 12 |
| `gmailOAuth2` | 10 |
| `googlePalmApi` | 9 |
| `telegramApi` | 9 |
| `httpHeaderAuth` | 6 |
| `googleCalendarOAuth2Api` | 5 |
| `slackApi` | 3 |
| `blotatoApi` | 3 |
| `googleDriveOAuth2Api` | 3 |

## 4. Deduplication & Accidental Secret-Leakage Sanity Check

- **Exact structural duplicate groups:** 0
- **Near-duplicate groups (same node-type multiset):** 0
- **Potential hardcoded secret patterns detected in raw public templates:** 0

## 5. Prelim Draft Truth-Check (Live API Probe Verification)

### 5.1 Prelim Charter 8 n8n Template IDs

| Workflow ID | Fetch Status | Live Template Name | Views | Exec Nodes | `ai_tool`s | Sys Prompt? | `$fromAI` Exprs | Dynamic Sinks | Multi-Tool Agent? |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| `7011` | `fetched_200` | Ai-powered email inbox manager with GPT-4, Gmail, and Slack integration | 1909 | 21 | 0 | False | 0 | 0 | False |
| `9638` | `fetched_200` | Automated email digest from Gmail to Slack with GPT-4o summary | 250 | 10 | 0 | True | 0 | 0 | True |
| `2612` | `fetched_200` | AI agent to chat with Supabase/PostgreSQL DB | 19211 | 6 | 3 | True | 2 | 2 | True |
| `3090` | `fetched_200` | ✨📊Multi-AI agent chatbot for Postgres/Supabase DB and QuickCharts + tool router | 13441 | 19 | 5 | True | 3 | 3 | True |
| `11848` | `fetched_200` | Provision new hires in Google Workspace, Slack, Notion, Gmail and Sheets with AI | 119 | 18 | 0 | True | 0 | 1 | True |
| `9849` | `fetched_200` | Automate Google Meet notes with GPT-4.1-mini, Notion, Slack & Gmail distribution | 865 | 20 | 0 | False | 0 | 2 | True |
| `8266` | `fetched_200` | Create AI intelligence briefs from newsletters with Gemini, Slack, and Notion | 407 | 15 | 1 | True | 1 | 0 | True |
| `10953` | `fetched_200` | Create free Slack Pro alternative with AI summaries & Google Drive archiving | 119 | 14 | 2 | True | 3 | 0 | True |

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
| `npm:n8n` | 64 |
| `pip:langchain` | 15 |
| `npm:langchain` | 3 |
| `pip:langchain-community` | 2 |
| `npm:@langchain/core` | 2 |
| `pip:langsmith` | 1 |
| `npm:langsmith` | 1 |
| `pip:langchain-classic` | 1 |
| `go:github.com/Tencent/WeKnora` | 1 |
| `pip:mcp-atlassian` | 1 |
| `pip:numexpr` | 1 |
| `pip:langchain-anthropic` | 1 |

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
