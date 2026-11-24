# Study 1 · Phase 1 Data Collection & Pipeline Plan

> **Scope Lock (Phase 1 Only):**
> 核心只做一件事——把 **「真实原始数据抓取 (Stage 1) → 三模态结构化解析 (Stage 2) → 初步质量体检与留痕 (Stage 3)」** 这条端到端 Data Pipeline 在本地跑通并形成可复现审计留痕。
>
> **Explicitly Out of Scope in Phase 1:** 不做任何规则打标作为 Ground Truth (`Y`)、不做 Red-Teaming 沙箱执行、不做 GAT 模型训练、不做 Dify 全量抓取（仅预留统一接口与扩展位）。

---

## 0. Dataset Roles & Two-Part Evaluation Design (No Forced 1:1 Join)

在进入管线细节前，明确两个数据源在 **Evaluation Design（双 Oracle 架构）** 中各自独立的角色——**GHSA 不是 n8n 工作流的 `Y` 标签，两者不做 1:1 外键拼接**：

| Dataset | Role in Study 1 | How `(X, Y)` Is Formed Downstream | Phase 1 Responsibility |
| --- | --- | --- | --- |
| **Source 1: n8n Workflows** | **主数据集（Train / Val / In-Distribution Test）** | `X_main` = n8n 三模态结构化表示；`Y_main` = **Week 2 Oracle A（沙箱 Canary Red-Teaming 实测）**，覆盖 Zero-CVE 涌现组合风险 | 抓取原始 JSON + 确定性三模态解析 (`M1/M2/M3`) + 质量体检 |
| **Source 2: GHSA (+ Huntr Seed)** | **威胁锚定 + External OOD Test Set（不参与训练）** | 1) 锚定真实 `P1/P2/P3` 攻击模式并校准 Oracle A 红队载荷；<br>2) **Oracle B（External OOD Evaluation）**：筛选带补丁记录的 Agent/MCP 漏洞，独立成对构造 `(X_pre_patch, Y=1)` vs. `(X_post_patch, Y=0)` | 抓取官方 GHSA API + 规范化包版本/CVE 覆盖率/修复 Commit 链接 + 质量体检 |

---

## 1. End-to-End Pipeline Architecture

```text
configs/fetch_config.yaml
          │
          ▼
┌──────────────────────────────────────────────────────────┐
│ Stage 1: src/01_fetch_data.py                            │
│ - Source 1: n8n Public Templates API (Search + Detail)   │
│ - Source 2A: GitHub Security Advisories (GHSA) REST API  │
│ - Source 2B: Curated Huntr Seed Manifest (JSON)          │
│ -> Immutable raw JSONs + SHA-256 manifest + audit log    │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Stage 2: src/02_parse_trimodal.py                        │
│ - Modality 1: Graph Topology + Shared-Agent Hyperedges   │
│ - Modality 2: Unstructured Text (Prompts / Descriptions) │
│ - Modality 3: Structured Config / Cred Types / $fromAI() │
│ -> Canonical JSONL + tabular summaries + parse audit log │
└─────────────────────────┬────────────────────────────────┘
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Stage 3: src/03_quality_audit.py                         │
│ - PRISMA-style Attrition Funnel                          │
│ - Schema / Graph / Modality Completeness Diagnostics     │
│ - Dedup + Secret-Leakage Sanity Check                    │
│ - Pilot-8 Anchor Verification against Charter Table      │
│ -> quality_health_report.md + quality_metrics.json       │
└──────────────────────────────────────────────────────────┘
```

### Target Repository Layout

```text
agent-compositional-governance/
├── docs/
│   ├── PROJECT_CHARTER.md          # Living Study 1 Charter
│   └── DATA_COLLECTION_PLAN.md     # This specification
├── configs/
│   ├── fetch_config.yaml           # Versioned queries, limits, rate-limit settings
│   └── huntr_seed.json             # Curated Huntr advisory metadata (non-scraping)
├── src/
│   ├── 01_fetch_data.py            # Stage 1: Raw data acquisition + SHA-256 audit
│   ├── 02_parse_trimodal.py        # Stage 2: Deterministic trimodal parser
│   └── 03_quality_audit.py         # Stage 3: Quality health check & report
└── data/                           # Raw blobs gitignored; audit logs & summaries tracked as needed
    ├── raw/
    │   ├── n8n/
    │   │   ├── index_pages/        # Paginated search responses
    │   │   └── workflows/          # Immutable {workflow_id}.json files
    │   └── ghsa/
    │       ├── search_pages/       # Raw GHSA API responses
    │       └── seed_advisories/    # Explicit Charter seed GHSA JSONs
    ├── processed/
    │   ├── trimodal_workflows.jsonl # Canonical 1-line-per-workflow trimodal schema
    │   ├── workflow_summary.csv     # Flat workflow-level stats & inclusion flags
    │   ├── node_catalog.csv         # Node-level inventory (type, category, expressions)
    │   └── ghsa_advisories.jsonl    # Normalized GHSA + Huntr seed records
    └── audit/
        ├── raw_manifest.jsonl       # Every raw file's path, byte size, SHA-256, UTC time
        ├── fetch_audit_log.json     # Run metadata, CLI args, git SHA, HTTP stats, corpus hash
        ├── parse_audit_log.json     # Parse counts, error list, schema version
        ├── quality_metrics.json     # Machine-readable QA metrics
        └── quality_health_report.md # Human-readable QA report & Pass/Fail gate checklist
```

---

## 2. Two-Tier Execution Strategy (Pilot First → Full Run)

为了避免一次性抓取上千条后才发现 API schema 变更或解析器遗漏，采取两阶段跑通策略：

| Mode | CLI Flag | Target Volume | Purpose |
| --- | --- | --- | --- |
| **Tier 1: Pilot / Smoke Run** | `--mode pilot` | 8 个 Charter 锚点模板 (`7011, 9638, 2612, 3090, 11848, 9849, 8266, 10953`) + 20–40 条热门 AI 模板 + 5 条 Charter 锚点 GHSA + 15–20 条 GHSA 检索样本 | 2 分钟内验证端到端 `01 -> 02 -> 03` 全流程、核对 Charter Pilot-8 真机 JSON、发现字段边缘情况 |
| **Tier 2: Full Archival Run** | `--mode full --resume` | **1,000–1,500** 条去重 n8n AI/Agent 模板 + **50–100+** 条 AI Agent / MCP / n8n / Dify / LangChain 相关 GHSA 漏洞公告 | 生成 Study 1 主语料库与完整加密留痕；支持断点续传 (`--resume`) |

---

## 3. Stage-by-Stage Specification

### Stage 1: Real Raw Data Acquisition (`src/01_fetch_data.py`)

#### 3.1 Source 1 — n8n Public Templates API
- **Index discovery:** Paginate `https://api.n8n.io/api/templates/search` across explicit query/category buckets configured in `configs/fetch_config.yaml`:
  - Core categories/keywords: `AI`, `AI Agent`, `LangChain`, `MCP`, `OpenAI`, `Claude`, `Gemini` (deduplicated by `workflow_id`).
  - Always include Charter Pilot-8 anchor IDs (`7011, 9638, 2612, 3090, 11848, 9849, 8266, 10953`) so longitudinal consistency is verifiable.
- **Full workflow fetch:** For each discovered `workflow_id`, fetch `https://api.n8n.io/api/templates/workflows/{id}` to obtain complete `nodes`, `connections`, `totalViews`, `categories`, `createdAt`, `description`, and author metadata.
- **Raw immutability & politeness:**
  - Save exact raw JSON verbatim to `data/raw/n8n/workflows/{id}.json` (atomic temp-file + rename write).
  - Polite academic `User-Agent`, `0.3–0.6s` jittered delay between requests, exponential backoff on HTTP `429/5xx`, automatic skip if valid file exists under `--resume`.

#### 3.2 Source 2 — Security Advisories (GHSA API + Curated Huntr Seed)
- **GHSA REST API (`https://api.github.com/advisories`):**
  - Explicit fetch of Charter seed IDs (`/advisories/GHSA-93xw-j965-9mx3`, `/advisories/GHSA-hv85-774v-26fg`, `/advisories/GHSA-67q9-58vj-32qx`, etc.).
  - Keyword/ecosystem pagination filtering for agentic/workflow ecosystems (`mcp`, `model-context-protocol`, `n8n`, `dify`, `langchain`, `agent`, `prompt injection`, `ssrf`, `rag`, `tool`).
  - Optional `GITHUB_TOKEN` read from environment variable (never hardcoded or logged) to avoid unauthenticated rate limits.
- **Huntr Advisories (`configs/huntr_seed.json`):**
  - Since Huntr lacks a stable public bulk JSON API, Phase 1 tracks Huntr disclosures (e.g., `Huntr-a2c2c0f6`, `Huntr-fe3226b2`) via a versioned seed manifest containing URL, CVE/GHSA cross-ref (if any), affected software, pattern mapping, and verification timestamp—preventing scraper fragility from breaking pipeline reproducibility.

#### 3.3 Cryptographic Audit Trail (`data/audit/`)
Every run appends/writes:
1. `raw_manifest.jsonl`: `{source, record_id, rel_path, sha256, bytes, fetched_at_utc, http_status}`
2. `fetch_audit_log.json`:
   - `run_id` (UUID4), `mode` (`pilot` | `full`), `started_at_utc`, `finished_at_utc`
   - `git_commit_sha`, `git_dirty`, `python_version`, `cli_args`, `config_sha256`
   - Per-source HTTP counters (`attempted`, `succeeded`, `skipped_cached`, `failed_404`, `failed_other`)
   - **Corpus root SHA-256** (deterministic hash over sorted `(rel_path, sha256)` pairs in `raw_manifest.jsonl`)

---

### Stage 2: Deterministic Trimodal Structured Parsing (`src/02_parse_trimodal.py`)

> **Anti-Circularity Principle:** Stage 2 extracts **purely objective structural, textual, and parameter features**. It does **not** assign heuristic ground-truth risk labels (`Y`), preserving strict separation between features, static rule baselines, and Week 2 Red-Teaming / Patch-Diff oracles.

Each raw workflow JSON is parsed into one canonical JSON object in `data/processed/trimodal_workflows.jsonl`:

#### 3.4 Workflow Metadata & Transparent Inclusion Flags
- `workflow_id`, `name`, `total_views`, `created_at`, `categories`, `source_sha256`
- Objective screening flags (used for PRISMA attrition reporting, not as `Y`):
  - `has_executable_nodes`: count of non-`stickyNote` nodes > 0
  - `has_ai_node`: contains any `@n8n/n8n-nodes-langchain.*` or OpenAI/Anthropic/Gemini/LLM node
  - `has_agent_node`: contains an Agent / Tool-calling orchestrator node (e.g., `langchain.agent`, `mcpClientTool`, OpenAI Assistants)
  - `ai_tool_count`: number of nodes connected via `ai_tool` edges (or marked `*Tool`)
  - `distinct_io_connector_count`: number of distinct non-LLM external/internal service connectors (Gmail, Slack, Postgres, HTTP Request, Google Drive, Notion, etc.)
  - `is_multi_tool_agent`: `has_ai_node` AND (`ai_tool_count >= 2` OR (`has_agent_node` AND `distinct_io_connector_count >= 2`)) — configurable threshold logged in `parse_audit_log.json`

#### 3.5 Modality 1 — Graph Topology (`graph`)
- **Executable Nodes** (separating `n8n-nodes-base.stickyNote` out of the execution graph into documentation metadata):
  - `node_id`, `name`, `type`, `type_version`, `coarse_role` (`trigger`, `ai_agent`, `llm_model`, `ai_tool`, `ai_memory`, `ai_parser`, `ai_retriever`, `data_connector`, `http_webhook`, `code_exec`, `flow_control`, `other`)
- **Explicit Directed Edges** parsed from `connections`:
  - `source_node`, `target_node`, `edge_type` (`main`, `ai_tool`, `ai_languageModel`, `ai_memory`, `ai_outputParser`, `ai_document`, `ai_retriever`, etc.), `output_idx`, `input_idx`
- **Shared-Agent Context Hyperedges (`shared_context_groups`)**:
  - In n8n JSON, sub-node edges (`ai_tool`, `ai_memory`, `ai_retriever`) point **from Tool → AI Agent**.
  - For every AI Agent / Chain hub node, materialize its **shared context group**: all attached tools, memory, retrievers, incoming `main` upstream feeds, and outgoing `main` downstream consumers—directly capturing implicit LLM context-window reachability.
- **Graph Metrics:** `num_exec_nodes`, `num_explicit_edges`, `num_ai_tool_edges`, `num_shared_context_groups`, `max_agent_tool_degree`, `num_connected_components`, `has_cycle`, `dangling_edge_count`.

#### 3.6 Modality 2 — Unstructured Semantic Text (`text`)
- Extract per-node text payloads cleanly labeled by field origin:
  - Executable instruction text: `systemMessage`, `prompt`, `text`, `instructions`, `toolDescription`, `description`, `messages` (nested inside `options` or `parameters`).
  - Workflow/documentation text (kept separate for ablation): workflow `description`, `stickyNote` `content`, node `notes`.
- Compute lightweight diagnostics: `total_prompt_chars`, `has_custom_system_prompt`, `has_tool_descriptions`, `sticky_note_count`.

#### 3.7 Modality 3 — Structured Parameters, Credentials & Dynamic Expressions (`structured`)
- Recursively walk every node's `parameters` dict/list to extract:
  - **All n8n dynamic expressions** (`={{ ... }}` / `{{ ... }}`) with structured tags:
    - `is_from_ai`: regex match `\$fromAI\(` + extracted parameter key(s) (e.g., `recipient_email`)
    - `is_upstream_ref`: references `$json`, `$('...')`, `$node[...]`, `$input`
    - `is_env_ref`: references `$env`, `$vars`
  - **Action & Boundary Parameters:** `resource`, `operation`, HTTP `method` & `url`, email `sendTo`/`toEmail`/`ccList`, messaging `channel`/`chatId`, DB `query`/`table`, code/exec `jsCode`/`pythonCode`/`command`.
  - **Hardcoded vs. Dynamic Sink Binding Flags:** For each boundary parameter (`sendTo`, `url`, `channel`, `query`, `command`), record whether its value is `hardcoded_literal`, `from_ai_dynamic`, or `upstream_expr_dynamic`.
  - **Declared Credential Types Only:** Extract keys of `node.credentials` (e.g., `gmailOAuth2`, `postgres`, `slackApi`)—never credential IDs or secret values.

#### 3.8 Source 2 Normalization — GHSA + Huntr Advisory Records (`ghsa_advisories.jsonl`)
For every fetched GHSA record (and curated Huntr seed), extract structured metadata supporting both threat-taxonomy grounding and future **Oracle B (External OOD Evaluation)** patch-pair construction:
- `advisory_id` (`ghsa_id` / `huntr_id`), `cve_id` (and boolean `is_ghsa_only_no_cve` to empirically quantify GHSA's coverage advantage over legacy CVE/NVD in the Agent/MCP ecosystem).
- `severity`, `cvss_score`, `cwe_ids`, `published_at`, `updated_at`, `summary`.
- `affected_packages`: ecosystem (`npm`, `pip`, etc.), package name, `vulnerable_version_range`, `first_patched_version`.
- `patch_references`: extracted GitHub `commit` / `pull` URLs (`has_patch_link` flag) to identify high-value Oracle B Pre/Post-patch candidates.

---

### Stage 3: Initial Data Quality Health Check & Traceability (`src/03_quality_audit.py`)

Generates `data/audit/quality_health_report.md` and `data/audit/quality_metrics.json` covering 6 diagnostic sections:

1. **PRISMA-Style Data Attrition Funnel:**
   - Raw Index Candidates → Valid Downloaded JSON → Non-Empty Executable Graph → Contains AI/LLM Node → Multi-Tool Agent (`is_multi_tool_agent`) → Deduplicated Clean Corpus.
2. **Schema & Structural Integrity Audit:**
   - JSON parse failures, missing `nodes`/`connections`, dangling edges, unknown/community node types (`n8n-nodes-*` top frequencies), StickyNote share.
3. **Trimodal Richness Distributions:**
   - **M1 (Topology):** Node count, edge count, `ai_tool` fan-in per Agent (min / p25 / median / p75 / p95 / max).
   - **M2 (Text):** % of Agents with non-empty `systemMessage`, prompt length distribution, English vs. non-English heuristic split.
   - **M3 (Structured/Expressions):** % of workflows with `$fromAI()`, % with dynamic sink bindings (`sendTo`/`url`/`query`), top 25 node types & credential types.
4. **Deduplication & Potential Secret-Leakage Scan:**
   - Exact structural hash duplicates + near-duplicate detection (identical sorted node-type signature).
   - Regex scan on public templates for accidentally pasted tokens (`sk-`, `ghp_`, `xoxb-`, `AIza`, bearer tokens) so any tainted strings are flagged/redacted before downstream storage or LLM usage.
5. **Charter Pilot-8 & GHSA Seed Anchor Verification:**
   - Side-by-side table confirming all 8 Pilot workflows (`7011, 9638, 2612, 3090, 11848, 9849, 8266, 10953`) and seed GHSAs were successfully fetched and parsed, showing extracted node counts, `ai_tool` counts, `$fromAI()` presence, and prompt lengths.
6. **Phase 1 Pass/Fail Exit Gates:**
   - [ ] `01_fetch_data.py` completed with SHA-256 `raw_manifest.jsonl` and `fetch_audit_log.json`.
   - [ ] Parse success rate ≥ 99% on valid downloaded JSONs; 0 unhandled exceptions.
   - [ ] All 8 Charter Pilot workflows verified (or any deleted/renamed upstream IDs explicitly documented).
   - [ ] Multi-tool AI Agent yield and `$fromAI()` / prompt completeness documented in `quality_health_report.md`.
   - [ ] Zero unflagged hardcoded secrets leaked into tracked files.

---

## 4. Local Environment & Execution Notes

- **Python Runtime:** Local environment currently has `Python 3.9.0`. All scripts will use `from __future__ import annotations` and Python 3.9-compatible type hints inside a dedicated local virtual environment (`.venv`).
- **Minimal Dependencies (`requirements.txt`):** `requests`, `pyyaml`, `networkx`, `pandas` (pure Python / standard scientific stack; no heavy PyTorch/PyG needed in Phase 1).
- **Git Hygiene (`.gitignore`):** Ignore `.venv/`, `__pycache__/`, `.env`, and heavy raw JSON blobs (`data/raw/`) while keeping `configs/`, `src/`, `docs/`, and compact audit reports (`data/audit/fetch_audit_log.json`, `data/audit/quality_health_report.md`) easy to inspect and version.

---

## Revision History

| Version | Date | Summary of Changes |
| --- | --- | --- |
| v1.0 | 2026-11-21 | Initial Phase 1 end-to-end Data Pipeline plan (`Fetch -> Trimodal Parse -> Quality Health Check`). |
| v1.1 | 2026-11-21 | Added Section 0 clarifying Two-Part Evaluation Design (Oracle A = In-Distribution Sandbox Red-Teaming on n8n; Oracle B = External OOD Evaluation via GHSA/Huntr Patch Diffs, no forced 1:1 join) and Section 3.8 GHSA normalization schema (`is_ghsa_only_no_cve`, `patch_references`). |
