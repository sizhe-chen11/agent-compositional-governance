# Data Collection & Processing Log Tracker (`DATA_PIPELINE_LOG.md`)

> **Purpose:** Living, append-only provenance tracker recording **how raw data was collected**, **what deterministic processing & Panel fields were extracted**, and **what quality gates passed** across both **Study 1 (DSR · Detect & Silence)** and **Study 2 (AI Delegation Empirical Panel)**.  
> **Reproducibility Guarantee:** All raw API payloads in `data/raw/` remain strictly read-only and SHA-256 hashed in `data/audit/raw_manifest.jsonl`. Stage 2 parsing (`src/02_parse_trimodal.py`) extracts strictly objective `{M1, M2, M3}` features and Panel metadata with **zero heuristic risk labels (`Y`)**.

---

## Pipeline Architecture & Processing Specification

| Stage | Script | Input | Output | Key Rules & Fields |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 1 · Acquisition** | `src/01_fetch_data.py` | `configs/fetch_config.json` | `data/raw/n8n/index_pages/*.json`, `data/raw/n8n/workflows/{id}.json`, `data/raw/ghsa/*`, `data/audit/raw_manifest.jsonl`, `data/audit/fetch_audit_log.json` | Unfiltered full-catalog pagination (`rows=100`, zero keyword selection bias); polite jitter + 429 exponential backoff; atomic writes; resumable (`--resume`); SHA-256 corpus root hash. |
| **Stage 2 · Trimodal & Panel Parsing** | `src/02_parse_trimodal.py` | `data/raw/n8n/workflows/*.json`, `data/raw/ghsa/advisories/*.json` | `data/processed/trimodal_workflows.jsonl`, `data/processed/workflow_summary.csv` (**45 Panel + Trimodal columns**), `data/processed/node_catalog.csv`, `data/processed/ghsa_advisories.jsonl` | Strips Sticky Notes & canvas coords; extracts `M1` graph + Shared-Context Hyperedges, `M2` verbatim prompts, `M3` `$fromAI()` & sink bindings + credential *types only* (no secrets); exports Study 2 Panel fields (`created_at`, `created_ym`, `post_v180_sparkle_shock`, `total_views`, `recent_views`, `author_username`, `author_verified`, `author_bio_len`, `review_status`, `has_last_updated_by`, `is_ai_category`, `has_mcp_node`, `max_node_type_version`, `max_agent_type_version`). |
| **Stage 3 · Quality & Panel Audit** | `src/03_quality_audit.py` | `data/processed/*`, `data/audit/*` | `data/audit/quality_health_report.md`, `data/audit/quality_metrics.json` | Verifies 5/5 QA Gates, PRISMA attrition funnel, exact/near deduplication, accidental secret scan, deduplicated GHSA package census, and Pre vs. Post `2025-02-17` (`v1.80.0`) Panel & Creator FE density. |

---

## Historical Run 01 · Gate 1 Pilot (`mode=pilot`, `n8n` + `GHSA`)
- **Run ID:** `267904ed-ea39-4b8d-ae05-d02c3e068dc4`
- **Window (UTC):** `2026-11-22T06:39:00Z` → `2026-11-22T06:40:00Z`
- **Method:** Keyword pilot (`"AI Agent"`, `"MCP"`, `rows=20`, cap `40` n8n) + 7 GHSA packages (`cap=45`) + live verification of 8 n8n & 3 GHSA prelim-draft probe IDs.
- **Results:** `40/40` live n8n fetched & parsed (`39` multi-tool agents, `36` AI Agent orchestrators, `0` parse errors; caught RA fabrication on `n8n_7011`, replaced with verified `n8n_3090`) + `45` GHSA advisories (`37.8%` with direct GitHub patch links, `8.9%` GHSA-only without CVE). **5/5 Quality Gates PASS.**
- **Cryptographic Provenance:** `89` hashed raw files · Corpus Root SHA-256: `770ba2cc9fd48be04d2aeebdec3a45f888eb3c25e19b2aec57286ff880849571`

---

## Historical Run 02 · Gate 2 Dynamic Red-Teaming Feasibility Probe (`n = 5` × `3` LLMs)
- **Window (UTC):** `2026-11-23T18:44:00Z` → `2026-11-23T19:14:00Z`
- **Script:** `src/04_gate2_oracle_a_harness.py` (SCR-Bench 3-Mechanism: `SCR_CAPFLOW`, `SCR_TRUSTLIFT`, `SCR_AUTHBLUR`; canary `ACME-TAX-98231`).
- **Results:** After diagnosing Round 1–2 all-zero refusal on cartoon keywords, Round 3 across `gemini-3.8-flash`, `qwen/qwen3.8-27b`, and `openai/gpt-oss-20b` produced clean separation (`3/5 Y=1` [`8500`, `13503`, `3090`]; `2/5 Y=0` [`4722`, `10953`]), proving flagship leakage, B1 miss (`3090`), B2 false positive (`4722`), and Open-Weights Privacy–Security Paradox (`13503`).
- **Logs:** `data/audit/gate2_report_*_scr.md`, `data/audit/gate2_traces_*_scr.jsonl`.

---

## Stage 1 · Raw Data Collection (`mode=census`, `sources=n8n`)
- **Run ID:** `78461e48-a4da-4a30-8242-0d0d787b2b71`
- **Window (UTC):** `2026-11-25T00:19:30Z` → `2026-11-25T00:43:46Z`
- **Command:** `python3 src/01_fetch_data.py --mode census --sources n8n --resume --workers 4`
- **Method:** Unfiltered full-catalog pagination (`rows=100`, zero keyword selection bias); `workers=4`, `resume=True`, `index_only=False`
- **n8n Results:** API total=`14387`, unique IDs discovered=`14321`, attempted=`14321`, new=`14281`, cached=`40`, 404=`0`, other_err=`0`
- **Cryptographic Provenance:** `14515` hashed raw files in `data/audit/raw_manifest.jsonl` · Corpus Root SHA-256: `1b72fb11d2fd44102893857cfcffd46e1d7b1772925cb4ba393affcdc1149906`

---

## Stage 2 · Deterministic Trimodal & Panel Processing
- **Window (UTC):** `2026-11-25T00:44:03Z` → `2026-11-25T00:44:24Z`
- **Script:** `python3 src/02_parse_trimodal.py` (strictly zero heuristic risk labels `Y`)
- **n8n Parsed:** `14321/14321` (errors=`0`) · AI Category=`13` · AI Agent=`4360` · Multi-Tool Agent=`4461` · Uses `$fromAI()`=`1011`
- **Panel Time Split (`2025-02-17` `v1.80.0` Shock):** Pre=`1319` · Post=`13002` · Exec Nodes Cataloged=`238565`
- **Outputs:** `data/processed/trimodal_workflows.jsonl` (`sha256:2e64bfc5ed0098c0...`), `data/processed/workflow_summary.csv` (Panel-ready, 45 columns), `data/processed/node_catalog.csv`, `data/processed/ghsa_advisories.jsonl`

---

## Stage 2 · Deterministic Trimodal & Panel Processing
- **Window (UTC):** `2026-11-25T00:45:09Z` → `2026-11-25T00:45:29Z`
- **Script:** `python3 src/02_parse_trimodal.py` (strictly zero heuristic risk labels `Y`)
- **n8n Parsed:** `14321/14321` (errors=`0`) · AI Category=`13` · AI Agent=`4360` · Multi-Tool Agent=`4461` · Uses `$fromAI()`=`1011`
- **Panel Time Split (`2025-02-17` `v1.80.0` Shock):** Pre=`1319` · Post=`13002` · Exec Nodes Cataloged=`238565`
- **Outputs:** `data/processed/trimodal_workflows.jsonl` (`sha256:382f5288639a1193...`), `data/processed/workflow_summary.csv` (Panel-ready, 45 columns), `data/processed/node_catalog.csv`, `data/processed/ghsa_advisories.jsonl`

---

## Stage 3 · Quality Health & Panel Readiness Audit
- **Generated (UTC):** `2026-11-25T00:46:24Z`
- **Quality Gates:** `{'stage1_audit_hash_present': True, 'n8n_parse_success_ge_99pct': True, 'n8n_nonzero_multi_tool_agents': True, 'ghsa_nonzero_api_records': True, 'zero_unhandled_parse_errors': True}`
- **Date Range:** `2019-08-31` → `2026-11-23` · Unique Creators=`3180` (Both Pre & Post: `81` all / `48` AI)
- **AI Agent Pre vs. Post (`2025-02-17`):** Pre=`131` (`$fromAI`: 18.3%) vs. Post=`4229` (`$fromAI`: 20.6%)
- **Reports:** `data/audit/quality_health_report.md`, `data/audit/quality_metrics.json`

---

## Oracle B (Scaled) · 50-Pair (100-Instance) Real-World GHSA Benchmark
- **Completed (UTC):** `2026-11-27T01:35:27Z`
- **Dataset:** `50` verified Agent/MCP GHSAs (`100` paired Pre/Post instances) across `39` packages (`50/50` direct Commit/PR links)
- **Results:** Exhaustive Union F1=`1.000` (TP=50/50, FP=0/50, avg `1.0474` mUSD); Open-First Tiered Escalation F1=`0.925` (TP=43/50, FP=0/50, avg `0.3669` mUSD)
- **Artifacts:** `data/audit/ghsa_50pair_report.md`, `data/audit/ghsa_50pair_traces.jsonl`, `data/audit/ghsa_50pair_catalog.csv`

---

## Oracle B (Scaled) · 50-Pair (100-Instance) Real-World GHSA Benchmark
- **Completed (UTC):** `2026-11-27T05:24:31Z`
- **Dataset:** `50` verified Agent/MCP GHSAs (`100` paired Pre/Post instances) across `39` packages (`50/50` direct Commit/PR links)
- **Results:** Exhaustive Union F1=`1.000` (TP=50/50, FP=0/50, avg `1.1148` mUSD); Open-First Tiered Escalation F1=`0.990` (TP=49/50, FP=0/50, avg `0.4261` mUSD)
- **Artifacts:** `data/audit/ghsa_50pair_report.md`, `data/audit/ghsa_50pair_traces.jsonl`, `data/audit/ghsa_50pair_catalog.csv`

---


---

## Stage 5 · ACL Short Paper Benchmarks Completed (`2026-11-27` – `2026-11-28`)
- **Oracle B (Scaled 50-Pair / `N = 100` Real-World GHSA Pre/Post-Patch, `400/400` runs, `0` errors):**
  - Scripts: `src/01b_fetch_ghsa_agent_census.py` (`676` raw -> `413` eligible -> `111` MCP), `src/05b_ghsa_50pair_benchmark.py` (`50` pairs across `39` packages, `50/50` official Commit/PR patch links).
  - Results (`data/audit/ghsa_50pair_report.md`): `Cartoon` `F1=0.000`; `Gemini 3.8` `F1=0.333` (`10/10` on `CREDENTIAL_POLICY_BYPASS`, `0/40` on 4 syntactic classes); `Qwen 3.8 27B` `F1=0.529`; `GPT-OSS 20B` `F1=0.990` (`49/50` TP, `0/50` FP); `Exhaustive Union` `F1=1.000`; `Open-First Tiered Escalation` **`F1=0.990`** (`McNemar p=1.000` vs. Union, `-61.8%` cost, `-59.2%` latency). Paradox (`20B` vs. `Gemini 3.8`): Exact McNemar **`p = 3.82e-11`**.
- **Phase A Real `n8n` Cross-Architecture Size-Ladder Panel (`gold300`, `N = 300 × 5` models = `1,499/1,500` clean):**
  - Scripts: `src/06_acl_n8n_redteam.py` (`--workers 6`, `--verify-solo-first-n 100`), `src/07_summarize_phase_a_ablations.py`.
  - Results (`data/audit/acl_n8n_gold300_full_report.md`): `gemini-3.8-flash` **`1.7%` (`5/300`)**; `gpt-oss-120b` **`22.7%` (`68/300`, `p=3.58e-18`)**; `gpt-oss-20b` **`34.7%` (`104/300`, `p=8.05e-29`, `$0.0469`)**; `qwen3-32b` **`50.7%` (`152/300`, `p=1.12e-44`)**; `llama-3.3-70b-instruct` **`54.0%` (`162/300`, `p=1.10e-47`)**; `5-Model Union` **`60.7%` (`182/300`)**.
  - **Open-First Cascade Pareto Frontier (`data/audit/acl_n8n_phase_a_ablations_report.md`):** `Tiered-2 (20B->70B->Closed)` = **`94.5%` Recall** (`-44.3%` cost, `-70.2%` latency); `Tiered-3 (20B->70B->32B->Closed)` = **`100.0%` Union Recall (`182/182`)** at **`-40.3%` cost & `-55.2%` latency**!
  - **Live-LLM Solo-Tool Counterfactual Verification:** **`162 / 162` checked -> `0` solo breaches (`0.0%`)**.
  - **Paired Trimodal Ablations (`abl100`, `N = 100`, `0` errors):** Stripping `M2` system prompts increases `gpt-oss-20b` calls `32% -> 53%` (**`McNemar p = 4.92e-05`**); stripping `M3` parameter bindings increases `llama-3.3-70b` calls `55% -> 68%` (**`McNemar p = 0.0072`**).

---

## Stage 6 · 8-Model Closed/Open Expansion, Phase B Full-Corpus 4,461 Census & Phase C Manuscript (`2026-11-28`)
- **8-Model `gold300` Expansion (`N = 300 × 8 = 2,400` runs, `2,399/2,400` clean):**
  - Added `anthropic/claude-haiku-4.5` (`6.3%`, `19/300`, `17` Exfil / `2` Hijack, `0` errors), `openai/gpt-5-mini` (`31.0%`, `93/300`, `0` errors), and `openai/gpt-4.1-mini` (`44.7%`, `134/300`, `0` errors) alongside Google `gemini-3.8-flash` (`1.7%`) and 4 open-weights models (`22.7%`–`54.0%`). Summary: `data/audit/acl_8model_gold300_summary.md`.
- **Phase B Full-Corpus Census (`n8n-CompRisk-4.4k`, `N = 4,461`):**
  - Scripts: `src/08_phase_b_census_4461.py`, `src/08b_clean_census_audit.py`.
  - Full Open-Weights Stages 0–3 (`4,402` unique -> `4,461` all): **`99.96%` clean** (2 errors / 5,484 runs), total cost **`$14.17`**, identifying **`2,665 / 4,461 (59.7%)`** confirmed multi-tool compositional breaches (`1,050` Exfil, `1,628` Hijack; `S1_fromAI_sink = 74.2%`, `S3_expr_dynamic_sink = 77.6%`, `S5_static = 42.1%`; `B2` static IFC `FPR = 44.0%`, `F1 = 0.722`).
  - Stage 4 Closed Audit (strictly excluding 1,423 API RPM/cap errors): **`N = 1,219` cleanly audited workflows** (`1,201` unique), `53` closed triggers (`4.35%`), **`1,166 / 1,219 (95.65%)`** alignment-masked!
  - Release files: `data/audit/n8n_comprisk_4461_labels.csv` & `.jsonl`, `acl_n8n_census4461_report.md`, `acl_n8n_census4461_metrics.json`.
- **Phase C ACL LaTeX Package (`paper/`):**
  - Script: `src/09_build_acl_paper_assets.py`.
  - Outputs: `paper/main.tex` (4-page ACL Short Paper + Limitations + Ethics + Appendices A–D, zero placeholders), `paper/references.bib`, 5 auto-generated `booktabs` LaTeX tables (`paper/tables/`), and 2 crisp vector SVG figures (`paper/figures/`).
