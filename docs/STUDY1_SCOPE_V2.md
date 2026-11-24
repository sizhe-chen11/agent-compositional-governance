# Study 1 · Lean Scope Specification (v2.0 Draft for Approval)

> **Purpose:** Streamlined, feasibility-first scope replacing the overly broad preliminary draft (`study1_project_charter.docx` v1.0/v1.1). Intentionally keeps **method/model architecture open** until empirical data and Gate 2 red-teaming feasibility are verified.

---

## 1. Core Positioning (1-Sentence North Star)

> **Pre-Deployment Compositional Governance for Enterprise AI Agent Workflows:**
> Design and evaluate a pre-deployment, trimodal governance framework over real-world enterprise multi-tool workflows (`n8n`, including native MCP integrations) that detects emergent cross-tool security risks before launch and synthesizes low-noise oversight policies—eliminating the runtime *"Fog of Warnings"* (Vance et al., *MISQ* 2025) while preserving legitimate enterprise automation productivity.

### Sharp Differentiation Across the 5-Category CS + IS Defense Landscape

| Prior Research Stream | What They Do | How Study 1 Cleanly Differentiates |
| --- | --- | --- |
| **Cat 2: Atomic Auditing** (RBAC, `mcp-scan`) | Audits individual tools/permissions in isolation. | Exposes **Zero-CVE emergent compositional blind spots** across individually benign read-only tools. |
| **Cat 3: 2026 CS Skill Composition** (*KnotScryer*, *SkillReact*, *SCR-Bench*) | Searches **hypothetical skill pairs** across isolated developer skill stores (`ClawHub`); pure technical detection metrics only. | Moves to **observed real-world enterprise workflows** (`n8n`) with multi-hop control flow, custom business prompts, `$fromAI()` dynamic parameter drift, adoption proxies (`totalViews`), and business function heterogeneity. |
| **Cat 4: Runtime Isolation / Dynamic IFC** (*IsolateGPT*, *FIDES*, *CaMeL*) | Re-engineers underlying LLM planners/execution engines at runtime; high integration cost and over-tainting friction. | Operates at the **Pre-Deployment governance layer** for citizen-developer low-code workflows without modifying LLM engines, synthesizing lightweight runtime policies upfront. |
| **Cat 5: Behavioral Warning Design** (Anderson et al., *JMIS* 2016; Vance et al., *MISQ* 2018, 2025) | Modifies UI appearance (e.g., polymorphic warnings) to fight warning habituation. | Eliminates benign pop-ups **at the system source** via pre-deployment compositional silencing; hands off human-subject testing cleanly to **Study 2**. |

---

## 2. Scope Diet: What Is IN vs. CUT / DEFERRED

### IN SCOPE (Lean Study 1 Core)
1. **Auditable Real-World Archival Corpus (`n8n` + `GHSA`)**
   - `1,000+` live `n8n.io` AI workflows with cryptographic SHA-256 provenance and PRISMA attrition funnel.
   - Empirical IS landscape analysis: compositional exposure across business functions (`categories`) and adoption intensity (`totalViews` — testing the **Adoption–Security Paradox**).
2. **Deterministic Trimodal Workflow Representation** *(Raw JSON preserved verbatim; parsing decoupled from labels)*
   - **M1 (Graph Topology):** Executable nodes/edges + materialized **Shared-Agent Context Hyperedges**.
   - **M2 (Unstructured Text):** Executable `systemMessage` / `toolDescription` separated from canvas documentation.
   - **M3 (Structured Config & Dynamic Expressions):** `$fromAI()` and upstream expressions (`$json`, `$('...')`), hardcoded vs. dynamic sink bindings, credential *type names* only.
3. **Two-Part Objective Evaluation Design (Zero Circularity)**
   - **Part 1 — Oracle A (In-Distribution Ground Truth on `n8n`):** Standardized Capability-Abstraction Python Red-Teaming Harness running **AgentDojo / OWASP** Canary Token indirect prompt-injection payloads on a stratified sample (300–500 workflows), plus **Cross-LLM Robustness Check** across 2–3 frontier models on a 50–100 workflow subset.
   - **Part 2 — Oracle B (External OOD Evaluation on `GHSA`):** Independent held-out test set of **15–30 real Agent/MCP Pre-patch (`Y=1`) vs. Post-patch (`Y=0`) pairs**, plus empirical quantification of GHSA-only (no-CVE) coverage in the agent ecosystem.
4. **Method-Agnostic Detection & 5 Standard Baselines** *(No premature GAT lock-in!)*
   - Evaluate candidate trimodal architectures (e.g., Tabular+Text Fusion, Graph Models/GNN) fairly against 5 established baselines:
     - **B1:** Atomic RBAC / Per-Tool Permission Check
     - **B2:** Static IFC Rules (node-type reachability ignoring M2 prompts & M3 `$fromAI` vs. hardcoded distinctions)
     - **B3:** Per-Tool Always-Ask Confirmation (industry runtime baseline)
     - **B4:** Zero-Shot / Few-Shot Frontier LLM Auditor (accuracy, latency, cost, variance)
     - **B5:** Unimodal / Bimodal Ablations (`M1`, `M1+M3`, `M2`)
5. **Two IS / Business Governance Evaluation Dimensions (Beyond CS F1)**
   - **Governance Metric 1 — Compositional Silencing Pareto Curve:** Risk Interception Rate vs. Runtime Alert-Volume Reduction (plus sensitivity analysis of habituation-adjusted *Effective Interception Rate* grounded in Vance et al., *MISQ* 2025).
   - **Governance Metric 2 — Security vs. Productivity Preservation:** Share of genuinely safe enterprise workflows auto-certified without disruption compared against blanket tool bans and high-FP static rules.

### EXPLICITLY CUT OR DEFERRED (To Keep Study 1 Sharp & Feasible)
- **CUT from Study 1 Engineering:** Front-end **Causal Lineage Alert Card UI** (Module 4) → retain only as conceptual bridge to Study 2.
- **DEFERRED to Study 2:** Human-subject lab/field experiments (NASA-TLX, eye-tracking, behavioral click-through).
- **REPLACED:** Raw SaaS Docker mocking for 89+ third-party n8n nodes → replaced by standardized **Capability-Abstraction Mock Harness** (borrowing *KnotScryer*'s abstraction insight).
- **UN-LOCKED (Data-Driven):** Premature commitment to `Gated Fusion + Multimodal GAT` → select final model architecture only after inspecting real `Y` distribution and baseline performance.
- **DOWNGRADED to Optional Stretch (Not Critical Path):**
  - *Sub-Agent Automated Decoupling Advisor (DP2)* — pursue only if Core Detection + Silencing Pareto + Productivity Preservation are rock-solid.
  - *Dify 50–100 YAML Cross-Platform Check* — optional robustness appendix after n8n core is complete.
- **FACTUAL CLEANUP (From Pilot Audit):** Replace fabricated `n8n_7011` snippet in prelim Section 4.2 with verbatim-verified live workflow (e.g., `n8n_3090`), downgrade `n = 8` chart to *Illustrative Motivating Examples*, correct `Vance et al. (2025)` exact title, and verify all 2026 arXiv references.

---

## 3. Stage-Gated Feasibility Roadmap (De-Risked, No Big Bets)

| Gate | Objective | Concrete Exit Criterion | Status |
| --- | --- | --- | --- |
| **Gate 1** | Pilot Data Pipeline (`40` n8n + `45` GHSA → Trimodal Parse → QA) | 5/5 QA gates PASS; empirical trimodal richness confirmed | **DONE** |
| **Gate 2** | **Tiny Oracle A + Baseline Proof-of-Concept (5 Real n8n Workflows)** | End-to-end Capability-Abstraction Mock + AgentDojo Canary test + B1/B2/B4 comparison works cleanly on 5 live workflows (e.g., `3090`, `2612`, `9638`, `10953`, `11848`) | **NEXT** |
| **Gate 3** | Full Archival Crawl (`1,000+` n8n + targeted MCP/Agent GHSA census) | Auditable corpus + SHA-256 log + empirical landscape & Adoption–Security Paradox descriptive results | Pending Gate 2 |
| **Gate 4** | Stratified Oracle A (`Y_main`) + Curated Oracle B (`15–30` GHSA pairs) | Reproducible non-circular labels + Cross-LLM robustness check | Pending Gate 3 |
| **Gate 5** | Data-Driven Modeling & Governance Evaluation | Benchmark table (vs. B1–B5) + Silencing Pareto Curve + Productivity Preservation results | Pending Gate 4 |
