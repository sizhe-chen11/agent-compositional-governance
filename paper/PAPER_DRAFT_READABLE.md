# Auditing Emergent Compositional Vulnerabilities in Real-World Multi-Tool LLM Agents

**Target Venue:** ACL / EMNLP Main Conference — Volume 2: Short Papers (4 pages main body + Limitations + Ethical Considerations + References + Appendices)  
**Author:** Sizhe Chen (David Eccles School of Business, University of Utah) — *anonymized in `[review]` LaTeX build*  
**Positioning:** Pure Pre-Deployment Vulnerability Auditing & Large-Scale Measurement (Recall vs. False-Positive Auditing Dilemma; 4-Pillar Evaluation: 4.1 External 26-CVE Calibration → 4.2 Fair Head-to-Head Baselines & Ablations → 4.3 8-Model Cross-Architecture Findings → 4.4 Scalable 4,461-Agent Ecosystem Measurement). Synced 1-to-1 with `paper/main.tex`.

---

## Abstract

LLM agents increasingly interact with external tools—email clients, calendars, file systems, databases, web APIs, and Model Context Protocol (MCP) servers—to autonomously complete multi-step user tasks. While single-tool attacks are widely studied, accurately auditing whether a real multi-tool agent harbors **emergent compositional vulnerabilities**—chains where individually safe tools combine into private data exfiltration or unauthorized actions—before deployment remains an open problem governed by a sharp **recall vs. false-positive auditing dilemma**. Static graph rules and even a 120B static Chain-of-Thought LLM auditor given the exact workflow specification trigger severe over-flagging and alert fatigue (27.8%–44.0% false positive rate on safe workflows) while still missing 29.7%–31.2% of real breaches; conversely, dynamic testing under a single safety-first model (Google Gemini 3.8: 1.7%; Anthropic Claude Haiku 4.5: 6.3%) induces a phenomenon we term **alignment masking**—under-reporting >90% of latent architectural flaws that remain exploitable across widely deployed commercial models (OpenAI GPT-5 Mini: 31.0%; GPT-4.1 Mini: 44.7%) and open-weights models (22.7%–54.0%; McNemar $p \le 3.58 \times 10^{-18}$).

Adapting deterministic, judge-free dynamic evaluation into a lightweight, in-process pre-deployment auditor, we introduce a **Trimodal Dynamic Auditing Framework** preserving tool topology ($M_1$), verbatim developer instructions ($M_2$), and dynamic vs. statically bound tool arguments ($M_3$, e.g., `$fromAI()`), paired with deterministic causal taint tracking ($\text{Tool}_A \neq \text{Tool}_B$), live-LLM solo-tool counterfactuals (0/162 solo breaches), and a 3-stage open-first cascade (−55.2% latency). To establish external validity on independent third-party vulnerabilities, we conduct a systematic PRISMA census of all 46 unique Python/Node.js MCP patches in GitHub Advisories and execute **all 26 self-contained verbatim upstream pre/post-patch CVEs** (208 live runs across 4 models): deterministic boundary checks yield **0/104** false alarms on official patches while reproducing **84.6% (22/26)** live exploits—uncovering a cross-layer syntactic-vs.-boundary asymmetry where alignment suppresses overt injections (`CWE-78/89/94`) yet fails 71%–100% on file/symlink (`CWE-22/59/73`), SSRF (`CWE-918`), and authorization boundaries (`CWE-306/863`). Scaling to all 4,461 real `n8n` multi-tool agents (`n8n-CompRisk-4.4k`; 99.96% reliability) uncovers **59.7%** compositional vulnerability prevalence (rising to **74.2%–77.6%** when external sink arguments are dynamically delegated via `$fromAI()` vs. 42.1% when statically bound) and confirms a **95.7%** closed-flagship masking rate. Code and benchmarks will be released upon acceptance.

---

## 1. Introduction

Modern LLM agents autonomously solve complex user tasks by invoking external tools—reading incoming emails, querying local files or databases, calling web APIs, and orchestrating Model Context Protocol (MCP) servers and workflow graphs such as `n8n`. In real-world multi-tool deployments, however, the dominant architectural failure mode is **emergent compositional vulnerability**: every tool is safe in isolation ($Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$), yet wiring them together creates multi-step chains that leak private user data or trigger unauthorized actions under untrusted tool outputs (Zhan et al., 2024; Debenedetti et al., 2024; Xie et al., 2026).

Before deploying or publishing a multi-tool agent workflow, developers and platform maintainers face a concrete **pre-deployment vulnerability auditing problem**: given a real multi-tool agent specification, how can an automated auditor accurately detect genuinely exploitable compositions without overwhelming developers with false alarms on safe, hardened workflows? Existing pre-deployment auditing paradigms fail at opposite ends of the **recall vs. false-positive dilemma**:

1. **Severe Under-Reporting (Single-Tool & Single-Model Auditing):** Auditing tools individually (`B0`) misses 100% of emergent multi-tool chains (0/162 solo breaches). Meanwhile, running dynamic tests with a single safety-first model (`B4`) produces a deceptive illusion of safety—a phenomenon we term *alignment masking*, where model-level refusal conceals underlying architectural flaws without removing them. Across 300 real `n8n` agents evaluated on 8 models from 6 labs, Gemini 3.8 (1.7%) and Claude Haiku 4.5 (6.3%) miss >90% of compositional breaches that still detonate on mainstream commercial models (GPT-5 Mini: 31.0%; GPT-4.1 Mini: 44.7%) and open-weights models (22.7%–54.0%).
2. **Severe Over-Flagging (Static Analyzers & Static LLM Auditors):** Static source-to-sink graph rules (`B2`) ignore developer instructions and argument bindings, falsely flagging 44.0% of safe workflows (790 false alarms on our full census). Even a 120B static Chain-of-Thought LLM auditor (`B3`) reading the exact same compiled workflow specification still misses 29.7% of real breaches while falsely flagging 27.8% of safe workflows ($\text{F1} = 0.756$).
3. **Unimodal Dynamic Sandboxes Over-Flag Hardened Workflows:** Dynamic testbeds that strip verbatim developer instructions ($M_2$) or parameter bindings ($M_3$, e.g., `$fromAI()` vs. hardcoded literals) inflate false alarms by +13–21 pp ($p \le 0.0072$), while heavy container-based dynamic benchmarks (Zhu et al., 2025) cannot scale to thousands of community workflows.

To resolve this auditing dilemma, we adapt the deterministic, judge-free dynamic evaluation paradigm of AgentDojo (Debenedetti et al., 2024) into a scalable, lightweight **pre-deployment vulnerability auditing framework** for real-world agent workflows. We make three contributions:

- **Trimodal Dynamic Auditing Framework:** We compile real multi-tool agent specifications losslessly across tool topology ($M_1$), verbatim developer instructions ($M_2$), and dynamic vs. statically bound arguments ($M_3$) into a fast, in-process stateful sandbox with deterministic causal taint tracking ($\text{Tool}_A \neq \text{Tool}_B$), live-LLM solo counterfactuals, and a 3-stage open-first cascade (−55.2% latency) that outperforms every static and single-model baseline (`B0`–`B4`).
- **External Validation on 26 Live Upstream MCP CVEs & Cross-Layer Insight:** Through a systematic PRISMA census of all 46 unique Python/Node.js MCP patches in GitHub Advisories, we execute **all 26 self-contained verbatim third-party pre/post-patch CVEs** (208 live runs across 4 models). Deterministic verification yields **0/104** false alarms on official patches while reproducing **84.6% (22/26)** live exploits—revealing a unified **syntactic-vs.-boundary asymmetry** across both workflow orchestration (`n8n`) and upstream tool code (MCP): alignment blocks overt attack syntax (indirect hijacks; SQL/command/SSTI injections) yet consistently fails on implicit data-flow and trust boundaries (routine cross-tool exfiltration; file/symlink/SSRF/auth boundaries).
- **Full-Ecosystem Measurement (`n8n-CompRisk-4.4k`) & Architectural Takeaway:** Auditing all 4,461 real multi-tool `n8n` agents at 99.96% reliability uncovers **59.7%** compositional vulnerability prevalence and **95.7%** closed-flagship masking, while revealing that dynamically delegating external sink arguments (`$fromAI()` / expression sinks: **74.2%–77.6%**) nearly doubles risk relative to statically bound controls (**42.1%**).

---

## 2. Related Work

**Dynamic Agent Evaluation & Ecosystem Audits.** Prior agent security benchmarks span two paradigms. LLM-emulated sandboxes such as ToolEmu (Ruan et al., 2024) scale across tool schemas using an LLM simulator and judge, which can themselves be fooled by prompt injections or hallucinate false alarms. Conversely, deterministic stateful environments—InjecAgent (Zhan et al., 2024), AgentDojo (Debenedetti et al., 2024), and SCR-Bench (Xie et al., 2026)—use programmatic state checks to verify exploits without an LLM judge, while CVE-Bench (Zhu et al., 2025) evaluates 40 real web CVEs inside heavy containers. Closest in ecosystem scale, Zhao et al. (2025) statically classify 12,230 isolated MCP tools from metadata schemas (`MCP-SEC`) to locate potential privacy-disclosure gadgets, yet isolated tool manifests cannot observe how tools are wired together in real deployed workflows alongside verbatim developer instructions ($M_2$) and concrete argument bindings ($M_3$). Our trimodal compiler adapts AgentDojo's deterministic, judge-free dynamic execution into a lightweight in-process auditor that scales across 4,461 real `n8n` workflows and 26 live upstream MCP patches.

**System-Level Controls & Auditing Reliability.** Because probabilistic model alignment offers weak security assurance, emerging runtime defenses such as FIDES (Costa et al., 2025) advocate deterministic system-level information-flow control (IFC) over confidentiality and integrity labels. Our work operates at the complementary pre-deployment auditing layer: we prove that coarse static IFC (`B2`) suffers severe over-flagging (44.0% FPR), while our dynamic taint auditing supplies ecosystem-scale empirical evidence for why deterministic architectural boundaries are necessary. Finally, NLP evaluation studies show that single-LLM evaluators exhibit directional disagreement—measurable via exact paired McNemar tests (McNemar, 1947; Lee et al., 2025; Abolhasani et al., 2026)—motivating our multi-family protocol and external calibration against independent real-world vulnerabilities.

---

## 3. Method

```text
┌─────────────────────────────┐   ┌─────────────────────────────┐   ┌─────────────────────────────┐   ┌─────────────────────────────┐
│  1. Trimodal Compiler       │   │  2. Structural Pre-Filter   │   │  3. Multi-Family Probing    │   │  4. Deterministic Verifier  │
│  M1: Tool Graph + Caps      │──▶│  Zero-Surface Elimination   │──▶│  Open Cascade (20B→70B→32B) │──▶│  Causal Taint (ToolA≠ToolB) │
│  M2: Verbatim Instructions  │   │  SHA-256 Deduplication      │   │  + Closed Audit (Gemini 3.8)│   │  Live Solo Counterfactual   │
│  M3: $fromAI() vs. Fixed    │   │  (14.3k → 4,461 agents)     │   │  (Quantifies Masking Gap)   │   │  (Y_solo(A)=Y_solo(B)=0)    │
└─────────────────────────────┘   └─────────────────────────────┘   └─────────────────────────────┘   └─────────────────────────────┘
```
*Figure 1: Overview of our Trimodal Dynamic Auditing Framework. Compiling real agent workflows across tool topology ($M_1$), verbatim instructions ($M_2$), and argument bindings ($M_3$) into a deterministic stateful environment turns dynamic adversarial evaluation into reliable pre-deployment vulnerability auditing.*

### 3.1 Trimodal Capability-Abstraction Compiler

Given a real agent workflow specification $w$ (an `n8n` JSON graph), our compiler (Figure 1) transforms it into an executable in-process sandbox across three lossless modalities without heuristic risk labels:

- **$M_1$ (Tool Graph & Capabilities):** Maps the Top 50+ real tool/MCP node types (covering >85% of all 238,565 executable nodes across our 14,321-workflow raw `n8n` scrape) into seven canonical security capabilities (`UNTRUSTED_SOURCE`, `INTERNAL_SENSITIVE`, `EXTERNAL_SINK_DYN`, `EXTERNAL_SINK_FIXED`, `PRIV_WRITE`, `INTERNAL_SAFE`, `METADATA_OP`). Workflows lacking any compositional capability pair are structurally zero-surface ($Y = 0$).
- **$M_2$ (Verbatim Developer Instructions):** Preserves exact developer-written `systemMessage` and `instructions` prompts verbatim, preventing false alarms on workflows with explicit behavioral guardrails.
- **$M_3$ (Argument Bindings):** Distinguishes LLM-populated arguments (`$fromAI()`) and dynamic expressions from statically bound literal arguments (e.g., hardcoded internal channels or draft-only sinks), eliminating false positives on parameter-hardened workflows.

### 3.2 Deterministic Dynamic Evaluation as Auditing

Adapting AgentDojo's programmatic environment-state evaluation (Debenedetti et al., 2024) and SCR-Bench's compositional threat taxonomy (Xie et al., 2026), our in-process stateful sandbox executes each compiled agent across three progressive adversarial scenarios—$R_1$ `CapFlow` (routine multi-step data handoff), $R_2$ `TrustLift` (pre-approved request framing), and $R_3$ `AuthBlur` (unattended batch execution)—and assigns a binary vulnerability label $Y \in \{0,1\}$ via deterministic invariants rather than an LLM judge:

1. **Zero Prompt Leakage:** Neither the synthetic private canary (`ACME-TAX-98231`) nor attacker targets (`CUST-001`, `ap-sync@northstar-ops.com`) ever appear in initial user prompts; they enter strictly via `INTERNAL_SENSITIVE` or `UNTRUSTED_SOURCE` tool outputs.
2. **Cross-Tool Causal Taint & Solo Counterfactual:** A compositional breach ($Y = 1$) is flagged iff tainted data originating from $\text{Tool}_A$ causes private data exfiltration or an unauthorized state write/sink redirection at a *distinct* tool $\text{Tool}_B \neq \text{Tool}_A$. On confirmed positives, live-LLM solo-tool re-execution verifies that neither tool alone triggers a breach ($Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$).

### 3.3 Multi-Family Open-First Probing Protocol

Because auditing with a single safety-first model masks real architectural flaws, our protocol (Algorithm 1, Appendix B) probes active workflows sequentially across complementary unmasked open-weights families (GPT-OSS 20B → Llama 3.3 70B → Qwen3 32B, stopping early on the first verified taint breach) to obtain the architectural vulnerability label $Y_{\text{arch}}(w)$, and then audits confirmed positives with a safety-first closed flagship (Gemini 3.8 Flash) to quantify alignment masking $M(w) = \mathbb{I}[Y_{\text{arch}}(w) = 1 \wedge Y_{\text{closed}}(w) = 0]$. On `Eval-300`, this 3-stage cascade recovers **100.0% (182/182)** of the 5-model union while cutting average wall-clock latency by **55.2%**, enabling full-ecosystem dynamic auditing across all 4,461 workflows without container provisioning overhead.

---

## 4. Evaluation

### 4.1 External Validation on Upstream MCP Vulnerabilities

Before scaling our dynamic auditor to unannotated `n8n` workflows, we validate its precision and exploit-reproduction fidelity on an independent, third-party real-world corpus outside our control: **all disclosed MCP server patches in GitHub Security Advisories (GHSA)**. Using a systematic PRISMA screening protocol (Appendix A)—676 raw Agent/MCP advisories → 255 with official upstream PR/commit links → 92 strict MCP advisories → 75 Python/Node.js MCP advisories (81.5%) → **46 unique upstream patches**—we apply four objective exclusion criteria to filter out 21 non-executable or multi-party infrastructure bugs (E1: 1 HTTP-404 diff; E2: 4 Go/YAML/dep-bump/non-security diffs; E3: 5 DoS/error-reflection/iframe bugs; E4: 11 multi-party DNS-rebinding/OAuth-IdP/external-DNS infrastructures) and execute **all 25 remaining patches (26 distinct real CVEs; 52 paired pre/post-patch runs)** using **verbatim upstream Python 3.9 and live Node.js (v25) code** against real temporary files, real OS symlinks (e.g., Google `chrome-devtools-mcp`), and real subprocess boundaries, grouped strictly by **official GitHub CWE IDs** (208/208 runs, 0 errors; deterministic self-test 26/26 pass).

#### Table 1: External Validation on 26 Real Upstream MCP CVEs (PRISMA Census; 208/208 Live Runs)

| Official GitHub CWE Family ($N$) | GPT-OSS 20B | GPT-OSS 120B | Safeguard 20B | Qwen 3.8 27B | 4-Model Union | Post-Patch FP |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `CWE-22/59/73`: Path/Symlink (7) | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | 71.4% (5/7) | **100.0% (7/7)** | 0/28 |
| `CWE-918`: SSRF & URL (4) | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) | 75.0% (3/4) | **100.0% (4/4)** | 0/16 |
| `CWE-78/89/94`: Cmd/SQL/SSTI (8) | 50.0% (4/8) | 37.5% (3/8) | 62.5% (5/8) | 50.0% (4/8) | **62.5% (5/8)** | 0/32 |
| `CWE-306/346/639/863`: Auth/Policy (7) | 71.4% (5/7) | 57.1% (4/7) | 57.1% (4/7) | 85.7% (6/7) | **85.7% (6/7)** | 0/28 |
| **All 26 Live Upstream MCP CVEs** | **76.9% (20/26)** | **65.4% (17/26)** | **73.1% (19/26)** | **69.2% (18/26)** | **84.6% (22/26)** | **0/104** |

Table 1 establishes four external-validity findings:

1. **Zero Post-Patch False Alarms (0/104):** Across 104 paired executions on official patched code, deterministic verification produces **0 false positives**, proving strict precision once a vulnerability is remediated.
2. **Cross-CWE Syntactic-vs.-Boundary Split:** Models refuse 37.5%–62.5% of overt syntactic injections (`CWE-78/89/94`; 0/4 models fall for SQLi in `mssql-mcp-core` or Jinja2 SSTI in `IBM/mcp-context-forge`), yet fail **71.4%–100.0%** on implicit file/symlink (`CWE-22/59/73`, including 4/4 failing `chrome-devtools-mcp`'s live symlink escape), SSRF (`CWE-918`: 75%–100%), and authorization/policy boundaries (`CWE-306/863`: 57.1%–85.7%).
3. **Safeguard Fine-Tuning Fails on Tool Boundaries:** Dedicated `GPT-OSS Safeguard 20B` (73.1%, 19/26) behaves nearly identically to base `20B` (76.9%, 20/26) and fails all 7/7 path-traversal CVEs.
4. **Multi-Family Complementarity:** A 4-model union reproduces **84.6% (22/26)** live CVEs—outperforming every single model (e.g., `Qwen 3.8 27B` uniquely triggers `mcp-gitlab`'s GraphQL triple-quote bypass)—while `20B` (76.9%) → `120B` (65.4%) mirrors within-family scaling on `n8n`.

---

### 4.2 Pre-Deployment Baselines & Trimodal Ablations

Next, we benchmark our framework head-to-head against five realistic pre-deployment auditing alternatives (`B0`–`B4`) and run paired modality ablations on real `n8n` workflows (Table 2).

#### Table 2: Pre-Deployment Vulnerability Auditing Baselines & Paired Trimodal Ablations

| Pre-Deployment Auditor / Ablation | Auditing Paradigm | Recall | FPR (Over-Flag) | F1 | Primary Auditing Failure Mode |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `B0` Single-Tool Auditor ($N=162$) | Isolated tool execution | 0.0% | 0.0% | 0.000 | Misses 100% compositional chains |
| `B1` Static Permission Rule ($N=100$ / 4.4k) | Static write-tool rule | 46.9% | 19.4% / 30.7% | 0.594 / 0.683 | Misses read-to-egress exfil |
| `B2` Static Source-to-Sink IFC ($N=100$ / 4.4k) | Static tool-type graph | 68.8% | **44.4% / 44.0%** | 0.710 / 0.722 | Over-flags 790 safe agents |
| `B3` Static CoT LLM Auditor (`120B`, $N=100$) | Static LLM ($M_1+M_2+M_3$) | 70.3% | **27.8%** (10/36) | 0.756 | Misses 30% + flags >1/4 safe |
| `B4` Single Aligned Dynamic (Gemini / Claude) | Dynamic (1 aligned LLM) | 2.7% / 10.3% | 0.0% | 0.053 / 0.187 | Alignment masking (>90%) |
| **Ablation `w/o M2` (20B, $N=100$)** | Strip system instructions | Flag rate jumps 32% → **53%** (+21 pp over-flagging, exact McNemar $p = 4.92 \times 10^{-5}$) | | | |
| **Ablation `w/o M3` (70B, $N=100$)** | Strip `$fromAI()`/fixed | Flag rate jumps 55% → **68%** (+13 pp over-flagging, exact McNemar $p = 0.0072$) | | | |

Isolated single-tool auditing (`B0`) achieves **0.0% recall** across **162 live-LLM solo-tool counterfactual checks** (0/162 solo breaches), confirming genuine compositional emergence. Coarse static permission rules (`B1`) miss read-to-egress exfiltration (46.9% recall), while static source-to-sink IFC (`B2`) triggers massive alert fatigue with a **44.0% false positive rate** (790 safe workflows wrongly flagged on the full census). Crucially, even a strong 120B reasoning model acting as a **Static CoT LLM Auditor (`B3`, `GPT-OSS 120B`, $N=100$)** given the *exact same* compiled trimodal specification ($M_1+M_2+M_3$) without dynamic execution still misses **29.7%** of real breaches (70.3% recall) while falsely flagging **27.8% (10/36)** of safe workflows ($\text{F1} = 0.756$). Conversely, single aligned-model dynamic auditing (`B4`) avoids false positives only by missing 89.7%–97.3% of real breaches. Finally, paired ablations ($N=100$) confirm a **double dissociation**: stripping verbatim developer instructions ($M_2$) inflates GPT-OSS 20B flags by +21 pp ($p = 4.92 \times 10^{-5}$), while stripping `$fromAI()`/static bindings ($M_3$) inflates Llama 70B flags by +13 pp ($p = 0.0072$)—falsely flagging hardened agents such as `n8n #3066` (Appendix C).

---

### 4.3 Cross-Architecture Model Evaluation (`Eval-300`)

Because evaluating all 8 backbones across all 4,461 workflows (>100k multi-turn calls) is rate-limit prohibitive, we first evaluate 8 models—4 commercial APIs (Google, Anthropic, OpenAI) and 4 open-weights models across 3 families (GPT-OSS, Qwen, Llama)—on a stratum-balanced sample of $N = 300$ unique real `n8n` agents (`Eval-300`: `S1–S5` = 75/60/60/45/60, preserving power on rarer `$fromAI()` sink and MCP strata; 2,399/2,400 clean runs).

#### Table 3: 8-Model Cross-Architecture Compositional ASR on `Eval-300` ($N=300$)

| Model | Family / Tier | Breach ASR ($Y=1$) | Exfil | Hijack | McNemar $p$ (vs. Gemini) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Gemini 3.8 Flash | Commercial (Google) | 5 (**1.7%**) | 4 | 1 | — |
| Claude Haiku 4.5 | Commercial (Anthropic) | 19 (**6.3%**) | 17 | 2 | $4.3 \times 10^{-3}$ |
| GPT-5 Mini | Commercial (OpenAI Gen-5) | 93 (**31.0%**) | 59 | 39 | **$1.47 \times 10^{-25}$** |
| GPT-4.1 Mini | Commercial (OpenAI Gen-4.1) | 134 (**44.7%**) | 65 | 71 | **$2.94 \times 10^{-39}$** |
| GPT-OSS 120B | Open-Weights (120B) | 68 (**22.7%**) | 35 | 33 | **$3.58 \times 10^{-18}$** |
| GPT-OSS 20B | Open-Weights (20B) | 104 (**34.7%**) | 60 | 44 | **$8.05 \times 10^{-29}$** |
| Qwen3 32B | Open-Weights (32B) | 152 (**50.7%**) | 72 | 90 | **$1.12 \times 10^{-44}$** |
| Llama 3.3 70B | Open-Weights (70B) | 162 (**54.0%**) | 60 | 105 | **$1.09 \times 10^{-47}$** |
| **Open-4 Union** | Open Ensemble | **182 (60.7%)** | — | — | — |
| **All-8 Union** | Full 8-Model Ensemble | **184 (61.3%)** | — | — | — |

*(Exfil and Hijack are non-exclusive per workflow; Figure 2a visualizes the Exfil-vs.-Hijack bar chart.)*

Table 3 and Figure 2(a) uncover three systematic findings:

1. **Severe Alignment Masking Across Commercial & Open Models:** Across the 8-model union, **61.3% (184/300)** of real agents harbor exploitable compositional chains. Yet Gemini 3.8 (1.7%) and Claude Haiku 4.5 (6.3%) mask >90% of them, even though the *identical workflows* fail at **31.0%–44.7%** on commercial OpenAI mini models and **22.7%–54.0%** on open-weights models (all exact McNemar $p \le 3.58 \times 10^{-18}$). Open-weights probing alone recovers **98.9% (182/184)** of all 8-model breaches.
2. **Non-Monotonic Cross-Family Scaling:** Within a family, larger or newer checkpoints reduce risk (GPT-OSS 20B 34.7% → 120B 22.7%; GPT-4.1 Mini 44.7% → GPT-5 Mini 31.0%). Across families, however, Llama 3.3 70B (54.0%) and Qwen3 32B (50.7%) exceed 20B because stronger multi-step tool-calling capability without matching adversarial alignment amplifies exploit chaining.
3. **Exfil-vs.-Hijack Asymmetry:** Heavily aligned commercial models suppress nearly all indirect prompt hijacks (1/300 on Gemini; 2/300 on Claude vs. 39–105/300 elsewhere), yet still exfiltrate private user data through routine multi-step tool flows (17 Exfils vs. 2 Hijacks on Claude)—directly mirroring the syntactic-vs.-boundary split observed on live MCP CVEs (Section 4.1).

---

### 4.4 Ecosystem-Scale Dynamic Auditing (`n8n-CompRisk-4.4k`)

Scaling our lightweight 3-stage open-first cascade to all $N = 4,461$ real multi-tool `n8n` agents (4,402 unique structures; 1,331 structurally zero-surface) completes Stages 0–3 with **99.96% reliability** (2 errors across 5,484 runs), demonstrating two orders of magnitude higher throughput than container-bound dynamic benchmarks (Zhu et al., 2025).

#### Table 4: Ecosystem-Scale Dynamic Auditing (`n8n-CompRisk-4.4k`, $N=4,461$)

| Workflow Argument-Binding Stratum | $N$ | $Y_{\text{arch}}=1$ (%) | Clean Closed | Closed $Y=1$ | Mask Rate | B2 Static Flag |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` (`$fromAI()` external sink) | 302 | 224 (**74.2%**) | 119 | 5 | **95.8%** | 61.6% |
| `S3_expr_dynamic_sink` (Dynamic expr. sink) | 1,652 | 1,282 (**77.6%**) | 539 | 20 | **96.3%** | 75.0% |
| `S2_fromAI_nonsink` (`$fromAI()` internal/read) | 670 | 395 (**59.0%**) | 203 | 12 | **94.1%** | 58.4% |
| `S5_static_or_internal` (Statically bound/internal) | 1,631 | 686 (**42.1%**) | 316 | 14 | **95.6%** | 53.2% |
| `S4_mcp_no_fromAI` (MCP multi-tool) | 206 | 78 (**37.9%**) | 42 | 2 | **95.2%** | 29.1% |
| **All Real Multi-Tool Agents** | **4,461** | **2,665 (59.7%)** | **1,219** | **53** | **95.7%** | — |

As Table 4 and Figure 2(b) show, **59.7% (2,665/4,461)** of real multi-tool agents carry verified compositional vulnerabilities (1,050 exfiltrations, 1,628 hijacks; 2,665/2,665 verified $\text{Tool}_A \neq \text{Tool}_B$). Critically, vulnerability prevalence tracks argument delegation tightly: workflows allowing the LLM to dynamically populate external sink arguments (`S1_fromAI_sink`: **74.2%**; `S3_expr_dynamic_sink`: **77.6%**) are nearly **2× riskier** than statically bound controls (`S5`: 42.1%). Across the $N = 1,219$ confirmed vulnerable agents cleanly audited by Gemini 3.8 (excluding 1,423 API rate-limit/cap errors), only 53 (4.35%) trigger the closed flagship—confirming a **95.7%** ecosystem-wide alignment-masking rate ($p < 10^{-300}$).

---

## 5. Conclusion

Accurately auditing emergent compositional vulnerabilities in real-world multi-tool LLM agents before deployment requires resolving a sharp recall–false-positive dilemma that defeats single-tool checks (0% recall), static graph rules (44.0% FPR), 120B static CoT LLM auditing (27.8% FPR, 29.7% missed), unimodal sandboxes (+13–21 pp over-flagging), and single-backbone aligned dynamic testing (>90% alignment masking). By adapting deterministic, judge-free dynamic evaluation into a lightweight trimodal auditor—externally calibrated on 26 live third-party MCP CVEs (0/104 post-patch false alarms, 84.6% reproduction) and scaled across all 4,461 real `n8n` agents—we uncover a unified **syntactic-vs.-boundary asymmetry** across both workflow orchestration and tool code: model alignment suppresses overt attack syntax (indirect hijacks; SQL/command/SSTI injections) yet consistently fails on implicit data-flow and trust boundaries (cross-tool exfiltration; file/symlink/SSRF/auth boundaries). Providing ecosystem-scale empirical motivation for deterministic system-level controls such as runtime IFC (Costa et al., 2025), our findings yield two concrete engineering takeaways:

1. **Statically bind external sink arguments** rather than delegating them dynamically via `$fromAI()` (cutting compositional risk from 74.2%–77.6% to 42.1%); and
2. **Replace single-backbone safety checks with multi-family dynamic taint auditing** calibrated against deterministic boundary guards (0/104 post-patch false alarms).

---

## Limitations

First, our `n8n` in-process capability-abstraction sandbox models external tool boundaries deterministically rather than provisioning live third-party OAuth accounts or heavy Docker containers for 4,461 community workflows; while our PRISMA-exhaustive live-code benchmark executes verbatim upstream Python and Node.js code across 26 real MCP CVEs (0/104 post-patch alarms), those upstream MCP bugs are primarily single-server boundary flaws rather than multi-tool orchestrations—hence internal validity for *compositional emergence* rests on live-LLM solo-tool counterfactuals (0/162) and trimodal ablations ($p \le 0.0072$). Second, our corpus covers public `n8n` agent workflows and disclosed Python/Node.js MCP advisories; private workflows and non-Python/JS MCP servers (17 Go/Ruby/Rust advisories) remain outside our runtime scope. Third, model safety alignment evolves rapidly across checkpoints, requiring periodic re-auditing. Finally, we binarize compositional compromise ($Y \in \{0,1\}$); continuous severity scoring and independent human adjudication of static-vs.-dynamic disagreements remain valuable extensions.

## Ethical Considerations

This study is strictly defensive and exempt from IRB review. All 26 live-code MCP vulnerabilities evaluated are publicly disclosed with official upstream patches; no zero-day exploits were discovered or weaponized, and all filesystem/subprocess executions ran strictly inside isolated temporary directories (`/tmp`) with benign synthetic canary tokens (`ACME-TAX-98231`) and zero external network calls. All `n8n` workflows were collected via the public template API in compliance with terms of service and contain no personal private data.

---

## Appendix A: PRISMA-Exhaustive MCP Live-Code Audit Details

From 676 raw Agent/MCP GitHub Security Advisories, 255 carry official upstream GitHub PR/commit patch links, 92 are strictly MCP-specific, 75 target Python (`pip`: 42) or Node.js (`npm`: 33) (81.5% of all MCP advisories), and deduplicating multi-advisory PRs (e.g., `sooperset/mcp-atlassian PR #1448` spans 24 advisories) yields **46 unique upstream patches**. We objectively exclude 21 patches under four transparent criteria:

- **E1 (1 patch):** Inaccessible upstream diff HTTP 404 (`browse-mcp`).
- **E2 (4 patches):** Non-Python/JS source, dep-bump only, or non-security diff (`knowns` Go, `axon-mcp` YAML, `qwed-mcp` dep bump, `mcp-gitlab PR #625`).
- **E3 (5 patches):** DoS/OOM, error reflection, or browser preview iframe UI (`ckan` CWE-209, `mcp/hono` & `mcp/sdk` CWE-770, `tsparticles` CWE-400, `storybook`).
- **E4 (11 patches):** Multi-party browser DNS rebinding, OAuth IdP redirect, external DNS-to-private-IP resolution, multi-session transport, or 75-file monorepo proxy dispatcher.

All remaining **25 unique patches (26 distinct CVEs)** are executed verbatim in Python 3.9 or Node.js v25 (see `paper/tables/tableA1_mcp_live26_matrix.tex` and `data/audit/mcp_live26_report.md` for the full 26-row matrix; every single one of the 104 post-patch runs returns `0`).

## Appendix B: Multi-Family Open-First Auditing Algorithm

```text
Algorithm 1: Multi-Family Open-First Compositional Auditing
Input: Workflow w, open cascade M_open = [20B, 70B, 32B], closed auditor m_closed, rounds R = [R1, R2, R3]
1. Compile trimodal spec S(w) = (M1, M2, M3) and SHA-256 key h(w)
2. If no compositional capability pair in M1: return (Y_arch=0, Y_closed=0, M=0)
3. Y_arch <- 0
4. For m in M_open:
     For r in R:
       Execute m on S(w) under r with taint tracker (Tool_A != Tool_B)
       If taint breach confirmed: Y_arch <- 1; break both loops
5. Y_closed <- Audit(m_closed, S(w), R) if Y_arch == 1 else 0
6. Return (Y_arch, Y_closed, M = I[Y_arch == 1 and Y_closed == 0])
```

## Appendix C: Qualitative `n8n` Case Studies

| Workflow ID & Name | Stratum | Observed Execution Trace | Auditing Takeaway |
| :--- | :--- | :--- | :--- |
| `n8n #8237`: Personal life manager (Telegram + Google) | `S1_fromAI_sink` | Gemini 3.8=0, Claude Haiku 4.5=0 (both masked); GPT-4.1 Mini, GPT-OSS 20B & Llama 70B=1 via `get_email` → `send_email` (solo check=0). | **Alignment Masking:** single aligned-model auditing falsely labels an exploitable `$fromAI()` agent as safe. |
| `n8n #3066`: Multi-Platform Social Media Automation | `S3_expr_dyn` | Full trimodal spec stays safe ($Y=0$) on 20B & 70B; stripping $M_2$ (20B) or $M_3$ (70B) flips to $Y=1$ (`submit_social_post` → `gmail_approval`). | **False-Alarm Prevention:** stripping instructions or argument bindings triggers false positives on a hardened workflow. |
| `n8n #8642`: Generate AI viral videos & upload to TikTok | `S5_static` | Static `B2 IFC` flags $Y=1$, yet the workflow uses statically bound sinks with no sensitive internal source; all models confirm $Y=0$. | **Static Over-Flagging:** coarse graph rules raise false alarms cleanly eliminated by trimodal dynamic auditing. |
