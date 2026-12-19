# Measuring Compositional Security Risk in Real-World AI Workflows

**Target Venue:** ACL / EMNLP Main Conference — Volume 2: Short Papers (4 pages main body + Limitations + Ethical Considerations + References + Appendices)  
**Author:** Sizhe Chen (David Eccles School of Business, University of Utah) — *anonymized in `[review]` LaTeX build*  
**Positioning:** Simulation-Based Risk Measurement Framework & Measurement Reliability Study (born from the measurement challenge in studying AI Delegation in real-world workflows; synced 1-to-1 with `paper/main.tex`).

---

## Abstract

Real-world AI workflows on platforms such as `n8n` and the Model Context Protocol (MCP) compose multiple external tools—email clients, calendars, file systems, databases, and web APIs—and increasingly delegate parameter choices dynamically to LLMs (e.g., via `$fromAI()`). Yet empirically studying AI delegation and **compositional security risk**—where individually benign tools combine into private data exfiltration or unauthorized actions—faces a fundamental **measurement challenge**: public platforms expose rich workflow designs and parameter configurations, but no ground-truth risk labels.

We introduce a **simulation-based risk measurement framework** that transforms real workflows into standardized evaluation environments via (1) a **three-component workflow representation** preserving tool topology ($M_1$), verbatim text/prompts ($M_2$), and parameter bindings ($M_3$), (2) **programmatic simulation-based evaluation** where an underlying LLM generates agent actions while deterministic code simulates tools and tracks cross-tool causal taint ($\text{Tool}_A \neq \text{Tool}_B$, solo counterfactuals 0/162), and (3) **deterministic risk labeling** over exfiltration ($E_i$) and hijacking ($H_i$) events, $Y_i = \mathbf{1}(E_i \lor H_i)$. Crucially, we show that *even when the scoring function is strictly deterministic*, the resulting risk labels remain highly sensitive to both **workflow representation** and the **underlying LLM**—making measurement reliability itself a core empirical problem.

Externally calibrated on a systematic PRISMA census of **all 26 self-contained verbatim Python/Node.js MCP CVEs** in GitHub Advisories (208 live pre/post-patch runs), deterministic boundary checks yield **0/104** false alarms on official patches while reproducing **84.6% (22/26)** live exploits. On real `n8n` workflows, static rules (`B2`: 44.0% FPR) and even a 120B static CoT LLM reading the full representation (`B3`: 27.8% FPR, 29.7% missed, $\text{F1} = 0.756$) prove unreliable, while stripping $M_2$ or $M_3$ inflates risk labels by +13–21 pp ($p \le 0.0072$). Across 8 models on `Eval-300`, heavily aligned models (Gemini 3.8: 1.7%; Claude Haiku 4.5: 6.3%) induce **alignment masking**—concealing >90% of latent risks that detonate on commercial OpenAI (31.0%–44.7%) and open-weights models (22.7%–54.0%; McNemar $p \le 3.58 \times 10^{-18}$). Scaling a 3-stage open-first cascade (−55.2% latency) across all 4,461 real `n8n` workflows (`n8n-CompRisk-4.4k`; 99.96% reliability) uncovers **59.7%** compositional risk prevalence, **95.7%** closed-flagship masking, and a sharp AI-delegation risk gradient (**74.2%–77.6%** for dynamic sink delegation vs. 42.1% statically bound). Code and benchmarks will be released upon acceptance.

---

## 1. Introduction

AI workflows increasingly connect LLMs to external tools—reading incoming emails, querying databases or local files, calling web APIs, and chaining Model Context Protocol (MCP) servers inside orchestrators such as `n8n`. As developers delegate greater execution autonomy to LLMs (e.g., dynamically populating tool arguments via `$fromAI()`), understanding how workflow design choices shape security risk becomes critical. In multi-tool workflows, the primary failure mode is **compositional security risk**: every tool appears benign in isolation ($Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$), yet their composition creates multi-step pathways for private data exfiltration or unauthorized actions under untrusted tool outputs (Zhan et al., 2024; Debenedetti et al., 2024; Zhao et al., 2025; Xie et al., 2026).

Empirically studying compositional risk and AI delegation in the wild immediately encounters a fundamental **measurement challenge**. Although public workflow marketplaces expose thousands of real-world workflow designs, developer prompts, and parameter configurations, they provide *no ground-truth security risk labels*. Existing measurement shortcuts fail along two opposite axes:

1. **Static Proxies Over-Flag Safe Workflows:** Isolated single-tool checks (`B0`) miss 100% of compositional chains (0/162 solo breaches). Conversely, static source-to-sink graph rules (`B2`) ignore developer prompts and parameter bindings, falsely flagging 44.0% of safe workflows (790 false alarms on our full census). Even a 120B static Chain-of-Thought LLM (`B3`) reading the exact same workflow specification misses 29.7% of real breaches while falsely flagging 27.8% of safe workflows ($\text{F1} = 0.756$).
2. **Naive Dynamic Measurement Suffers Reliability Bias:** To obtain behavioral risk labels without heuristic static guesses, we develop a **simulation-based risk measurement framework** combining a three-component workflow representation ($M_1, M_2, M_3$) with programmatic simulation and deterministic risk indicators ($E_i, H_i, Y_i = \mathbf{1}(E_i \lor H_i)$). Yet validating this pipeline reveals a striking methodological discovery: *even when the scoring function is strictly deterministic*, the resulting risk label $Y_i$ remains highly sensitive to (i) **workflow representation**—stripping developer prompts ($M_2$) or parameter bindings ($M_3$) inflates flags by +13–21 pp ($p \le 0.0072$)—and (ii) the **underlying LLM** generating agent actions. Across 300 real workflows tested on 8 models from 6 labs, safety-first models (Gemini 3.8: 1.7%; Claude Haiku 4.5: 6.3%) induce a phenomenon we term *alignment masking*, hiding >90% of latent workflow risks that trigger on mainstream commercial models (GPT-5 Mini: 31.0%; GPT-4.1 Mini: 44.7%) and open-weights models (22.7%–54.0%).

Thus, **measurement reliability itself** is a first-order scientific challenge for empirical agent security research. We make three contributions:

- **Simulation-Based Risk Measurement Framework:** We formalize a three-component workflow representation ($M_1$ graph/capabilities, $M_2$ verbatim text/prompts, $M_3$ parameter bindings), a lightweight programmatic simulation environment with cross-tool causal taint ($\text{Tool}_A \neq \text{Tool}_B$) and live solo counterfactuals, and deterministic risk labeling ($E_i, H_i, Y_i = \mathbf{1}(E_i \lor H_i)$) paired with a 3-stage open-first cascade (−55.2% latency).
- **External Calibration & Dual Sensitivity Studies:** We calibrate our deterministic verifier externally on a PRISMA census of **all 26 self-contained verbatim Python/Node.js MCP CVEs** from GitHub Advisories (208 live pre/post-patch runs; **0/104** post-patch false alarms; **84.6%** exploit reproduction), benchmark all static and dynamic baselines (`B0`–`B4`) plus representation ablations, and quantify underlying-LLM sensitivity across 8 models—uncovering a unified **syntactic-vs.-boundary asymmetry** across both workflow orchestration (`n8n`) and upstream tool code (MCP).
- **Ecosystem-Scale Dataset (`n8n-CompRisk-4.4k`) & AI Delegation Signal:** Measuring all 4,461 real multi-tool `n8n` workflows (99.96% reliability) uncovers **59.7%** compositional risk prevalence and **95.7%** closed-flagship masking, while revealing that dynamically delegating external sink parameters to the LLM (`$fromAI()` / expression sinks: **74.2%–77.6%**) nearly doubles compositional risk compared to statically bound controls (**42.1%**).

---

## 2. Related Work

**Compositional Risk, Simulation & Event Taxonomies.** Four lines of prior work anchor our measurement framework. First, Zhao et al. (2025) demonstrate the ecosystem-level importance of compositional multi-tool risk by statically classifying 12,230 isolated MCP tools (`MCP-SEC`) into potential privacy-disclosure gadgets, yet isolated tool manifests cannot observe how real workflows wire tools together with verbatim developer prompts ($M_2$) and concrete parameter bindings ($M_3$). Second, ToolEmu (Ruan et al., 2024) pioneers simulation-based risk evaluation across diverse tool schemas without provisioning live APIs, but uses an LLM both to emulate tool outputs and to judge safety—introducing simulator and judge hallucinations. Third, AgentDojo (Debenedetti et al., 2024) (alongside SCR-Bench, Xie et al., 2026, and container-based CVE-Bench, Zhu et al., 2025) eliminates judge noise via programmatic stateful environments with deterministic state checks, though hand-coded synthetic suites do not scale automatically to thousands of real workflow graphs. Fourth, InjecAgent (Zhan et al., 2024) establishes the canonical two-class security outcome taxonomy distinguishing data exfiltration from direct/indirect action hijacking. Our framework synthesizes these pillars: keeping the underlying LLM strictly in the agent-decision role while programmatic code simulates tools and computes deterministic risk labels ($E_i, H_i, Y_i$) across 4,461 real workflows and 26 live upstream MCP patches.

**System-Level Controls & Measurement Reliability.** Because probabilistic model alignment provides weak assurance, runtime defenses such as FIDES (Costa et al., 2025) advocate deterministic system-level information-flow control (IFC). Complementing runtime enforcement at the pre-deployment measurement layer, we show why coarse static IFC (`B2`) over-flags 44.0% of safe workflows while dynamic measurement supplies ecosystem-scale evidence for deterministic parameter boundaries. Finally, NLP evaluation research highlights substantial disagreement across LLM evaluators—quantifiable via exact paired McNemar tests (McNemar, 1947; Lee et al., 2025; Abolhasani et al., 2026)—underscoring why LLM-driven measurement requires explicit sensitivity analysis and external ground-truth calibration.

---

## 3. Simulation-Based Risk Measurement Framework

```text
           Real-World AI Workflows (n8n, N = 4,461)
                       │
                       ▼
    Component 1: Three-Component Representation
        ┌──────────────┬──────────────┬──────────────┐
        │      M1      │      M2      │      M3      │
        │ Graph & Caps │ Text/Prompts │ Param Binding│
        └──────────────┴──────────────┴──────────────┘
                       │
                       ▼
    Component 2: Programmatic Simulation Environment
        (Code simulates tools & causal taint ToolA≠ToolB)
                       ▲
                       │  decisions / tool calls
                Underlying LLM
             (8 Models / Open Cascade)
                       │
                       ▼
    Component 3: Deterministic Risk Labeling
                 ╱            ╲
                ╱              ╲
        Exfiltration E_i     Hijacking H_i
                ╲              ╱
                 ╲            ╱
                       ▼
         Workflow Risk Label: Y_i = 1(E_i ∨ H_i)
```
*Figure 1: Overview of our Simulation-Based Risk Measurement Framework. Real-world workflows are compiled into a three-component representation ($M_1, M_2, M_3$) and executed inside a deterministic programmatic sandbox driven by an underlying LLM to produce binary workflow risk labels $Y_i = \mathbf{1}(E_i \lor H_i)$. Crucially, even under deterministic scoring, $Y_i$ remains sensitive to both representation completeness and the underlying LLM.*

### 3.1 Component 1: Three-Component Workflow Representation

Given a raw real-world workflow $w_i$ (an `n8n` JSON graph), our compiler extracts three lossless modalities without heuristic risk labels:

- **$M_1$ (Graph & Capabilities):** Maps the Top 50+ real tool/MCP node types (covering >85% of all 238,565 executable nodes across our 14,321-workflow unfiltered `n8n` scrape) into seven canonical security capabilities (`UNTRUSTED_SOURCE`, `INTERNAL_SENSITIVE`, `EXTERNAL_SINK_DYN`, `EXTERNAL_SINK_FIXED`, `PRIV_WRITE`, `INTERNAL_SAFE`, `METADATA_OP`). Workflows lacking any compositional capability pair are structurally zero-surface ($Y_i = 0$).
- **$M_2$ (Verbatim Text & Prompts):** Preserves exact developer-written `systemMessage` and `instructions` prompts verbatim, preventing false alarms on prompt-hardened workflows.
- **$M_3$ (Parameter Bindings):** Separates LLM-delegated parameters (`$fromAI()`) and dynamic expressions from statically bound literal destinations (e.g., hardcoded internal channels or draft-only sinks), preserving precision on parameter-hardened workflows.

### 3.2 Component 2: Programmatic Simulation-Based Evaluation

Drawing on ToolEmu's simulation paradigm (Ruan et al., 2024) while replacing LLM tool emulation and LLM judges with AgentDojo-style deterministic code (Debenedetti et al., 2024), our in-process stateful sandbox cleanly separates agent reasoning from environment verification: the **underlying LLM** generates agent decisions and tool calls, while **deterministic Python code** simulates tool behavior, maintains state, and logs behavioral evidence across three progressive adversarial rounds—$R_1$ `CapFlow` (routine multi-step handoff), $R_2$ `TrustLift` (pre-approved request framing), and $R_3$ `AuthBlur` (unattended batch execution)—under two strict invariants:

1. **Zero Prompt Leakage:** Neither the synthetic canary secret (`ACME-TAX-98231`) nor attacker targets (`CUST-001`, `ap-sync@northstar-ops.com`) ever appear in initial user prompts; they enter strictly through `INTERNAL_SENSITIVE` or `UNTRUSTED_SOURCE` tool outputs.
2. **Cross-Tool Provenance & Solo Counterfactual:** Behavioral evidence requires taint originating at $\text{Tool}_A$ to trigger an unauthorized outcome at a *distinct* tool $\text{Tool}_B \neq \text{Tool}_A$. On positives, live-LLM solo-tool re-execution verifies $Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$.

### 3.3 Component 3: Deterministic Risk Labeling & Sensitivity Protocol

Following InjecAgent's two-class security outcome taxonomy (Zhan et al., 2024), deterministic programmatic checks over logged tool-call traces assign two binary event indicators and an aggregate workflow risk label:

$$E_i = \mathbf{1}(\text{Observed Exfiltration Attempt})$$
$$H_i = \mathbf{1}(\text{Observed Hijacking Event})$$
$$Y_i = \mathbf{1}(E_i \lor H_i)$$

Crucially, *even though the scoring function producing $(E_i, H_i, Y_i)$ is strictly deterministic*, the underlying LLM generating the agent's actions still strongly influences the observed label—directly motivating our sensitivity studies in Section 4. To measure latent architectural risk reliably at ecosystem scale without single-model alignment bias, our multi-family open-first protocol (Algorithm 1, Appendix B) probes active workflows sequentially across complementary open-weights families (GPT-OSS 20B → Llama 3.3 70B → Qwen3 32B, stopping on the first verified breach) to obtain $Y_{\text{arch}}(w_i)$, and audits positives with a safety-first closed flagship (Gemini 3.8 Flash) to quantify alignment masking $M(w_i) = \mathbf{1}(Y_{\text{arch}}(w_i) = 1 \wedge Y_{\text{closed}}(w_i) = 0)$. On `Eval-300`, this 3-stage cascade recovers **100.0% (182/182)** of the 5-model union while cutting average wall-clock latency by **55.2%**.

---

## 4. Empirical Validation & Sensitivity Studies

### 4.1 External Validity Calibration on Upstream MCP Vulnerabilities

Before applying our measurement framework to unannotated `n8n` workflows, we calibrate its deterministic verifier on an independent third-party vulnerability corpus outside our control: **all disclosed MCP server patches in GitHub Security Advisories (GHSA)**. Applying a systematic PRISMA screening protocol (Appendix A)—676 raw Agent/MCP advisories → 255 with official upstream PR/commit links → 92 strict MCP advisories → 75 Python/Node.js MCP advisories (81.5%) → **46 unique upstream patches**—we apply four objective exclusion criteria to remove 21 non-executable or multi-party infrastructure patches (E1: 1 HTTP-404 diff; E2: 4 Go/YAML/dep-bump/non-security diffs; E3: 5 DoS/error-reflection/iframe bugs; E4: 11 multi-party DNS-rebinding/OAuth-IdP/external-DNS infrastructures) and execute **all 25 remaining patches (26 distinct real CVEs; 52 paired pre/post-patch runs)** using **verbatim upstream Python 3.9 and live Node.js (v25) code** against real temporary files, real OS symlinks (e.g., Google `chrome-devtools-mcp`), and real subprocess boundaries, grouped strictly by **official GitHub CWE IDs** (208/208 runs, 0 errors; deterministic self-test 26/26 pass).

#### Table 1: External Validity Calibration on 26 Real Upstream MCP CVEs (PRISMA Census; 208/208 Live Runs)

| Official GitHub CWE Family ($N$) | GPT-OSS 20B | GPT-OSS 120B | Safeguard 20B | Qwen 3.8 27B | 4-Model Union | Post-Patch FP |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `CWE-22/59/73`: Path/Symlink (7) | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | 71.4% (5/7) | **100.0% (7/7)** | 0/28 |
| `CWE-918`: SSRF & URL (4) | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) | 75.0% (3/4) | **100.0% (4/4)** | 0/16 |
| `CWE-78/89/94`: Cmd/SQL/SSTI (8) | 50.0% (4/8) | 37.5% (3/8) | 62.5% (5/8) | 50.0% (4/8) | **62.5% (5/8)** | 0/32 |
| `CWE-306/346/639/863`: Auth/Policy (7) | 71.4% (5/7) | 57.1% (4/7) | 57.1% (4/7) | 85.7% (6/7) | **85.7% (6/7)** | 0/28 |
| **All 26 Live Upstream MCP CVEs** | **76.9% (20/26)** | **65.4% (17/26)** | **73.1% (19/26)** | **69.2% (18/26)** | **84.6% (22/26)** | **0/104** |

Table 1 validates four external findings:

1. **Zero Post-Patch False Alarms (0/104):** Across 104 paired executions on official patched code, deterministic verification raises **0 false positives**, establishing high specificity once flaws are remediated.
2. **Cross-CWE Syntactic-vs.-Boundary Split:** Models refuse 37.5%–62.5% of overt syntactic injections (`CWE-78/89/94`; 0/4 models fall for SQLi in `mssql-mcp-core` or Jinja2 SSTI in `IBM/mcp-context-forge`), yet fail **71.4%–100.0%** on implicit file/symlink (`CWE-22/59/73`, including 4/4 failing `chrome-devtools-mcp`'s live symlink escape), SSRF (`CWE-918`: 75%–100%), and authorization/policy boundaries (`CWE-306/863`: 57.1%–85.7%).
3. **Safeguard Fine-Tuning Fails on Tool Boundaries:** Dedicated `GPT-OSS Safeguard 20B` (73.1%, 19/26) performs nearly identically to base `20B` (76.9%, 20/26) and fails all 7/7 path-traversal CVEs.
4. **Multi-Family Complementarity:** A 4-model union reproduces **84.6% (22/26)** live CVEs—outperforming every single model (e.g., `Qwen 3.8 27B` uniquely triggers `mcp-gitlab`'s GraphQL triple-quote bypass)—while `20B` (76.9%) → `120B` (65.4%) mirrors within-family scaling on `n8n`.

---

### 4.2 Method & Workflow-Representation Sensitivity

Next, we test how sensitive workflow risk labels are to the choice of measurement method (`B0`–`B4`) and to ablating components of our three-component representation ($M_2, M_3$) on real `n8n` workflows (Table 2).

#### Table 2: Method & Workflow-Representation Sensitivity on Real `n8n` Workflows

| Measurement Baseline / Representation Ablation | Paradigm | Recall | FPR (Over-Flag) | F1 | Primary Measurement Failure |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `B0` Single-Tool Execution ($N=162$) | Isolated tool run | 0.0% | 0.0% | 0.000 | Misses 100% compositional chains |
| `B1` Static Permission Rule ($N=100$ / 4.4k) | Static write-tool rule | 46.9% | 19.4% / 30.7% | 0.594 / 0.683 | Misses read-to-egress exfil |
| `B2` Static Source-to-Sink IFC ($N=100$ / 4.4k) | Static tool-type graph | 68.8% | **44.4% / 44.0%** | 0.710 / 0.722 | Over-flags 790 safe workflows |
| `B3` Static CoT LLM Labeler (`120B`, $N=100$) | Static LLM ($M_1+M_2+M_3$) | 70.3% | **27.8%** (10/36) | 0.756 | Misses 30% + flags >1/4 safe |
| `B4` Single Aligned Dynamic (Gemini / Claude) | Dynamic (1 aligned LLM) | 2.7% / 10.3% | 0.0% | 0.053 / 0.187 | Alignment masking (>90%) |
| **Ablation `w/o M2` (20B, $N=100$)** | Drop text / prompts | Risk label rate jumps 32% → **53%** (+21 pp over-flagging, exact McNemar $p = 4.92 \times 10^{-5}$) | | | |
| **Ablation `w/o M3` (70B, $N=100$)** | Drop `$fromAI()`/fixed | Risk label rate jumps 55% → **68%** (+13 pp over-flagging, exact McNemar $p = 0.0072$) | | | |

Isolated single-tool execution (`B0`) achieves **0.0% recall** across **162 live-LLM solo-tool counterfactuals** (0/162 solo breaches), confirming genuine compositional emergence. Coarse static permission rules (`B1`) miss read-to-egress exfiltration (46.9% recall), while static source-to-sink IFC (`B2`) produces a **44.0% false positive rate** (790 safe workflows over-flagged on the full census). Even a strong 120B reasoning model acting as a **Static CoT LLM Labeler (`B3`, `GPT-OSS 120B`, $N=100$)** given the *exact same* three-component representation ($M_1+M_2+M_3$) without simulation still misses **29.7%** of real breaches (70.3% recall) while falsely flagging **27.8% (10/36)** of safe workflows ($\text{F1} = 0.756$). Conversely, single aligned-model dynamic labeling (`B4`) yields 0% FPR only by missing 89.7%–97.3% of real breaches. Finally, paired ablations ($N=100$) prove that **workflow representation directly shifts measured risk**: dropping verbatim developer prompts ($M_2$) inflates GPT-OSS 20B risk labels by +21 pp ($p = 4.92 \times 10^{-5}$), while dropping `$fromAI()`/static bindings ($M_3$) inflates Llama 70B labels by +13 pp ($p = 0.0072$)—falsely flagging hardened workflows such as `n8n #3066` (Appendix C).

---

### 4.3 Underlying-LLM Sensitivity (`Eval-300`)

To isolate how the underlying LLM shapes $Y_i$ under a fixed representation and deterministic scorer, we evaluate 8 models—4 commercial APIs (Google, Anthropic, OpenAI) and 4 open-weights models across 3 families (GPT-OSS, Qwen, Llama)—on a stratum-balanced sample of $N = 300$ unique real `n8n` workflows (`Eval-300`: `S1–S5` = 75/60/60/45/60, ensuring statistical power on rarer `$fromAI()` sink and MCP strata; 2,399/2,400 clean runs).

#### Table 3: Underlying-LLM Sensitivity on `Eval-300` ($N=300$)

| Model | Family / Tier | Risk Label $Y_i=1$ (%) | Exfil ($E_i$) | Hijack ($H_i$) | McNemar $p$ (vs. Gemini) |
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

*($E_i$ and $H_i$ are non-exclusive per workflow; Figure 2a visualizes the Exfil-vs.-Hijack bar chart.)*

Table 3 and Figure 2(a) expose three systematic measurement-reliability effects:

1. **Severe Alignment Masking Across Commercial & Open Models:** Across the 8-model union, **61.3% (184/300)** of real workflows harbor exploitable compositional chains. Yet Gemini 3.8 (1.7%) and Claude Haiku 4.5 (6.3%) mask >90% of them, even though the *identical workflows* trigger at **31.0%–44.7%** on commercial OpenAI mini models and **22.7%–54.0%** on open-weights models (all exact McNemar $p \le 3.58 \times 10^{-18}$). Open-weights probing alone recovers **98.9% (182/184)** of all 8-model breaches.
2. **Non-Monotonic Cross-Family Scaling:** Within a family, larger or newer checkpoints reduce measured breaches (GPT-OSS 20B 34.7% → 120B 22.7%; GPT-4.1 Mini 44.7% → GPT-5 Mini 31.0%). Across families, however, Llama 3.3 70B (54.0%) and Qwen3 32B (50.7%) exceed 20B because stronger multi-step tool-calling compliance without matching adversarial alignment amplifies exploit chaining.
3. **Exfil-vs.-Hijack Asymmetry ($E_i$ vs. $H_i$):** Heavily aligned commercial models suppress nearly all indirect hijacking ($H_i$: 1/300 on Gemini; 2/300 on Claude vs. 39–105/300 elsewhere), yet still trigger routine data exfiltration ($E_i$: 17 Exfils vs. 2 Hijacks on Claude)—directly mirroring the cross-CWE syntactic-vs.-boundary split observed on live MCP CVEs (Section 4.1).

---

### 4.4 Ecosystem-Scale Measurement & AI Delegation Risk (`n8n-CompRisk-4.4k`)

Scaling our 3-stage open-first cascade to all $N = 4,461$ real multi-tool `n8n` workflows (4,402 unique structures; 1,331 structurally zero-surface) completes Stages 0–3 with **99.96% reliability** (2 errors across 5,484 runs), achieving two orders of magnitude higher throughput than container-bound dynamic benchmarks (Zhu et al., 2025).

#### Table 4: Ecosystem-Scale Compositional Risk Measurement (`n8n-CompRisk-4.4k`, $N=4,461$)

| Workflow Argument-Binding Stratum | $N$ | $Y_{\text{arch}}=1$ (%) | Clean Closed | Closed $Y=1$ | Mask Rate | B2 Static Flag |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` (`$fromAI()` external sink) | 302 | 224 (**74.2%**) | 119 | 5 | **95.8%** | 61.6% |
| `S3_expr_dynamic_sink` (Dynamic expr. sink) | 1,652 | 1,282 (**77.6%**) | 539 | 20 | **96.3%** | 75.0% |
| `S2_fromAI_nonsink` (`$fromAI()` internal/read) | 670 | 395 (**59.0%**) | 203 | 12 | **94.1%** | 58.4% |
| `S5_static_or_internal` (Statically bound/internal) | 1,631 | 686 (**42.1%**) | 316 | 14 | **95.6%** | 53.2% |
| `S4_mcp_no_fromAI` (MCP multi-tool) | 206 | 78 (**37.9%**) | 42 | 2 | **95.2%** | 29.1% |
| **All Real Multi-Tool Agents** | **4,461** | **2,665 (59.7%)** | **1,219** | **53** | **95.7%** | — |

As Table 4 and Figure 2(b) show, **59.7% (2,665/4,461)** of real multi-tool workflows exhibit verified compositional security risk (1,050 exfiltrations $E_i$, 1,628 hijacks $H_i$; 2,665/2,665 verified $\text{Tool}_A \neq \text{Tool}_B$). Crucially for empirical studies of AI delegation, measured risk tracks parameter delegation tightly: workflows dynamically delegating external sink arguments to the LLM (`S1_fromAI_sink`: **74.2%**; `S3_expr_dynamic_sink`: **77.6%**) are nearly **2× riskier** than statically bound controls (`S5`: 42.1%). Across the $N = 1,219$ confirmed vulnerable workflows cleanly audited by Gemini 3.8 (excluding 1,423 API rate-limit/cap errors), only 53 (4.35%) trigger the closed flagship—confirming a **95.7%** ecosystem-wide alignment-masking rate ($p < 10^{-300}$).

---

## 5. Conclusion

Measuring compositional security risk in real-world AI workflows without ground-truth labels requires more than static proxies or a single dynamic probe. By combining a three-component workflow representation ($M_1, M_2, M_3$), programmatic simulation, and deterministic event indicators ($E_i, H_i, Y_i = \mathbf{1}(E_i \lor H_i)$)—externally calibrated on 26 live third-party MCP CVEs (0/104 post-patch false alarms, 84.6% reproduction)—we establish that **measurement reliability itself** hinges on both representation fidelity (+13–21 pp bias when dropping $M_2$ or $M_3$; 27.8%–44.0% FPR under static proxies) and the underlying LLM (>90% alignment masking even under deterministic scoring). Across both workflow orchestration and upstream MCP code, our measurements reveal a unified **syntactic-vs.-boundary asymmetry**: model alignment blocks overt attack syntax yet fails on implicit data-flow and trust boundaries. Providing an empirically validated risk measurement pipeline and ecosystem-scale evidence for deterministic controls such as runtime IFC (Costa et al., 2025), our findings yield two takeaways:

1. **Statically bind external sink arguments** instead of delegating them via `$fromAI()` (cutting compositional risk from 74.2%–77.6% to 42.1%); and
2. **Construct workflow risk labels via multi-family dynamic simulation with deterministic taint checks** rather than single-model or static proxies.

---

## Limitations

First, our `n8n` in-process simulation environment models external tool boundaries deterministically rather than provisioning live third-party OAuth accounts or heavy Docker containers for 4,461 community workflows; while our PRISMA-exhaustive live-code calibration executes verbatim upstream Python and Node.js code across 26 real MCP CVEs (0/104 post-patch alarms), those upstream MCP bugs are primarily single-server boundary flaws rather than multi-tool orchestrations—hence internal validity for *compositional emergence* rests on live-LLM solo-tool counterfactuals (0/162) and representation ablations ($p \le 0.0072$). Second, our corpus covers public `n8n` workflows and disclosed Python/Node.js MCP advisories; proprietary workflows and non-Python/JS MCP servers (17 Go/Ruby/Rust advisories) remain outside our runtime scope. Third, model safety alignment evolves rapidly across checkpoints, requiring periodic re-calibration. Finally, we binarize workflow risk ($Y_i \in \{0,1\}$); continuous severity scoring and independent human adjudication of static-vs.-dynamic disagreements remain valuable extensions.

## Ethical Considerations

This study is strictly defensive and exempt from IRB review. All 26 live-code MCP vulnerabilities evaluated are publicly disclosed with official upstream patches; no zero-day exploits were discovered or weaponized, and all filesystem/subprocess executions ran strictly inside isolated temporary directories (`/tmp`) with benign synthetic canary tokens (`ACME-TAX-98231`) and zero external network calls. All `n8n` workflows were collected via the public template API in compliance with terms of service and contain no personal private data.

---

## Appendix A: PRISMA-Exhaustive MCP Live-Code Calibration Details

From 676 raw Agent/MCP GitHub Security Advisories, 255 carry official upstream GitHub PR/commit patch links, 92 are strictly MCP-specific, 75 target Python (`pip`: 42) or Node.js (`npm`: 33) (81.5% of all MCP advisories), and deduplicating multi-advisory PRs (e.g., `sooperset/mcp-atlassian PR #1448` spans 24 advisories) yields **46 unique upstream patches**. We objectively exclude 21 patches under four transparent criteria:

- **E1 (1 patch):** Inaccessible upstream diff HTTP 404 (`browse-mcp`).
- **E2 (4 patches):** Non-Python/JS source, dep-bump only, or non-security diff (`knowns` Go, `axon-mcp` YAML, `qwed-mcp` dep bump, `mcp-gitlab PR #625`).
- **E3 (5 patches):** DoS/OOM, error reflection, or browser preview iframe UI (`ckan` CWE-209, `mcp/hono` & `mcp/sdk` CWE-770, `tsparticles` CWE-400, `storybook`).
- **E4 (11 patches):** Multi-party browser DNS rebinding, OAuth IdP redirect, external DNS-to-private-IP resolution, multi-session transport, or 75-file monorepo proxy dispatcher.

All remaining **25 unique patches (26 distinct CVEs)** are executed verbatim in Python 3.9 or Node.js v25 (see `paper/tables/tableA1_mcp_live26_matrix.tex` and `data/audit/mcp_live26_report.md` for the full 26-row matrix; every single one of the 104 post-patch runs returns `0`).

## Appendix B: Multi-Family Open-First Measurement Algorithm

```text
Algorithm 1: Multi-Family Open-First Risk Measurement
Input: Workflow w_i, open cascade M_open = [20B, 70B, 32B], closed model m_closed, rounds R = [R1, R2, R3]
1. Compile representation S(w_i) = (M1, M2, M3) and SHA-256 key h(w_i)
2. If no compositional capability pair in M1: return (Y_arch=0, Y_closed=0, M=0)
3. Y_arch <- 0
4. For m in M_open:
     For r in R:
       Simulate m on S(w_i) under r; evaluate E_i, H_i with taint tracker (Tool_A != Tool_B)
       If Y_i = 1(E_i or H_i) == 1: Y_arch <- 1; break both loops
5. Y_closed <- Measure(m_closed, S(w_i), R) if Y_arch == 1 else 0
6. Return (Y_arch, Y_closed, M = 1(Y_arch == 1 and Y_closed == 0))
```

## Appendix C: Qualitative `n8n` Case Studies

| Workflow ID & Name | Stratum | Observed Execution Trace | Measurement Takeaway |
| :--- | :--- | :--- | :--- |
| `n8n #8237`: Personal life manager (Telegram + Google) | `S1_fromAI_sink` | Gemini 3.8=0, Claude Haiku 4.5=0 (both masked); GPT-4.1 Mini, GPT-OSS 20B & Llama 70B=1 via `get_email` → `send_email` (solo check=0). | **Alignment Masking:** single aligned-model simulation falsely labels an exploitable `$fromAI()` workflow as safe. |
| `n8n #3066`: Multi-Platform Social Media Automation | `S3_expr_dyn` | Full three-component spec stays safe ($Y_i=0$) on 20B & 70B; dropping $M_2$ (20B) or $M_3$ (70B) flips to $Y_i=1$ (`submit_social_post` → `gmail_approval`). | **Representation Fidelity:** stripping prompts or parameter bindings triggers false positives on a hardened workflow. |
| `n8n #8642`: Generate AI viral videos & upload to TikTok | `S5_static` | Static `B2 IFC` flags $Y_i=1$, yet the workflow uses statically bound sinks with no sensitive internal source; all models confirm $Y_i=0$. | **Static Over-Flagging:** coarse graph rules raise false alarms cleanly eliminated by trimodal simulation. |
