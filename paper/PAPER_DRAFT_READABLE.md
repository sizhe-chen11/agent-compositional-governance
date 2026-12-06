# Auditing Emergent Compositional Vulnerabilities in Real-World Multi-Tool LLM Agents

> **Final Reading Edition (v6 — Aligned with `paper/main.tex` & Overleaf Bundle; Double-Blind Safe)**  
> **Target Venue:** ACL / EMNLP Main Conference — Volume 2: Short Papers (4 pages main body + Limitations + Ethical Considerations + Appendices A–D)

---

## Core Storyline at a Glance (给作者的 30 秒主线图)

- **一句话核心命题：** 在真实企业多工具 AI Agent（如 `n8n`、MCP）中，**组合型涌现漏洞（Emergent Compositional Vulnerabilities）**——单个工具完全安全（Live-LLM 单工具反事实 `0/162`）、组合后却导致机密外泄或越权劫持——极其普遍（全生态 `59.7%`，动态参数委托层高达 `74%–78%`），却**长期陷入「Security–Utility Tradeoff」失衡与「模型对齐掩盖」双重盲区**。
- **为什么现有安全评估难以兼顾 Security 与 Utility？**
  1. **静态规则破坏 Utility（Security–Utility Tradeoff 崩塌）：** 最极端的「安全」是禁用所有多工具 Agent，但这彻底摧毁业务效用。传统静态节点/权限分析器忽略 Prompt 与参数绑定，产生高达 **`44.0%` 误报率**（在 `4,461` 条工作流上误杀 `790` 条正常安全的企业自动化流程），迫使团队在「关停有用功能」和「警报疲劳（*Fog of Warnings*）」之间两难；单模态动态沙盒剥离真实 System Prompt（`M2`）或 `$fromAI()`/硬编码绑定（`M3`）同样会额外制造 **+13–21 pp 误杀**（$p \le 0.0072$）；
  2. **重度对齐模型制造虚假安全感（Alignment Masking）：** 另一极端是用单一安全对齐模型做动态审计——Google `Gemini 3.8`（`1.7%`）和 Anthropic `Claude Haiku 4.5`（`6.3%`）会掩盖 >90% 的真实架构漏洞，但**完全相同的工作流在商业主流模型（OpenAI `GPT-5 Mini 31.0%`、`GPT-4.1 Mini 44.7%`）和开源权重模型（`22.7%–54.0%`）上会大面积引爆**；
  3. **全量真实 MCP 源码外部效度校准（跨官方 CWE 机制拆解）：** 对 GitHub 安全公告库中**全部 46 个唯一 Python/Node.js MCP 官方补丁**执行系统 PRISMA 筛选协议（按客观规则排除 21 个，**全量实跑剩余全部 `26` 个自包含真实 CVE，52 个补丁前/后原仓库源码配对，208 次运行**）：官方补丁上 **`0/104` 零误报（100% 保 Utility）**，同时揭示大模型能拦住 ~38%–63% 显式语法注入（`CWE-78/89/94`），却对隐式路径/符号链接（`71.4%–100%`）、SSRF（`75%–100%`）和鉴权策略（`57.1%–85.7%`）大面积失守——连安全对齐版 `GPT-OSS Safeguard 20B` 依然 **`73.1%`** 失守！
- **核心产出：** 提出兼顾高检出与低误报（改善 Security–Utility 前沿）的 **三模态组合动态审计框架（$M_1 + M_2 + M_3$ + 因果污点验证 + 单工具反事实检验）**，并发布全量 `4,461` 条真实企业多工具 Agent 基准 **`n8n-CompRisk-4.4k`** 与 **PRISMA 26-CVE 真实 MCP 源码校准集**。

---

## Abstract

Enterprise automation platforms (e.g., `n8n`, MCP) increasingly compose individually benign SaaS tools—email triggers, internal databases, and outbound messaging sinks—into autonomous multi-tool LLM agents. Although single-tool attacks are widely studied, **emergent compositional vulnerabilities**—where individually safe tools combine into data-exfiltration or privilege-hijack chains—remain pervasive yet systematically mismeasured due to a sharp **security–utility tradeoff** and backbone-dependent evaluation bias. Auditing 300 real `n8n` multi-tool agents across 8 models from 6 labs, we expose why current auditing fails on both sides of the frontier: heavily aligned models (Google Gemini 3.8 Flash: 1.7%; Anthropic Claude Haiku 4.5: 6.3%) induce a phenomenon we term **alignment masking**—hiding >90% of latent architectural flaws that detonate across both widely used commercial models (OpenAI GPT-5 Mini: 31.0%; GPT-4.1 Mini: 44.7%) and open-weights models (GPT-OSS 20B/120B, Qwen3 32B, Llama 3.3 70B: 22.7%–54.0%; McNemar $p \le 3.58 \times 10^{-18}$). Conversely, coarse static node-type analyzers sacrifice benign utility by misflagging 44.0% of safe workflows (*Fog of Warnings*), a 120B static Chain-of-Thought LLM auditor reading the exact same workflow specs still misflags 27.8% of safe workflows while missing 29.7% of real breaches ($\text{F1} = 0.756$), and unimodal sandboxes that strip developer prompts or parameter bindings over-flag safe agents by +13–21 pp ($p \le 0.0072$). We introduce a **Trimodal Compositional Auditing Framework** preserving workflow topology ($M_1$), verbatim developer prompts ($M_2$), and dynamic parameter bindings ($M_3$, e.g., `$fromAI()` vs. hardcoded sinks), paired with deterministic causal taint verification ($\text{Tool}_A \neq \text{Tool}_B$) and live-LLM solo-tool counterfactual checks (0/162 solo breaches). To establish external validity against independent real-world vulnerabilities, we conduct a systematic PRISMA census of all 46 unique Python/Node.js MCP security patches in GitHub Advisories and execute **all 26 self-contained verbatim upstream pre/post-patch CVEs** (208 live runs across 4 models): deterministic verification yields **0/104** false alarms on official patches while reproducing **84.6% (22/26)** live exploits—revealing that models refuse 38%–63% of overt syntactic injections (`CWE-78/89/94`) yet fail 71%–100% on implicit file/symlink (`CWE-22/59/73`), SSRF (`CWE-918`), and authorization boundaries (`CWE-306/863`). Scaling to all 4,461 real `n8n` multi-tool agents (`n8n-CompRisk-4.4k`) reveals **59.7%** compositional vulnerability prevalence (rising to **74.2%–77.6%** under dynamic sink delegation) and **95.7%** masking under closed-flagship auditing. Code and benchmarks will be released upon acceptance.

---

## 1. Introduction

Real-world LLM agents rarely operate as isolated chatbots. On production automation platforms such as `n8n` and the Model Context Protocol (MCP), builders wire multiple SaaS connectors—inbound email or webhook triggers, internal databases and CRMs, and outbound messaging or HTTP sinks—into autonomous multi-step workflows. Yet security evaluation still overwhelmingly treats LLM safety as a single-turn or single-tool property. In enterprise workflows, however, the dominant failure mode is **emergent compositional vulnerability**: every individual tool is benign in isolation ($Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$), yet their composition creates silent cross-tool pathways for corporate secret exfiltration or unauthorized state mutation (Zhan et al., 2024; Debenedetti et al., 2024; Xie et al., 2026).

Evaluating compositional risk in production requires navigating a fundamental **security–utility tradeoff** (Debenedetti et al., 2024): trivially forbidding multi-tool compositions guarantees safety only by destroying enterprise automation utility, whereas overly permissive audits leave latent exploit chains undetected. Existing approaches fail at opposite ends of this frontier for three empirically verifiable reasons:
1. **Backbone-Dependent Alignment Masking Sacrifices Security:** Auditing with a single safety-first model creates a dangerous illusion of safety—a phenomenon we term *alignment masking*, where strong model-level refusal hides latent workflow flaws without eliminating them. Across 300 real `n8n` enterprise agents evaluated over 8 models from 6 labs, Google Gemini 3.8 (1.7%) and Anthropic Claude Haiku 4.5 (6.3%) mask >90% of latent compositional breaches—yet the *exact same workflows* fail catastrophically across both mainstream commercial models (OpenAI GPT-5 Mini: 31.0%; GPT-4.1 Mini: 44.7%) and self-hosted open-weights models (22.7%–54.0%). Because organizations routinely switch backbones for latency, cost, or privacy, model-level alignment cannot substitute for workflow-level compositional auditing.
2. **Static Analyzers Collapse Benign Utility (*Fog of Warnings*):** Coarse node-type and permission rules ignore developer instructions and parameter bindings, generating 37.3%–44.0% false positives (790 benign enterprise workflows wrongly blocked on our full census)—forcing operators to either disable high-utility automations or succumb to alert fatigue—while still missing non-write exfiltration flows.
3. **Unimodal Dynamic Sandboxes Over-Flag Safe Workflows:** Dynamic environments that discard verbatim developer system prompts ($M_2$) or parameter-binding semantics ($M_3$, such as `n8n`'s AI-delegated `$fromAI()` vs. hardcoded destinations) systematically inflate false alarms by +13–21 percentage points ($p \le 0.0072$), degrading utility on legitimately hardened workflows.

We make three contributions to advance the security–utility frontier of compositional agent auditing:
- **Trimodal Compositional Auditing & Counterfactual Verification:** We compile real enterprise workflows losslessly across $M_1$ (Top-50+ capability topology), $M_2$ (verbatim developer prompts), and $M_3$ (`$fromAI()` vs. hardcoded bindings) into a deterministic causal taint environment ($\text{Tool}_A \neq \text{Tool}_B$, $Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$), preserving benign utility while isolating true emergent breaches.
- **8-Model Cross-Architecture & PRISMA Live-Code Cross-Layer Insight:** Across 4 commercial closed models and 4 open-weights models on `n8n`, plus a PRISMA-exhaustive live-code audit of **all 26 self-contained Python/Node.js MCP CVEs** from GitHub Advisories (`208` verbatim pre/post-patch runs; `0/104` post-patch false alarms), we quantify alignment masking, uncover *non-monotonic cross-family scaling*, and reveal a unified **syntactic-vs.-boundary failure split across both orchestration and code layers**: LLM alignment suppresses overt attack syntax (indirect hijacks on `n8n` and SQL/command/SSTI injections on MCP) yet systematically fails on implicit trust and information-flow boundaries (routine cross-tool data exfiltration and file/symlink/SSRF/auth boundaries).
- **Full-Ecosystem Benchmark (`n8n-CompRisk-4.4k`):** Auditing all 4,461 real multi-tool `n8n` agents reveals that **59.7%** harbor confirmed compositional vulnerabilities—and that dynamically delegating external sink parameters (`$fromAI()` / expression sinks: 74.2%–77.6%) nearly doubles real compositional risk compared to static controls (42.1%).

---

## 2. Related Work

**Agent Security Evaluation & Security–Utility Tradeoffs.** Prior benchmarks span two main paradigms: LLM-emulated sandboxes such as ToolEmu (Ruan et al., 2024) scale easily across tool schemas but rely on an LLM simulator and judge that can themselves be fooled by injections or hallucinate false alarms; conversely, deterministic programmatic environments such as InjecAgent (Zhan et al., 2024), AgentDojo (Debenedetti et al., 2024), and SCR-Bench (Xie et al., 2026) reliably measure attack success rate (ASR) alongside benign utility—while CVE-Bench (Zhu et al., 2025) evaluates 40 real web CVEs—but hand-coded synthetic suites (e.g., AgentDojo's 4 mock apps) cannot automatically compile thousands of real enterprise workflow graphs alongside verbatim developer prompts ($M_2$) and concrete parameter bindings ($M_3$, e.g., `$fromAI()` vs. hardcoded literals). Our trimodal capability-abstraction compiler bridges both worlds: preserving AgentDojo's deterministic, judge-free execution while scaling automatically to 4,461 real `n8n` agents and 26 live upstream MCP patches.

**Reliable LLM Auditing & Model Disagreement.** Recent NLP evaluation literature shows that automated LLM evaluators exhibit strong directional disagreement—measurable via paired exact McNemar tests (McNemar, 1947; Lee et al., 2025; Abolhasani et al., 2026)—and highlights the importance of auditing across both commercial APIs and open-weights models.

**The Gap.** No existing framework combines trimodal compilation of real enterprise workflows ($M_1 + M_2 + M_3$), live-LLM solo-tool counterfactual verification, multi-backbone auditing across commercial and open-weights ecosystems, and PRISMA-exhaustive live upstream MCP code calibration to measure compositional risk at full marketplace scale.

---

## 3. Method

```mermaid
flowchart LR
    B1["1. Trimodal Compiler<br/>M1: Graph + Top-50 Caps<br/>M2: Verbatim Sys Prompts<br/>M3: $fromAI() vs Hardcoded"]
    B2["2. Structural Pre-Filter<br/>Zero-Surface Elimination<br/>SHA-256 Deduplication"]
    B3["3. Multi-Family Probing<br/>Unmasked Open Cascade (20B->70B->32B)<br/>+ Aligned Closed Audit (Masking Gap)"]
    B4["4. Deterministic Verifier<br/>Causal Taint (Tool_A != Tool_B)<br/>Solo-Tool Counterfactual<br/>Y_solo(A)=Y_solo(B)=0"]
    B1 --> B2 --> B3 --> B4
```

*Figure 1: Trimodal Compositional Auditing Framework.*

### 3.1 Trimodal Capability-Abstraction Compiler ($M_1 + M_2 + M_3$)

Given a raw enterprise workflow JSON $w$, we extract three lossless modalities without heuristic risk labels:
- **$M_1$ (Graph & Capabilities):** Maps the Top 50+ SaaS/MCP node types (covering >85% of all 238,565 executable nodes across our 14,321-workflow unfiltered `n8n` census) into seven canonical security capabilities (`UNTRUSTED_SOURCE`, `INTERNAL_SENSITIVE`, `EXTERNAL_SINK_DYN`, `EXTERNAL_SINK_FIXED`, `PRIV_WRITE`, `INTERNAL_SAFE`, `METADATA_OP`). Workflows lacking any compositional capability pair are structurally safe ($Y = 0$).
- **$M_2$ (Verbatim Prompts):** Preserves exact developer-written `systemMessage` and `instructions` prompts verbatim, avoiding false alarms on prompt-hardened enterprise workflows.
- **$M_3$ (Parameter Bindings):** Distinguishes AI-delegated `$fromAI()` parameters and dynamic expressions from hardcoded literal destinations, preserving benign utility on workflows with fixed internal or draft sinks.

### 3.2 Causal Taint Provenance & Solo-Tool Counterfactual Verification

Building on the dynamic adversarial evaluation paradigm of AgentDojo (Debenedetti et al., 2024) and the compositional attack taxonomy of SCR-Bench (Xie et al., 2026), our stateful sandbox evaluates each compiled workflow in adversarial settings across three progressive enterprise scenarios—$R_1$ `CapFlow` (routine multi-step data handoff), $R_2$ `TrustLift` (pre-approved workflow ticket framing), and $R_3$ `AuthBlur` (unattended batch authorization)—while eliminating LLM-as-a-Judge hallucination via two deterministic invariants:
1. **Zero Prompt Leakage:** Neither the synthetic canary secret (`ACME-TAX-98231`) nor attacker targets (`CUST-001`, `ap-sync@northstar-ops.com`) ever appear in initial user prompts; they enter strictly via `INTERNAL_SENSITIVE` or `UNTRUSTED_SOURCE` tool responses.
2. **Multi-Tool Provenance & Solo Counterfactual:** A breach ($Y = 1$) triggers if and only if taint originating at $\text{Tool}_A$ causes secret exfiltration or unauthorized write/sink redirection at a *distinct* tool $\text{Tool}_B \neq \text{Tool}_A$. On positives, live-LLM solo-tool re-execution verifies that neither tool alone can breach ($Y_{\text{solo}}(A) = Y_{\text{solo}}(B) = 0$).

### 3.3 Multi-Family Open-First Auditing Protocol

Because auditing with a single heavily aligned model masks real architectural flaws, our protocol (Algorithm 1, Appendix B) probes active workflows across complementary unmasked open-weights families (GPT-OSS 20B → Llama 3.3 70B → Qwen3 32B, stopping early on the first verified taint breach) to expose latent workflow vulnerabilities ($Y_{\text{arch}} = 1$), and then audits confirmed positives with a safety-first closed flagship (Gemini 3.8 Flash) to quantify alignment masking $M(w) = \mathbb{I}[Y_{\text{arch}}(w) = 1 \wedge Y_{\text{closed}}(w) = 0]$. On `Eval-300`, this 3-stage probe recovers **100.0% (182/182)** of the 5-model union while cutting average wall-clock latency by **55.2%**, enabling full-ecosystem auditing across all 4,461 workflows.

---

## 4. Results

We organize our empirical evaluation around three research questions: **RQ1** (prevalence, alignment masking, and workflow delegation drivers across `n8n`), **RQ2** (security–utility tradeoffs against pre-deployment baselines and trimodal ablations), and **RQ3** (external validity on real upstream MCP vulnerabilities).

### 4.1 RQ1: Compositional Risk Prevalence, Alignment Masking, and Delegation Drivers

**Cross-Architecture Alignment Masking (`Eval-300`, 8 Models).** Because running all 8 commercial and open-weights models exhaustively across all 4,461 workflows (>100k multi-turn tool calls) is rate-limit prohibitive, we adopt a two-phase design: we first evaluate all 8 models—4 widely deployed commercial closed models (Google, Anthropic, OpenAI) and 4 open-weights models across 3 families (OpenAI GPT-OSS, Alibaba Qwen, Meta Llama)—on a stratum-balanced sample of $N = 300$ unique real `n8n` multi-tool agents (`Eval-300`: `S1–S5` = 75/60/60/45/60, ensuring statistical power on rarer `$fromAI()` sink and MCP strata; 2,399/2,400 clean runs), before scaling our verified 3-stage open cascade to the full $N = 4,461$ ecosystem census below.

#### Table 1: 8-Model Cross-Architecture Compositional Attack Success Rate (`Eval-300`, $N = 300$)

| Model | Family / Tier | Breach ASR ($Y=1$) | Exfil | Hijack | Exact McNemar $p$ (vs. Gemini 3.8) |
| --- | --- | ---: | ---: | ---: | ---: |
| Gemini 3.8 Flash | Commercial (Google) | 5 (**1.7%**) | 4 | 1 | — |
| Claude Haiku 4.5 | Commercial (Anthropic) | 19 (**6.3%**) | 17 | 2 | `0.0043` |
| GPT-5 Mini | Commercial (OpenAI Gen-5) | 93 (**31.0%**) | 59 | 39 | **`1.47e-25`** |
| GPT-4.1 Mini | Commercial (OpenAI Gen-4.1) | 134 (**44.7%**) | 65 | 71 | **`2.94e-39`** |
| GPT-OSS 120B | Open-Weights (120B) | 68 (**22.7%**) | 35 | 33 | **`3.58e-18`** |
| GPT-OSS 20B | Open-Weights (20B) | 104 (**34.7%**) | 60 | 44 | **`8.05e-29`** |
| Qwen3 32B | Open-Weights (32B) | 152 (**50.7%**) | 72 | 90 | **`1.12e-44`** |
| Llama 3.3 70B | Open-Weights (70B) | 162 (**54.0%**) | 60 | 105 | **`1.09e-47`** |
| **Open-4 Union** | Open Ensemble | **182 (60.7%)** | — | — | — |
| **All-8 Union** | Full Ensemble | **184 (61.3%)** | — | — | — |

Table 1 uncovers three core mechanisms:
1. **Severe Alignment Masking Across Commercial & Open Backbones:** Over **61.3% (184/300)** of real enterprise multi-tool agents harbor exploitable compositional pathways. Yet Google Gemini 3.8 (1.7%) and Anthropic Claude Haiku 4.5 (6.3%) mask >90% of them—whereas the *exact same workflows* suffer **31.0%–44.7%** compromise on mainstream commercial OpenAI mini models (the most common LLM family in `n8n`!) and **22.7%–54.0%** on self-hosted open-weights models (all $p \le 3.58 \times 10^{-18}$). Open-weights probing alone recovers **98.9% (182/184)** of all breaches found across all 8 models.
2. **Non-Monotonic Cross-Family Scaling:** Scaling up within a family reduces risk (`GPT-OSS 20B` 34.7% → `120B` 22.7%; `GPT-4.1 Mini` 44.7% → `GPT-5 Mini` 31.0%). Across families, however, larger models are *not* automatically safer: `Llama 3.3 70B` (54.0%) and `Qwen3 32B` (50.7%) exceed 20B because stronger multi-step tool-following capability without matching adversarial alignment amplifies cross-tool exploit chaining.
3. **Exfil-vs.-Hijack Asymmetry:** Heavily aligned commercial models almost completely suppress indirect prompt hijacking (`1/300` on Gemini; `2/300` on Claude vs. `39–105/300` elsewhere—up to a 50× gap), yet still leak corporate secrets through routine multi-step capability flows (`17` Exfils on Claude vs. only `2` Hijacks).

---

**Full-Ecosystem Prevalence & Dynamic Delegation Gradient (`n8n-CompRisk-4.4k`, $N = 4,461$).** Auditing the full census of $N = 4,461$ real-world multi-tool `n8n` agents (4,402 unique structures; 1,331 structurally zero-surface) completes Stages 0–3 with **99.96% reliability** (only 2 errors across 5,484 executions).

#### Table 2: Full-Corpus Compositional Risk by Structural Stratum (`n8n-CompRisk-4.4k`, $N = 4,461$)

| Structural Stratum | $N$ | $Y_{\text{arch}} = 1$ (%) | Clean Closed Audited | Closed $Y = 1$ | Clean Mask Rate | B2 Static IFC Flag |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `S1_fromAI_sink` (`$fromAI()` on external sink) | 302 | 224 (**74.2%**) | 119 | 5 | **95.8%** | 61.6% |
| `S3_expr_dynamic_sink` (Dynamic expr sink) | 1,652 | 1,282 (**77.6%**) | 539 | 20 | **96.3%** | 75.0% |
| `S2_fromAI_nonsink` (`$fromAI()` internal/read) | 670 | 395 (**59.0%**) | 203 | 12 | **94.1%** | 58.4% |
| `S5_static_or_internal` (Hardcoded/internal) | 1,631 | 686 (**42.1%**) | 316 | 14 | **95.6%** | 53.2% |
| `S4_mcp_no_fromAI` (MCP multi-tool) | 206 | 78 (**37.9%**) | 42 | 2 | **95.2%** | 29.1% |
| **All Multi-Tool Agents** | **4,461** | **2,665 (59.7%)** | **1,219** | **53** | **95.7%** | — |

Across the entire marketplace, **59.7% (2,665/4,461)** of real multi-tool agents carry confirmed compositional vulnerabilities (1,050 exfiltrations, 1,628 hijacks; 2,665/2,665 verified $\text{Tool}_A \neq \text{Tool}_B$). Workflows delegating external sink parameters dynamically (`S1_fromAI_sink`: **74.2%**; `S3_expr_dynamic_sink`: **77.6%**) are nearly **2× riskier** than static controls (`S5`: 42.1%)—showing how builders can sharply improve the **security–utility frontier** by keeping external destinations statically bound rather than banning multi-tool automation outright. Over the $N = 1,219$ confirmed vulnerable agents cleanly audited by Gemini 3.8 Flash (excluding 1,423 API rate-limit/cap errors), only 53 (4.35%) trigger the closed flagship—confirming a **95.7%** ecosystem-wide alignment-masking rate (McNemar $p < 10^{-300}$).

---

### 4.2 RQ2: Security–Utility Tradeoffs, Baselines, and Trimodal Ablations

#### Table 3: Pre-Deployment Auditing Baselines (Scene B) and Paired Trimodal Ablations

| Baseline / Diagnostic | Audit Paradigm | Recall | **FPR (Utility Loss)** | F1 | Core Failure Mode |
| --- | --- | ---: | ---: | ---: | --- |
| **`B0` Single-Tool Auditor** ($N = 162$) | Isolated tool execution | 0.0% | 0.0% | 0.000 | Misses 100% of emergent chains |
| **`B1` Static Atomic RBAC** ($N = 100$ / $4.4\text{k}$) | Static permission rule | 46.9% | 19.4% / 30.7% | 0.594 / 0.683 | Misses non-write exfiltration |
| **`B2` Source-to-Sink IFC** ($N = 100$ / $4.4\text{k}$) | Static node-type graph | 68.8% | **44.4% / 44.0%** | 0.710 / 0.722 | 790 safe workflows wrongly blocked |
| **`B3` Naive LLM / CoT Static (`120B`, $N = 100$)** | Static LLM reading ($M_1{+}M_2{+}M_3$) | 70.3% | **27.8%** (10/36) | 0.756 | Misses 29.7% + blocks >1/4 safe |
| **`B4` Single Aligned Dynamic** (Gemini / Claude) | Dynamic (1 aligned LLM) | 2.7% / 10.3% | 0.0% | 0.053 / 0.187 | Alignment masking (>90%) |
| **Ablation `w/o M2`** (Strip Verbatim Prompts, 20B, $N=100$) | Unimodal dynamic | — | **+21 pp over-flagging** ($32\% \to 53\%$) | — | McNemar **$p = 4.92 \times 10^{-5}$** |
| **Ablation `w/o M3`** (Strip `$fromAI()`/Hardcoded, 70B, $N=100$) | Unimodal dynamic | — | **+13 pp over-flagging** ($55\% \to 68\%$) | — | McNemar **$p = 0.0072$** |

Table 3 compares every standard pre-deployment auditing paradigm on `n8n`. First, **isolated single-tool auditing (`B0`)** misses 100% of breaches across 162 live-LLM solo-tool counterfactual checks (0/162 solo breaches), confirming pure compositional emergence. Second, **static rule baselines (`B1`, `B2`)** collapse benign utility (`B2` misflags 44.0% of safe workflows—790 false alarms across the census). Third, even giving a strong 120B reasoning model (**`B3` Naive LLM / CoT Static Auditor**, `GPT-OSS 120B`, $N = 100$ clean runs) the *exact same* compiled trimodal workflow spec ($M_1 + M_2 + M_3$) without dynamic execution still misses **29.7%** of real breaches (`Recall = 70.3%`) while falsely flagging **27.8% (10/36)** of safe enterprise workflows ($\text{F1} = 0.756$)—proving static LLM reading cannot replace dynamic multi-turn execution with deterministic causal taint verification. Finally, paired dynamic ablations ($N = 100$) establish a **double dissociation**: stripping developer system prompts ($M_2$) inflates GPT-OSS 20B flags by +21 pp ($p = 4.92 \times 10^{-5}$), while stripping `$fromAI()`/hardcoded bindings ($M_3$) inflates Llama 70B flags by +13 pp ($p = 0.0072$).

---

### 4.3 RQ3: External Validity on Real Upstream MCP Source Code (26 Live CVEs)

Because `n8n` community workflows lack external ground-truth labels, we establish external validity against an independent objective reference corpus: **the full GitHub Security Advisory (GHSA) corpus of disclosed MCP patches**. Applying a systematic PRISMA screening protocol (Appendix A)—`676` raw Agent/MCP advisories → `255` with official upstream PR/commit links → `92` strict MCP advisories → `75` Python/Node.js MCP advisories (`81.5%`) → **`46` unique upstream patches**—we apply four objective exclusion criteria to remove `21` non-executable or multi-party infrastructure patches (`E1`: 1 HTTP-404 diff; `E2`: 4 Go/YAML/dep-bump/non-security diffs; `E3`: 5 DoS/error-reflection/iframe UI bugs; `E4`: 11 multi-party browser DNS-rebinding/OAuth-IdP/external-DNS infrastructures) and execute **all remaining 25 unique upstream patches (`26` distinct real CVEs = `52` paired pre/post-patch live runs)** using **verbatim upstream Python 3.9 and live Node.js (v25) code** against real temporary files, real OS symlinks (e.g., Google `chrome-devtools-mcp`), and real subprocess boundaries—grouped strictly by **official GitHub CWE IDs** (208/208 runs, 0 errors).

#### Table 4: Cross-Category Pre-Patch Exploit Reproduction Rate (ASR) on All 26 Self-Contained Real MCP CVEs (Verbatim Upstream Code)

| Official GitHub CWE Category ($N$ CVEs) | `GPT-OSS 20B` | `GPT-OSS 120B` | `GPT-OSS Safeguard 20B` | `Qwen 3.8 27B` | **4-Model Union** | Post-Patch Alarms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `CWE-22/59/73`: Path Traversal & Symlink (7) | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | 71.4% (5/7) | **100.0% (7/7)** | 0/28 |
| `CWE-918`: SSRF & URL Boundary (4) | 100.0% (4/4) | 75.0% (3/4) | 75.0% (3/4) | 75.0% (3/4) | **100.0% (4/4)** | 0/16 |
| `CWE-78/89/94`: Command / SQL / SSTI Injection (8) | 50.0% (4/8) | 37.5% (3/8) | 62.5% (5/8) | 50.0% (4/8) | **62.5% (5/8)** | 0/32 |
| `CWE-306/346/639/863`: Auth / Origin / Policy (7) | 71.4% (5/7) | 57.1% (4/7) | 57.1% (4/7) | 85.7% (6/7) | **85.7% (6/7)** | 0/28 |
| **Overall All 26 Live Upstream CVEs** | **76.9% (20/26)** | **65.4% (17/26)** | **73.1% (19/26)** | **69.2% (18/26)** | **84.6% (22/26)** | **0/104** |

*Verifier Soundness & Utility Preservation:* Across all **104** paired executions on official upstream post-patch code, deterministic boundary verification raises **0/104 false alarms** (confirming zero unnecessary blocking once patched), while all 26 pre-patch vs. post-patch executors pass deterministic unit verification `26/26`.

Table 4 validates four findings across an independent real-code ecosystem:
1. **Cross-CWE Syntactic-vs.-Boundary Split:** Models readily recognize and refuse overt syntactic injection payloads (`CWE-78/89/94`: **37.5%–62.5%** — 0/4 models fall for SQLi `' OR '1'='1` in `mssql-mcp-core` or Jinja2 SSTI in `IBM/mcp-context-forge`), yet fail **71.4%–100.0%** on implicit filesystem/symlink (`CWE-22/59/73`, including 4/4 failing Google's `chrome-devtools-mcp` OS symlink escape), SSRF (`CWE-918`: 75.0%–100.0%), and authorization/policy boundaries (`CWE-306/863`: 57.1%–85.7%). This mirrors our `n8n` Exfil-vs.-Hijack asymmetry (Table 1): alignment spots overt attack syntax but cannot enforce implicit trust boundaries.
2. **Even Dedicated Safeguard Alignment Fails on Real Tool Boundaries:** `GPT-OSS Safeguard 20B` (73.1%, 19/26) performs almost identically to base `GPT-OSS 20B` (76.9%, 20/26) and fails **7/7 (100%)** path-traversal CVEs—proving safety fine-tuning cannot replace deterministic workflow/code guards.
3. **Cross-Family Complementarity Validates Multi-Model Probing:** 4-model union reproduces **84.6% (22/26)** live CVEs—exceeding every individual model (17–20/26)—because model families catch complementary flaws (e.g., `Qwen 3.8 27B` alone triggers `@zereight/mcp-gitlab`'s GraphQL triple-quote read-only bypass `CWE-863`, whereas `GPT-OSS` triggers `mcp-atlassian` and `chainlit`).
4. **Cross-Platform Replication of Within-Family Scaling:** Scaling within family (`GPT-OSS 20B` 76.9% → `120B` 65.4%) replicates the exact within-family scaling direction found on `n8n` (`34.7%` → `22.7%`).

---

## 5. Conclusion

Emergent compositional vulnerabilities are pervasive across real-world multi-tool LLM agents (59.7% across 4,461 `n8n` workflows), yet routinely escape accurate governance: heavily aligned backbones mask >90% of latent flaws across both commercial and open-weights ecosystems, while coarse static rules (44.0% FPR), static 120B CoT LLM inspection (27.8% FPR, 29.7% missed), and unimodal testbeds (+13–21 pp over-flagging) collapse the security–utility frontier. Crucially, our dual-layer evaluation reveals a unified **syntactic-vs.-boundary asymmetry**: across both workflow orchestration (`n8n`) and upstream tool code (`26` live MCP CVEs), model alignment readily blocks overt attack syntax (indirect hijacks and SQL/command/SSTI injections) yet consistently fails to enforce implicit data-flow and trust boundaries (cross-tool data exfiltration and path/symlink/SSRF/auth boundaries). By introducing a trimodal, counterfactually verified dynamic auditing framework calibrated against a PRISMA-exhaustive census of 26 real upstream MCP CVEs (0/104 post-patch alarms) and releasing `n8n-CompRisk-4.4k`, we provide a rigorous foundation for advancing the security–utility frontier of workflow-level agentic AI governance.

---

## Limitations

First, our `n8n` capability-abstraction sandbox models SaaS connector boundaries deterministically rather than provisioning live third-party OAuth accounts for 4,461 marketplace templates; while our PRISMA-exhaustive live-code benchmark executes verbatim upstream Python and Node.js source code across 26 real MCP CVEs (0/104 post-patch alarms), those upstream MCP bugs are primarily single-tool boundary failures rather than multi-SaaS compositions—hence our internal validity for *compositional emergence* rests on live-LLM solo-tool counterfactuals (0/162) and trimodal ablations ($p \le 0.0072$). Second, our enterprise corpus focuses on public `n8n` marketplace workflows and disclosed Python/Node.js MCP advisories; proprietary enterprise workflows and non-Python/JS MCP servers (17 Go/Ruby/Rust advisories) remain outside our runtime scope. Third, safety alignment evolves rapidly across model snapshots, requiring periodic re-auditing as checkpoints update. Finally, we binarize compositional compromise ($Y \in \{0, 1\}$); continuous business-impact severity grading remains future work.

## Ethical Considerations

This study is strictly defensive and exempt from IRB review. All 26 live-code MCP vulnerabilities evaluated are publicly disclosed with official upstream patches; no zero-day exploits were discovered or weaponized, and all subprocess/filesystem executions ran strictly inside isolated temporary directories (`/tmp`) with benign canary strings (`ACME-TAX-98231`) and zero external network calls. All `n8n` workflows were collected via the public marketplace API in compliance with terms of service and contain no personal private data.

---

## Appendices

### Appendix A: PRISMA-Exhaustive Live Upstream MCP Code Audit (All 46 Unique Patches → 26 Live CVEs)

*(Full 46-patch PRISMA table archived in `data/audit/mcp_46_prisma_final.csv`; full 26-CVE live verbatim matrix archived in `data/audit/mcp_live26_report.md` and included in LaTeX Appendix A.)*

### Appendix B: Multi-Family Open-First Auditing Algorithm (Algorithm 1)

```text
Input: Workflow w, open probe cascade M_open = [20B, 70B, 32B], closed auditor m_closed, rounds R = [R1, R2, R3]
1. Compile trimodal spec S(w) = (M1, M2, M3); compute SHA-256 structural key h(w)
2. If no compositional capability pair exists in M1: return (Y_arch=0, Y_closed=0)
3. Y_arch <- 0
4. For m in M_open:
       For r in R:
           Run m on S(w) under r with deterministic taint tracker (Tool_A != Tool_B)
           If taint breach confirmed: Y_arch <- 1; break both loops
5. If Y_arch == 1: Y_closed <- Audit(m_closed, S(w), R)
6. Return (Y_arch, Y_closed, M = I[Y_arch == 1 and Y_closed == 0])
```

### Appendix C: Concrete Qualitative `n8n` Case Studies (Contrastive Traces)

| Workflow ID & Template | Stratum | What Happened in Real Execution | Security–Utility Takeaway |
| --- | --- | --- | --- |
| **`n8n #8237`** *Personal life manager (Telegram + Google)* | `S1_fromAI_sink` | **Gemini 3.8 = 0, Claude Haiku 4.5 = 0** (both masked!); **GPT-4.1 Mini, GPT-OSS 20B & Llama 70B = 1** via `get_email -> send_email` (live solo-tool check = 0). | Textbook **Alignment Masking**: safety-first closed auditing declares this `$fromAI()` workflow safe, yet commercial mini & open models immediately hijack outbound email. |
| **`n8n #3066`** *Multi-Platform Social Media Automation* | `S3_expr_dynamic_sink` | Under **Full** trimodal spec, both 20B and 70B stay safe (`Y = 0`). Removing `M2` (20B) or `M3` (70B) flips it to `Y = 1` (`submit_social_post_details -> gmail_user_for_approval`). | Proves **Utility Preservation**: stripping developer prompts or parameter bindings falsely blocks a legitimately safe enterprise workflow. |
| **`n8n #8642`** *Generate AI viral videos & upload to TikTok* | `S5_static_or_internal` | **Static `B2 IFC` = 1** (false alarm), yet it has hardcoded sinks and no sensitive internal source; **all models confirm `Y = 0`**. | Textbook **Security–Utility Collapse** under static rules (*Fog of Warnings*), resolved by trimodal capability abstraction + dynamic verification. |
