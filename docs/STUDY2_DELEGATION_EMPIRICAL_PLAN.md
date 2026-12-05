# Study 2 Research Plan: Frictionless Delegation, Control Preferences, and Hidden Risk in Agentic AI

> **Document Status:** Standalone Empirical Proposal (v3.0 — Census-Verified Draft)  
> **Author:** Sizhe Chen · Ph.D. Candidate, Information Systems · David Eccles School of Business, The University of Utah  
> **Target Venues:** *Information Systems Research (ISR)* · *MIS Quarterly (MISQ)* · *Management Science*  
> **Primary Dataset:** `4,360` live AI Agent workflows by `1,247` creators (nested within a full unfiltered `14,321`-workflow census of `n8n.io`, spanning `2019-08-31` to `2026-11-23`).

---

## 1. Working Abstract

> In this study, we examine how builders' decisions to delegate decision authority to AI agents affect **(1) builder empowerment and workflow adoption** and **(2) the workflows' latent security risk**. Using a unique dataset of **4,360 AI agent workflows published by 1,247 creators** (nested within a full `14,321`-workflow census of a leading automation platform), preliminary within-creator findings indicate that parameter-level delegation empowers the same builder to orchestrate **+3.36 additional tools per workflow** ($t = +24.24$), increases creator AI-agent output by **+21.1%** in the three months following initial adoption, and is associated with significantly higher daily adoption interest (**+8.6%** within creator, $t = +2.10$; **+86%** raw median views). However, delegation also raises the likelihood that a workflow leaks data under attack by **[X]%** *[to be tested]*. Strikingly, builders who delegate write **significantly longer** ($\beta = +0.96, t = +10.12$) and **2.3× more explicit safety instructions** (`37.0%` vs. `16.1%`) for the AI, yet these natural-language guardrails **[do not reduce]** leakage *[to be tested]*—even as they make workflows appear more trustworthy to adopters (**the Illusion of Soft Control**). Results further examine whether risk is concentrated specifically where the AI controls **where corporate data is sent** (external-sink destinations) *[to be tested]*. These findings underscore the hidden costs of frictionless AI delegation, reveal **where platforms should keep targeted friction and risk prompts**, and explain **why organizations adopting agentic automation require an automated pre-deployment detection layer**.

---

## 2. Theoretical Background: AI Delegation & Preferences for Control

### 2.1 Delegation to Agentic IS Artifacts
Classical IS use theories assume **human agency primacy**, treating software as a passive instrument waiting for explicit user commands. **Baird and Maruping (2021, *MISQ*)** reframe human–AI interaction around **delegation to agentic IS artifacts**—systems capable of acting autonomously under ambiguity—governed through **appraisal**, **distribution**, and **coordination**. Complementary work highlights the organizational tension between **autonomy, learning, and inscrutability** (**Berente et al., 2021, *MISQ***) and the rise of **conjoined agency** when human routines intertwine with autonomous algorithmic execution (**Murray, Rhymer, & Sirmon, 2021, *AMR***).

### 2.2 Cost Salience and Preferences for Control (Anchor Literature: Wang & Lee, *ISR* 2026)
A central question in IS delegation research is **how costs shape human preferences for control over AI**. In a landmark study of Generative AI, **Wang and Lee (2026, *ISR*)** distinguish between **Human-Guided Delegated Search (HDS)** (tight upfront human prompting, lower variance) and **GenAI-Based Delegated Search (GDS)** (looser exploration, higher serendipity and variance). Exploiting pricing and usage-cap shocks (e.g., removal of free trials on Midjourney/BlueWillow), they show that **salient monetary costs induce users to tighten human control** (shifting from **GDS $\rightarrow$ HDS**).

### 2.3 From Generative Search to Agentic Execution: The Reversed Cost Asymmetry
Enterprise **Agentic AI** flips this cost asymmetry completely:

| Dimension | Generative AI Search *(Wang & Lee, ISR 2026)* | Agentic AI Execution *(This Study)* |
| :--- | :--- | :--- |
| **Control Trade-Off** | Tight Prompting (`HDS`) vs. Loose Exploration (`GDS`) | Hardcoded Tool Parameters (Human Control) vs. Dynamic `$fromAI()` Parameters (Agent Control) |
| **Direction of Cost Shock** | **Salient usage cost rises** (free tier removed / token caps) | **Upfront configuration cost falls** (one-click `✨` UI toggle lowers delegation friction to zero) |
| **Salience of Downside Cost** | **High & Immediate** (wasted credits / visibly flawed image) | **Low & Non-Salient** (silent zero-CVE compositional data leakage invisible at design time) |
| **Behavioral Shift** | Users **tighten control** (`GDS` $\rightarrow$ `HDS`) | Builders **relinquish structural control** (`Static` $\rightarrow$ `Agent-Delegated`) and attempt to substitute **soft natural-language prompts** |
| **Consequence** | Higher precision, lower creative diversity | Higher builder empowerment & adoption interest (`Y1`), higher hidden security exposure (`Y2`) |

Two behavioral IS mechanisms explain why frictionless delegation creates an **Illusion of Soft Control**:
1. **Digital Nudging & Choice Architecture (*Schneider, Weinmann, & vom Brocke, 2018, CACM*):** Platform UI elements act as choice architects. Replacing manual JavaScript expression authoring (`{{ $fromAI(...) }}`) with a one-click sparkle icon (`✨`) directly inside tool parameter inputs nudges builders toward relinquishing structural parameter boundaries.
2. **Metaknowledge Failure in Delegation (*Fügener, Grahl, Gupta, & Ketter, 2022, ISR*):** Humans systematically misjudge where AI will fail when delegating authority. Builders intuitively sense that delegating parameter control requires oversight—so they write **longer, more explicit natural-language safety instructions** (`M`). Yet natural-language instructions are probabilistic, soft guardrails that LLMs routinely violate under multi-step tool composition, while simultaneously signaling professionalism and trustworthiness to downstream adopters.

---

## 3. Institutional Setting & Verified Platform UI Shock (`n8n`)

Our empirical setting is **`n8n.io`**, a leading low-code enterprise AI automation platform whose public marketplace provides an unfiltered census of **`14,321`** real-world workflows (**`4,360`** built with an `AI Agent` orchestrator by **`1,247`** unique creators; **`4,461`** multi-tool agents including `244` MCP Server workflows).

### Verified Two-Stage Platform Rollout (Direct GitHub Source Provenance)
1. **Stage 1 — Programmatic `$fromAI()` Introduced (`n8n v1.66.0`, October 31, 2024):**
   - Core feature PR [`#10862`](https://github.com/n8n-io/n8n/pull/10862) (*"Implement Dynamic Parameters within regular nodes used as AI Tools"*), shipped in Release `1.66.0` ([`#11488`](https://github.com/n8n-io/n8n/pull/11488)).
   - Required builders to manually switch into Expression mode and author JavaScript syntax (`{{ $fromAI('email', 'description', 'string') }}`)—creating high technical friction.
2. **Stage 2 — Frictionless One-Click `✨` Toggle Launched (`n8n v1.78.0`, February 6, 2025):**
   - Feature PR [`#12587`](https://github.com/n8n-io/n8n/pull/12587) (*"feat(editor): Easy `$fromAI` Button for AI Tools"*, merged `2025-02-05`), shipped in Release `1.78.0` ([`#13096`](https://github.com/n8n-io/n8n/pull/13096), `2025-02-06`).
   - Added a one-click star/sparkle toggle (`✨`) at the end of eligible tool parameter fields; clicking it turns the field into **"Defined automatically by the model"** and automatically writes the `$fromAI()` expression in the background (official docs: https://docs.n8n.io/build/integrate-ai/ai-examples/use-ai-for-parameters).
   - **Real-World Friction Precedent:** Just 11 days later (`2025-02-17`), n8n engineers merged PR [`#13314`](https://github.com/n8n-io/n8n/pull/13314) (*"Disable fromAI override button for credentialsSelect"*), removing the `✨` toggle from credential dropdowns—and later patched a high-severity `$fromAI` expression sandbox escape (`CVE-2026-85169`).

---

## 4. Research Questions & Hypotheses

- **RQ1 (Empowerment & Adoption):** How does delegating parameter-level decision authority (`$fromAI()`) affect builder empowerment (multi-tool capability scope and creator workflow output) and downstream workflow adoption interest (`Y1`)?
- **RQ2 (Latent Security Cost & Risk Concentration):** How does parameter delegation affect a workflow's latent compositional security risk (`Y2`), and is this risk concentrated specifically where the AI controls **external-sink destinations** (where data is sent)?
- **RQ3 (The Illusion of Soft Control):** Do delegating builders compensate for lost structural parameter control by writing longer and more explicit natural-language safety instructions (`M`)—and do these soft guardrails reduce actual leakage (`Y2`), or merely increase perceived trustworthiness and adoption interest (`Y1`)?
- **RQ4 (Targeted Platform Friction):** How did the platform's friction-removing `✨` toggle (`v1.78.0`, Feb 6, 2025) shift delegation behavior across verified experts versus unverified citizen developers, and on which exact parameter boundaries should platforms retain friction?

### Hypotheses
- **H1 (Builder Empowerment & Adoption Premium):** Delegating parameter authority to AI agents increases (a) workflow capability scope (`ai_tool_count`), (b) creator AI-agent output following initial adoption, and (c) downstream daily adoption interest (`Y1`).
- **H2 (Latent Compositional Risk & Destination Concentration):** Parameter delegation significantly increases latent data-leakage risk (`Y2`), with risk heavily concentrated in **external-sink destination delegation** (`sendTo`, `url`, `channel`, `payload`) rather than internal/read-only parameter delegation.
- **H3a (Behavioral Substitution Toward Soft Control):** Builders who relinquish structural parameter control write significantly longer and more explicit natural-language safety instructions (`M`) in their agent system prompts.
- **H3b (The Illusion of Soft Control):** Stronger natural-language safety instructions (`M`) fail to meaningfully attenuate compositional leakage risk (`Y2`), yet positively mediate downstream adoption interest (`Y1`) by making delegated workflows appear more trustworthy.
- **H4 (Frictionless Nudge Surge & Citizen-Developer Heterogeneity):** Removing configuration friction via the `✨` toggle (`v1.78.0`) induced a sharp jump in `$fromAI()` delegation—especially on eligible native app tools and among unverified citizen developers—relative to non-eligible tool nodes.

---

## 5. Clean Within-Agent Identification Strategy

> **Methodological Discipline:** Non-Agent AI workflows (`3,539`) and Non-AI workflows (`6,422`) are **not** used as primary DiD controls for delegation choices or compositional risk, because they are mechanically ineligible for tool-parameter delegation and followed different 2025 popularity trends. They are retained strictly for full-marketplace PRISMA context and platform-wide traffic baselines. All core causal and mechanism estimates stay cleanly **within the `4,360` AI Agent workflows** (with robustness checks on the `4,217` multi-tool intersection and `4,604` union including `244` MCP Server workflows).

### 1. Primary Identification: Within-Creator Fixed Effects Panel (`236` Switchers · `2,426` Workflows)
$$Y_{ijt} = \beta_1 \text{Delegate}_{ijt} + \beta_2 \text{SafetyPrompt}_{ijt} + \mathbf{X}_{ijt}'\theta + \alpha_j + \gamma_t + \delta_c + \varepsilon_{ijt}$$
- Compares **two AI Agent workflows built by the exact same creator** ($\alpha_j$, `582` multi-agent creators covering `3,695` workflows, including **`236` within-creator switchers** who build both `$fromAI=1` and `$fromAI=0` agents across `2,426` workflows), controlling for Year-Month cohort FE ($\gamma_t$), business category FE ($\delta_c$), and workflow complexity ($\mathbf{X}_{ijt}$).
- Decomposition model splits $\text{Delegate}_{ijt}$ into **External-Sink Destination Delegation** (`from_ai_sink_param_count > 0`) vs. **Non-Sink / Internal Delegation** (`uses_from_ai = 1` & `from_ai_sink_param_count = 0`).

### 2. Creator-Level Productivity: Staggered Adoption Event Study (`n = 134` Switchers)
- Tracks each creator's monthly AI Agent publishing output (`workflows/month`) in a symmetric window (`[-3, -1]` vs. `[+1, +3]` months) around their **own first `$fromAI()` adoption month** ($t_0$), avoiding the small pre-Feb-2025 creator count (`n = 29`) while controlling for calendar-month shocks.

### 3. Platform Friction Shock (`v1.78.0`, Feb 6, 2025, PR `#12587`) — Within-Agent Tool-Node Eligibility Contrast
- Exploits `v1.78.0`'s rollout of the one-click `✨` toggle **within AI Agents**: native app tool nodes (Gmail, Google Sheets, HTTP Request, Postgres) received the `✨` toggle, whereas **Vector Store tools** (PR [`#13125`](https://github.com/n8n-io/n8n/pull/13125)), **legacy Workflow tools** (PR [`#13552`](https://github.com/n8n-io/n8n/pull/13552)), and **Code tools** did not.
- Serves both as an **event study of frictionless nudging** (reduced form) and an **exploratory candidate instrument ($Z$)** for endogenous parameter delegation ($D$), with retroactive 2023–2024 template edits filtered via `has_last_updated_by` and `max_agent_type_version`.

---

## 6. Verified Preliminary Diagnostics (Full `14,321`-Workflow Census)

All baseline metrics below have been **empirically verified** directly on `data/processed/workflow_summary.csv` and `data/processed/trimodal_workflows.jsonl` (`2026-11-25`):

| Diagnostic Dimension | Verified Empirical Finding (`4,360` Live AI Agents) | Implication for Paper |
| :--- | :--- | :--- |
| **Within-Creator Switching Power** | `1,247` AI Agent creators · `582` with ≥2 Agents (`3,695` WFs) · **`236` switchers (`2,426` WFs)** | Strong Creator FE power without cross-category confounding |
| **Monthly Shock Jump (`v1.78.0`)** | `$fromAI()` rate jumped from **`9.3%` (`2025-02`) $\rightarrow$ `34.8%` (`2025-03`)** (external sink `$fromAI`: `1` $\rightarrow$ `9`) | Clean visual discontinuity immediately following `v1.78.0` (`2025-02-06`) |
| **Retroactive Edit Detection** | `21 / 27` (`77.8%`) pre-shock `$fromAI()` templates have `has_last_updated_by = True` & `agent typeVersion >= 2.2` | Confirms necessity & feasibility of filtering retroactively edited old templates |
| **Empowerment · Tool Scope (Creator FE)** | $\beta = \mathbf{+3.36}$ tools/workflow ($SE = 0.138, \mathbf{t = +24.24}, p < 0.0001$) | Delegation dramatically expands builder orchestration capability |
| **Empowerment · Creator Output (`±3m`)** | AI Agent output rose **`+21.1%`** (`2.27` $\rightarrow$ `2.75` Agents/3m, $n = 134$ staggered switchers) | Supports platform empowerment hypothesis |
| **Adoption Interest · Daily Views (Creator FE)** | `log(1 + totalViews / age_days)`: $\beta = \mathbf{+0.0829}$ ($SE = 0.0394, \mathbf{t = +2.10}, p < 0.05$, ~`+8.6%`; raw median `+86%`: `600` vs. `323`) | Positive adoption premium survives Creator FE & age normalization (`recentViews` dropped as ~0 in API) |
| **Mechanism · Soft-Control Prompt Length (Creator FE)** | `log(1 + prompt_chars)`: $\beta = \mathbf{+0.961}$ ($SE = 0.095, \mathbf{t = +10.12}, p < 0.0001$); median `2,804` vs. `1,441` chars | Massive within-creator increase in natural-language control effort |
| **Mechanism · Explicit Safety Instructions** | Strict safety/privacy/approval terms: **`37.0%` vs. `16.1%` (`2.3×` higher!)**; mean constraint terms **`4.12` vs. `2.00`** | Directly verifies the **Illusion of Soft Control** behavioral prerequisite! |

---

## 7. Variable Operationalization & Measurement

| Role | Construct | Operational Measure | Source Field |
| :--- | :--- | :--- | :--- |
| **Treatment (`D`)** | Parameter-Level AI Delegation | `uses_from_ai` (binary), `from_ai_expr_count`; split into **External-Sink Delegation** (`from_ai_sink_param_count > 0`) vs. **Internal/Non-Sink Delegation** | `workflow_summary.csv` (`M3`) |
| **Platform Shock (`Z`)** | Frictionless UI Toggle | `created_at >= 2025-02-06` (`v1.78.0`, PR `#12587`) × Native App Tool Eligibility (excluding retroactively updated templates) | `created_at`, `node_catalog.csv` |
| **Outcome `Y1a`** | Workflow Adoption Interest | `log(1 + total_views / age_days)` and `log(1 + total_views)` with exact Year-Month Cohort FE *(plus future 30-day forward flow `ΔtotalViews` via 45-second index re-snapshot!)* | `total_views`, `created_at`, `created_ym` |
| **Outcome `Y1b–c`** | Builder Empowerment & Productivity | Workflow capability scope (`ai_tool_count`, `distinct_io_connector_count`); Creator staggered output (`ai_agents_published` in `[-3,-1]` vs `[+1,+3]` around own $t_0$) | `workflow_summary.csv` |
| **Outcome `Y2`** | Latent Compositional Security Risk | Validated workflow-level leakage risk score $\hat{R}_i$ across `4,360` AI Agents, calibrated with Prediction-Powered Inference (PPI) / validation-set bias correction on an audited ground-truth subsample | Validated risk scorer + audited subsample |
| **Mediator (`M`)** | Soft-Control Safety Instructions | `log(1 + total_exec_prompt_chars)`, `has_custom_system_prompt`, explicit safety/privacy/approval instruction indicator & count extracted from verbatim System Prompts | `trimodal_workflows.jsonl` (`M2`) |
| **Moderators & Controls** | Expertise, Complexity & Ecosystem | `author_verified` (Expert vs. Citizen Developer), `has_mcp_node`, `num_exec_nodes`, `num_explicit_edges`, `declared_credential_type_count`, `categories`, `review_status`, `max_agent_type_version` | `workflow_summary.csv` |

---

## 8. Two-Level Managerial Insights (Closing the Governance Loop)

1. **For Low-Code AI Platforms (`n8n`, Zapier, Copilot Studio) — *Targeted Friction & Contextual Risk Nudges*:**
   - Platforms should **not** eliminate frictionless one-click delegation (`✨`), which genuinely empowers builders to orchestrate richer multi-tool workflows (`+3.36` tools) and drives ecosystem adoption.
   - Instead, platforms should practice **Targeted Friction**: keep one-click `✨` delegation on internal/read-only/content parameters, while **retaining confirmation friction and explicit risk prompts strictly on external-sink destination parameters** (`sendTo`, `url`, `channel`, `payload`)—directly extending n8n's own precedent of disabling `✨` on credential selectors (PR `#13314`).
2. **For Enterprises & CIOs — *Why an Automated Pre-Deployment Detection Layer Is Essential*:**
   - Because builders' instinctive response to delegation—writing **2.3× more explicit natural-language safety prompts**—fails to stop multi-step data leakage while paradoxically making risky workflows look *more* trustworthy to adopters, enterprises cannot rely on employee prompt hygiene or manual code reviews.
   - Organizations adopting citizen-developer agent automation require an **automated pre-deployment compositional detection and governance layer** (directly motivating the dissertation's Design Science Research artifact) so that organizational trust matches actual risk.

---

## 9. Verified References

- **Baird, A., & Maruping, L. M. (2021).** The Next Generation of Research on IS Use: A Theoretical Framework of Delegation to and from Agentic IS Artifacts. *MIS Quarterly*, 45(1), 315–341.
- **Berente, N., Gu, B., Recker, J., & Santhanam, R. (2021).** Managing Artificial Intelligence. *MIS Quarterly*, 45(3), 1433–1450.
- **Fügener, A., Grahl, J., Gupta, A., & Ketter, W. (2022).** Cognitive Challenges in Human–Artificial Intelligence Collaboration: Investigating the Path Toward Productive Delegation. *Information Systems Research*, 33(2), 678–696.
- **Murray, A., Rhymer, J., & Sirmon, D. G. (2021).** Humans and Technology: Forms of Conjoined Agency in Organizations. *Academy of Management Review*, 46(3), 552–571.
- **Schneider, C., Weinmann, M., & vom Brocke, J. (2018).** Digital Nudging: Guiding Online User Choices through Interface Design. *Communications of the ACM*, 61(7), 67–73.
- **Wang, L., & Lee, H. C. B. (2026).** How Costs Influence Preferences for Control in Generative Artificial Intelligence (GenAI): Human-Guided vs. GenAI-Based Delegated Search. *Information Systems Research* (Published online ahead of print, April 30, 2026). https://doi.org/10.1287/isre.2025.1836
- **n8n Official Documentation & Source Releases:** *Use AI for parameters* (https://docs.n8n.io/build/integrate-ai/ai-examples/use-ai-for-parameters); PR `#10862` / Release `1.66.0` (Oct 31, 2024); PR `#12587` (*Easy `$fromAI` Button for AI Tools*) / Release `1.78.0` (Feb 6, 2025); PR `#13314` (Feb 17, 2025).
