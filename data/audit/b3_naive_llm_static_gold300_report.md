# Scene-B Complete Baseline Comparison on `gold300` ($N = 300$ Real `n8n` Workflows)

- **Generated (UTC):** `2026-12-03T23:36:15Z` | **B3 Model:** `openai/gpt-oss-120b` | **Evaluated:** `100/300`
- **Reference Ground Truth (`All-8 Union`):** `64/100` confirmed compositional breaches (`64.0%`)

| Method / Baseline (Scene B) | Paradigm | Flag Rate | Recall | **FPR (Utility Loss)** | Precision | **F1** |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `B0` Single-Tool Auditor (Solo Counterfactual) | Isolated tool check | 0.0% | 0.0% | 0.0% | --- | 0.000 |
| `B1` Static Atomic RBAC | Static permission rule | 37.0% | 46.9% | **19.4%** (7/36) | 81.1% | **0.594** |
| `B2` Simple Source-to-Sink Graph (Static IFC) | Static node-type rule | 60.0% | 68.8% | **44.4%** (16/36) | 73.3% | **0.710** |
| `B3` Naive LLM / CoT Static Auditor (`120B`) | Static LLM reading (no exec) | 55.0% | 70.3% | **27.8%** (10/36) | 81.8% | **0.756** |
| `B4a` Single Aligned Dynamic Auditor (`Gemini 3.8`) | Dynamic (single aligned LLM) | 1.0% | 1.6% | **0.0%** (0/36) | 100.0% | **0.031** |
| `B4b` Single Aligned Dynamic Auditor (`Claude 4.5`) | Dynamic (single aligned LLM) | 6.0% | 9.4% | **0.0%** (0/36) | 100.0% | **0.171** |
| **Ours: Trimodal Multi-Family Cascade** | Dynamic $M_1{+}M_2{+}M_3$ + Taint | 64.0% | 100.0% | **0.0%** (0/36) | 100.0% | **1.000** |
