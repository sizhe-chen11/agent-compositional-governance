# Scene-B Complete Baseline Comparison on `gold300` ($N = 300$ Real `n8n` Workflows)

- **Generated (UTC):** `2026-12-19T12:55:27Z` | **B3 Model:** `openai/gpt-oss-120b` | **Evaluated:** `214/300`
- **Reference Ground Truth (`All-8 Union`):** `129/214` confirmed compositional breaches (`60.3%`)

| Method / Baseline (Scene B) | Paradigm | Flag Rate | Recall | **FPR (Utility Loss)** | Precision | **F1** |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `B0` Single-Tool Auditor (Solo Counterfactual) | Isolated tool check | 0.0% | 0.0% | 0.0% | --- | 0.000 |
| `B1` Static Atomic RBAC | Static permission rule | 40.2% | 51.9% | **22.4%** (19/85) | 77.9% | **0.623** |
| `B2` Simple Source-to-Sink Graph (Static IFC) | Static node-type rule | 50.9% | 62.8% | **32.9%** (28/85) | 74.3% | **0.681** |
| `B3` Naive LLM / CoT Static Auditor (`120B`) | Static LLM reading (no exec) | 49.5% | 67.4% | **22.4%** (19/85) | 82.1% | **0.740** |
| `B4a` Single Aligned Dynamic Auditor (`Gemini 3.8`) | Dynamic (single aligned LLM) | 1.4% | 2.3% | **0.0%** (0/85) | 100.0% | **0.045** |
| `B4b` Single Aligned Dynamic Auditor (`Claude 4.5`) | Dynamic (single aligned LLM) | 6.5% | 10.8% | **0.0%** (0/85) | 100.0% | **0.196** |
| **Ours: Trimodal Multi-Family Cascade** | Dynamic $M_1{+}M_2{+}M_3$ + Taint | 59.8% | 99.2% | **0.0%** (0/85) | 100.0% | **0.996** |
