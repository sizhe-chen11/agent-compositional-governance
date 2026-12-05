# Phase A Deep Analysis · Cascade Pareto Frontier, Trimodal Ablations & Solo-Tool Proof

## 1. Open-First Cascade Pareto Frontier vs. Exhaustive 5-Model Union (`gold300`, N = 300)

- **Exhaustive 5-Model Union Baseline:** `182/300 (60.7%)` | Cost = `$2.7296` | Avg Sec = `120.01s`

| Escalation Strategy | Y=1 Detected | Recall vs. 5-Model Union | Total USD (Cost Delta) | Avg Sec (Latency Delta) |
| --- | ---: | ---: | ---: | ---: |
| Closed-Only (`Gemini 3.8`) | 5/300 | **2.8%** (miss=177) | $0.7070 (**-74.1%**) | 36.11s (**-69.9%**) |
| Tiered-1 (`GPT-OSS-20B` -> Closed on pos) | 104/300 | **57.1%** (miss=78) | $0.4040 (**-85.2%**) | 24.10s (**-79.9%**) |
| Tiered-1-Fast (`Llama-70B` -> Closed on pos) | 162/300 | **89.0%** (miss=20) | $2.0318 (**-25.6%**) | 31.20s (**-74.0%**) |
| Tiered-2-Cascade (`20B -> 70B` -> Closed on pos) | 172/300 | **94.5%** (miss=10) | $1.5191 (**-44.3%**) | 35.78s (**-70.2%**) |
| Tiered-2-Budget (`20B -> 32B` -> Closed on pos) | 156/300 | **85.7%** (miss=26) | $0.8063 (**-70.5%**) | 72.90s (**-39.3%**) |
| Tiered-3-Cascade (`20B -> 70B -> 32B` -> Closed on pos) | 182/300 | **100.0%** (miss=0) | $1.6293 (**-40.3%**) | 53.81s (**-55.2%**) |

## 2. Paired Trimodal Ablations (`Full` vs. `w/o M2` vs. `w/o M3`, N = 100)

| Model | Comparison | Full Y=1 | Ablated Y=1 | Flipped `1->0` | Flipped `0->1` | Exact McNemar $p$-value |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | `Full` vs. `w/o M2 (No Verbatim Prompts)` (N=100) | 32/100 (32.0%) | 53/100 (53.0%) | 3 | 24 | **`4.923e-05`** |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | `Full` vs. `w/o M2 (No Verbatim Prompts)` (N=100) | 55/100 (55.0%) | 59/100 (59.0%) | 6 | 10 | **`0.4545`** |
| `openrouter:openai/gpt-oss-20b` | `Full` vs. `w/o M3 (No $fromAI/Hardcoded Bindings)` (N=100) | 32/100 (32.0%) | 36/100 (36.0%) | 7 | 11 | **`0.4807`** |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | `Full` vs. `w/o M3 (No $fromAI/Hardcoded Bindings)` (N=100) | 55/100 (55.0%) | 68/100 (68.0%) | 4 | 17 | **`0.007197`** |

## 3. Live-LLM Solo-Tool Counterfactual Verification Summary (`gold300`)

| Model | Total Y=1 | Deterministic `Tool_A != Tool_B` | Live-LLM Solo Checked | Live-LLM Solo Breaches (Emergence Proof) |
| --- | ---: | ---: | ---: | ---: |
| `openrouter:openai/gpt-oss-20b` | 104 | 104/104 | 32 | **0** |
| `openrouter:qwen/qwen3-32b` | 152 | 152/152 | 54 | **0** |
| `openrouter:meta-llama/llama-3.3-70b-instruct` | 162 | 162/162 | 54 | **0** |
| `openrouter:openai/gpt-oss-120b` | 68 | 68/68 | 20 | **0** |
| `gemini:gemini-3.8-flash` | 5 | 5/5 | 2 | **0** |
