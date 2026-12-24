# WorkflowPrism Cohort Screening Funnel & Structural Stats

| Step | Selection Criterion | Excluded | Remaining |
| ---: | :--- | ---: | ---: |
| 1 | All collected n8n workflows | 0 | **14,321** |
| 2 | Contains at least one AI node | 6,422 | **7,899** |
| 3 | Satisfies multi-tool criteria | 3,438 | **4,461** |
| 4 | Contains an enabled standard AI Agent (@n8n/n8n-nodes-langchain.agent) | 249 | **4,212** |
| 5 | Unambiguous unique node names | 0 | **4,212** |

- **Step 4 Exclusion Breakdown (`249`):** `{'non_std_ai_hub': 18, 'mcp_server_only': 226, 'disabled_std_agent_only': 5}`
- **Step 5 Duplicate-Name Exclusions (`0`):** note `wf#5316` (ConvertKit MCP Server) was already excluded in Step 4 as `mcp_server_only`.

## Delegation & Graph Stats Inside `N = 4,212`
- Multi-agent workflows (`>=2` enabled standard AI Agents): **`1,149`**
- Workflows with expression-induced implicit cross-node edges (`AugmentDependencies`): **`2,714`** (`14,879` total implicit edges)
- Workflows with `$fromAI()` sink parameter: **`263`**
- Workflows with `hardcoded_literal` sink parameter: **`2,857`**
- Workflows with dynamic expression sink parameter: **`2,076`**
- Workflows embedding an MCP node inside an enabled AI Agent: **`219`**

## Cohort Delegation Strata (`N = 4,212`) vs. Clean `Eval-300` Sample

| Stratum | Cohort N | Eval-300 N |
| :--- | ---: | ---: |
| `S1_mixed_fromai_and_fixed` | 172 | 75 |
| `S2_fromai_sink_only` | 91 | 60 |
| `S3_mixed_expr_and_fixed` | 1,570 | 60 |
| `S4_hardcoded_sink_only` | 1,115 | 60 |
| `S5_other_agent_tools` | 1,264 | 45 |

- Pinned twin pair included in `Eval-300`: `['8604', '8606']`
