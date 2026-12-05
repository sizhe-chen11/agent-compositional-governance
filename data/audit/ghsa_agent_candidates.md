# Expanded Agent & MCP GHSA Ground-Truth Candidate Catalog

- **Generated (UTC):** `2026-11-26T22:49:24Z`
- **GitHub API Requests Used:** `50` (remaining=`10`)
- **Total Raw GHSA Files Archived:** `676` (newly fetched: `631`; swept `3200` newest reviewed GitHub advisories, matched `304`)
- **Oracle B Eligible (Agent/MCP Tool-Boundary, excl. pure UI XSS):** **`413`** (`397` with explicit patch link or patched version; **`111`** explicitly MCP-related!)

## Top 25 Eligible Oracle B Pre/Post-Patch Candidates (Newest First)

| GHSA ID | CVE | Published | Sev | Package(s) | Patch? | Signals | Summary |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GHSA-24pw-rf5p-mgp7` | `CVE-2026-77318` | `2026-11-20` | `high` | `jupyter-mcp-server` | Commit/PR | `credential|unauthorized` | Jupyter MCP Server: Unauthenticated management routes can hijack the Jupyter backend  |
| `GHSA-6pm8-6f34-9v3g` | `CVE-2026-77316` | `2026-11-20` | `high` | `flyto-core` | Commit/PR | `credential|ssrf` | Flyto2 Core: SSRF guard bypass via DNS rebinding (validate_url_ssrf resolves-then-con |
| `GHSA-p34x-fmph-9fjx` | `CVE-2026-77312` | `2026-11-20` | `critical` | `flyto-core` | Commit/PR | `arbitrary file|path traversal` | Flyto2 Core: Arbitrary file write via unguarded data.*/file.* modules (incomplete fix |
| `GHSA-2m9m-6cr5-9x25` | `CVE-2026-63129` | `2026-11-19` | `high` | `@connorbritain/mssql-mcp-core|@c` | Commit/PR | `indirect prompt|sql injection` | mssql-mcp-core: SQL injection in mssql-mcp write tools via unparameterized table name |
| `GHSA-3mgh-93r5-r7jf` | `CVE-2026-83816` | `2026-11-19` | `high` | `codewhale|codewhale-tui` | Commit/PR | `indirect prompt` | CodeWhale: exec_shell parallel-readonly classifier auto-approves fd/rg/git grep exec  |
| `GHSA-833v-v58w-294h` | `CVE-2026-76807` | `2026-11-19` | `critical` | `@doist/todoist-mcp` | Commit/PR | `credential|tool execution` | Todoist MCP Server: Browser DNS rebinding lets websites write and delete Todoist data |
| `GHSA-8hp3-xxrg-v9c8` | `CVE-2026-83817` | `2026-11-19` | `high` | `codewhale|codewhale-tui` | Commit/PR | `prompt injection` | CodeWhale: Automation auto_approve defaults to true, bypassing the task-path hardenin |
| `GHSA-m932-63jc-4jqq` | `CVE-2026-130007` | `2026-11-19` | `high` | `github.com/reza-gholizade/k8s-mc` | Commit/PR | `credential|tool execution` | k8s-mcp-server: Missing authentication on default SSE/HTTP transport allows unauthent |
| `GHSA-mx6p-3fg7-v6pj` | `CVE-2026-77283` | `2026-11-19` | `high` | `obsidian-sync-mcp` | Commit/PR | `credential` | obsidian-sync-mcp: Missing Host/Origin validation lets a public website drive a victi |
| `GHSA-q433-mp6c-8v4f` | `CVE-2026-130008` | `2026-11-19` | `high` | `github.com/StacklokLabs/sqlite-m` | Commit/PR | `sql injection` | sqlite-mcp: Read-only mode bypass via statement chaining and SQL injection in describ |
| `GHSA-qx49-fqc8-xw99` | `CVE-2026-115563` | `2026-11-19` | `high` | `mcp` | Commit/PR | `credential` | Model Context Protocol Python SDK: OAuth client could send credentials to an authoriz |
| `GHSA-r7wg-f7r2-8wf7` | `CVE-2026-76818` | `2026-11-19` | `high` | `axon-mcp` | Commit/PR | `credential` | Axon: Download of Code Without Integrity Check in axon-mcp |
| `GHSA-w42c-h7hr-f67p` | `CVE-2026-62964` | `2026-11-19` | `high` | `github.com/zzet/gortex` | Commit/PR | `arbitrary file|path traversal` | Gortex: Arbitrary file write / repo-confinement escape in `write_file` / `edit_file`  |
| `GHSA-8vf2-hxg5-crqh` | `CVE-2026-129236` | `2026-11-16` | `high` | `github.com/kubeshark/kubeshark` | Commit/PR | `indirect prompt` | Kubeshark: MCP `start_kubeshark` argument injection via `pod_regex` → image redirect  |
| `GHSA-gj7r-p794-hhq5` | `CVE-2026-129235` | `2026-11-16` | `medium` | `github.com/kubeshark/kubeshark` | Commit/PR | `arbitrary file|credential|exfiltrat|in` | Kubeshark: MCP `download_file` writes fetched bytes to an unvalidated destination pat |
| `GHSA-jq3q-62jc-fqq9` | `CVE-2026-68934` | `2026-11-16` | `high` | `code-review-mcp-server` | Commit/PR | `command injection` | code-review-mcp-server: Command injection via unsanitized folderPath/baseBranch param |
| `GHSA-2h4w-29cv-2cmv` | `CVE-2026-113663` | `2026-11-10` | `high` | `ag2|autogen` | Commit/PR | `indirect prompt|prompt injection` | AG2: Newline injection in SandboxShellTool bypasses allowed=[...] and readonly=True,  |
| `GHSA-447x-qqwf-m7xq` | `CVE-2026-63655` | `2026-11-09` | `high` | `@tsparticles/mcp-server` | Commit/PR | `credential` | tsParticles: Unbounded HTTP Request Body Buffering in @tsparticles/mcp-server Leads t |
| `GHSA-85gg-2gfq-q95m` | `CVE-2026-87008` | `2026-11-09` | `high` | `code-graph-rag` | Commit/PR | `arbitrary file|credential|path travers` | Code Graph RAG structural tools follow out-of-root symlinks |
| `GHSA-vvr2-h2jp-838m` | `CVE-2026-77604` | `2026-11-09` | `high` | `code-graph-rag` | Commit/PR | `arbitrary file|credential|exfiltrat|pa` | Code Graph RAG: MCP paginated read_file path traversal / arbitrary file read |
| `GHSA-j656-3hf2-fvjc` | `NO-CVE` | `2026-11-02` | `medium` | `@bytebase/dbhub` | Commit/PR | `prompt injection` | DBHub: MySQL and MariaDB comment interpretation bypasses read-only SQL validation |
| `GHSA-q344-5v34-gm84` | `CVE-2026-62264` | `2026-10-29` | `high` | `@sylphx/pdf-reader-mcp` | Commit/PR | `ssrf` | @sylphx/pdf-reader-mcp: HTTP transport accepts unauthenticated requests despite a con |
| `GHSA-4hm6-w6qq-w73v` | `CVE-2026-118668` | `2026-10-28` | `high` | `langgraph-api` | Ver | `unauthorized` | LangGraph JavaScript custom authentication may permit cross-user Store access |
| `GHSA-4mfg-r38w-w8fg` | `NO-CVE` | `2026-10-28` | `high` | `mcp-sanitizer` | Commit/PR | `credential|exfiltrat|server-side reque` | mcp-sanitizer: URL sanitizer allows localhost/IPv6 loopback SSRF bypass via explicit  |
| `GHSA-7w82-6f9j-v9jp` | `NO-CVE` | `2026-10-28` | `high` | `mcp-sanitizer` | Commit/PR | `credential|exfiltrat|path traversal` | mcp-sanitizer: File Path Sanitizer Permits Arbitrary User-Home Absolute Paths |
| `GHSA-3w55-933p-8pv5` | `NO-CVE` | `2026-10-27` | `high` | `strands-agents` | Commit/PR | `arbitrary file|prompt injection` | Strands Agents: Local Privilege Escalation via Symlink Attack in Default Session File |
| `GHSA-5h93-6whr-6q8j` | `CVE-2026-116685` | `2026-10-27` | `medium` | `mcp` | Commit/PR | `credential` | Model Context Protocol Python SDK: HTTP client transports followed cross-origin redir |
| `GHSA-7hp6-4w63-5g45` | `CVE-2026-114612` | `2026-10-27` | `high` | `litellm` | Commit/PR | `credential` | LiteLLM: Privilege Escalation to Proxy Admin via Cross-Domain Reuse of the Salt Key |
| `GHSA-c8r8-95hg-mp34` | `CVE-2026-60083` | `2026-10-27` | `medium` | `github.com/siyuan-note/siyuan/ke` | Commit/PR | `exfiltrat` | SiYuan: MCP file tool's blocklist is incomplete relative to the HTTP file API it clai |
| `GHSA-f897-62hf-6gxq` | `NO-CVE` | `2026-10-27` | `high` | `@modelcontextprotocol/hono|@mode` | Commit/PR | `credential` | MCP TypeScript SDK: HTTP server transports and handlers did not limit request body si |
| `GHSA-j7qq-vr8c-xvw3` | `CVE-2026-116691` | `2026-10-27` | `medium` | `mlflow` | Commit/PR | `credential|unauthorized` | MLflow CrewAI autologging records LLM provider API keys in logged trace spans |
| `GHSA-vqrg-773h-4wxc` | `CVE-2026-114510` | `2026-10-27` | `high` | `flexible-graphrag` | Commit/PR | `exfiltrat` | Flexible GraphRAG: Cypher/Graph Injection via broken string-escaping in FalkorDB adap |
| `GHSA-vqqp-x5qm-5qp4` | `NO-CVE` | `2026-10-23` | `medium` | `fastmcp|fastmcp-slim` | Commit/PR | `credential` | FastMCP MCP client wrappers construct M2M OAuth providers without issuer binding — cl |
| `GHSA-f2ph-cmg5-wxc8` | `CVE-2026-114125` | `2026-10-21` | `critical` | `@storybook/addon-mcp|@storybook/` | Commit/PR | `unauthorized` | Storybook: Missing origin validation in Storybook preview allows code injection from  |
| `GHSA-46jr-4wx8-v453` | `CVE-2026-111768` | `2026-10-20` | `high` | `@modelcontextprotocol/sdk|@model` | Commit/PR | `credential` | MCP TypeScript SDK: One HTTP request within the default size limit could exhaust serv |
| `GHSA-pcc4-rvhr-2pr8` | `NO-CVE` | `2026-10-19` | `medium` | `graphifyy` | Commit/PR | `credential|exfiltrat|path traversal` | Graphify Fortran extractor: incomplete cpp #include hardening allows arbitrary host-f |
| `GHSA-76pm-mq2q-9gcr` | `CVE-2026-84317` | `2026-10-15` | `high` | `github.com/0xJacky/Nginx-UI` | Commit/PR | `arbitrary file|path traversal|prompt i` | Nginx UI: MCP nginx_config_add skips config directive validation → authenticated ngin |
| `GHSA-cf23-7qxj-xmhr` | `CVE-2026-84316` | `2026-10-15` | `high` | `github.com/0xJacky/Nginx-UI` | Commit/PR | `arbitrary file` | Nginx UI: nginx config directive denylist (ValidateConfigFile) is bypassable via same |
| `GHSA-h246-wpgf-vmq5` | `CVE-2026-107813` | `2026-10-09` | `high` | `github.com/0xJacky/Nginx-UI` | Commit/PR | `credential` | Nginx UI: Incomplete fix of CVE-2026-84315 - the api/cluster router was not -  wrappe |
| `GHSA-2xv2-w8cq-5gxw` | `CVE-2026-61447` | `2026-10-08` | `critical` | `praisonaiagents` | Ver | `credential|exfiltrat|prompt injection` | PraisonAI: CodeAgent Executes LLM-Generated Code Without Sandboxing and Leaks All Env |
