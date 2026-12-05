#!/usr/bin/env python3
"""
Stage 3: Initial Data Quality Health Check & Feasibility Diagnostic Report.

Reads outputs of Stage 1 & Stage 2 and generates:
  - data/audit/quality_metrics.json
  - data/audit/quality_health_report.md

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS = {
    "openai_sk_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    "github_pat": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8", newline="\n") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def percentiles(values: List[float]) -> Dict[str, Any]:
    if not values:
        return {"count": 0, "min": None, "p25": None, "p50": None, "p75": None, "p90": None, "max": None, "mean": None}
    s = sorted(values)
    n = len(s)

    def pct(p: float) -> float:
        idx = int(round((p / 100.0) * (n - 1)))
        return s[max(0, min(n - 1, idx))]

    return {
        "count": n,
        "min": s[0],
        "p25": pct(25),
        "p50": pct(50),
        "p75": pct(75),
        "p90": pct(90),
        "max": s[-1],
        "mean": round(sum(s) / n, 2),
    }


def pct_str(num: int, den: int) -> str:
    if den == 0:
        return "0.0%"
    return f"{(100.0 * num / den):.1f}%"


def scan_raw_secrets(wf_dir: Path) -> List[Dict[str, Any]]:
    """Scan raw n8n workflow JSONs for accidentally pasted API keys (never prints secret text)."""
    findings: List[Dict[str, Any]] = []
    if not wf_dir.exists():
        return findings
    for p in sorted(wf_dir.glob("*.json")):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for pat_name, regex in SECRET_PATTERNS.items():
            matches = regex.findall(text)
            if matches:
                findings.append({
                    "workflow_id": p.stem,
                    "pattern": pat_name,
                    "match_count": len(matches),
                })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 3: Generate Data Quality Health Check & Feasibility Report.")
    parser.add_argument("--config", default="configs/fetch_config.json", help="Fetch config JSON path.")
    args = parser.parse_args()

    cfg = json.loads((REPO_ROOT / args.config).read_text(encoding="utf-8"))
    audit_dir = REPO_ROOT / "data" / "audit"
    proc_dir = REPO_ROOT / "data" / "processed"
    raw_dir = REPO_ROOT / "data" / "raw"

    fetch_audit = json.loads((audit_dir / "fetch_audit_log.json").read_text(encoding="utf-8")) if (audit_dir / "fetch_audit_log.json").exists() else {}
    parse_audit = json.loads((audit_dir / "parse_audit_log.json").read_text(encoding="utf-8")) if (audit_dir / "parse_audit_log.json").exists() else {}
    workflows = load_jsonl(proc_dir / "trimodal_workflows.jsonl")
    advisories = load_jsonl(proc_dir / "ghsa_advisories.jsonl")

    total_wf = len(workflows)

    # 1. PRISMA Attrition Funnel (n8n)
    n8n_fetch = fetch_audit.get("source_stats", {}).get("n8n", {})
    n_candidates = n8n_fetch.get("discovered_unique_ids", total_wf)
    n_target = n8n_fetch.get("target_workflow_count", total_wf)
    n_valid_json = total_wf
    n_has_exec = sum(1 for w in workflows if w["screening_flags"]["has_executable_nodes"])
    n_has_ai = sum(1 for w in workflows if w["screening_flags"]["has_ai_node"])
    n_has_agent = sum(1 for w in workflows if w["screening_flags"]["has_agent_node"])
    n_multi_tool = sum(1 for w in workflows if w["screening_flags"]["is_multi_tool_agent"])

    exact_hashes = Counter(w["fingerprints"]["exact_structure_sha256"] for w in workflows)
    near_hashes = Counter(w["fingerprints"]["node_type_multiset_sha256"] for w in workflows)
    n_exact_unique = len(exact_hashes)
    n_multi_tool_unique = len({
        w["fingerprints"]["exact_structure_sha256"]
        for w in workflows if w["screening_flags"]["is_multi_tool_agent"]
    })

    # 2. Trimodal Richness Distributions
    exec_node_counts = [w["modality_1_graph"]["metrics"]["num_exec_nodes"] for w in workflows]
    edge_counts = [w["modality_1_graph"]["metrics"]["num_explicit_edges"] for w in workflows]
    ai_tool_degrees = [
        w["modality_1_graph"]["metrics"]["max_agent_tool_degree"]
        for w in workflows if w["screening_flags"]["has_agent_node"]
    ]
    sticky_counts = [w["modality_1_graph"]["metrics"]["num_sticky_notes"] for w in workflows]
    dangling_wf_count = sum(1 for w in workflows if w["modality_1_graph"]["metrics"]["dangling_edge_count"] > 0)
    cycle_wf_count = sum(1 for w in workflows if w["modality_1_graph"]["metrics"]["has_cycle"])

    prompt_chars = [w["modality_2_text"]["metrics"]["total_exec_prompt_chars"] for w in workflows]
    n_custom_sys_prompt = sum(1 for w in workflows if w["modality_2_text"]["metrics"]["has_custom_system_prompt"])
    n_custom_sys_prompt_among_agents = sum(
        1 for w in workflows
        if w["screening_flags"]["has_agent_node"] and w["modality_2_text"]["metrics"]["has_custom_system_prompt"]
    )
    n_non_english_hint = sum(
        1 for w in workflows
        if w["modality_2_text"]["metrics"]["total_exec_prompt_chars"] > 0
        and w["modality_2_text"]["metrics"]["prompt_non_ascii_ratio"] > 0.05
    )

    n_uses_from_ai = sum(1 for w in workflows if w["modality_3_structured"]["metrics"]["uses_from_ai"])
    n_dynamic_sink = sum(1 for w in workflows if w["modality_3_structured"]["metrics"]["dynamic_sink_param_count"] > 0)
    n_from_ai_sink = sum(1 for w in workflows if w["modality_3_structured"]["metrics"]["from_ai_sink_param_count"] > 0)
    n_has_creds = sum(1 for w in workflows if w["modality_3_structured"]["metrics"]["declared_credential_type_count"] > 0)

    # Node type & credential type long-tail coverage
    node_type_counter: Counter = Counter()
    role_counter: Counter = Counter()
    cred_type_counter: Counter = Counter()
    for w in workflows:
        for n in w["modality_1_graph"]["nodes"]:
            node_type_counter[n["type"]] += 1
            role_counter[n["coarse_role"]] += 1
        for ct in w["modality_3_structured"]["declared_credential_types"]:
            cred_type_counter[ct] += 1

    total_node_instances = sum(node_type_counter.values())
    cum_nodes = 0
    types_for_80pct = 0
    for _, cnt in node_type_counter.most_common():
        cum_nodes += cnt
        types_for_80pct += 1
        if total_node_instances > 0 and (cum_nodes / total_node_instances) >= 0.80:
            break

    # 3. Secret leakage scan
    secret_findings = scan_raw_secrets(raw_dir / "n8n" / "workflows")

    # 4. Prelim Draft Probe Truth-Check (8 n8n IDs + 3 GHSA IDs)
    wf_by_id = {str(w["workflow_id"]): w for w in workflows}
    n8n_probe_ids = [str(x) for x in cfg["n8n"].get("prelim_draft_probe_ids", [])]
    n8n_probe_table = []
    for pid in n8n_probe_ids:
        fetch_status = n8n_fetch.get("probe_ids_status", {}).get(pid, "not_probed")
        w = wf_by_id.get(pid)
        if w:
            m1 = w["modality_1_graph"]["metrics"]
            m2 = w["modality_2_text"]["metrics"]
            m3 = w["modality_3_structured"]["metrics"]
            n8n_probe_table.append({
                "workflow_id": pid,
                "fetch_status": fetch_status,
                "live_name": w["name"],
                "views": w["total_views"],
                "exec_nodes": m1["num_exec_nodes"],
                "ai_tools": w["screening_flags"]["ai_tool_count"],
                "has_sys_prompt": m2["has_custom_system_prompt"],
                "from_ai_exprs": m3["from_ai_expr_count"],
                "dynamic_sinks": m3["dynamic_sink_param_count"],
                "multi_tool_agent": w["screening_flags"]["is_multi_tool_agent"],
            })
        else:
            n8n_probe_table.append({
                "workflow_id": pid,
                "fetch_status": fetch_status,
                "live_name": None,
                "views": None,
                "exec_nodes": None,
                "ai_tools": None,
                "has_sys_prompt": None,
                "from_ai_exprs": None,
                "dynamic_sinks": None,
                "multi_tool_agent": None,
            })

    # 5. GHSA Oracle B Feasibility Diagnostics
    ghsa_api_recs = [a for a in advisories if a.get("source") == "ghsa_api"]
    huntr_seed_recs = [a for a in advisories if a.get("source") == "huntr_seed"]
    ghsa_by_id = {str(a["advisory_id"]): a for a in ghsa_api_recs}
    ghsa_fetch = fetch_audit.get("source_stats", {}).get("ghsa", {})

    ghsa_total = len(ghsa_api_recs)
    ghsa_no_cve = sum(1 for a in ghsa_api_recs if a.get("is_ghsa_only_no_cve"))
    ghsa_has_patch = sum(1 for a in ghsa_api_recs if a.get("has_patch_link"))
    ghsa_sev_counter = Counter(str(a.get("severity") or "unknown").lower() for a in ghsa_api_recs)
    ghsa_pkg_counter: Counter = Counter()
    ghsa_tag_counter: Counter = Counter()
    ghsa_cwe_counter: Counter = Counter()
    for a in ghsa_api_recs:
        seen_pkgs = set()
        for p in (a.get("affected_packages") or []):
            if p.get("name"):
                pkg_key = f"{p.get('ecosystem', '?')}:{p['name']}"
                if pkg_key not in seen_pkgs:
                    seen_pkgs.add(pkg_key)
                    ghsa_pkg_counter[pkg_key] += 1
        for t in (a.get("ecosystem_tags") or []):
            ghsa_tag_counter[t] += 1
        for c in (a.get("cwe_ids") or []):
            ghsa_cwe_counter[c] += 1

    ghsa_probe_ids = list(cfg["ghsa"].get("prelim_draft_probe_ids", []))
    ghsa_probe_table = []
    for gid in ghsa_probe_ids:
        st = ghsa_fetch.get("probe_ids_status", {}).get(gid, "not_probed")
        a = ghsa_by_id.get(gid)
        ghsa_probe_table.append({
            "ghsa_id": gid,
            "fetch_status": st,
            "cve_id": a.get("cve_id") if a else None,
            "severity": a.get("severity") if a else None,
            "has_patch_link": a.get("has_patch_link") if a else None,
            "summary": (a.get("summary") or "")[:120] if a else None,
        })

    # 5b. Study 2 Longitudinal Panel & Quasi-Experiment Readiness Diagnostics (v1.80.0 Shock: 2025-02-17)
    panel_groups: Dict[str, Dict[str, int]] = {
        "ai_agent_pre": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
        "ai_agent_post": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
        "non_agent_ai_pre": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
        "non_agent_ai_post": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
        "non_ai_pre": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
        "non_ai_post": {"total": 0, "uses_from_ai": 0, "from_ai_sink": 0, "verified_total": 0, "verified_from_ai": 0, "unverified_total": 0, "unverified_from_ai": 0},
    }
    creators_pre, creators_post, ai_creators_pre, ai_creators_post = set(), set(), set(), set()
    all_creators = set()
    date_min, date_max = None, None
    for wf in workflows:
        dt = str(wf.get("created_at") or "")[:10]
        if len(dt) == 10:
            if date_min is None or dt < date_min:
                date_min = dt
            if date_max is None or dt > date_max:
                date_max = dt
        post = wf.get("post_v180_sparkle_shock")
        if post is None and len(dt) == 10:
            post = 1 if dt >= "2025-02-17" else 0
        if post is None:
            continue
        period = "post" if post == 1 else "pre"
        sf = wf["screening_flags"]
        if sf["has_agent_node"]:
            gkey = f"ai_agent_{period}"
        elif sf["has_ai_node"] or wf.get("is_ai_category"):
            gkey = f"non_agent_ai_{period}"
        else:
            gkey = f"non_ai_{period}"

        g = panel_groups[gkey]
        g["total"] += 1
        uses_fai = bool(wf["modality_3_structured"]["metrics"]["uses_from_ai"])
        has_fai_sink = wf["modality_3_structured"]["metrics"]["from_ai_sink_param_count"] > 0
        if uses_fai:
            g["uses_from_ai"] += 1
        if has_fai_sink:
            g["from_ai_sink"] += 1
        if wf.get("author_verified") is True:
            g["verified_total"] += 1
            if uses_fai:
                g["verified_from_ai"] += 1
        elif wf.get("author_verified") is False:
            g["unverified_total"] += 1
            if uses_fai:
                g["unverified_from_ai"] += 1

        author = wf.get("author_username")
        if author:
            all_creators.add(author)
            if period == "pre":
                creators_pre.add(author)
                if sf["has_ai_node"] or wf.get("is_ai_category"):
                    ai_creators_pre.add(author)
            else:
                creators_post.add(author)
                if sf["has_ai_node"] or wf.get("is_ai_category"):
                    ai_creators_post.add(author)

    panel_summary = {
        "shock_cutoff_date": "2025-02-17",
        "date_min": date_min,
        "date_max": date_max,
        "unique_creators_total": len(all_creators),
        "creators_pre_and_post_all": len(creators_pre & creators_post),
        "creators_pre_and_post_ai": len(ai_creators_pre & ai_creators_post),
        "groups": panel_groups,
    }

    # 6. Quality Gates
    parse_rate = (parse_audit.get("n8n", {}).get("parsed_succeeded", 0) / max(1, parse_audit.get("n8n", {}).get("raw_files_found", 0)))
    gates = {
        "stage1_audit_hash_present": bool(fetch_audit.get("corpus_root_sha256")),
        "n8n_parse_success_ge_99pct": parse_rate >= 0.99 if total_wf > 0 else False,
        "n8n_nonzero_multi_tool_agents": n_multi_tool > 0,
        "ghsa_nonzero_api_records": ghsa_total > 0,
        "zero_unhandled_parse_errors": (
            parse_audit.get("n8n", {}).get("parsed_failed", 0) == 0
            and parse_audit.get("ghsa", {}).get("parsed_failed", 0) == 0
        ),
    }

    metrics = {
        "generated_at_utc": utc_now_iso(),
        "fetch_run_id": fetch_audit.get("run_id"),
        "fetch_mode": fetch_audit.get("mode"),
        "corpus_root_sha256": fetch_audit.get("corpus_root_sha256"),
        "n8n_funnel": {
            "discovered_unique_ids": n_candidates,
            "target_fetch_count": n_target,
            "parsed_valid_json": n_valid_json,
            "has_executable_nodes": n_has_exec,
            "has_ai_node": n_has_ai,
            "has_agent_node": n_has_agent,
            "is_multi_tool_agent": n_multi_tool,
            "exact_unique_all": n_exact_unique,
            "exact_unique_multi_tool_agent": n_multi_tool_unique,
        },
        "n8n_integrity": {
            "workflows_with_dangling_edges": dangling_wf_count,
            "workflows_with_cycles": cycle_wf_count,
            "exact_duplicate_groups": sum(1 for c in exact_hashes.values() if c > 1),
            "near_duplicate_groups": sum(1 for c in near_hashes.values() if c > 1),
            "unique_node_types": len(node_type_counter),
            "node_types_covering_80pct_instances": types_for_80pct,
            "potential_secret_findings": secret_findings,
        },
        "n8n_trimodal_profile": {
            "m1_exec_nodes": percentiles(exec_node_counts),
            "m1_explicit_edges": percentiles(edge_counts),
            "m1_agent_ai_tool_degree": percentiles(ai_tool_degrees),
            "m1_sticky_notes": percentiles(sticky_counts),
            "m2_prompt_chars": percentiles(prompt_chars),
            "m2_has_custom_system_prompt_count": n_custom_sys_prompt,
            "m2_has_custom_system_prompt_among_agents": n_custom_sys_prompt_among_agents,
            "m2_non_english_hint_count": n_non_english_hint,
            "m3_uses_from_ai_count": n_uses_from_ai,
            "m3_dynamic_sink_param_wf_count": n_dynamic_sink,
            "m3_from_ai_sink_param_wf_count": n_from_ai_sink,
            "m3_has_declared_creds_count": n_has_creds,
            "top_20_node_types": node_type_counter.most_common(20),
            "node_role_distribution": role_counter.most_common(),
            "top_20_credential_types": cred_type_counter.most_common(20),
        },
        "prelim_draft_probes": {
            "n8n": n8n_probe_table,
            "ghsa": ghsa_probe_table,
        },
        "ghsa_feasibility": {
            "api_records_total": ghsa_total,
            "huntr_unverified_seeds": len(huntr_seed_recs),
            "ghsa_only_no_cve_count": ghsa_no_cve,
            "ghsa_only_no_cve_pct": pct_str(ghsa_no_cve, ghsa_total),
            "has_patch_link_count": ghsa_has_patch,
            "has_patch_link_pct": pct_str(ghsa_has_patch, ghsa_total),
            "severity_distribution": dict(ghsa_sev_counter),
            "top_packages": ghsa_pkg_counter.most_common(15),
            "ecosystem_tags": ghsa_tag_counter.most_common(),
            "top_cwes": ghsa_cwe_counter.most_common(10),
        },
        "panel_readiness": panel_summary,
        "quality_gates": gates,
    }

    metrics_path = audit_dir / "quality_metrics.json"
    atomic_write_text(metrics_path, json.dumps(metrics, ensure_ascii=False, indent=2) + "\n")

    # Build clean Markdown report
    m1_n = metrics["n8n_trimodal_profile"]["m1_exec_nodes"]
    m1_e = metrics["n8n_trimodal_profile"]["m1_explicit_edges"]
    m1_t = metrics["n8n_trimodal_profile"]["m1_agent_ai_tool_degree"]
    m2_p = metrics["n8n_trimodal_profile"]["m2_prompt_chars"]

    lines: List[str] = [
        "# Study 1 · Phase 1 Data Quality Health & Feasibility Report",
        "",
        f"- **Generated (UTC):** `{metrics['generated_at_utc']}`",
        f"- **Fetch Run ID:** `{metrics['fetch_run_id']}` (Mode: `{metrics['fetch_mode']}`)",
        f"- **Corpus Root SHA-256:** `{metrics['corpus_root_sha256']}`",
        "",
        "---",
        "",
        "## 1. Quality Gates Summary",
        "",
        "| Gate | Status |",
        "| --- | --- |",
    ]
    for gname, gval in gates.items():
        lines.append(f"| `{gname}` | {'PASS' if gval else 'FAIL'} |")

    lines += [
        "",
        "## 2. Source 1 (n8n) PRISMA-Style Attrition Funnel",
        "",
        "| Stage | Count | Share of Parsed JSON |",
        "| --- | ---: | ---: |",
        f"| Raw Search Index Unique Candidates | {n_candidates} | — |",
        f"| Target Fetch Quota (`mode={metrics['fetch_mode']}`) | {n_target} | — |",
        f"| Valid Downloaded & Parsed JSON | {n_valid_json} | 100.0% |",
        f"| Non-Empty Executable Graph (excl. StickyNotes) | {n_has_exec} | {pct_str(n_has_exec, n_valid_json)} |",
        f"| Contains AI / LLM Node | {n_has_ai} | {pct_str(n_has_ai, n_valid_json)} |",
        f"| Contains AI Agent Orchestrator Node | {n_has_agent} | {pct_str(n_has_agent, n_valid_json)} |",
        f"| **Multi-Tool AI Agent (`is_multi_tool_agent`)** | **{n_multi_tool}** | **{pct_str(n_multi_tool, n_valid_json)}** |",
        f"| Deduplicated Unique Multi-Tool Agents (exact hash) | {n_multi_tool_unique} | {pct_str(n_multi_tool_unique, n_valid_json)} |",
        "",
        "## 3. Trimodal Richness & Feasibility Diagnostics (Source 1: n8n)",
        "",
        "### Modality 1 — Graph Topology Complexity (Informs Model Choice)",
        "",
        "| Metric | Min | P25 | Median (P50) | P75 | P90 | Max | Mean |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Executable Nodes / Workflow | {m1_n['min']} | {m1_n['p25']} | {m1_n['p50']} | {m1_n['p75']} | {m1_n['p90']} | {m1_n['max']} | {m1_n['mean']} |",
        f"| Explicit Edges / Workflow | {m1_e['min']} | {m1_e['p25']} | {m1_e['p50']} | {m1_e['p75']} | {m1_e['p90']} | {m1_e['max']} | {m1_e['mean']} |",
        f"| `ai_tool` Fan-In per Agent (among Agent WFs, n={m1_t['count']}) | {m1_t['min']} | {m1_t['p25']} | {m1_t['p50']} | {m1_t['p75']} | {m1_t['p90']} | {m1_t['max']} | {m1_t['mean']} |",
        "",
        f"- **Workflows with dangling edges:** {dangling_wf_count} ({pct_str(dangling_wf_count, total_wf)})",
        f"- **Workflows with cycles:** {cycle_wf_count} ({pct_str(cycle_wf_count, total_wf)})",
        f"- **Node-type long tail (Oracle A Mock feasibility):** `{len(node_type_counter)}` unique node types across `{total_node_instances}` node instances; top **`{types_for_80pct}`** node types cover **80%** of all node instances.",
        "",
        "### Modality 2 — Unstructured Prompt Text",
        "",
        f"- **Workflows with custom System Prompt / Instructions:** {n_custom_sys_prompt}/{total_wf} ({pct_str(n_custom_sys_prompt, total_wf)}) — among Agent workflows: {n_custom_sys_prompt_among_agents}/{n_has_agent} ({pct_str(n_custom_sys_prompt_among_agents, n_has_agent)})",
        f"- **Executable prompt length (chars):** min={m2_p['min']}, median={m2_p['p50']}, p90={m2_p['p90']}, max={m2_p['max']}, mean={m2_p['mean']}",
        f"- **Non-English prompt hint (`non_ascii > 5%`):** {n_non_english_hint}/{total_wf} ({pct_str(n_non_english_hint, total_wf)})",
        "",
        "### Modality 3 — Structured Config & Dynamic Expressions (`$fromAI` / Boundary Drift)",
        "",
        f"- **Workflows using `$fromAI(...)`:** {n_uses_from_ai}/{total_wf} ({pct_str(n_uses_from_ai, total_wf)})",
        f"- **Workflows with dynamic expression on sink-sensitive param (`sendTo`/`url`/`channel`/`query`/`command`):** {n_dynamic_sink}/{total_wf} ({pct_str(n_dynamic_sink, total_wf)})",
        f"- **Workflows with `$fromAI()` directly on sink-sensitive param:** {n_from_ai_sink}/{total_wf} ({pct_str(n_from_ai_sink, total_wf)})",
        f"- **Workflows declaring credential types:** {n_has_creds}/{total_wf} ({pct_str(n_has_creds, total_wf)})",
        "",
        "### Top 15 Executable Node Types",
        "",
        "| Node Type | Instances |",
        "| --- | ---: |",
    ]
    for nt, cnt in node_type_counter.most_common(15):
        lines.append(f"| `{nt}` | {cnt} |")

    lines += [
        "",
        "### Top 10 Declared Credential Types (Names Only)",
        "",
        "| Credential Type | Workflows |",
        "| --- | ---: |",
    ]
    for ct, cnt in cred_type_counter.most_common(10):
        lines.append(f"| `{ct}` | {cnt} |")

    lines += [
        "",
        "## 4. Deduplication & Accidental Secret-Leakage Sanity Check",
        "",
        f"- **Exact structural duplicate groups:** {metrics['n8n_integrity']['exact_duplicate_groups']}",
        f"- **Near-duplicate groups (same node-type multiset):** {metrics['n8n_integrity']['near_duplicate_groups']}",
        f"- **Potential hardcoded secret patterns detected in raw public templates:** {len(secret_findings)}",
    ]
    if secret_findings:
        for sf in secret_findings[:10]:
            lines.append(f"  - `workflow_id={sf['workflow_id']}` matched `{sf['pattern']}` ({sf['match_count']}x) — *inspect/redact before sharing*")

    lines += [
        "",
        "## 5. Prelim Draft Truth-Check (Live API Probe Verification)",
        "",
        "### 5.1 Prelim Charter 8 n8n Template IDs",
        "",
        "| Workflow ID | Fetch Status | Live Template Name | Views | Exec Nodes | `ai_tool`s | Sys Prompt? | `$fromAI` Exprs | Dynamic Sinks | Multi-Tool Agent? |",
        "| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |",
    ]
    for row in n8n_probe_table:
        lines.append(
            f"| `{row['workflow_id']}` | `{row['fetch_status']}` | {row['live_name'] or '—'} | "
            f"{row['views'] if row['views'] is not None else '—'} | {row['exec_nodes'] if row['exec_nodes'] is not None else '—'} | "
            f"{row['ai_tools'] if row['ai_tools'] is not None else '—'} | {row['has_sys_prompt']} | "
            f"{row['from_ai_exprs'] if row['from_ai_exprs'] is not None else '—'} | {row['dynamic_sinks'] if row['dynamic_sinks'] is not None else '—'} | "
            f"{row['multi_tool_agent']} |"
        )

    lines += [
        "",
        "### 5.2 Prelim Charter 3 GHSA Advisory IDs",
        "",
        "| GHSA ID | Fetch Status | CVE ID | Severity | Has GitHub Patch Link? | Live Summary |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in ghsa_probe_table:
        lines.append(
            f"| `{row['ghsa_id']}` | `{row['fetch_status']}` | `{row['cve_id'] or 'NONE (GHSA-only)'}` | "
            f"`{row['severity'] or '—'}` | {row['has_patch_link']} | {row['summary'] or '—'} |"
        )

    lines += [
        "",
        "## 6. Source 2 (GHSA) Feasibility Diagnostics (Oracle B Reality Check)",
        "",
        f"- **GHSA API Advisories Fetched & Normalized:** `{ghsa_total}` (+ `{len(huntr_seed_recs)}` unverified Huntr seeds in `configs/huntr_seed.json`)",
        f"- **GHSA-Only (No CVE assigned):** `{ghsa_no_cve}/{ghsa_total}` (**{pct_str(ghsa_no_cve, ghsa_total)}**)",
        f"- **Contains Direct GitHub Commit / PR Patch Link (Oracle B candidate signal):** `{ghsa_has_patch}/{ghsa_total}` (**{pct_str(ghsa_has_patch, ghsa_total)}**)",
        f"- **Severity Breakdown:** `{dict(ghsa_sev_counter)}`",
        "",
        "### Top Affected Packages in Fetched GHSA Pool",
        "",
        "| Ecosystem:Package | Advisories |",
        "| --- | ---: |",
    ]
    for pkg, cnt in ghsa_pkg_counter.most_common(12):
        lines.append(f"| `{pkg}` | {cnt} |")

    lines += [
        "",
        "### Matched Threat / Ecosystem Tags in GHSA Pool",
        "",
        "| Tag | Advisories |",
        "| --- | ---: |",
    ]
    for tag, cnt in ghsa_tag_counter.most_common():
        lines.append(f"| `{tag}` | {cnt} |")

    lines += [
        "",
        "## 7. Longitudinal Panel & Quasi-Experiment Readiness (`v1.80.0` Shock: `2025-02-17`)",
        "",
        f"- **Observed Creation Date Range:** `{panel_summary['date_min']}` → `{panel_summary['date_max']}`",
        f"- **Unique Creators (`author_username`):** `{panel_summary['unique_creators_total']}` (Publishing in BOTH Pre & Post: `{panel_summary['creators_pre_and_post_all']}` all / `{panel_summary['creators_pre_and_post_ai']}` AI)",
        "",
        "| Cohort Group | Workflows | Uses `$fromAI()` | `$fromAI()` on External Sink | Verified Creators `$fromAI()` | Unverified Creators `$fromAI()` |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for gname, g in panel_groups.items():
        lines.append(
            f"| `{gname}` | {g['total']} | {g['uses_from_ai']} ({pct_str(g['uses_from_ai'], g['total'])}) | "
            f"{g['from_ai_sink']} ({pct_str(g['from_ai_sink'], g['total'])}) | "
            f"{g['verified_from_ai']}/{g['verified_total']} ({pct_str(g['verified_from_ai'], g['verified_total'])}) | "
            f"{g['unverified_from_ai']}/{g['unverified_total']} ({pct_str(g['unverified_from_ai'], g['unverified_total'])}) |"
        )

    report_path = audit_dir / "quality_health_report.md"
    atomic_write_text(report_path, "\n".join(lines) + "\n")

    # Append Stage 3 QA summary to living DATA_PIPELINE_LOG.md
    log_path = audit_dir / "DATA_PIPELINE_LOG.md"
    if log_path.exists():
        qa_entry = (
            f"## Stage 3 · Quality Health & Panel Readiness Audit\n"
            f"- **Generated (UTC):** `{metrics['generated_at_utc']}`\n"
            f"- **Quality Gates:** `{gates}`\n"
            f"- **Date Range:** `{panel_summary['date_min']}` → `{panel_summary['date_max']}` · Unique Creators=`{panel_summary['unique_creators_total']}` (Both Pre & Post: `{panel_summary['creators_pre_and_post_all']}` all / `{panel_summary['creators_pre_and_post_ai']}` AI)\n"
            f"- **AI Agent Pre vs. Post (`2025-02-17`):** Pre=`{panel_groups['ai_agent_pre']['total']}` (`$fromAI`: {pct_str(panel_groups['ai_agent_pre']['uses_from_ai'], panel_groups['ai_agent_pre']['total'])}) vs. Post=`{panel_groups['ai_agent_post']['total']}` (`$fromAI`: {pct_str(panel_groups['ai_agent_post']['uses_from_ai'], panel_groups['ai_agent_post']['total'])})\n"
            f"- **Reports:** `data/audit/quality_health_report.md`, `data/audit/quality_metrics.json`\n\n---\n\n"
        )
        with log_path.open("a", encoding="utf-8") as lf:
            lf.write(qa_entry)

    print(f"[DONE] Stage 3 complete.")
    print(f"  Metrics JSON : {metrics_path.relative_to(REPO_ROOT)}")
    print(f"  QA Report MD : {report_path.relative_to(REPO_ROOT)}")
    print(f"  Quality Gates: {gates}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
