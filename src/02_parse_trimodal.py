#!/usr/bin/env python3
"""
Stage 2: Deterministic Trimodal Structured Parser & GHSA Normalizer.

Anti-Circularity Guarantee:
  Extracts purely objective structural, textual, and configuration features.
  Does NOT assign heuristic security ground-truth labels (Y).

Reads:
  - data/raw/n8n/workflows/*.json
  - data/raw/ghsa/advisories/*.json
  - configs/huntr_seed.json (optional)

Writes:
  - data/processed/trimodal_workflows.jsonl
  - data/processed/workflow_summary.csv
  - data/processed/node_catalog.csv
  - data/processed/ghsa_advisories.jsonl
  - data/audit/parse_audit_log.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import tempfile
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "1.0"

EXPR_PATTERN = re.compile(r"\{\{.*?\}\}", re.DOTALL)
FROM_AI_PATTERN = re.compile(r"\$fromAI\s*\(\s*(['\"])(.*?)\1", re.DOTALL)
FROM_AI_ANY_PATTERN = re.compile(r"\$fromAI\s*\(")
UPSTREAM_REF_PATTERN = re.compile(r"\$(?:json|node|input|items)\b|\$\(\s*['\"]")
ENV_REF_PATTERN = re.compile(r"\$(?:env|vars)\b")

PROMPT_FIELD_KEYS = {
    "systemmessage",
    "systemprompt",
    "prompt",
    "tooldescription",
    "instructions",
    "instruction",
    "text",
    "message",
    "prompttext",
    "humanmessage",
    "usermessage",
}

BOUNDARY_PARAM_KEYS = {
    "sendto",
    "toemail",
    "to",
    "cclist",
    "bcclist",
    "url",
    "endpoint",
    "webhookurl",
    "method",
    "httpmethod",
    "channel",
    "channelid",
    "chatid",
    "query",
    "sqlquery",
    "table",
    "command",
    "jscode",
    "pythoncode",
    "resource",
    "operation",
    "folderid",
    "documentid",
    "spreadsheetid",
    "repository",
    "owner",
}

SINK_SENSITIVE_KEYS = {
    "sendto",
    "toemail",
    "to",
    "cclist",
    "bcclist",
    "url",
    "endpoint",
    "webhookurl",
    "channel",
    "channelid",
    "chatid",
    "query",
    "sqlquery",
    "command",
    "jscode",
    "pythoncode",
}

GH_PATCH_URL_PATTERN = re.compile(
    r"https?://github\.com/[^/\s]+/[^/\s]+/(?:commit|pull|compare)/[^\s\"'<>]+",
    re.IGNORECASE,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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


def classify_node_role(node_type: str) -> str:
    t = (node_type or "").lower()
    if "stickynote" in t:
        return "sticky_note"
    if "langchain.agent" in t or t.endswith(".agent") or "agenttool" in t:
        return "ai_agent"
    if "mcpclienttool" in t or "tool" in t.split(".")[-1]:
        return "ai_tool"
    if "lmchat" in t or "lmopenai" in t or "lmanthropic" in t or "lmgooglegemini" in t or "lmollama" in t or "embeddings" in t:
        return "llm_model"
    if "memory" in t and "langchain" in t:
        return "ai_memory"
    if "outputparser" in t:
        return "ai_parser"
    if "retriever" in t or "document" in t and "langchain" in t:
        return "ai_retriever"
    if "vectorstore" in t:
        return "ai_vector_store"
    if "langchain." in t or "openai" in t or "anthropic" in t or "gemini" in t or "mistral" in t or "groq" in t or "perplexity" in t:
        return "ai_chain_or_llm"
    if "trigger" in t or "webhook" in t or "formtrigger" in t or "chattrigger" in t:
        return "trigger"
    if "httprequest" in t or "graphql" in t or "respondwebhook" in t:
        return "http_webhook"
    if t.endswith(".code") or "executecommand" in t or "ssh" in t or "function" in t:
        return "code_exec"
    if any(k in t for k in (".if", ".switch", ".merge", ".set", ".split", ".aggregate", ".wait", ".noop", ".limit", ".filter", ".sort", ".summarize", ".itemlists", ".editfields")):
        return "flow_control"
    return "data_connector"


def is_ai_node_type(node_type: str, role: str) -> bool:
    if role in {"ai_agent", "llm_model", "ai_tool", "ai_memory", "ai_parser", "ai_retriever", "ai_vector_store", "ai_chain_or_llm"}:
        return True
    t = (node_type or "").lower()
    return "langchain" in t or "openai" in t or "anthropic" in t or "gemini" in t or "mcp" in t


def classify_value_binding(value: Any) -> Tuple[str, Dict[str, Any]]:
    if not isinstance(value, str):
        return "hardcoded_literal", {"is_expr": False}
    stripped = value.strip()
    is_expr = stripped.startswith("=") or bool(EXPR_PATTERN.search(stripped))
    if not is_expr:
        return "hardcoded_literal", {"is_expr": False}

    from_ai_keys = [m.group(2) for m in FROM_AI_PATTERN.finditer(stripped)]
    has_from_ai = bool(from_ai_keys) or bool(FROM_AI_ANY_PATTERN.search(stripped))
    has_upstream = bool(UPSTREAM_REF_PATTERN.search(stripped))
    has_env = bool(ENV_REF_PATTERN.search(stripped))

    if has_from_ai:
        kind = "from_ai_dynamic"
    elif has_upstream:
        kind = "upstream_expr_dynamic"
    elif has_env:
        kind = "env_dynamic"
    else:
        kind = "other_expr"

    return kind, {
        "is_expr": True,
        "is_from_ai": has_from_ai,
        "from_ai_keys": from_ai_keys,
        "is_upstream_ref": has_upstream,
        "is_env_ref": has_env,
    }


def walk_parameters(
    obj: Any,
    path: str,
    node_name: str,
    node_role: str,
    prompts_out: List[Dict[str, Any]],
    exprs_out: List[Dict[str, Any]],
    boundary_out: List[Dict[str, Any]],
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            sub_path = f"{path}.{k}" if path else str(k)
            k_low = str(k).lower()

            if isinstance(v, (dict, list)):
                walk_parameters(v, sub_path, node_name, node_role, prompts_out, exprs_out, boundary_out)
                continue

            # Check dynamic expressions on any string leaf
            binding_kind, expr_meta = classify_value_binding(v)
            if expr_meta.get("is_expr"):
                exprs_out.append({
                    "node": node_name,
                    "path": sub_path,
                    "binding_kind": binding_kind,
                    "is_from_ai": expr_meta["is_from_ai"],
                    "from_ai_keys": expr_meta["from_ai_keys"],
                    "is_upstream_ref": expr_meta["is_upstream_ref"],
                    "is_env_ref": expr_meta["is_env_ref"],
                    "snippet": str(v)[:300],
                })

            # Check boundary/action parameters
            if k_low in BOUNDARY_PARAM_KEYS and v not in (None, ""):
                val_str = str(v)
                boundary_out.append({
                    "node": node_name,
                    "param": k_low,
                    "path": sub_path,
                    "binding_kind": binding_kind,
                    "is_sink_sensitive": k_low in SINK_SENSITIVE_KEYS,
                    "value_preview": val_str[:240],
                })

            # Check unstructured prompt/instruction text
            if isinstance(v, str) and v.strip():
                is_prompt_key = k_low in PROMPT_FIELD_KEYS or (
                    k_low == "description" and node_role in {"ai_tool", "ai_agent", "ai_chain_or_llm"}
                )
                if is_prompt_key and len(v.strip()) >= 8:
                    prompts_out.append({
                        "node": node_name,
                        "node_role": node_role,
                        "field": k,
                        "path": sub_path,
                        "char_len": len(v),
                        "has_expr": expr_meta.get("is_expr", False),
                        "text": v[:4000],
                    })

    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            walk_parameters(item, f"{path}[{idx}]", node_name, node_role, prompts_out, exprs_out, boundary_out)


def compute_graph_metrics(exec_node_names: Set[str], edges: List[Dict[str, Any]]) -> Tuple[int, bool]:
    if not exec_node_names:
        return 0, False

    undirected: Dict[str, Set[str]] = {n: set() for n in exec_node_names}
    directed: Dict[str, List[str]] = {n: [] for n in exec_node_names}
    indegree: Dict[str, int] = {n: 0 for n in exec_node_names}

    for e in edges:
        s, t = e["source"], e["target"]
        if s in exec_node_names and t in exec_node_names:
            undirected[s].add(t)
            undirected[t].add(s)
            directed[s].append(t)
            indegree[t] += 1

    # Connected components (undirected BFS)
    visited: Set[str] = set()
    components = 0
    for n in exec_node_names:
        if n in visited:
            continue
        components += 1
        q = deque([n])
        visited.add(n)
        while q:
            cur = q.popleft()
            for nb in undirected[cur]:
                if nb not in visited:
                    visited.add(nb)
                    q.append(nb)

    # Cycle detection (Kahn's algorithm)
    q_zero = deque([n for n, d in indegree.items() if d == 0])
    processed = 0
    while q_zero:
        cur = q_zero.popleft()
        processed += 1
        for nb in directed[cur]:
            indegree[nb] -= 1
            if indegree[nb] == 0:
                q_zero.append(nb)
    has_cycle = processed < len(exec_node_names)
    return components, has_cycle


def non_ascii_ratio(text: str) -> float:
    if not text:
        return 0.0
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    return round(non_ascii / len(text), 4)


def extract_workflow_envelope(raw_obj: Dict[str, Any], fallback_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Support both n8n Templates API wrapper ({workflow: {..., workflow: {nodes, connections}}}) and flat exports."""
    if isinstance(raw_obj.get("workflow"), dict):
        outer = raw_obj["workflow"]
        if isinstance(outer.get("workflow"), dict):
            wf_body = outer["workflow"]
            user_obj = outer.get("user") if isinstance(outer.get("user"), dict) else {}
            cats = [
                c.get("name") if isinstance(c, dict) else str(c)
                for c in (outer.get("categories") or [])
            ]
            meta = {
                "workflow_id": str(outer.get("id", fallback_id)),
                "name": outer.get("name") or "",
                "total_views": outer.get("totalViews"),
                "recent_views": outer.get("recentViews"),
                "views": outer.get("views"),
                "created_at": outer.get("createdAt"),
                "description": outer.get("description") or "",
                "categories": cats,
                "is_ai_category": any(c.strip().lower() == "ai" for c in cats),
                "author_username": user_obj.get("username"),
                "author_name": user_obj.get("name"),
                "author_verified": bool(user_obj.get("verified", False)) if "verified" in user_obj else None,
                "author_bio_len": len(str(user_obj.get("bio") or "")),
                "review_status": outer.get("reviewStatus"),
                "ready_to_demo": outer.get("readyToDemo"),
                "has_last_updated_by": outer.get("lastUpdatedBy") is not None,
            }
            return meta, wf_body
        return {
            "workflow_id": str(outer.get("id", fallback_id)),
            "name": outer.get("name") or "",
            "total_views": outer.get("totalViews"),
            "recent_views": outer.get("recentViews"),
            "views": outer.get("views"),
            "created_at": outer.get("createdAt"),
            "description": outer.get("description") or "",
            "categories": [],
            "is_ai_category": False,
            "author_username": None,
            "author_name": None,
            "author_verified": None,
            "author_bio_len": 0,
            "review_status": outer.get("reviewStatus"),
            "ready_to_demo": outer.get("readyToDemo"),
            "has_last_updated_by": outer.get("lastUpdatedBy") is not None,
        }, outer

    return {
        "workflow_id": str(raw_obj.get("id", fallback_id)),
        "name": raw_obj.get("name") or "",
        "total_views": raw_obj.get("totalViews"),
        "recent_views": raw_obj.get("recentViews"),
        "views": raw_obj.get("views"),
        "created_at": raw_obj.get("createdAt"),
        "description": raw_obj.get("description") or "",
        "categories": [],
        "is_ai_category": False,
        "author_username": None,
        "author_name": None,
        "author_verified": None,
        "author_bio_len": 0,
        "review_status": raw_obj.get("reviewStatus"),
        "ready_to_demo": raw_obj.get("readyToDemo"),
        "has_last_updated_by": raw_obj.get("lastUpdatedBy") is not None,
    }, raw_obj


def parse_single_n8n_workflow(path: Path) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    raw_sha = sha256_file(path)
    raw_obj = json.loads(path.read_text(encoding="utf-8"))
    meta, wf_body = extract_workflow_envelope(raw_obj, fallback_id=path.stem)

    raw_nodes = wf_body.get("nodes") or []
    raw_connections = wf_body.get("connections") or {}

    exec_nodes: List[Dict[str, Any]] = []
    exec_node_names: Set[str] = set()
    sticky_notes: List[Dict[str, Any]] = []
    node_notes: List[Dict[str, Any]] = []

    prompts: List[Dict[str, Any]] = []
    expressions: List[Dict[str, Any]] = []
    boundary_params: List[Dict[str, Any]] = []
    all_cred_types: Set[str] = set()
    node_catalog_rows: List[Dict[str, Any]] = []

    disabled_count = 0

    for idx, node in enumerate(raw_nodes):
        if not isinstance(node, dict):
            continue
        name = str(node.get("name") or f"unnamed_{idx}")
        ntype = str(node.get("type") or "unknown")
        role = classify_node_role(ntype)
        disabled = bool(node.get("disabled", False))
        params = node.get("parameters") if isinstance(node.get("parameters"), dict) else {}

        if role == "sticky_note":
            content = str(params.get("content") or "")
            sticky_notes.append({"node": name, "char_len": len(content), "content": content[:2000]})
            continue

        if disabled:
            disabled_count += 1

        # Strictly extract credential TYPE names only (never IDs or secret values)
        creds_obj = node.get("credentials")
        cred_types = sorted(str(k) for k in creds_obj.keys()) if isinstance(creds_obj, dict) else []
        all_cred_types.update(cred_types)

        if node.get("notes"):
            node_notes.append({"node": name, "notes": str(node.get("notes"))[:1000]})

        node_prompts: List[Dict[str, Any]] = []
        node_exprs: List[Dict[str, Any]] = []
        node_boundaries: List[Dict[str, Any]] = []
        walk_parameters(params, "", name, role, node_prompts, node_exprs, node_boundaries)

        prompts.extend(node_prompts)
        expressions.extend(node_exprs)
        boundary_params.extend(node_boundaries)

        exec_node_names.add(name)
        node_rec = {
            "node_id": str(node.get("id") or f"n_{idx}"),
            "name": name,
            "type": ntype,
            "type_version": node.get("typeVersion"),
            "coarse_role": role,
            "is_ai_node": is_ai_node_type(ntype, role),
            "disabled": disabled,
            "credential_types": cred_types,
            "prompt_count": len(node_prompts),
            "expr_count": len(node_exprs),
            "from_ai_count": sum(1 for e in node_exprs if e["is_from_ai"]),
        }
        exec_nodes.append(node_rec)

        node_catalog_rows.append({
            "workflow_id": meta["workflow_id"],
            "node_name": name,
            "node_type": ntype,
            "type_version": node.get("typeVersion"),
            "coarse_role": role,
            "is_ai_node": node_rec["is_ai_node"],
            "disabled": disabled,
            "credential_types": "|".join(cred_types),
            "prompt_count": len(node_prompts),
            "expr_count": len(node_exprs),
            "from_ai_count": node_rec["from_ai_count"],
        })

    # Parse explicit directed edges from connections
    explicit_edges: List[Dict[str, Any]] = []
    dangling_edges: List[Dict[str, Any]] = []
    if isinstance(raw_connections, dict):
        for src_name, conn_by_type in raw_connections.items():
            if not isinstance(conn_by_type, dict):
                continue
            for edge_type, branch_lists in conn_by_type.items():
                if not isinstance(branch_lists, list):
                    continue
                for out_idx, targets in enumerate(branch_lists):
                    if not isinstance(targets, list):
                        continue
                    for target_obj in targets:
                        if not isinstance(target_obj, dict):
                            continue
                        tgt_name = str(target_obj.get("node") or "")
                        edge = {
                            "source": str(src_name),
                            "target": tgt_name,
                            "edge_type": str(edge_type),
                            "output_idx": out_idx,
                            "input_idx": target_obj.get("index", 0),
                        }
                        if edge["source"] in exec_node_names and edge["target"] in exec_node_names:
                            explicit_edges.append(edge)
                        else:
                            dangling_edges.append(edge)

    # Materialize shared-agent context hyperedges
    # In n8n, ai_tool / ai_memory / ai_languageModel / ai_retriever / ai_outputParser point FROM sub-node TO hub Agent/Chain
    hub_attachments: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    main_in: Dict[str, List[str]] = defaultdict(list)
    main_out: Dict[str, List[str]] = defaultdict(list)

    for e in explicit_edges:
        if e["edge_type"] == "main":
            main_in[e["target"]].append(e["source"])
            main_out[e["source"]].append(e["target"])
        elif e["edge_type"].startswith("ai_"):
            hub_attachments[e["target"]][e["edge_type"]].append(e["source"])

    # Include any ai_agent node even if 0 ai_tool edges (for accurate auditing)
    role_by_name = {n["name"]: n["coarse_role"] for n in exec_nodes}
    hub_candidates = set(hub_attachments.keys()) | {
        n["name"] for n in exec_nodes if n["coarse_role"] == "ai_agent"
    }

    shared_context_groups: List[Dict[str, Any]] = []
    for hub in sorted(hub_candidates):
        att = hub_attachments.get(hub, {})
        tools = sorted(set(att.get("ai_tool", [])))
        models = sorted(set(att.get("ai_languageModel", [])))
        memories = sorted(set(att.get("ai_memory", [])))
        retrievers = sorted(set(att.get("ai_retriever", []) + att.get("ai_document", [])))
        parsers = sorted(set(att.get("ai_outputParser", [])))
        shared_context_groups.append({
            "hub_node": hub,
            "hub_role": role_by_name.get(hub, "unknown"),
            "attached_ai_tools": tools,
            "attached_models": models,
            "attached_memories": memories,
            "attached_retrievers": retrievers,
            "attached_parsers": parsers,
            "upstream_main_inputs": sorted(set(main_in.get(hub, []))),
            "downstream_main_outputs": sorted(set(main_out.get(hub, []))),
            "ai_tool_degree": len(tools),
        })

    num_components, has_cycle = compute_graph_metrics(exec_node_names, explicit_edges)

    # Objective inclusion screening flags (NOT ground-truth Y labels)
    has_executable_nodes = len(exec_nodes) > 0
    has_ai_node = any(n["is_ai_node"] for n in exec_nodes)
    has_agent_node = any(n["coarse_role"] == "ai_agent" for n in exec_nodes)
    ai_tool_nodes = {n["name"] for n in exec_nodes if n["coarse_role"] == "ai_tool"} | {
        e["source"] for e in explicit_edges if e["edge_type"] == "ai_tool"
    }
    ai_tool_count = len(ai_tool_nodes)

    io_connector_types = {
        n["type"] for n in exec_nodes
        if n["coarse_role"] in {"trigger", "data_connector", "http_webhook", "code_exec", "ai_tool"}
        and "chattrigger" not in n["type"].lower()
        and "manualtrigger" not in n["type"].lower()
    }
    distinct_io_connector_count = len(io_connector_types)
    is_multi_tool_agent = bool(
        has_ai_node and (
            ai_tool_count >= 2 or (has_agent_node and distinct_io_connector_count >= 2)
        )
    )

    # Structural hashes for exact & near-duplicate detection
    node_type_sig = json.dumps(sorted(n["type"] for n in exec_nodes))
    edge_sig = json.dumps(
        sorted((e["source"], e["target"], e["edge_type"]) for e in explicit_edges)
    )
    prompt_sig = json.dumps(sorted((p["node"], p["field"], p["text"][:200]) for p in prompts))
    exact_structure_sha256 = sha256_str(f"{node_type_sig}|{edge_sig}|{prompt_sig}")
    node_type_multiset_sha256 = sha256_str(node_type_sig)

    # Text diagnostics
    all_prompt_concat = "\n".join(p["text"] for p in prompts)
    has_custom_system_prompt = any(
        p["field"].lower() in {"systemmessage", "systemprompt", "instructions"}
        for p in prompts
    )
    has_tool_descriptions = any(
        p["field"].lower() in {"tooldescription", "description"} and p["node_role"] == "ai_tool"
        for p in prompts
    )

    from_ai_exprs = [e for e in expressions if e["is_from_ai"]]
    dynamic_sink_params = [
        b for b in boundary_params
        if b["is_sink_sensitive"] and b["binding_kind"] != "hardcoded_literal"
    ]
    from_ai_sink_params = [
        b for b in boundary_params
        if b["is_sink_sensitive"] and b["binding_kind"] == "from_ai_dynamic"
    ]

    def _safe_float(v: Any) -> Optional[float]:
        try:
            return float(v)
        except Exception:
            return None

    node_versions = [v for v in (_safe_float(n.get("type_version")) for n in exec_nodes) if v is not None]
    agent_versions = [
        v for v in (_safe_float(n.get("type_version")) for n in exec_nodes if n["coarse_role"] == "ai_agent")
        if v is not None
    ]
    mcp_node_count = sum(1 for n in exec_nodes if "mcp" in n["type"].lower())
    created_at_str = str(meta["created_at"] or "")
    created_date = created_at_str[:10] if len(created_at_str) >= 10 else ""
    created_ym = created_at_str[:7] if len(created_at_str) >= 7 else ""
    post_v180 = (1 if created_date >= "2025-02-17" else 0) if created_date else None

    record: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "workflow_id": meta["workflow_id"],
        "name": meta["name"],
        "total_views": meta["total_views"],
        "recent_views": meta["recent_views"],
        "views": meta["views"],
        "created_at": meta["created_at"],
        "created_ym": created_ym,
        "post_v180_sparkle_shock": post_v180,
        "categories": meta["categories"],
        "is_ai_category": meta["is_ai_category"],
        "author_username": meta["author_username"],
        "author_name": meta["author_name"],
        "author_verified": meta["author_verified"],
        "author_bio_len": meta["author_bio_len"],
        "review_status": meta["review_status"],
        "ready_to_demo": meta["ready_to_demo"],
        "has_last_updated_by": meta["has_last_updated_by"],
        "source_file": path.relative_to(REPO_ROOT).as_posix(),
        "source_sha256": raw_sha,
        "fingerprints": {
            "exact_structure_sha256": exact_structure_sha256,
            "node_type_multiset_sha256": node_type_multiset_sha256,
        },
        "screening_flags": {
            "has_executable_nodes": has_executable_nodes,
            "has_ai_node": has_ai_node,
            "has_agent_node": has_agent_node,
            "has_mcp_node": mcp_node_count > 0,
            "mcp_node_count": mcp_node_count,
            "ai_tool_count": ai_tool_count,
            "distinct_io_connector_count": distinct_io_connector_count,
            "is_multi_tool_agent": is_multi_tool_agent,
            "max_node_type_version": max(node_versions) if node_versions else None,
            "max_agent_type_version": max(agent_versions) if agent_versions else None,
        },
        "modality_1_graph": {
            "nodes": exec_nodes,
            "explicit_edges": explicit_edges,
            "dangling_edges": dangling_edges,
            "shared_context_groups": shared_context_groups,
            "metrics": {
                "num_exec_nodes": len(exec_nodes),
                "num_sticky_notes": len(sticky_notes),
                "num_disabled_nodes": disabled_count,
                "num_explicit_edges": len(explicit_edges),
                "num_main_edges": sum(1 for e in explicit_edges if e["edge_type"] == "main"),
                "num_ai_tool_edges": sum(1 for e in explicit_edges if e["edge_type"] == "ai_tool"),
                "num_shared_context_groups": len(shared_context_groups),
                "max_agent_tool_degree": max((g["ai_tool_degree"] for g in shared_context_groups), default=0),
                "num_connected_components": num_components,
                "has_cycle": has_cycle,
                "dangling_edge_count": len(dangling_edges),
            },
        },
        "modality_2_text": {
            "executable_prompts": prompts,
            "documentation": {
                "workflow_description": meta["description"][:4000],
                "sticky_notes": sticky_notes,
                "node_notes": node_notes,
            },
            "metrics": {
                "prompt_field_count": len(prompts),
                "total_exec_prompt_chars": len(all_prompt_concat),
                "has_custom_system_prompt": has_custom_system_prompt,
                "has_tool_descriptions": has_tool_descriptions,
                "sticky_note_count": len(sticky_notes),
                "prompt_non_ascii_ratio": non_ascii_ratio(all_prompt_concat),
            },
        },
        "modality_3_structured": {
            "expressions": expressions,
            "boundary_parameters": boundary_params,
            "declared_credential_types": sorted(all_cred_types),
            "metrics": {
                "total_expr_count": len(expressions),
                "from_ai_expr_count": len(from_ai_exprs),
                "uses_from_ai": len(from_ai_exprs) > 0,
                "boundary_param_count": len(boundary_params),
                "dynamic_sink_param_count": len(dynamic_sink_params),
                "from_ai_sink_param_count": len(from_ai_sink_params),
                "declared_credential_type_count": len(all_cred_types),
            },
        },
    }
    return record, node_catalog_rows


def normalize_ghsa_record(path: Path) -> Dict[str, Any]:
    raw_sha = sha256_file(path)
    adv = json.loads(path.read_text(encoding="utf-8"))

    ghsa_id = adv.get("ghsa_id") or path.stem
    cve_id = adv.get("cve_id")
    summary = adv.get("summary") or ""
    description = adv.get("description") or ""
    combined_text = f"{summary}\n{description}".lower()

    cwes = []
    for c in (adv.get("cwes") or []):
        if isinstance(c, dict) and c.get("cwe_id"):
            cwes.append(c["cwe_id"])

    affected_packages = []
    for v in (adv.get("vulnerabilities") or []):
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        affected_packages.append({
            "ecosystem": pkg.get("ecosystem"),
            "name": pkg.get("name"),
            "vulnerable_version_range": v.get("vulnerable_version_range"),
            "first_patched_version": v.get("first_patched_version"),
        })

    references = [str(r) for r in (adv.get("references") or []) if r]
    patch_refs = [r for r in references if GH_PATCH_URL_PATTERN.search(r)]
    # Also scan description for GitHub commit/PR URLs
    for m in GH_PATCH_URL_PATTERN.finditer(description):
        url = m.group(0).rstrip(").,;]")
        if url not in patch_refs:
            patch_refs.append(url)

    pkg_blob = " ".join(str(p.get("name") or "").lower() for p in affected_packages)
    full_blob = f"{combined_text} {pkg_blob}"

    tag_rules = {
        "mcp": ("mcp", "model context protocol", "model-context-protocol"),
        "n8n": ("n8n",),
        "dify": ("dify",),
        "langchain": ("langchain",),
        "agent": ("agent", "tool call", "tool-calling"),
        "prompt_injection": ("prompt injection", "indirect prompt", "jailbreak"),
        "ssrf": ("ssrf", "server-side request forgery"),
        "rag": ("rag", "retrieval", "vector", "embedding"),
        "rce_or_exec": ("remote code execution", "command injection", "arbitrary code", "rce"),
        "exfiltration": ("exfiltrat", "data leak", "information disclosure", "unauthorized access"),
    }
    matched_tags = sorted([
        tag for tag, kws in tag_rules.items()
        if any(kw in full_blob for kw in kws)
    ])

    cvss_obj = adv.get("cvss") or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "source": "ghsa_api",
        "advisory_id": ghsa_id,
        "cve_id": cve_id,
        "is_ghsa_only_no_cve": not bool(cve_id),
        "severity": adv.get("severity"),
        "cvss_score": cvss_obj.get("score"),
        "cwe_ids": cwes,
        "published_at": adv.get("published_at"),
        "updated_at": adv.get("updated_at"),
        "summary": summary,
        "affected_packages": affected_packages,
        "reference_count": len(references),
        "patch_references": patch_refs,
        "has_patch_link": len(patch_refs) > 0,
        "ecosystem_tags": matched_tags,
        "source_file": path.relative_to(REPO_ROOT).as_posix(),
        "source_sha256": raw_sha,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 2: Parse raw n8n workflows into trimodal JSONL + normalize GHSA.")
    parser.add_argument("--raw-dir", default="data/raw", help="Raw data root directory.")
    parser.add_argument("--out-dir", default="data/processed", help="Processed output directory.")
    args = parser.parse_args()

    raw_dir = REPO_ROOT / args.raw_dir
    out_dir = REPO_ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    started_at = utc_now_iso()

    # 1. Parse all raw n8n workflows
    n8n_files = sorted((raw_dir / "n8n" / "workflows").glob("*.json"))
    parsed_workflows: List[Dict[str, Any]] = []
    summary_rows: List[Dict[str, Any]] = []
    all_node_rows: List[Dict[str, Any]] = []
    n8n_errors: List[Dict[str, str]] = []

    for wf_path in n8n_files:
        try:
            rec, node_rows = parse_single_n8n_workflow(wf_path)
            parsed_workflows.append(rec)
            all_node_rows.extend(node_rows)

            m1 = rec["modality_1_graph"]["metrics"]
            m2 = rec["modality_2_text"]["metrics"]
            m3 = rec["modality_3_structured"]["metrics"]
            sf = rec["screening_flags"]
            summary_rows.append({
                "workflow_id": rec["workflow_id"],
                "name": rec["name"],
                "created_at": rec["created_at"],
                "created_ym": rec["created_ym"],
                "post_v180_sparkle_shock": rec["post_v180_sparkle_shock"],
                "total_views": rec["total_views"],
                "recent_views": rec["recent_views"],
                "views": rec["views"],
                "author_username": rec["author_username"],
                "author_verified": rec["author_verified"],
                "author_bio_len": rec["author_bio_len"],
                "review_status": rec["review_status"],
                "ready_to_demo": rec["ready_to_demo"],
                "has_last_updated_by": rec["has_last_updated_by"],
                "is_ai_category": rec["is_ai_category"],
                "categories": "|".join(rec["categories"]),
                "has_executable_nodes": sf["has_executable_nodes"],
                "has_ai_node": sf["has_ai_node"],
                "has_agent_node": sf["has_agent_node"],
                "has_mcp_node": sf["has_mcp_node"],
                "mcp_node_count": sf["mcp_node_count"],
                "ai_tool_count": sf["ai_tool_count"],
                "distinct_io_connector_count": sf["distinct_io_connector_count"],
                "is_multi_tool_agent": sf["is_multi_tool_agent"],
                "max_node_type_version": sf["max_node_type_version"],
                "max_agent_type_version": sf["max_agent_type_version"],
                "num_exec_nodes": m1["num_exec_nodes"],
                "num_sticky_notes": m1["num_sticky_notes"],
                "num_explicit_edges": m1["num_explicit_edges"],
                "num_ai_tool_edges": m1["num_ai_tool_edges"],
                "max_agent_tool_degree": m1["max_agent_tool_degree"],
                "dangling_edge_count": m1["dangling_edge_count"],
                "prompt_field_count": m2["prompt_field_count"],
                "total_exec_prompt_chars": m2["total_exec_prompt_chars"],
                "has_custom_system_prompt": m2["has_custom_system_prompt"],
                "prompt_non_ascii_ratio": m2["prompt_non_ascii_ratio"],
                "total_expr_count": m3["total_expr_count"],
                "boundary_param_count": m3["boundary_param_count"],
                "from_ai_expr_count": m3["from_ai_expr_count"],
                "uses_from_ai": m3["uses_from_ai"],
                "dynamic_sink_param_count": m3["dynamic_sink_param_count"],
                "from_ai_sink_param_count": m3["from_ai_sink_param_count"],
                "declared_credential_type_count": m3["declared_credential_type_count"],
                "exact_structure_sha256": rec["fingerprints"]["exact_structure_sha256"],
                "node_type_multiset_sha256": rec["fingerprints"]["node_type_multiset_sha256"],
            })
        except Exception as exc:
            n8n_errors.append({"file": wf_path.name, "error": f"{type(exc).__name__}: {exc}"})

    # Stream-write trimodal_workflows.jsonl atomically (low RAM + escape U+2028/U+2029 for universal JSONL safety)
    trimodal_path = out_dir / "trimodal_workflows.jsonl"
    trimodal_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(trimodal_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for r in parsed_workflows:
                s = json.dumps(r, ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
                f.write(s + "\n")
        os.replace(tmp_name, trimodal_path)
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)

    # Write workflow_summary.csv
    summary_path = out_dir / "workflow_summary.csv"
    if summary_rows:
        with summary_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
            writer.writeheader()
            writer.writerows(summary_rows)

    # Write node_catalog.csv
    node_catalog_path = out_dir / "node_catalog.csv"
    if all_node_rows:
        with node_catalog_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(all_node_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_node_rows)

    # 2. Normalize all raw GHSA advisories + optional Huntr seed manifest
    ghsa_files = sorted((raw_dir / "ghsa" / "advisories").glob("*.json"))
    ghsa_records: List[Dict[str, Any]] = []
    ghsa_errors: List[Dict[str, str]] = []
    for adv_path in ghsa_files:
        try:
            ghsa_records.append(normalize_ghsa_record(adv_path))
        except Exception as exc:
            ghsa_errors.append({"file": adv_path.name, "error": f"{type(exc).__name__}: {exc}"})

    huntr_seed_path = REPO_ROOT / "configs" / "huntr_seed.json"
    if huntr_seed_path.exists():
        seed_obj = json.loads(huntr_seed_path.read_text(encoding="utf-8"))
        for item in seed_obj.get("advisories", []):
            ghsa_records.append({
                "schema_version": SCHEMA_VERSION,
                "source": "huntr_seed",
                "advisory_id": item.get("advisory_id"),
                "cve_id": None,
                "is_ghsa_only_no_cve": None,
                "severity": None,
                "cvss_score": None,
                "cwe_ids": [],
                "published_at": None,
                "updated_at": None,
                "summary": item.get("draft_description", ""),
                "affected_packages": [],
                "reference_count": 0,
                "patch_references": [],
                "has_patch_link": False,
                "ecosystem_tags": ["huntr_unverified_seed"],
                "verification_status": item.get("verification_status", "pending_manual_check"),
                "source_file": huntr_seed_path.relative_to(REPO_ROOT).as_posix(),
                "source_sha256": sha256_file(huntr_seed_path),
            })

    ghsa_out_path = out_dir / "ghsa_advisories.jsonl"
    atomic_write_text(
        ghsa_out_path,
        "\n".join(json.dumps(r, ensure_ascii=False) for r in ghsa_records) + ("\n" if ghsa_records else ""),
    )

    # 3. Write parse_audit_log.json
    parse_audit = {
        "schema_version": SCHEMA_VERSION,
        "started_at_utc": started_at,
        "finished_at_utc": utc_now_iso(),
        "n8n": {
            "raw_files_found": len(n8n_files),
            "parsed_succeeded": len(parsed_workflows),
            "parsed_failed": len(n8n_errors),
            "total_exec_nodes_cataloged": len(all_node_rows),
            "multi_tool_agent_count": sum(1 for r in parsed_workflows if r["screening_flags"]["is_multi_tool_agent"]),
            "errors": n8n_errors,
            "outputs": {
                "trimodal_workflows_jsonl": trimodal_path.relative_to(REPO_ROOT).as_posix(),
                "trimodal_workflows_sha256": sha256_file(trimodal_path),
                "workflow_summary_csv": summary_path.relative_to(REPO_ROOT).as_posix() if summary_rows else None,
                "node_catalog_csv": node_catalog_path.relative_to(REPO_ROOT).as_posix() if all_node_rows else None,
            },
        },
        "ghsa": {
            "raw_files_found": len(ghsa_files),
            "normalized_api_records": sum(1 for r in ghsa_records if r["source"] == "ghsa_api"),
            "huntr_seed_records": sum(1 for r in ghsa_records if r["source"] == "huntr_seed"),
            "parsed_failed": len(ghsa_errors),
            "errors": ghsa_errors,
            "outputs": {
                "ghsa_advisories_jsonl": ghsa_out_path.relative_to(REPO_ROOT).as_posix(),
                "ghsa_advisories_sha256": sha256_file(ghsa_out_path),
            },
        },
    }
    audit_path = REPO_ROOT / "data" / "audit" / "parse_audit_log.json"
    atomic_write_text(audit_path, json.dumps(parse_audit, ensure_ascii=False, indent=2) + "\n")

    # Append Stage 2 entry to living DATA_PIPELINE_LOG.md
    log_path = REPO_ROOT / "data" / "audit" / "DATA_PIPELINE_LOG.md"
    if log_path.exists():
        ai_cat_n = sum(1 for r in parsed_workflows if r.get("is_ai_category"))
        agent_n = sum(1 for r in parsed_workflows if r["screening_flags"]["has_agent_node"])
        pre_n = sum(1 for r in parsed_workflows if r.get("post_v180_sparkle_shock") == 0)
        post_n = sum(1 for r in parsed_workflows if r.get("post_v180_sparkle_shock") == 1)
        fai_n = sum(1 for r in parsed_workflows if r["modality_3_structured"]["metrics"]["uses_from_ai"])
        entry = (
            f"## Stage 2 · Deterministic Trimodal & Panel Processing\n"
            f"- **Window (UTC):** `{started_at}` → `{parse_audit['finished_at_utc']}`\n"
            f"- **Script:** `python3 src/02_parse_trimodal.py` (strictly zero heuristic risk labels `Y`)\n"
            f"- **n8n Parsed:** `{len(parsed_workflows)}/{len(n8n_files)}` (errors=`{len(n8n_errors)}`) · AI Category=`{ai_cat_n}` · AI Agent=`{agent_n}` · Multi-Tool Agent=`{parse_audit['n8n']['multi_tool_agent_count']}` · Uses `$fromAI()`=`{fai_n}`\n"
            f"- **Panel Time Split (`2025-02-17` `v1.80.0` Shock):** Pre=`{pre_n}` · Post=`{post_n}` · Exec Nodes Cataloged=`{len(all_node_rows)}`\n"
            f"- **Outputs:** `data/processed/trimodal_workflows.jsonl` (`sha256:{parse_audit['n8n']['outputs']['trimodal_workflows_sha256'][:16]}...`), `data/processed/workflow_summary.csv` (Panel-ready, 45 columns), `data/processed/node_catalog.csv`, `data/processed/ghsa_advisories.jsonl`\n\n---\n\n"
        )
        with log_path.open("a", encoding="utf-8") as lf:
            lf.write(entry)

    print(f"[DONE] Stage 2 complete.")
    print(f"  n8n parsed : {len(parsed_workflows)}/{len(n8n_files)} (multi-tool agents: {parse_audit['n8n']['multi_tool_agent_count']}, errors: {len(n8n_errors)})")
    print(f"  GHSA parsed: {parse_audit['ghsa']['normalized_api_records']}/{len(ghsa_files)} (+{parse_audit['ghsa']['huntr_seed_records']} huntr seeds)")
    print(f"  Audit log  : {audit_path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
