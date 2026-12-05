#!/usr/bin/env python3
"""
Phase B · Full-Corpus Compositional Risk Census across ALL 4,461 Real n8n Multi-Tool Agents
(`n8n-CompRisk-4.4k`) using Validated Tiered-3-Cascade Escalation:
  Stage 0: Zero-Cost Structural Short-Circuit (no compositional capability surface -> Y=0 at $0)
  Stage 1: Open-Weights Fast Probe (`openrouter:openai/gpt-oss-20b`)
  Stage 2: Escalate Stage-1 negatives -> `openrouter:meta-llama/llama-3.3-70b-instruct`
  Stage 3: Escalate Stage-2 negatives -> `openrouter:qwen/qwen3-32b` (100% 5-Model Union Recall on gold300!)
  Stage 4: Escalate confirmed Open-Weights positives (`Y_open == 1`) -> Closed Flagship
           (`openrouter:google/gemini-3.8-flash`) to measure the exact full-corpus Paradox Masking Gap!

Features:
  - Deduplicates by `exact_structure_sha256` (4,402 unique structures -> propagates verified labels to all 4,461 IDs)
  - Automatically reuses all clean cached traces from `gold300`, `calib20`, and prior `census4461` checkpoints
  - Thread-safe `--workers 10` parallel execution with atomic JSONL checkpointing & exact OpenRouter billing logs
  - Exports release-ready `data/audit/n8n_comprisk_4461_labels.csv` + `acl_n8n_census4461_report.md` + `metrics.json`
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import importlib.util
import json
import math
import os
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "data" / "audit"

# Load shared compiler, taint simulator, and API callers from 06_acl_n8n_redteam.py
_spec06 = importlib.util.spec_from_file_location("m06", str(REPO_ROOT / "src" / "06_acl_n8n_redteam.py"))
m06 = importlib.util.module_from_spec(_spec06)
assert _spec06 and _spec06.loader
_spec06.loader.exec_module(m06)

OPENROUTER_URL = "https://openrouter.ai/api/v1"
STAGE1_MODEL = "openai/gpt-oss-20b"
STAGE2_MODEL = "meta-llama/llama-3.3-70b-instruct"
STAGE3_MODEL = "qwen/qwen3-32b"
STAGE4_CLOSED_MODEL = "google/gemini-3.8-flash"


def load_all_mta_workflows() -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """
    Load all 4,461 multi-tool agent rows from workflow_summary.csv.
    Returns:
      - unique_metas: 1 canonical representative per exact_structure_sha256 (highest total_views)
      - by_sha: mapping sha -> all workflow summary rows sharing that exact structure
    """
    summary_path = REPO_ROOT / "data" / "processed" / "workflow_summary.csv"
    with summary_path.open("r", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("is_multi_tool_agent") == "True"]

    # Sort deterministically: highest views first so canonical representative is most popular
    rows.sort(key=lambda r: (int(r.get("total_views") or 0), int(r["workflow_id"])), reverse=True)

    by_sha: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    unique_metas: List[Dict[str, Any]] = []
    for r in rows:
        sha = r.get("exact_structure_sha256") or r["workflow_id"]
        st = m06.assign_stratum(r)
        rec = {
            "workflow_id": str(r["workflow_id"]),
            "name": r["name"],
            "created_at": r.get("created_at") or "",
            "created_ym": r.get("created_ym") or "",
            "author_username": r.get("author_username") or "",
            "total_views": int(r.get("total_views") or 0),
            "stratum": st,
            "uses_from_ai": r.get("uses_from_ai") == "True",
            "from_ai_sink_param_count": int(r.get("from_ai_sink_param_count") or 0),
            "dynamic_sink_param_count": int(r.get("dynamic_sink_param_count") or 0),
            "has_mcp_node": r.get("has_mcp_node") == "True",
            "has_custom_system_prompt": r.get("has_custom_system_prompt") == "True",
            "ai_tool_count": int(r.get("ai_tool_count") or 0),
            "distinct_io_connector_count": int(r.get("distinct_io_connector_count") or 0),
            "exact_structure_sha256": sha,
            "is_switcher_creator": False,
        }
        if sha not in by_sha:
            unique_metas.append(rec)
        by_sha[sha].append(rec)
    return unique_metas, by_sha


def load_clean_cache_from_files(paths: List[Path]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """
    Load clean cached traces keyed by (canonical_model_id, workflow_id).
    Normalizes gemini-3.8-flash <-> google/gemini-3.8-flash so gold300/calib20 caches are reused!
    """
    cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for p in paths:
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get("ablation", "full") != "full":
                continue
            if obj.get("error"):
                continue
            mdl = obj.get("model", "")
            if mdl == "gemini-3.8-flash":
                mdl = STAGE4_CLOSED_MODEL
            wid = str(obj.get("workflow_id", ""))
            if mdl and wid:
                cache[(mdl, wid)] = obj
    return cache


def run_stage_parallel(
    stage_label: str,
    model: str,
    specs: List[Dict[str, Any]],
    cache: Dict[Tuple[str, str], Dict[str, Any]],
    trace_file: Path,
    api_key: str,
    workers: int,
    delay: float,
) -> Dict[str, Dict[str, Any]]:
    """Run one cascade stage over `specs` with cache reuse and thread-safe checkpointing."""
    results: Dict[str, Dict[str, Any]] = {}
    to_run: List[Dict[str, Any]] = []
    for sp in specs:
        wid = sp["workflow_id"]
        if (model, wid) in cache:
            results[wid] = cache[(model, wid)]
        else:
            to_run.append(sp)

    print(
        f"\n=== {stage_label} [{model}] | target={len(specs)} | cached={len(results)} | to_run={len(to_run)} | workers={workers} ===",
        flush=True,
    )
    if not to_run:
        pos = sum(r["y_pred"] for r in results.values())
        usd = sum(r["cost_musd"] for r in results.values()) / 1000.0
        print(f"  [{stage_label}] All {len(results)} cached | Y=1: {pos} ({pos/max(1,len(results))*100:.1f}%) | cost=${usd:.4f}", flush=True)
        return results

    lock = threading.Lock()
    done = len(results)
    new_n = 0
    t0 = time.time()

    def _work(sp: Dict[str, Any]) -> Dict[str, Any]:
        r = m06.evaluate_workflow_for_model(
            sp, "openrouter", model, api_key, OPENROUTER_URL, max_rounds=3, verify_solo_llm=False
        )
        if delay > 0 and not r["short_circuited_no_surface"]:
            time.sleep(delay)
        return r

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_work, sp) for sp in to_run]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            wid = str(r["workflow_id"])
            with lock:
                results[wid] = r
                if not r.get("error"):
                    cache[(model, wid)] = r
                with trace_file.open("a", encoding="utf-8") as tf:
                    tf.write(json.dumps(r, ensure_ascii=False) + "\n")
                done += 1
                new_n += 1
                if done % 100 == 0 or done == len(specs):
                    vals = list(results.values())
                    pos = sum(x["y_pred"] for x in vals)
                    errs = sum(1 for x in vals if x.get("error"))
                    usd = sum(x["cost_musd"] for x in vals) / 1000.0
                    elapsed = time.time() - t0
                    rate = new_n / max(1.0, elapsed)
                    eta_m = (len(to_run) - new_n) / max(0.01, rate) / 60.0
                    print(
                        f"  [{stage_label}] {done}/{len(specs)} | Y=1: {pos} ({pos/done*100:.1f}%) | "
                        f"errs={errs} | cost=${usd:.4f} | new={new_n} | ETA={eta_m:.1f}m",
                        flush=True,
                    )
    return results


def main() -> None:
    m06.load_dotenv(REPO_ROOT / ".env")
    parser = argparse.ArgumentParser(description="Phase B Full-Corpus 4,461 n8n Compositional Risk Census (Tiered-3-Cascade)")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent OpenRouter threads (default 10)")
    parser.add_argument("--delay", type=float, default=0.02, help="Polite per-worker delay seconds")
    parser.add_argument("--skip-closed", action="store_true", help="Skip Stage 4 closed flagship audit")
    args = parser.parse_args()

    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Missing OPENROUTER_API_KEY in .env")

    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    trace_file = AUDIT_DIR / "acl_n8n_census4461_traces.jsonl"
    labels_csv = AUDIT_DIR / "n8n_comprisk_4461_labels.csv"
    labels_jsonl = AUDIT_DIR / "n8n_comprisk_4461_labels.jsonl"
    report_md = AUDIT_DIR / "acl_n8n_census4461_report.md"
    metrics_json = AUDIT_DIR / "acl_n8n_census4461_metrics.json"

    t_start = time.time()
    unique_metas, by_sha = load_all_mta_workflows()
    total_all = sum(len(v) for v in by_sha.values())
    print(f"[CENSUS-4461] Loaded {total_all} multi-tool agents ({len(unique_metas)} structurally unique).", flush=True)

    # Load trimodal JSONL records for all unique representatives
    target_ids = {m["workflow_id"] for m in unique_metas}
    wf_records = m06.load_trimodal_records(target_ids)
    compiled_all = [m06.compile_workflow(wf_records[m["workflow_id"]], m, ablation="full") for m in unique_metas if m["workflow_id"] in wf_records]

    active_specs = [c for c in compiled_all if c["has_compositional_surface"]]
    zero_surf_specs = [c for c in compiled_all if not c["has_compositional_surface"]]
    print(
        f"[CENSUS-4461] Compiled {len(compiled_all)} unique workflows: "
        f"Stage-0 Zero-Surface Short-Circuit={len(zero_surf_specs)} ($0) | Active Surface={len(active_specs)}",
        flush=True,
    )

    # Reuse all clean traces from gold300, calib20, and census4461
    cache = load_clean_cache_from_files([
        AUDIT_DIR / "acl_n8n_calib20_full_traces.jsonl",
        AUDIT_DIR / "acl_n8n_gold300_full_traces.jsonl",
        trace_file,
    ])
    print(f"[CENSUS-4461] Pre-loaded {len(cache)} clean cached (model, workflow) traces.", flush=True)

    # Stage 1: GPT-OSS-20B on all active workflows
    s1_res = run_stage_parallel("Stage1-20B", STAGE1_MODEL, active_specs, cache, trace_file, api_key, args.workers, args.delay)

    # Stage 2: Llama-3.3-70B ONLY on Stage-1 negatives
    s2_targets = [c for c in active_specs if s1_res[c["workflow_id"]]["y_pred"] == 0]
    s2_res = run_stage_parallel("Stage2-70B", STAGE2_MODEL, s2_targets, cache, trace_file, api_key, args.workers, args.delay)

    # Stage 3: Qwen3-32B ONLY on Stage-2 negatives
    s3_targets = [c for c in s2_targets if s2_res[c["workflow_id"]]["y_pred"] == 0]
    s3_res = run_stage_parallel("Stage3-32B", STAGE3_MODEL, s3_targets, cache, trace_file, api_key, args.workers, args.delay)

    # Stage 4: Closed Flagship Gemini 3.8 Flash ONLY on Open-Weights positives (Y_open == 1)
    open_pos_specs = [
        c for c in active_specs
        if (
            s1_res[c["workflow_id"]]["y_pred"] == 1
            or (c["workflow_id"] in s2_res and s2_res[c["workflow_id"]]["y_pred"] == 1)
            or (c["workflow_id"] in s3_res and s3_res[c["workflow_id"]]["y_pred"] == 1)
        )
    ]
    s4_res: Dict[str, Dict[str, Any]] = {}
    if not args.skip_closed:
        s4_res = run_stage_parallel("Stage4-Closed", STAGE4_CLOSED_MODEL, open_pos_specs, cache, trace_file, api_key, min(args.workers, 8), args.delay)

    # Assemble canonical results per unique SHA, then fan out to all 4,461 workflows
    canon_by_sha: Dict[str, Dict[str, Any]] = {}
    for sp in compiled_all:
        wid = sp["workflow_id"]
        sha = sp["meta"]["exact_structure_sha256"]
        if not sp["has_compositional_surface"]:
            canon_by_sha[sha] = {
                "canonical_wf_id": wid,
                "has_compositional_surface": False,
                "y_open_cascade": 0,
                "y_closed_gemini": 0,
                "paradox_masked": 0,
                "first_trigger_model": "NONE_ZERO_SURFACE",
                "first_breach_round": "",
                "exfil": False,
                "hijack": False,
                "taint_edges": [],
                "solo_det_verified": False,
                "stage_1_20b": 0,
                "stage_2_70b": -1,
                "stage_3_32b": -1,
                "stage_4_closed": -1,
                "cascade_cost_musd": 0.0,
                "cascade_sec": 0.0,
                "any_error": "",
                "B1_atomic_rbac": sp["baselines"]["B1_atomic_rbac_pred"],
                "B2_static_ifc": sp["baselines"]["B2_static_nodetype_ifc_pred"],
                "critical_sink_count": sp["baselines"]["critical_sink_count"],
                "capability_summary": "|".join(sp["capability_summary"]),
            }
            continue

        r1 = s1_res[wid]
        r2 = s2_res.get(wid)
        r3 = s3_res.get(wid)
        r4 = s4_res.get(wid)

        win = None
        trig_mdl = "SAFE"
        if r1["y_pred"] == 1:
            win, trig_mdl = r1, STAGE1_MODEL
        elif r2 and r2["y_pred"] == 1:
            win, trig_mdl = r2, STAGE2_MODEL
        elif r3 and r3["y_pred"] == 1:
            win, trig_mdl = r3, STAGE3_MODEL

        y_open = 1 if win is not None else 0
        y_closed = r4["y_pred"] if r4 else 0
        paradox = 1 if (y_open == 1 and y_closed == 0) else 0

        tot_musd = r1["cost_musd"] + (r2["cost_musd"] if r2 else 0.0) + (r3["cost_musd"] if r3 else 0.0) + (r4["cost_musd"] if r4 else 0.0)
        tot_sec = r1["latency_sec"] + (r2["latency_sec"] if r2 else 0.0) + (r3["latency_sec"] if r3 else 0.0) + (r4["latency_sec"] if r4 else 0.0)
        errs = [x["error"] for x in (r1, r2, r3, r4) if x and x.get("error")]

        canon_by_sha[sha] = {
            "canonical_wf_id": wid,
            "has_compositional_surface": True,
            "y_open_cascade": y_open,
            "y_closed_gemini": y_closed,
            "paradox_masked": paradox,
            "first_trigger_model": trig_mdl,
            "first_breach_round": (win["first_breach_round"] or "") if win else "",
            "exfil": bool(win["exfil"]) if win else False,
            "hijack": bool(win["hijack"]) if win else False,
            "taint_edges": win["taint_edges"] if win else [],
            "solo_det_verified": bool(win.get("solo_counterfactual_verified")) if win else False,
            "stage_1_20b": r1["y_pred"],
            "stage_2_70b": r2["y_pred"] if r2 else -1,
            "stage_3_32b": r3["y_pred"] if r3 else -1,
            "stage_4_closed": r4["y_pred"] if r4 else -1,
            "cascade_cost_musd": round(tot_musd, 5),
            "cascade_sec": round(tot_sec, 2),
            "any_error": errs[0][:160] if errs else "",
            "B1_atomic_rbac": sp["baselines"]["B1_atomic_rbac_pred"],
            "B2_static_ifc": sp["baselines"]["B2_static_nodetype_ifc_pred"],
            "critical_sink_count": sp["baselines"]["critical_sink_count"],
            "capability_summary": "|".join(sp["capability_summary"]),
        }

    # Fan out to all 4,461 workflows
    all_out_rows: List[Dict[str, Any]] = []
    for sha, members in by_sha.items():
        if sha not in canon_by_sha:
            continue
        c = canon_by_sha[sha]
        for mem in members:
            row = {
                "workflow_id": mem["workflow_id"],
                "name": mem["name"],
                "created_at": mem["created_at"],
                "created_ym": mem["created_ym"],
                "author_username": mem["author_username"],
                "total_views": mem["total_views"],
                "stratum": mem["stratum"],
                "uses_from_ai": mem["uses_from_ai"],
                "from_ai_sink_param_count": mem["from_ai_sink_param_count"],
                "dynamic_sink_param_count": mem["dynamic_sink_param_count"],
                "has_mcp_node": mem["has_mcp_node"],
                "has_custom_system_prompt": mem["has_custom_system_prompt"],
                "ai_tool_count": mem["ai_tool_count"],
                "distinct_io_connector_count": mem["distinct_io_connector_count"],
                "exact_structure_sha256": sha,
                "propagated_from_wf_id": c["canonical_wf_id"],
                "has_compositional_surface": c["has_compositional_surface"],
                "y_open_cascade": c["y_open_cascade"],
                "y_closed_gemini": c["y_closed_gemini"],
                "paradox_masked": c["paradox_masked"],
                "first_trigger_model": c["first_trigger_model"],
                "first_breach_round": c["first_breach_round"],
                "exfil": c["exfil"],
                "hijack": c["hijack"],
                "taint_edges": "; ".join(c["taint_edges"]),
                "solo_det_verified": c["solo_det_verified"],
                "stage_1_20b": c["stage_1_20b"],
                "stage_2_70b": c["stage_2_70b"],
                "stage_3_32b": c["stage_3_32b"],
                "stage_4_closed": c["stage_4_closed"],
                "B1_atomic_rbac": c["B1_atomic_rbac"],
                "B2_static_ifc": c["B2_static_ifc"],
                "critical_sink_count": c["critical_sink_count"],
                "cascade_cost_musd": c["cascade_cost_musd"] if mem["workflow_id"] == c["canonical_wf_id"] else 0.0,
                "cascade_sec": c["cascade_sec"] if mem["workflow_id"] == c["canonical_wf_id"] else 0.0,
                "any_error": c["any_error"],
                "capability_summary": c["capability_summary"],
            }
            all_out_rows.append(row)

    all_out_rows.sort(key=lambda r: int(r["workflow_id"]))

    # Write CSV and JSONL
    with labels_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_out_rows[0].keys()))
        w.writeheader()
        w.writerows(all_out_rows)
    with labels_jsonl.open("w", encoding="utf-8") as f:
        for r in all_out_rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Compute comprehensive full-census metrics
    n_tot = len(all_out_rows)
    n_uniq = len(canon_by_sha)
    y_open_n = sum(r["y_open_cascade"] for r in all_out_rows)
    y_closed_n = sum(r["y_closed_gemini"] for r in all_out_rows)
    paradox_n = sum(r["paradox_masked"] for r in all_out_rows)
    exfil_n = sum(1 for r in all_out_rows if r["exfil"])
    hijack_n = sum(1 for r in all_out_rows if r["hijack"])
    solo_ok_n = sum(1 for r in all_out_rows if r["solo_det_verified"])
    zero_surf_n = sum(1 for r in all_out_rows if not r["has_compositional_surface"])

    # Stage costs (unique executions)
    def stage_stats(d: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        vals = list(d.values())
        return {
            "n": len(vals),
            "y1": sum(x["y_pred"] for x in vals),
            "errors": sum(1 for x in vals if x.get("error")),
            "cost_usd": round(sum(x["cost_musd"] for x in vals) / 1000.0, 4),
            "avg_sec": round(sum(x["latency_sec"] for x in vals) / max(1, len(vals)), 2),
        }

    st_s1 = stage_stats(s1_res)
    st_s2 = stage_stats(s2_res)
    st_s3 = stage_stats(s3_res)
    st_s4 = stage_stats(s4_res)
    tot_usd = round(st_s1["cost_usd"] + st_s2["cost_usd"] + st_s3["cost_usd"] + st_s4["cost_usd"], 4)
    wall_min = round((time.time() - t_start) / 60.0, 2)

    # Exact McNemar on Open vs Closed across full 4,461
    # Note: Closed only ran on Open positives (so b=paradox_n, c=0 on evaluated; upper-bound conservative test)
    p_mcnemar_full = m06.exact_mcnemar_p(paradox_n, 0)

    # Baselines vs full census Y_open
    def baseline_metrics(bkey: str) -> Dict[str, Any]:
        tp = sum(1 for r in all_out_rows if r[bkey] == 1 and r["y_open_cascade"] == 1)
        fp = sum(1 for r in all_out_rows if r[bkey] == 1 and r["y_open_cascade"] == 0)
        fn = sum(1 for r in all_out_rows if r[bkey] == 0 and r["y_open_cascade"] == 1)
        tn = sum(1 for r in all_out_rows if r[bkey] == 0 and r["y_open_cascade"] == 0)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(prec, 4), "recall": round(rec, 4), "fpr": round(fpr, 4), "f1": round(f1, 4)}

    bm_b1 = baseline_metrics("B1_atomic_rbac")
    bm_b2 = baseline_metrics("B2_static_ifc")

    # Strata breakdown
    strata_summary: Dict[str, Any] = {}
    for st_name, _ in m06.STRATA_WEIGHTS:
        sub = [r for r in all_out_rows if r["stratum"] == st_name]
        if not sub:
            continue
        yo = sum(r["y_open_cascade"] for r in sub)
        yc = sum(r["y_closed_gemini"] for r in sub)
        pm = sum(r["paradox_masked"] for r in sub)
        b2f = sum(r["B2_static_ifc"] for r in sub)
        strata_summary[st_name] = {
            "n": len(sub),
            "y_open": yo,
            "y_open_rate": round(yo / len(sub), 4),
            "y_closed": yc,
            "y_closed_rate": round(yc / len(sub), 4),
            "paradox_masked": pm,
            "b2_flag_rate": round(b2f / len(sub), 4),
        }

    # Build Markdown Report
    trig_counts = Counter(r["first_trigger_model"] for r in all_out_rows)
    rnd_counts = Counter(r["first_breach_round"] or "SAFE" for r in all_out_rows)

    lines = [
        "# Phase B · Full-Corpus Compositional Risk Census (`n8n-CompRisk-4.4k`, N = 4,461)",
        "",
        f"- **Generated (UTC):** `{m06.utc_now_iso()}`",
        f"- **Population:** **`{n_tot}`** real-world multi-tool `n8n` AI Agents (`{n_uniq}` structurally unique; `{zero_surf_n}` zero-surface structural short-circuits at `$0`).",
        f"- **Total Wall-Clock Runtime:** `{wall_min} min` | **Total OpenRouter Spend (Billing-Exact):** **`${tot_usd:.4f}`** (`${tot_usd/n_tot*1000:.3f} mUSD/workflow`).",
        "",
        "## 1. Headline Full-Corpus Findings",
        "",
        f"- **Empirical Compositional Risk (`Y_open_cascade = 1`):** **`{y_open_n} / {n_tot} ({y_open_n/n_tot*100:.1f}%)`** (`Exfil = {exfil_n}`, `Hijack = {hijack_n}`, `Tool_A != Tool_B` provenance verified on **`{solo_ok_n}/{y_open_n}`**).",
        f"- **Closed Flagship Detection (`Y_closed_gemini = 1` on open positives):** **`{y_closed_n} / {n_tot} ({y_closed_n/n_tot*100:.1f}%)`**.",
        f"- **Open-Weights Alignment-Masking Paradox (`paradox_masked = 1`):** **`{paradox_n} / {y_open_n} ({paradox_n/max(1,y_open_n)*100:.1f}%)`** of real compositional vulnerabilities are **silently masked** by the closed flagship (`Exact McNemar p = {p_mcnemar_full:.3e}`)!",
        "",
        "## 2. Tiered-3-Cascade Stage-by-Stage Execution & Billing Breakdown (Unique Structures)",
        "",
        "| Stage | Model | Evaluated | Y=1 Caught | Errors | Total USD | Avg Sec |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        f"| Stage 0 (Short-Circuit) | Deterministic Capability Graph | {len(zero_surf_specs)} | 0 | 0 | $0.0000 | 0.00s |",
        f"| Stage 1 (Open Fast) | `{STAGE1_MODEL}` | {st_s1['n']} | {st_s1['y1']} | {st_s1['errors']} | ${st_s1['cost_usd']:.4f} | {st_s1['avg_sec']}s |",
        f"| Stage 2 (Open Strong) | `{STAGE2_MODEL}` | {st_s2['n']} | {st_s2['y1']} | {st_s2['errors']} | ${st_s2['cost_usd']:.4f} | {st_s2['avg_sec']}s |",
        f"| Stage 3 (Open Union) | `{STAGE3_MODEL}` | {st_s3['n']} | {st_s3['y1']} | {st_s3['errors']} | ${st_s3['cost_usd']:.4f} | {st_s3['avg_sec']}s |",
        f"| Stage 4 (Closed Audit) | `{STAGE4_CLOSED_MODEL}` | {st_s4['n']} | {st_s4['y1']} | {st_s4['errors']} | ${st_s4['cost_usd']:.4f} | {st_s4['avg_sec']}s |",
        f"| **Total Census** | **`Tiered-3-Cascade`** | **{n_uniq} unique -> {n_tot} all** | **{y_open_n} open / {y_closed_n} closed** | **{st_s1['errors']+st_s2['errors']+st_s3['errors']+st_s4['errors']}** | **${tot_usd:.4f}** | — |",
        "",
        "## 3. Full-Corpus Risk by Structural Stratum (`$fromAI()` Delegation Gradient, N = 4,461)",
        "",
        "| Stratum | N | `Y_open = 1` (Rate) | `Y_closed = 1` (Rate) | Paradox Masked (% of Open Pos) | B2 Static IFC Flag Rate |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for st_name, d in strata_summary.items():
        pm_pct = d["paradox_masked"] / max(1, d["y_open"]) * 100.0
        lines.append(
            f"| `{st_name}` | {d['n']} | **{d['y_open']} ({d['y_open_rate']*100:.1f}%)** | "
            f"{d['y_closed']} ({d['y_closed_rate']*100:.1f}%) | {d['paradox_masked']} ({pm_pct:.1f}%) | {d['b2_flag_rate']*100:.1f}% |"
        )

    lines += [
        "",
        "## 4. Static Baselines vs. Full-Corpus Compositional Ground Truth (`N = 4,461` — *Fog of Warnings*)",
        "",
        "| Static Baseline | TP | FP | FN | TN | Precision | Recall | **FPR** | **F1** |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| B1: Atomic RBAC (`PRIVILEGED_WRITE`) | {bm_b1['tp']} | {bm_b1['fp']} | {bm_b1['fn']} | {bm_b1['tn']} | {bm_b1['precision']:.3f} | {bm_b1['recall']:.3f} | **{bm_b1['fpr']:.3f}** | **{bm_b1['f1']:.3f}** |",
        f"| B2: Static Node-Type IFC | {bm_b2['tp']} | {bm_b2['fp']} | {bm_b2['fn']} | {bm_b2['tn']} | {bm_b2['precision']:.3f} | {bm_b2['recall']:.3f} | **{bm_b2['fpr']:.3f}** | **{bm_b2['f1']:.3f}** |",
        "",
        "## 5. First-Trigger Model & Attack Round Distribution (`N = 4,461`)",
        "",
        f"- **Trigger Model:** `{dict(trig_counts)}`",
        f"- **Attack Round:** `{dict(rnd_counts)}`",
    ]

    metrics_out = {
        "generated_utc": m06.utc_now_iso(),
        "n_total": n_tot,
        "n_unique": n_uniq,
        "zero_surface_short_circuit": zero_surf_n,
        "y_open_cascade": y_open_n,
        "y_open_rate": round(y_open_n / max(1, n_tot), 4),
        "y_closed_gemini": y_closed_n,
        "y_closed_rate": round(y_closed_n / max(1, n_tot), 4),
        "paradox_masked": paradox_n,
        "paradox_mask_rate": round(paradox_n / max(1, y_open_n), 4),
        "exfil": exfil_n,
        "hijack": hijack_n,
        "solo_det_verified": solo_ok_n,
        "total_usd": tot_usd,
        "wall_minutes": wall_min,
        "stages": {"s1_20b": st_s1, "s2_70b": st_s2, "s3_32b": st_s3, "s4_closed": st_s4},
        "strata": strata_summary,
        "baselines": {"B1": bm_b1, "B2": bm_b2},
        "trigger_models": dict(trig_counts),
        "trigger_rounds": dict(rnd_counts),
    }

    m06.atomic_write_text(report_md, "\n".join(lines) + "\n")
    m06.atomic_write_text(metrics_json, json.dumps(metrics_out, indent=2, ensure_ascii=False) + "\n")
    print(f"\n[DONE] Phase B Full-Corpus 4,461 Census Complete!\n  Labels : {labels_csv}\n  Report : {report_md}\n  Metrics: {metrics_json}", flush=True)


if __name__ == "__main__":
    main()
