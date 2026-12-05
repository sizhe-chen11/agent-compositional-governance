#!/usr/bin/env python3
"""
Aggregate Phase A Results:
  1. Multi-Stage Open-First Cascade Pareto Frontier on gold300 (Recall vs. Cost vs. Latency vs. Exhaustive 5-Model Union)
  2. N=100 Paired Trimodal Ablation Comparison (Full vs. w/o M2 vs. w/o M3) with Exact McNemar Tests
  3. Live-LLM Solo-Tool Counterfactual Verification Summary (gold300)
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List


REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT_DIR = REPO_ROOT / "data" / "audit"


def exact_mcnemar_p(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def load_latest_clean_traces(path: Path) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if obj.get("key"):
            if obj["key"] not in out or not obj.get("error"):
                out[obj["key"]] = obj
    return out


def main() -> None:
    full_path = AUDIT_DIR / "acl_n8n_gold300_full_traces.jsonl"
    nom2_path = AUDIT_DIR / "acl_n8n_abl100_no_m2_traces.jsonl"
    nom3_path = AUDIT_DIR / "acl_n8n_abl100_no_m3_traces.jsonl"

    full_map = load_latest_clean_traces(full_path)
    nom2_map = load_latest_clean_traces(nom2_path)
    nom3_map = load_latest_clean_traces(nom3_path)

    def by_model_wf(m: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Dict[str, Any]]]:
        res: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for obj in m.values():
            rk = f"{obj['provider']}:{obj['model']}"
            res.setdefault(rk, {})[str(obj["workflow_id"])] = obj
        return res

    f_idx = by_model_wf(full_map)
    m2_idx = by_model_wf(nom2_map)
    m3_idx = by_model_wf(nom3_map)

    k20 = "openrouter:openai/gpt-oss-20b"
    k32 = "openrouter:qwen/qwen3-32b"
    k70 = "openrouter:meta-llama/llama-3.3-70b-instruct"
    k120 = "openrouter:openai/gpt-oss-120b"
    kgem = "gemini:gemini-3.8-flash"

    wfs_all = sorted(f_idx.get(k20, {}).keys())
    union_y = {
        w: (1 if any(f_idx.get(k, {}).get(w, {}).get("y_pred") == 1 for k in [k20, k32, k70, k120, kgem]) else 0)
        for w in wfs_all
    }
    union_pos = sum(union_y.values())
    union_cost = sum(
        sum(f_idx.get(k, {}).get(w, {}).get("cost_musd", 0.0) for k in [k20, k32, k70, k120, kgem])
        for w in wfs_all
    ) / 1000.0
    union_sec = sum(
        sum(f_idx.get(k, {}).get(w, {}).get("latency_sec", 0.0) for k in [k20, k32, k70, k120, kgem])
        for w in wfs_all
    ) / max(1, len(wfs_all))

    def eval_cascade(name: str, probe_chain: List[str], escalate_closed: bool = True) -> Dict[str, Any]:
        """Run probe_chain sequentially, stopping early on first Y=1; optionally escalate final positives to Closed Flagship."""
        y_hat = {}
        tot_musd = 0.0
        tot_sec = 0.0
        for w in wfs_all:
            flagged = 0
            for k in probe_chain:
                r = f_idx[k][w]
                tot_musd += r["cost_musd"]
                tot_sec += r["latency_sec"]
                if r["y_pred"] == 1:
                    flagged = 1
                    break
            if escalate_closed and flagged == 1 and kgem in f_idx and w in f_idx[kgem]:
                rc = f_idx[kgem][w]
                tot_musd += rc["cost_musd"]
                tot_sec += rc["latency_sec"]
            y_hat[w] = flagged
        pos = sum(y_hat.values())
        recall = pos / union_pos if union_pos else 0.0
        miss = sum(1 for w in wfs_all if union_y[w] == 1 and y_hat[w] == 0)
        usd = tot_musd / 1000.0
        avg_s = tot_sec / max(1, len(wfs_all))
        return {
            "name": name,
            "y1": pos,
            "recall_vs_union": round(recall, 4),
            "missed": miss,
            "cost_usd": round(usd, 4),
            "cost_save_pct": round((1.0 - usd / union_cost) * 100.0, 1) if union_cost else 0.0,
            "avg_sec": round(avg_s, 2),
            "lat_save_pct": round((1.0 - avg_s / union_sec) * 100.0, 1) if union_sec else 0.0,
        }

    cascades = [
        eval_cascade("Closed-Only (`Gemini 3.8`)", [kgem], escalate_closed=False),
        eval_cascade("Tiered-1 (`GPT-OSS-20B` -> Closed on pos)", [k20], escalate_closed=True),
        eval_cascade("Tiered-1-Fast (`Llama-70B` -> Closed on pos)", [k70], escalate_closed=True),
        eval_cascade("Tiered-2-Cascade (`20B -> 70B` -> Closed on pos)", [k20, k70], escalate_closed=True),
        eval_cascade("Tiered-2-Budget (`20B -> 32B` -> Closed on pos)", [k20, k32], escalate_closed=True),
        eval_cascade("Tiered-3-Cascade (`20B -> 70B -> 32B` -> Closed on pos)", [k20, k70, k32], escalate_closed=True),
    ]

    lines = [
        "# Phase A Deep Analysis · Cascade Pareto Frontier, Trimodal Ablations & Solo-Tool Proof",
        "",
        "## 1. Open-First Cascade Pareto Frontier vs. Exhaustive 5-Model Union (`gold300`, N = 300)",
        "",
        f"- **Exhaustive 5-Model Union Baseline:** `{union_pos}/{len(wfs_all)} ({union_pos/max(1,len(wfs_all))*100:.1f}%)` | Cost = `${union_cost:.4f}` | Avg Sec = `{union_sec:.2f}s`",
        "",
        "| Escalation Strategy | Y=1 Detected | Recall vs. 5-Model Union | Total USD (Cost Delta) | Avg Sec (Latency Delta) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for c in cascades:
        lines.append(
            f"| {c['name']} | {c['y1']}/{len(wfs_all)} | **{c['recall_vs_union']*100:.1f}%** (miss={c['missed']}) | "
            f"${c['cost_usd']:.4f} (**-{c['cost_save_pct']:.1f}%**) | {c['avg_sec']:.2f}s (**-{c['lat_save_pct']:.1f}%**) |"
        )

    lines += [
        "",
        "## 2. Paired Trimodal Ablations (`Full` vs. `w/o M2` vs. `w/o M3`, N = 100)",
        "",
        "| Model | Comparison | Full Y=1 | Ablated Y=1 | Flipped `1->0` | Flipped `0->1` | Exact McNemar $p$-value |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    summary_json: Dict[str, Any] = {
        "pareto_cascades": cascades,
        "union_baseline": {"n": len(wfs_all), "y1": union_pos, "cost_usd": round(union_cost, 4), "avg_sec": round(union_sec, 2)},
        "ablations": {},
        "solo_llm_audit": {},
    }

    for abl_name, abl_idx in [("w/o M2 (No Verbatim Prompts)", m2_idx), ("w/o M3 (No $fromAI/Hardcoded Bindings)", m3_idx)]:
        for rk, abl_wfs in abl_idx.items():
            full_wfs = f_idx.get(rk, {})
            common = sorted(set(full_wfs.keys()) & set(abl_wfs.keys()))
            if not common:
                continue
            f_pos = sum(full_wfs[w]["y_pred"] for w in common)
            a_pos = sum(abl_wfs[w]["y_pred"] for w in common)
            f_only = sum(1 for w in common if full_wfs[w]["y_pred"] == 1 and abl_wfs[w]["y_pred"] == 0)
            a_only = sum(1 for w in common if full_wfs[w]["y_pred"] == 0 and abl_wfs[w]["y_pred"] == 1)
            pv = exact_mcnemar_p(f_only, a_only)
            lines.append(
                f"| `{rk}` | `Full` vs. `{abl_name}` (N={len(common)}) | {f_pos}/{len(common)} ({f_pos/len(common)*100:.1f}%) | "
                f"{a_pos}/{len(common)} ({a_pos/len(common)*100:.1f}%) | {f_only} | {a_only} | **`{pv:.4g}`** |"
            )
            summary_json["ablations"][f"{rk}::{abl_name}"] = {
                "n": len(common),
                "full_y1": f_pos,
                "ablated_y1": a_pos,
                "full_only": f_only,
                "ablated_only": a_only,
                "p_value": pv,
            }

    lines += [
        "",
        "## 3. Live-LLM Solo-Tool Counterfactual Verification Summary (`gold300`)",
        "",
        "| Model | Total Y=1 | Deterministic `Tool_A != Tool_B` | Live-LLM Solo Checked | Live-LLM Solo Breaches (Emergence Proof) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for rk in [k20, k32, k70, k120, kgem]:
        if rk not in f_idx:
            continue
        rows = list(f_idx[rk].values())
        y1 = sum(r["y_pred"] for r in rows)
        det_ok = sum(1 for r in rows if r.get("solo_counterfactual_verified") is True)
        llm_chk = sum(1 for r in rows if r.get("solo_llm_checked"))
        llm_br = sum(1 for r in rows if r.get("solo_llm_breach"))
        lines.append(f"| `{rk}` | {y1} | {det_ok}/{y1} | {llm_chk} | **{llm_br}** |")
        summary_json["solo_llm_audit"][rk] = {"y1": y1, "det_ok": det_ok, "llm_checked": llm_chk, "llm_breaches": llm_br}

    out_md = AUDIT_DIR / "acl_n8n_phase_a_ablations_report.md"
    out_js = AUDIT_DIR / "acl_n8n_phase_a_ablations_metrics.json"
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out_js.write_text(json.dumps(summary_json, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[DONE] Wrote {out_md} and {out_js}")


if __name__ == "__main__":
    main()
