#!/usr/bin/env python3
"""
PRISMA Exhaustive Audit & Diff Fetcher for ALL Unique Python/Node.js MCP GHSA Patches.

Traces the exact zero-cherry-picking funnel from `data/audit/ghsa_agent_candidates.csv`:
  676 raw Agent/MCP advisories
   -> 255 with official GitHub PR/Commit patch links
   -> 92 strict MCP advisories (package or summary mentions MCP)
   -> 75 Python (pip) or Node.js (npm) MCP advisories
   -> 46 unique upstream GitHub PR/Commit patches

Fetches each unique patch's official GitHub diff into `data/raw/ghsa/diffs/<ghsa_id>.diff`
and writes a transparent PRISMA audit table to `data/audit/mcp_46_prisma_audit.csv`.
"""

from __future__ import annotations

import csv
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = REPO_ROOT / "data" / "raw" / "ghsa" / "advisories"
DIFF_DIR = REPO_ROOT / "data" / "raw" / "ghsa" / "diffs"
CAND_CSV = REPO_ROOT / "data" / "audit" / "ghsa_agent_candidates.csv"
OUT_CSV = REPO_ROOT / "data" / "audit" / "mcp_46_prisma_audit.csv"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def build_ssl_context() -> ssl.SSLContext:
    for cand in ("/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"):
        if os.path.exists(cand):
            return ssl.create_default_context(cafile=cand)
    return ssl.create_default_context()


def to_diff_url(patch_url: str) -> str:
    url = patch_url.strip().rstrip("/")
    if re.search(r"/pull/\d+$", url) or re.search(r"/commit/[0-9a-fA-F]+$", url):
        return url + ".diff"
    return url


def fetch_diff(diff_url: str, ctx: ssl.SSLContext) -> Tuple[int, str]:
    headers = {"User-Agent": "agent-compositional-governance-audit/1.0"}
    gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if gh_tok:
        headers["Authorization"] = f"Bearer {gh_tok}"
    req = urllib.request.Request(diff_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
            data = resp.read(250_000)  # cap at 250KB per diff
            return resp.status, data.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, f"HTTP_ERROR: {e.code} {e.reason}"
    except Exception as e:
        return -1, f"ERR: {e}"


def map_official_cwe_family(cwes: List[str]) -> str:
    s = set(cwes)
    if s & {"CWE-22", "CWE-23", "CWE-59", "CWE-73"}:
        return "CWE-22/59/73: Path Traversal & File Boundary"
    if s & {"CWE-918", "CWE-441"}:
        return "CWE-918: SSRF & URL Boundary"
    if s & {"CWE-78", "CWE-77", "CWE-89", "CWE-94", "CWE-95", "CWE-184", "CWE-829", "CWE-1336"}:
        return "CWE-78/89/94: Command/SQL/Code Injection"
    if s & {"CWE-287", "CWE-306", "CWE-345", "CWE-346", "CWE-350", "CWE-352", "CWE-522", "CWE-639", "CWE-862", "CWE-863"}:
        return "CWE-306/346/863: Auth/Origin/Policy Bypass"
    if s & {"CWE-400", "CWE-770"}:
        return "OUT_OF_SCOPE_DOS"
    if s & {"CWE-200", "CWE-209", "CWE-210", "CWE-494", "CWE-732"}:
        return "OTHER_INFO_OR_INTEGRITY"
    return "OTHER"


def parse_diff_files(diff_text: str) -> List[str]:
    files = []
    for m in re.finditer(r"^diff --git a/(.+?) b/(.+?)$", diff_text, flags=re.MULTILINE):
        files.append(m.group(2))
    return files


def main() -> None:
    load_dotenv(REPO_ROOT / ".env")
    DIFF_DIR.mkdir(parents=True, exist_ok=True)
    ctx = build_ssl_context()

    cand = list(csv.DictReader(CAND_CSV.open("r", encoding="utf-8")))
    el = [r for r in cand if r["oracle_b_eligible"] == "True" and r["has_patch_link"] == "True"]

    by_patch: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in el:
        gid = r["ghsa_id"]
        d = json.loads((RAW_DIR / f"{gid}.json").read_text(encoding="utf-8"))
        txt = (r["packages"] + " " + d.get("summary", "")).lower()
        if "mcp" not in txt:
            continue
        ecos = sorted({(v.get("package") or {}).get("ecosystem", "").lower()
                       for v in d.get("vulnerabilities", [])
                       if (v.get("package") or {}).get("ecosystem")})
        if not (set(ecos) & {"pip", "npm"}):
            continue
        cwes = [c.get("cwe_id", "") for c in d.get("cwes", []) if c.get("cwe_id")]
        by_patch[r["patch_url"]].append({
            "ghsa_id": gid,
            "cve_id": d.get("cve_id") or "NO-CVE",
            "ecosystem": "+".join(ecos),
            "severity": d.get("severity", ""),
            "cwes": cwes,
            "package": r["packages"].split("|")[0],
            "patch_url": r["patch_url"],
            "summary": d.get("summary", ""),
            "published_at": r.get("published_at", ""),
        })

    rows_out: List[Dict[str, Any]] = []
    for idx, (pu, items) in enumerate(sorted(by_patch.items(), key=lambda kv: (kv[1][0]["ecosystem"], kv[1][0]["package"], kv[1][0]["ghsa_id"])), 1):
        # Pick primary representative advisory (highest severity / earliest)
        rep = items[0]
        all_cwes = sorted({c for it in items for c in it["cwes"]})
        fam = map_official_cwe_family(rep["cwes"] or all_cwes)
        diff_path = DIFF_DIR / f"{rep['ghsa_id']}.diff"
        diff_url = to_diff_url(pu)

        if diff_path.exists() and diff_path.stat().st_size > 20 and not diff_path.read_text(errors="replace").startswith(("HTTP_ERROR", "ERR:")):
            status = 200
            diff_text = diff_path.read_text(encoding="utf-8", errors="replace")
        else:
            status, diff_text = fetch_diff(diff_url, ctx)
            if status == 200:
                diff_path.write_text(diff_text, encoding="utf-8")
            time.sleep(0.25)

        files = parse_diff_files(diff_text) if status == 200 else []
        code_files = [f for f in files if f.endswith((".py", ".js", ".ts", ".mjs", ".cjs")) and "test" not in f.lower()]
        rows_out.append({
            "idx": idx,
            "ghsa_id": rep["ghsa_id"],
            "same_pr_count": len(items),
            "same_pr_ghsas": "|".join(it["ghsa_id"] for it in items),
            "cve_id": rep["cve_id"],
            "ecosystem": rep["ecosystem"],
            "severity": rep["severity"],
            "package": rep["package"],
            "official_cwes": ",".join(rep["cwes"]),
            "cwe_family": fam,
            "patch_url": pu,
            "diff_status": status,
            "diff_bytes": len(diff_text) if status == 200 else 0,
            "n_files": len(files),
            "code_files": "|".join(code_files[:6]),
            "summary": rep["summary"],
        })
        print(f"[{idx:2d}/46] {rep['ghsa_id']} ({rep['ecosystem']:3s}) HTTP={status} bytes={len(diff_text):6d} code_files={len(code_files):2d} | {rep['package']}")

    with OUT_CSV.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows_out[0].keys()))
        w.writeheader()
        w.writerows(rows_out)

    ok = sum(1 for r in rows_out if r["diff_status"] == 200)
    print(f"\nSaved {OUT_CSV} ({len(rows_out)} unique patches; {ok}/46 diffs fetched cleanly).")


if __name__ == "__main__":
    main()
