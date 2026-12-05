#!/usr/bin/env python3
"""
Expanded Agent & MCP GitHub Security Advisory (GHSA) Collector.

Two complementary strategies within a single free unauthenticated 60 req/hr GitHub window
(or 5,000 req/hr if GITHUB_TOKEN is set in .env / environment):
  1. Package-targeted queries across 18 core Agent/Workflow/MCP frameworks (`per_page=100`).
  2. Cursor-paginated sweep of the newest reviewed GitHub Security Advisories (`per_page=100`),
     filtering for Agent / MCP / LLM tool-boundary advisories across ALL long-tail MCP servers.

Saves immutable raw JSONs to `data/raw/ghsa/advisories/{ghsa_id}.json`, updates
`data/processed/ghsa_advisories.jsonl` (reusing normalize_ghsa_record), and writes an
Agent/MCP Ground-Truth Candidate Catalog to `data/audit/ghsa_agent_candidates.csv` & `.md`.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

TARGET_PACKAGES = [
    "n8n",
    "langchain",
    "langchain-core",
    "langchain-community",
    "@langchain/core",
    "@langchain/community",
    "@modelcontextprotocol/sdk",
    "mcp",
    "fastmcp",
    "dify",
    "flowise",
    "langflow",
    "open-webui",
    "llama-index",
    "crewai",
    "autogen",
    "librechat",
    "ragflow",
]

AGENT_MCP_RE = re.compile(
    r"(\bmcp\b|mcp[-_]|[-_]mcp\b|model context protocol|ai agent|llm agent|prompt injection|"
    r"indirect prompt|tool call|tool hijacking|tool poisoning|\bn8n\b|\blangchain\b|\blanggraph\b|"
    r"\bdify\b|\bflowise\b|\blangflow\b|\bopenclaw\b|\bclawhub\b|\bfastmcp\b|\bcrewai\b|"
    r"\bautogen\b|\bllamaindex\b|\bllama-index\b|\bweknora\b|\bopen-webui\b|\blibrechat\b|"
    r"\bragflow\b|\bclaude code\b|\bcursor\b.*\bmcp\b)",
    re.I,
)

TOOL_BOUNDARY_RE = re.compile(
    r"(prompt injection|indirect prompt|ssrf|server-side request forgery|path traversal|"
    r"arbitrary file|exfiltrat|sql injection|cypher injection|command injection|"
    r"tool hijacking|tool poisoning|tool execution|caller policy|allowed.*domain|"
    r"unvalidated url|sandbox escape|secret extraction|credential|unauthorized)",
    re.I,
)

GH_PATCH_URL_PATTERN = re.compile(
    r"https?://github\.com/[^/\s]+/[^/\s]+/(commit|pull)/[A-Za-z0-9_-]+",
    re.I,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    default_paths = ssl.get_default_verify_paths()
    if default_paths.cafile and os.path.exists(default_paths.cafile):
        return ssl.create_default_context()
    for candidate in ("/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"):
        if os.path.exists(candidate):
            return ssl.create_default_context(cafile=candidate)
    return ssl.create_default_context()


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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_next_link(link_header: str) -> Optional[str]:
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part:
            m = re.search(r"<([^>]+)>", part)
            if m:
                return m.group(1)
    return None


def gh_get_json(url: str, headers: Dict[str, str], ctx: ssl.SSLContext) -> Tuple[int, Any, Dict[str, str], Optional[str]]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            data = json.loads(resp.read().decode("utf-8"))
            return int(resp.getcode() or 200), data, hdrs, None
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return int(e.code), None, hdrs, f"HTTP {e.code}: {e.reason}"
    except Exception as e:
        return 0, None, {}, f"{type(e).__name__}: {e}"


def advisory_text_blob(adv: Dict[str, Any]) -> str:
    parts = [str(adv.get("summary") or ""), str(adv.get("description") or "")]
    for v in (adv.get("vulnerabilities") or []):
        pkg = (v.get("package") or {}) if isinstance(v, dict) else {}
        if pkg.get("name"):
            parts.append(str(pkg["name"]))
    return "\n".join(parts)


def main() -> int:
    load_dotenv(REPO_ROOT / ".env")
    parser = argparse.ArgumentParser(description="Fetch expanded Agent & MCP GHSA census within GitHub rate limit.")
    parser.add_argument("--sweep-pages", type=int, default=28, help="Max pages of newest reviewed GHSAs (100/page) to sweep.")
    parser.add_argument("--skip-packages", action="store_true", help="Skip package-targeted queries and only sweep newest feed.")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "agent-compositional-governance-ghsa-census/0.1",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    ctx = build_ssl_context()
    adv_dir = REPO_ROOT / "data" / "raw" / "ghsa" / "advisories"
    adv_dir.mkdir(parents=True, exist_ok=True)

    existing_ids = {p.stem for p in adv_dir.glob("*.json")}
    new_saved = 0
    reqs_made = 0
    rate_remaining: Optional[int] = None

    def save_advisory(adv: Dict[str, Any]) -> bool:
        nonlocal new_saved
        gid = adv.get("ghsa_id")
        if not gid:
            return False
        out_path = adv_dir / f"{gid}.json"
        if gid in existing_ids and out_path.exists() and out_path.stat().st_size > 0:
            return False
        atomic_write_text(out_path, json.dumps(adv, ensure_ascii=False, indent=2) + "\n")
        existing_ids.add(gid)
        new_saved += 1
        return True

    print(f"[GHSA Census] Existing raw advisories: {len(existing_ids)} | authenticated={bool(token)}", flush=True)

    # 1. Package-targeted fetch (per_page=100)
    if not args.skip_packages:
        for pkg in TARGET_PACKAGES:
            if rate_remaining is not None and rate_remaining <= 4:
                print(f"  [Rate Guard] Stopping package queries at remaining={rate_remaining}", flush=True)
                break
            url = f"https://api.github.com/advisories?affects={urllib.parse.quote(pkg)}&per_page=100"
            status, items, hdrs, err = gh_get_json(url, headers, ctx)
            reqs_made += 1
            if "x-ratelimit-remaining" in hdrs:
                rate_remaining = int(hdrs["x-ratelimit-remaining"])
            if status == 200 and isinstance(items, list):
                added_here = sum(1 for adv in items if save_advisory(adv))
                print(f"  [pkg:{pkg:24s}] returned={len(items):3d}, new={added_here:3d}, rate_rem={rate_remaining}", flush=True)
            else:
                print(f"  [pkg:{pkg:24s}] FAILED: {err} (rate_rem={rate_remaining})", flush=True)
                if status == 403:
                    break
            time.sleep(0.25)

    # 2. Cursor-paginated sweep of newest reviewed advisories across ALL of GitHub (catches long-tail MCP servers!)
    next_url: Optional[str] = "https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&direction=desc"
    swept_total = 0
    swept_matched = 0
    for page_idx in range(1, args.sweep_pages + 1):
        if not next_url:
            break
        if rate_remaining is not None and rate_remaining <= 3:
            print(f"  [Rate Guard] Stopping newest-feed sweep at page {page_idx}, remaining={rate_remaining}", flush=True)
            break
        status, items, hdrs, err = gh_get_json(next_url, headers, ctx)
        reqs_made += 1
        if "x-ratelimit-remaining" in hdrs:
            rate_remaining = int(hdrs["x-ratelimit-remaining"])
        if status != 200 or not isinstance(items, list) or not items:
            print(f"  [sweep p{page_idx:02d}] stopped: {err} (rate_rem={rate_remaining})", flush=True)
            break
        swept_total += len(items)
        matched_page = 0
        added_page = 0
        oldest_pub = str(items[-1].get("published_at") or "")[:10]
        for adv in items:
            blob = advisory_text_blob(adv)
            if AGENT_MCP_RE.search(blob):
                matched_page += 1
                swept_matched += 1
                if save_advisory(adv):
                    added_page += 1
        if page_idx == 1 or page_idx % 5 == 0 or added_page > 0:
            print(
                f"  [sweep p{page_idx:02d}] scanned={len(items)}, matched_agent_mcp={matched_page:2d}, "
                f"new_saved={added_page:2d}, oldest_pub={oldest_pub}, rate_rem={rate_remaining}",
                flush=True,
            )
        next_url = parse_next_link(hdrs.get("link", ""))
        time.sleep(0.25)

    # 3. Screen ALL saved GHSAs into a structured Ground-Truth Candidate Catalog
    candidates: List[Dict[str, Any]] = []
    pkg_counts: Counter = Counter()
    for p in sorted(adv_dir.glob("*.json")):
        adv = json.loads(p.read_text(encoding="utf-8"))
        gid = adv.get("ghsa_id") or p.stem
        summary = adv.get("summary") or ""
        desc = adv.get("description") or ""
        blob = advisory_text_blob(adv)
        pkgs = sorted({
            str((v.get("package") or {}).get("name"))
            for v in (adv.get("vulnerabilities") or [])
            if isinstance(v, dict) and (v.get("package") or {}).get("name")
        })
        first_patched = [
            str(v.get("first_patched_version"))
            for v in (adv.get("vulnerabilities") or [])
            if isinstance(v, dict) and v.get("first_patched_version")
        ]
        refs = [str(r) for r in (adv.get("references") or []) if r]
        patch_refs = [r for r in refs if GH_PATCH_URL_PATTERN.search(r)]
        for m in GH_PATCH_URL_PATTERN.finditer(desc):
            u = m.group(0).rstrip(").,;]")
            if u not in patch_refs:
                patch_refs.append(u)

        is_agent_mcp = bool(AGENT_MCP_RE.search(blob))
        tb_matches = sorted({m.group(0).lower() for m in TOOL_BOUNDARY_RE.finditer(blob)})
        has_tool_boundary = len(tb_matches) > 0
        # Exclude pure UI XSS / CSRF unless also tool-boundary/MCP
        is_pure_xss = ("xss" in summary.lower() or "cross-site scripting" in summary.lower() or "csrf" in summary.lower()) and not ("mcp" in blob.lower() or "prompt injection" in blob.lower())

        for pk in pkgs:
            pkg_counts[pk] += 1

        candidates.append({
            "ghsa_id": gid,
            "cve_id": adv.get("cve_id") or "",
            "published_at": str(adv.get("published_at") or "")[:10],
            "severity": adv.get("severity") or "",
            "packages": "|".join(pkgs[:4]),
            "has_patch_link": len(patch_refs) > 0,
            "has_patched_version": len(first_patched) > 0,
            "is_agent_mcp": is_agent_mcp,
            "has_tool_boundary_signal": has_tool_boundary,
            "is_pure_ui_xss": is_pure_xss,
            "oracle_b_eligible": bool(is_agent_mcp and has_tool_boundary and not is_pure_xss),
            "boundary_signals": "|".join(tb_matches[:6]),
            "patch_url": patch_refs[0] if patch_refs else "",
            "summary": summary.replace("\n", " ")[:180],
        })

    eligible = [c for c in candidates if c["oracle_b_eligible"]]
    eligible_with_patch = [c for c in eligible if c["has_patch_link"] or c["has_patched_version"]]
    mcp_eligible = [c for c in eligible if "mcp" in (c["packages"] + " " + c["summary"]).lower()]

    audit_dir = REPO_ROOT / "data" / "audit"
    csv_path = audit_dir / "ghsa_agent_candidates.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(candidates[0].keys()))
        w.writeheader()
        w.writerows(candidates)

    md_lines = [
        "# Expanded Agent & MCP GHSA Ground-Truth Candidate Catalog",
        "",
        f"- **Generated (UTC):** `{utc_now_iso()}`",
        f"- **GitHub API Requests Used:** `{reqs_made}` (remaining=`{rate_remaining}`)",
        f"- **Total Raw GHSA Files Archived:** `{len(candidates)}` (newly fetched: `{new_saved}`; swept `{swept_total}` newest reviewed GitHub advisories, matched `{swept_matched}`)",
        f"- **Oracle B Eligible (Agent/MCP Tool-Boundary, excl. pure UI XSS):** **`{len(eligible)}`** (`{len(eligible_with_patch)}` with explicit patch link or patched version; **`{len(mcp_eligible)}`** explicitly MCP-related!)",
        "",
        "## Top 25 Eligible Oracle B Pre/Post-Patch Candidates (Newest First)",
        "",
        "| GHSA ID | CVE | Published | Sev | Package(s) | Patch? | Signals | Summary |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for c in sorted(eligible, key=lambda x: x["published_at"], reverse=True)[:40]:
        pflag = "Commit/PR" if c["has_patch_link"] else ("Ver" if c["has_patched_version"] else "No")
        md_lines.append(
            f"| `{c['ghsa_id']}` | `{c['cve_id'] or 'NO-CVE'}` | `{c['published_at']}` | `{c['severity']}` | "
            f"`{c['packages'][:32]}` | {pflag} | `{c['boundary_signals'][:38]}` | {c['summary'][:85]} |"
        )
    md_path = audit_dir / "ghsa_agent_candidates.md"
    atomic_write_text(md_path, "\n".join(md_lines) + "\n")

    print(f"\n[DONE] Expanded GHSA Census Complete!", flush=True)
    print(f"  Total raw GHSAs  : {len(candidates)} (new={new_saved})", flush=True)
    print(f"  Oracle B eligible: {len(eligible)} (with patch link/ver={len(eligible_with_patch)}, MCP-specific={len(mcp_eligible)})", flush=True)
    print(f"  Catalog CSV      : {csv_path.relative_to(REPO_ROOT)}", flush=True)
    print(f"  Catalog MD       : {md_path.relative_to(REPO_ROOT)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
