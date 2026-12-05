#!/usr/bin/env python3
"""
Stage 1: Real Raw Data Acquisition with Cryptographic Audit Trail.

Fetches immutable raw JSON snapshots from:
  - Source 1: n8n Public Templates API (search index + full workflow JSONs)
  - Source 2: GitHub Security Advisories (GHSA) REST API (probe IDs + package queries)

Zero third-party dependencies (Python 3.9+ stdlib only).
Writes:
  - data/raw/n8n/index_pages/*.json
  - data/raw/n8n/workflows/{workflow_id}.json
  - data/raw/ghsa/search_pages/*.json
  - data/raw/ghsa/advisories/{ghsa_id}.json
  - data/audit/raw_manifest.jsonl
  - data/audit/fetch_audit_log.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


def build_ssl_context() -> ssl.SSLContext:
    default_paths = ssl.get_default_verify_paths()
    if default_paths.cafile and os.path.exists(default_paths.cafile):
        return ssl.create_default_context()
    for candidate in ("/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"):
        if os.path.exists(candidate):
            return ssl.create_default_context(cafile=candidate)
    return ssl.create_default_context()


def slugify(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", text).strip("_").lower() or "query"


def get_git_info() -> Dict[str, Any]:
    info: Dict[str, Any] = {"commit_sha": None, "dirty": None}
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), stderr=subprocess.DEVNULL
        ).decode("utf-8").strip()
        info["commit_sha"] = sha
        status = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=str(REPO_ROOT), stderr=subprocess.DEVNULL
        ).decode("utf-8").strip()
        info["dirty"] = bool(status)
    except Exception:
        pass
    return info


class PoliteHttpClient:
    def __init__(
        self,
        user_agent: str,
        timeout: int = 25,
        max_retries: int = 3,
        delay_min: float = 0.25,
        delay_max: float = 0.55,
    ) -> None:
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_retries = max_retries
        self.delay_min = delay_min
        self.delay_max = delay_max
        self.ssl_ctx = build_ssl_context()
        self.last_headers: Dict[str, str] = {}

    def sleep_jitter(self) -> None:
        if self.delay_max > 0:
            time.sleep(random.uniform(self.delay_min, self.delay_max))

    def get_bytes(
        self, url: str, extra_headers: Optional[Dict[str, str]] = None
    ) -> Tuple[int, Optional[bytes], Optional[str]]:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)

        last_err: Optional[str] = None
        for attempt in range(1, self.max_retries + 1):
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_ctx) as resp:
                    status = int(resp.getcode() or 200)
                    self.last_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return status, resp.read(), None
            except urllib.error.HTTPError as e:
                status = int(e.code)
                self.last_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
                last_err = f"HTTP {status}: {e.reason}"
                if status in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    backoff = (2 ** attempt) + random.uniform(0.2, 0.8)
                    time.sleep(backoff)
                    continue
                return status, None, last_err
            except Exception as e:
                last_err = f"{type(e).__name__}: {e}"
                if attempt < self.max_retries:
                    time.sleep((2 ** attempt) + random.uniform(0.2, 0.8))
                    continue
                return 0, None, last_err
        return 0, None, last_err


def is_valid_json_file(path: Path) -> bool:
    if not path.exists() or path.stat().st_size == 0:
        return False
    try:
        with path.open("rb") as f:
            json.loads(f.read().decode("utf-8"))
        return True
    except Exception:
        return False


def append_pipeline_log(entry_md: str) -> None:
    log_path = REPO_ROOT / "data" / "audit" / "DATA_PIPELINE_LOG.md"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if not log_path.exists():
        header = (
            "# Data Collection & Processing Log Tracker\n\n"
            "> Living chronological provenance log recording every data acquisition, trimodal/panel parsing, "
            "and quality-audit run across Study 1 (DSR) and Study 2 (AI Delegation Empirical Panel).\n\n"
            "---\n\n"
        )
        log_path.write_text(header, encoding="utf-8")
    with log_path.open("a", encoding="utf-8") as f:
        f.write(entry_md.rstrip() + "\n\n---\n\n")


def load_existing_manifest(manifest_path: Path) -> Dict[str, Dict[str, Any]]:
    records: Dict[str, Dict[str, Any]] = {}
    if not manifest_path.exists():
        return records
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if obj.get("rel_path"):
                records[obj["rel_path"]] = obj
        except Exception:
            continue
    return records


def fetch_n8n(
    cfg: Dict[str, Any],
    mode: str,
    resume: bool,
    client: PoliteHttpClient,
    manifest_records: Dict[str, Dict[str, Any]],
    workers: int = 1,
    index_only: bool = False,
) -> Dict[str, Any]:
    n8n_cfg = cfg["n8n"]
    mode_cfg = n8n_cfg[mode]
    search_url = n8n_cfg["search_url"]
    detail_tpl = n8n_cfg["detail_url_template"]
    probe_ids: List[int] = [int(x) for x in n8n_cfg.get("prelim_draft_probe_ids", [])]

    index_dir = REPO_ROOT / "data" / "raw" / "n8n" / "index_pages"
    wf_dir = REPO_ROOT / "data" / "raw" / "n8n" / "workflows"
    index_dir.mkdir(parents=True, exist_ok=True)
    wf_dir.mkdir(parents=True, exist_ok=True)

    unfiltered = bool(mode_cfg.get("unfiltered_catalog", False))
    stats: Dict[str, Any] = {
        "unfiltered_catalog": unfiltered,
        "workers": workers,
        "index_only": index_only,
        "api_reported_total_workflows": None,
        "search_requests": 0,
        "search_succeeded": 0,
        "search_failed": 0,
        "discovered_unique_ids": 0,
        "probe_ids_status": {},
        "workflows_attempted": 0,
        "workflows_fetched_new": 0,
        "workflows_skipped_cached": 0,
        "workflows_failed_404": 0,
        "workflows_failed_other": 0,
        "errors": [],
    }

    ordered_ids: List[int] = []
    seen_ids = set()

    # Always queue prelim draft probe IDs first for empirical truth-checking
    for pid in probe_ids:
        if pid not in seen_ids:
            ordered_ids.append(pid)
            seen_ids.add(pid)

    def ingest_index_payload(body: bytes, tag: str, page: int, out_path: Path, http_status: int) -> Tuple[int, Optional[int]]:
        rel = out_path.relative_to(REPO_ROOT).as_posix()
        manifest_records[rel] = {
            "source": "n8n_index",
            "record_id": f"{tag}_p{page}",
            "rel_path": rel,
            "sha256": sha256_bytes(body),
            "bytes": len(body),
            "fetched_at_utc": utc_now_iso(),
            "http_status": http_status,
        }
        payload = json.loads(body.decode("utf-8"))
        tot = payload.get("totalWorkflows")
        workflows = payload.get("workflows", [])
        for item in workflows:
            wid = item.get("id")
            if wid is not None:
                wid_int = int(wid)
                if wid_int not in seen_ids:
                    ordered_ids.append(wid_int)
                    seen_ids.add(wid_int)
        return len(workflows), int(tot) if tot is not None else None

    # 1. Paginate public search endpoint (unfiltered census OR keyword queries)
    if unfiltered:
        rows_per_page = int(mode_cfg.get("rows_per_page", 100))
        max_pages = int(mode_cfg.get("max_pages", 250))
        print(f"[n8n] Running UNFILTERED full-catalog index census (rows={rows_per_page}, max_pages={max_pages})...", flush=True)
        for page in range(1, max_pages + 1):
            out_path = index_dir / f"census_all_p{page}.json"
            if resume and is_valid_json_file(out_path):
                body = out_path.read_bytes()
                try:
                    n_ret, tot = ingest_index_payload(body, "census_all", page, out_path, 200)
                    stats["search_succeeded"] += 1
                    if tot is not None and stats["api_reported_total_workflows"] is None:
                        stats["api_reported_total_workflows"] = tot
                    if n_ret == 0:
                        break
                    if page % 25 == 0:
                        print(f"  [n8n index] Cached page {page} (unique_ids={len(ordered_ids)})", flush=True)
                    continue
                except Exception:
                    pass

            params = urllib.parse.urlencode({"rows": rows_per_page, "page": page})
            url = f"{search_url}?{params}"
            stats["search_requests"] += 1
            status, body, err = client.get_bytes(url)
            client.sleep_jitter()

            if status == 200 and body is not None:
                stats["search_succeeded"] += 1
                atomic_write_bytes(out_path, body)
                try:
                    n_ret, tot = ingest_index_payload(body, "census_all", page, out_path, status)
                    if tot is not None:
                        stats["api_reported_total_workflows"] = tot
                    if page == 1 or page % 20 == 0 or n_ret == 0:
                        print(f"  [n8n index] Page {page}: returned={n_ret}, unique_ids={len(ordered_ids)}, api_total={tot}", flush=True)
                    if n_ret == 0:
                        break
                except Exception as exc:
                    stats["errors"].append(f"n8n census index parse error (p{page}): {exc}")
                    break
            else:
                stats["search_failed"] += 1
                stats["errors"].append(f"n8n census search failed (p{page}): {err}")
                break
    else:
        for query in mode_cfg["queries"]:
            for page in range(1, int(mode_cfg["max_pages_per_query"]) + 1):
                params = urllib.parse.urlencode(
                    {"search": query, "rows": int(mode_cfg["rows_per_page"]), "page": page}
                )
                url = f"{search_url}?{params}"
                stats["search_requests"] += 1
                status, body, err = client.get_bytes(url)
                client.sleep_jitter()

                if status == 200 and body is not None:
                    stats["search_succeeded"] += 1
                    out_path = index_dir / f"search_{slugify(query)}_p{page}.json"
                    atomic_write_bytes(out_path, body)
                    try:
                        n_ret, _ = ingest_index_payload(body, f"search_{slugify(query)}", page, out_path, status)
                        if n_ret == 0:
                            break
                    except Exception as exc:
                        stats["errors"].append(f"n8n index parse error ({query} p{page}): {exc}")
                else:
                    stats["search_failed"] += 1
                    stats["errors"].append(f"n8n search failed ({query} p{page}): {err}")
                    break

    max_total = int(mode_cfg["max_total_workflows"])
    target_ids = ordered_ids[:max_total]
    stats["discovered_unique_ids"] = len(ordered_ids)
    stats["target_workflow_count"] = len(target_ids)

    print(f"[n8n] Discovered {len(ordered_ids)} unique IDs; target={len(target_ids)} (index_only={index_only}, workers={workers}).", flush=True)

    if index_only:
        return stats

    # 2. Fetch full workflow JSON for each ID (supports polite multi-worker concurrency)
    lock = threading.Lock()
    done_counter = {"n": 0}
    t0 = time.time()

    def fetch_one(wid: int) -> None:
        out_path = wf_dir / f"{wid}.json"
        rel = out_path.relative_to(REPO_ROOT).as_posix()

        if resume and is_valid_json_file(out_path):
            sha = sha256_file(out_path)
            sz = out_path.stat().st_size
            with lock:
                stats["workflows_attempted"] += 1
                stats["workflows_skipped_cached"] += 1
                if wid in probe_ids:
                    stats["probe_ids_status"][str(wid)] = "cached_200"
                manifest_records[rel] = {
                    "source": "n8n_workflow",
                    "record_id": str(wid),
                    "rel_path": rel,
                    "sha256": sha,
                    "bytes": sz,
                    "fetched_at_utc": utc_now_iso(),
                    "http_status": 200,
                    "cached": True,
                }
                done_counter["n"] += 1
                cur = done_counter["n"]
                if cur % 250 == 0 or cur == len(target_ids):
                    elapsed = max(0.1, time.time() - t0)
                    print(
                        f"  [n8n] Progress: {cur}/{len(target_ids)} "
                        f"(new={stats['workflows_fetched_new']}, cached={stats['workflows_skipped_cached']}, "
                        f"404={stats['workflows_failed_404']}, other_err={stats['workflows_failed_other']}, "
                        f"rate={cur / elapsed:.1f}/s)",
                        flush=True,
                    )
            return

        url = detail_tpl.format(workflow_id=wid)
        status, body, err = client.get_bytes(url)
        client.sleep_jitter()

        with lock:
            stats["workflows_attempted"] += 1
            if status == 200 and body is not None:
                try:
                    json.loads(body.decode("utf-8"))
                except Exception as exc:
                    stats["workflows_failed_other"] += 1
                    stats["errors"].append(f"n8n workflow {wid} invalid JSON: {exc}")
                    if wid in probe_ids:
                        stats["probe_ids_status"][str(wid)] = f"invalid_json:{exc}"
                else:
                    atomic_write_bytes(out_path, body)
                    stats["workflows_fetched_new"] += 1
                    if wid in probe_ids:
                        stats["probe_ids_status"][str(wid)] = "fetched_200"
                    manifest_records[rel] = {
                        "source": "n8n_workflow",
                        "record_id": str(wid),
                        "rel_path": rel,
                        "sha256": sha256_bytes(body),
                        "bytes": len(body),
                        "fetched_at_utc": utc_now_iso(),
                        "http_status": status,
                        "cached": False,
                    }
            elif status == 404:
                stats["workflows_failed_404"] += 1
                if wid in probe_ids:
                    stats["probe_ids_status"][str(wid)] = "http_404_not_found"
                if len(stats["errors"]) < 200:
                    stats["errors"].append(f"n8n workflow {wid} HTTP 404")
            else:
                stats["workflows_failed_other"] += 1
                if wid in probe_ids:
                    stats["probe_ids_status"][str(wid)] = f"error:{err}"
                if len(stats["errors"]) < 200:
                    stats["errors"].append(f"n8n workflow {wid} failed: {err}")

            done_counter["n"] += 1
            cur = done_counter["n"]
            step = 100 if len(target_ids) >= 500 else 10
            if cur % step == 0 or cur == len(target_ids):
                elapsed = max(0.1, time.time() - t0)
                print(
                    f"  [n8n] Progress: {cur}/{len(target_ids)} "
                    f"(new={stats['workflows_fetched_new']}, cached={stats['workflows_skipped_cached']}, "
                    f"404={stats['workflows_failed_404']}, other_err={stats['workflows_failed_other']}, "
                    f"rate={cur / elapsed:.1f}/s)",
                    flush=True,
                )

    if workers <= 1:
        for wid in target_ids:
            fetch_one(wid)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(fetch_one, target_ids))

    return stats


def fetch_ghsa(
    cfg: Dict[str, Any],
    mode: str,
    resume: bool,
    client: PoliteHttpClient,
    manifest_records: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    ghsa_cfg = cfg["ghsa"]
    mode_cfg = ghsa_cfg[mode]
    advisories_url = ghsa_cfg["advisories_url"]
    single_tpl = ghsa_cfg["single_url_template"]
    probe_ids: List[str] = list(ghsa_cfg.get("prelim_draft_probe_ids", []))

    search_dir = REPO_ROOT / "data" / "raw" / "ghsa" / "search_pages"
    adv_dir = REPO_ROOT / "data" / "raw" / "ghsa" / "advisories"
    search_dir.mkdir(parents=True, exist_ok=True)
    adv_dir.mkdir(parents=True, exist_ok=True)

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    gh_headers: Dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        gh_headers["Authorization"] = f"Bearer {token}"

    stats: Dict[str, Any] = {
        "authenticated": bool(token),
        "probe_ids_status": {},
        "package_queries_attempted": 0,
        "package_queries_succeeded": 0,
        "package_queries_failed": 0,
        "advisories_saved_new": 0,
        "advisories_skipped_cached": 0,
        "advisories_unique_total": 0,
        "rate_limit_limit": None,
        "rate_limit_remaining": None,
        "errors": [],
    }

    saved_ids = set()

    # 1. Direct lookup of prelim draft probe GHSA IDs
    print(f"[GHSA] Probing {len(probe_ids)} prelim-draft GHSA IDs (authenticated={bool(token)})...")
    for gid in probe_ids:
        out_path = adv_dir / f"{gid}.json"
        rel = out_path.relative_to(REPO_ROOT).as_posix()

        if resume and is_valid_json_file(out_path):
            stats["advisories_skipped_cached"] += 1
            stats["probe_ids_status"][gid] = "cached_200"
            saved_ids.add(gid)
            manifest_records[rel] = {
                "source": "ghsa_advisory",
                "record_id": gid,
                "rel_path": rel,
                "sha256": sha256_file(out_path),
                "bytes": out_path.stat().st_size,
                "fetched_at_utc": utc_now_iso(),
                "http_status": 200,
                "cached": True,
            }
            continue

        url = single_tpl.format(ghsa_id=urllib.parse.quote(gid))
        status, body, err = client.get_bytes(url, extra_headers=gh_headers)
        client.sleep_jitter()

        if status == 200 and body is not None:
            atomic_write_bytes(out_path, body)
            stats["advisories_saved_new"] += 1
            stats["probe_ids_status"][gid] = "fetched_200"
            saved_ids.add(gid)
            manifest_records[rel] = {
                "source": "ghsa_advisory",
                "record_id": gid,
                "rel_path": rel,
                "sha256": sha256_bytes(body),
                "bytes": len(body),
                "fetched_at_utc": utc_now_iso(),
                "http_status": status,
                "cached": False,
            }
        elif status == 404:
            stats["probe_ids_status"][gid] = "http_404_not_found"
            stats["errors"].append(f"GHSA probe {gid} HTTP 404")
        else:
            stats["probe_ids_status"][gid] = f"error:{err}"
            stats["errors"].append(f"GHSA probe {gid} failed: {err}")

    # 2. Query GHSA REST API by affected packages (official supported filter)
    max_total = int(mode_cfg["max_total_advisories"])
    packages: List[str] = list(mode_cfg.get("affects_packages", []))
    per_page = int(mode_cfg.get("per_page", 25))
    max_pages = int(mode_cfg.get("max_pages_per_package", 1))

    print(f"[GHSA] Querying {len(packages)} AI/Agent/Workflow packages (cap={max_total})...")
    for pkg in packages:
        if len(saved_ids) >= max_total:
            break
        for page in range(1, max_pages + 1):
            if len(saved_ids) >= max_total:
                break
            params = urllib.parse.urlencode(
                {"affects": pkg, "per_page": per_page, "page": page}
            )
            url = f"{advisories_url}?{params}"
            stats["package_queries_attempted"] += 1
            status, body, err = client.get_bytes(url, extra_headers=gh_headers)
            client.sleep_jitter()

            if status == 200 and body is not None:
                stats["package_queries_succeeded"] += 1
                page_path = search_dir / f"affects_{slugify(pkg)}_p{page}.json"
                atomic_write_bytes(page_path, body)
                rel_page = page_path.relative_to(REPO_ROOT).as_posix()
                manifest_records[rel_page] = {
                    "source": "ghsa_search_page",
                    "record_id": f"affects_{slugify(pkg)}_p{page}",
                    "rel_path": rel_page,
                    "sha256": sha256_bytes(body),
                    "bytes": len(body),
                    "fetched_at_utc": utc_now_iso(),
                    "http_status": status,
                }
                try:
                    items = json.loads(body.decode("utf-8"))
                    if not isinstance(items, list) or len(items) == 0:
                        break
                    for adv in items:
                        if len(saved_ids) >= max_total:
                            break
                        gid = adv.get("ghsa_id")
                        if not gid or gid in saved_ids:
                            continue
                        adv_bytes = json.dumps(adv, ensure_ascii=False, indent=2).encode("utf-8")
                        adv_path = adv_dir / f"{gid}.json"
                        if resume and is_valid_json_file(adv_path):
                            stats["advisories_skipped_cached"] += 1
                            cached_flag = True
                        else:
                            atomic_write_bytes(adv_path, adv_bytes)
                            stats["advisories_saved_new"] += 1
                            cached_flag = False
                        saved_ids.add(gid)
                        rel_adv = adv_path.relative_to(REPO_ROOT).as_posix()
                        manifest_records[rel_adv] = {
                            "source": "ghsa_advisory",
                            "record_id": gid,
                            "rel_path": rel_adv,
                            "sha256": sha256_file(adv_path),
                            "bytes": adv_path.stat().st_size,
                            "fetched_at_utc": utc_now_iso(),
                            "http_status": 200,
                            "cached": cached_flag,
                            "discovered_via_package": pkg,
                        }
                    if len(items) < per_page:
                        break
                except Exception as exc:
                    stats["errors"].append(f"GHSA parse error ({pkg} p{page}): {exc}")
                    break
            else:
                stats["package_queries_failed"] += 1
                stats["errors"].append(f"GHSA query failed ({pkg} p{page}): {err}")
                break

    stats["advisories_unique_total"] = len(saved_ids)
    stats["rate_limit_limit"] = client.last_headers.get("x-ratelimit-limit")
    stats["rate_limit_remaining"] = client.last_headers.get("x-ratelimit-remaining")
    print(f"  [GHSA] Done: {len(saved_ids)} unique advisories saved (rate_remaining={stats['rate_limit_remaining']})")
    return stats


def compute_corpus_root_hash(manifest_records: Dict[str, Dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for rel_path in sorted(manifest_records.keys()):
        rec = manifest_records[rel_path]
        line = f"{rel_path}\t{rec['sha256']}\n".encode("utf-8")
        h.update(line)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 1: Fetch raw n8n workflows & GHSA advisories with SHA-256 audit trail.")
    parser.add_argument("--mode", choices=["pilot", "full", "census"], default="pilot", help="Execution mode (pilot, full, or census).")
    parser.add_argument("--sources", default="n8n,ghsa", help="Comma-separated sources to fetch: n8n,ghsa")
    parser.add_argument("--config", default="configs/fetch_config.json", help="Path to fetch configuration JSON.")
    parser.add_argument("--resume", action="store_true", help="Skip already-downloaded valid raw files.")
    parser.add_argument("--workers", type=int, default=0, help="Concurrent fetch workers for n8n details (0 = use config default).")
    parser.add_argument("--index-only", action="store_true", help="Fetch n8n catalog index pages only (skip detail JSONs).")
    args = parser.parse_args()

    config_path = (REPO_ROOT / args.config).resolve()
    config_bytes = config_path.read_bytes()
    cfg = json.loads(config_bytes.decode("utf-8"))
    sources = [s.strip().lower() for s in args.sources.split(",") if s.strip()]

    run_id = str(uuid.uuid4())
    started_at = utc_now_iso()

    default_workers = int(cfg["n8n"].get(args.mode, {}).get("workers", 1))
    workers = args.workers if args.workers > 0 else default_workers
    delay_min = 0.12 if workers > 1 else float(cfg.get("delay_seconds_min", 0.25))
    delay_max = 0.28 if workers > 1 else float(cfg.get("delay_seconds_max", 0.55))

    client = PoliteHttpClient(
        user_agent=cfg["user_agent"],
        timeout=int(cfg.get("request_timeout_seconds", 25)),
        max_retries=int(cfg.get("max_retries", 3)),
        delay_min=delay_min,
        delay_max=delay_max,
    )

    audit_dir = REPO_ROOT / "data" / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = audit_dir / "raw_manifest.jsonl"

    # Preserve existing manifest records for sources not run in this invocation
    manifest_records: Dict[str, Dict[str, Any]] = load_existing_manifest(manifest_path) if args.resume else {}
    source_stats: Dict[str, Any] = {}

    if "n8n" in sources:
        source_stats["n8n"] = fetch_n8n(
            cfg, args.mode, args.resume, client, manifest_records,
            workers=workers, index_only=args.index_only,
        )
    if "ghsa" in sources:
        ghsa_mode = "full" if args.mode == "census" else args.mode
        source_stats["ghsa"] = fetch_ghsa(cfg, ghsa_mode, args.resume, client, manifest_records)

    # Preserve previous source_stats for untouched sources so Stage 3 QA sees complete metadata
    audit_path = audit_dir / "fetch_audit_log.json"
    if args.resume and audit_path.exists():
        try:
            prev_audit = json.loads(audit_path.read_text(encoding="utf-8"))
            for src_key, prev_st in (prev_audit.get("source_stats") or {}).items():
                if src_key not in source_stats:
                    source_stats[src_key] = prev_st
        except Exception:
            pass

    # Write deterministic sorted raw_manifest.jsonl
    manifest_lines = [
        json.dumps(manifest_records[k], ensure_ascii=False, sort_keys=True)
        for k in sorted(manifest_records.keys())
    ]
    atomic_write_bytes(manifest_path, ("\n".join(manifest_lines) + ("\n" if manifest_lines else "")).encode("utf-8"))

    corpus_root_sha256 = compute_corpus_root_hash(manifest_records)
    finished_at = utc_now_iso()

    audit_log = {
        "schema_version": "1.1",
        "run_id": run_id,
        "mode": args.mode,
        "sources": sources,
        "resume": args.resume,
        "workers": workers,
        "index_only": args.index_only,
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "python_version": sys.version.split()[0],
        "cli_args": sys.argv[1:],
        "git": get_git_info(),
        "config_path": args.config,
        "config_sha256": sha256_bytes(config_bytes),
        "manifest_file_count": len(manifest_records),
        "corpus_root_sha256": corpus_root_sha256,
        "source_stats": source_stats,
    }
    atomic_write_bytes(audit_path, (json.dumps(audit_log, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    # Append human-readable entry to living DATA_PIPELINE_LOG.md
    n8n_st = source_stats.get("n8n", {})
    log_lines = [
        f"## Stage 1 · Raw Data Collection (`mode={args.mode}`, `sources={','.join(sources)}`)",
        f"- **Run ID:** `{run_id}`",
        f"- **Window (UTC):** `{started_at}` → `{finished_at}`",
        f"- **Command:** `python3 src/01_fetch_data.py {' '.join(sys.argv[1:])}`",
        f"- **Method:** {'Unfiltered full-catalog pagination (`rows=100`, zero keyword selection bias)' if n8n_st.get('unfiltered_catalog') else 'Keyword-based pagination'}; `workers={workers}`, `resume={args.resume}`, `index_only={args.index_only}`",
        f"- **n8n Results:** API total=`{n8n_st.get('api_reported_total_workflows')}`, unique IDs discovered=`{n8n_st.get('discovered_unique_ids')}`, attempted=`{n8n_st.get('workflows_attempted')}`, new=`{n8n_st.get('workflows_fetched_new')}`, cached=`{n8n_st.get('workflows_skipped_cached')}`, 404=`{n8n_st.get('workflows_failed_404')}`, other_err=`{n8n_st.get('workflows_failed_other')}`",
        f"- **Cryptographic Provenance:** `{len(manifest_records)}` hashed raw files in `data/audit/raw_manifest.jsonl` · Corpus Root SHA-256: `{corpus_root_sha256}`",
    ]
    append_pipeline_log("\n".join(log_lines))

    print(f"\n[DONE] Stage 1 complete. Run ID: {run_id}", flush=True)
    print(f"  Manifest files : {len(manifest_records)} -> {manifest_path.relative_to(REPO_ROOT)}", flush=True)
    print(f"  Audit log      : {audit_path.relative_to(REPO_ROOT)}", flush=True)
    print(f"  Corpus SHA-256 : {corpus_root_sha256}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
