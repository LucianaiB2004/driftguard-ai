"""Field audit: run DriftGuard AI's 6-agent gate on REAL public merged GitHub PRs (read-only).

Fetches genuine public PRs from popular OSS Python repositories via the public GitHub API,
runs the deterministic 6-agent gate on each, and saves an honest report to artifacts/real_pr_audit.json.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from driftguard.diff_parser import fetch_public_github_pr
from driftguard.orchestrator import run_release_gate
from driftguard.schemas import GateRequest

_REPOS = [
    "tiangolo/fastapi",
    "pallets/flask",
    "psf/requests",
    "encode/httpx",
    "pydantic/pydantic",
]


def _get_optional_gh_token() -> str | None:
    import os, subprocess

    tok = os.getenv("GITHUB_TOKEN")
    if tok:
        return tok.strip()
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    return None


async def _fetch_pr_with_token(client: httpx.AsyncClient, url: str, token: str | None) -> dict[str, Any]:
    import re

    m = re.match(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)", url)
    if not m:
        raise ValueError("Invalid PR URL")
    owner, repo, num = m.group(1), m.group(2), int(m.group(3))
    base_api = f"https://api.github.com/repos/{owner}/{repo}/pulls/{num}"
    hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "DriftGuard-AI-Audit/1.0"}
    diff_hdrs = {"Accept": "application/vnd.github.v3.diff", "User-Agent": "DriftGuard-AI-Audit/1.0"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
        diff_hdrs["Authorization"] = f"Bearer {token}"
    mr = await client.get(base_api, headers=hdrs)
    mr.raise_for_status()
    dr = await client.get(base_api, headers=diff_hdrs)
    dr.raise_for_status()
    meta = mr.json()
    return {
        "title": f"{owner}/{repo}#{num}: {meta.get('title', 'Pull Request')}",
        "description": (meta.get("body") or "")[:12000],
        "diff_text": dr.text[:350000],
        "source_url": f"https://github.com/{owner}/{repo}/pull/{num}",
        "stats": {
            "additions": meta.get("additions", 0),
            "deletions": meta.get("deletions", 0),
            "changed_files": meta.get("changed_files", 0),
        },
    }


async def _list_recent_merged_prs(client: httpx.AsyncClient, repo: str, limit: int = 2, token: str | None = None) -> list[str]:
    hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "DriftGuard-AI-Audit/1.0"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    resp = await client.get(
        f"https://api.github.com/repos/{repo}/pulls",
        params={"state": "closed", "sort": "updated", "direction": "desc", "per_page": 30},
        headers=hdrs,
    )
    if resp.status_code != 200:
        return []
    urls: list[str] = []
    for pr in resp.json():
        if pr.get("merged_at") and pr.get("html_url"):
            urls.append(pr["html_url"])
        if len(urls) >= limit:
            break
    return urls


async def main() -> None:
    token = _get_optional_gh_token()
    headers = {"User-Agent": "DriftGuard-AI-Audit/1.0"}
    pr_urls: list[str] = []
    async with httpx.AsyncClient(timeout=15.0, headers=headers) as client:
        for repo in _REPOS:
            pr_urls.extend(await _list_recent_merged_prs(client, repo, limit=2, token=token))

        if not pr_urls:
            pr_urls = ["https://github.com/octocat/Hello-World/pull/1"]

        results: list[dict[str, Any]] = []
        for url in pr_urls[:10]:
            try:
                pr = await _fetch_pr_with_token(client, url, token)
                req = GateRequest(
                    title=pr["title"],
                    description=pr["description"],
                    diff_text=pr["diff_text"],
                    source_url=pr["source_url"],
                )
                receipt = await run_release_gate(req)
                results.append({
                    "pr_url": pr["source_url"],
                    "title": pr["title"][:120],
                    "changed_files": pr["stats"]["changed_files"],
                    "additions": pr["stats"]["additions"],
                    "deletions": pr["stats"]["deletions"],
                    "decision": receipt.decision.value,
                    "score": receipt.confidence_score,
                    "blast_radius": receipt.blast_radius.blast_radius_score,
                    "duration_ms": round(receipt.total_duration_ms, 2),
                    "findings_count": len(receipt.findings),
                    "rules_triggered": [f.rule_id for f in receipt.findings],
                    "receipt_sha256": receipt.receipt_sha256[:16],
                })
                print(f"OK {receipt.decision.value:6s} {receipt.confidence_score:3d}/100 ({receipt.total_duration_ms:5.1f}ms) | {pr['title'][:70]}")
            except Exception as exc:
                print(f"SKIP {url}: {exc}")

    decisions = {"SHIP": 0, "CANARY": 0, "HOLD": 0}
    for r in results:
        decisions[r["decision"]] = decisions.get(r["decision"], 0) + 1

    out = {
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_prs_audited": len(results),
        "decision_distribution": decisions,
        "mean_latency_ms": round(sum(r["duration_ms"] for r in results) / max(len(results), 1), 2),
        "note": (
            "Out-of-distribution audit on real merged public GitHub PRs (read-only). "
            "Triggered warnings on real merged PRs are manually disclosed as potential signal/noise indicators, "
            "not assumed true vulnerabilities."
        ),
        "prs": results,
    }
    out_path = ROOT / "artifacts" / "real_pr_audit.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Saved {len(results)} real PR audits -> {out_path}")


if __name__ == "__main__":
    asyncio.run(main())
