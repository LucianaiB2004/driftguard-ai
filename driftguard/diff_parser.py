"""Unified diff parser, safe GitHub public PR fetcher, and zip-slip-safe bundle loader."""

from __future__ import annotations

import io
import ipaddress
import re
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .schemas import DiffHunk, DiffHunkLine, FileSnapshot, ParsedFileDiff

_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".sql": "sql",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".md": "markdown",
    ".toml": "toml",
    ".env": "env",
    ".sh": "shell",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
}

_DIFF_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_GITHUB_PR_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)(?:/.*)?$")

_PR_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_PR_CACHE_TTL_S = 300.0
_MAX_ZIP_BYTES = 8 * 1024 * 1024
_MAX_ZIP_FILES = 60
_MAX_SINGLE_FILE_BYTES = 512 * 1024


def detect_language(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".env") or Path(lower).name.startswith(".env"):
        return "env"
    if "dockerfile" in Path(lower).name:
        return "dockerfile"
    return _EXT_LANG.get(Path(lower).suffix, "text")


def classify_file_role(path: str) -> str:
    lower = path.lower().replace("\\", "/")
    name = Path(lower).name
    if any(k in lower for k in ("openapi", "swagger")) and lower.endswith((".yaml", ".yml", ".json")):
        return "spec"
    if any(k in name for k in ("sla", "security", "pricing", "policy", "terms", "compliance")):
        return "policy"
    if lower.endswith(".sql") or "/migrations/" in lower or "/migration" in lower:
        return "migration"
    if "/tests/" in lower or name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".test.js", ".spec.ts")):
        return "test"
    if lower.endswith((".md", ".rst", ".txt")) or "changelog" in name or "readme" in name:
        return "docs"
    if lower.endswith((".yaml", ".yml", ".json", ".toml", ".ini", ".cfg")) or ".env" in name:
        return "config"
    return "source"


def _strip_prefix(raw: str) -> str:
    raw = raw.strip()
    if raw == "/dev/null":
        return raw
    if raw.startswith("a/") or raw.startswith("b/"):
        return raw[2:]
    return raw


def parse_unified_diff(diff_text: str) -> list[ParsedFileDiff]:
    """Parse standard git unified diffs cleanly into structured files, hunks, and numbered lines."""
    if not diff_text or not diff_text.strip():
        return []

    lines = diff_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    files: list[ParsedFileDiff] = []
    cur_file: ParsedFileDiff | None = None
    cur_hunk: DiffHunk | None = None
    old_ln = 0
    new_ln = 0

    def _flush_hunk() -> None:
        nonlocal cur_hunk
        if cur_file is not None and cur_hunk is not None:
            cur_file.hunks.append(cur_hunk)
            cur_hunk = None

    def _flush_file() -> None:
        nonlocal cur_file
        _flush_hunk()
        if cur_file is not None:
            cur_file.language = detect_language(cur_file.path)
            files.append(cur_file)
            cur_file = None

    for raw_line in lines:
        m_diff = _DIFF_HEADER_RE.match(raw_line)
        if m_diff:
            _flush_file()
            old_p, new_p = m_diff.group(1), m_diff.group(2)
            cur_file = ParsedFileDiff(path=new_p, old_path=old_p, change_type="modified")
            continue

        if raw_line.startswith("new file mode "):
            if cur_file:
                cur_file.change_type = "added"
            continue
        if raw_line.startswith("deleted file mode "):
            if cur_file:
                cur_file.change_type = "deleted"
            continue
        if raw_line.startswith("rename from "):
            if cur_file:
                cur_file.old_path = raw_line[len("rename from ") :].strip()
                cur_file.change_type = "renamed"
            continue
        if raw_line.startswith("rename to "):
            if cur_file:
                cur_file.path = raw_line[len("rename to ") :].strip()
                cur_file.change_type = "renamed"
            continue

        if raw_line.startswith("--- "):
            p = _strip_prefix(raw_line[4:])
            if cur_file is None:
                cur_file = ParsedFileDiff(path=p if p != "/dev/null" else "unknown", old_path=p)
            elif p == "/dev/null":
                cur_file.change_type = "added"
            else:
                cur_file.old_path = p
            continue

        if raw_line.startswith("+++ "):
            p = _strip_prefix(raw_line[4:])
            if cur_file is None:
                cur_file = ParsedFileDiff(path=p if p != "/dev/null" else "unknown")
            elif p == "/dev/null":
                cur_file.change_type = "deleted"
            else:
                cur_file.path = p
            continue

        m_hunk = _HUNK_RE.match(raw_line)
        if m_hunk:
            if cur_file is None:
                cur_file = ParsedFileDiff(path="patch.diff")
            _flush_hunk()
            old_start = int(m_hunk.group(1))
            old_count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            new_start = int(m_hunk.group(3))
            new_count = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            header = m_hunk.group(5).strip()
            old_ln = old_start
            new_ln = new_start
            cur_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=header,
            )
            continue

        if cur_hunk is not None:
            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                cur_hunk.lines.append(DiffHunkLine(kind="add", old_line=None, new_line=new_ln, text=raw_line[1:]))
                if cur_file:
                    cur_file.additions += 1
                new_ln += 1
            elif raw_line.startswith("-") and not raw_line.startswith("---"):
                cur_hunk.lines.append(DiffHunkLine(kind="del", old_line=old_ln, new_line=None, text=raw_line[1:]))
                if cur_file:
                    cur_file.deletions += 1
                old_ln += 1
            elif raw_line.startswith(" "):
                cur_hunk.lines.append(DiffHunkLine(kind="ctx", old_line=old_ln, new_line=new_ln, text=raw_line[1:]))
                old_ln += 1
                new_ln += 1
            elif raw_line.startswith("\\ No newline"):
                continue

    _flush_file()
    return files


def synthesize_diff_from_snapshots(
    base_files: list[FileSnapshot],
    head_files: list[FileSnapshot],
) -> str:
    """Create a unified diff when users supply base/head snapshots instead of a raw patch."""
    import difflib

    base_map = {f.path: f.content for f in base_files}
    head_map = {f.path: f.content for f in head_files}
    chunks: list[str] = []
    for path in sorted(set(base_map) | set(head_map)):
        b_text = base_map.get(path)
        h_text = head_map.get(path)
        if b_text == h_text:
            continue
        b_lines = [] if b_text is None else b_text.splitlines(keepends=True)
        h_lines = [] if h_text is None else h_text.splitlines(keepends=True)
        header = f"diff --git a/{path} b/{path}\n"
        if b_text is None:
            header += "new file mode 100644\n"
        elif h_text is None:
            header += "deleted file mode 100644\n"
        diff = difflib.unified_diff(
            b_lines,
            h_lines,
            fromfile="/dev/null" if b_text is None else f"a/{path}",
            tofile="/dev/null" if h_text is None else f"b/{path}",
            n=3,
        )
        chunks.append(header + "".join(diff))
    return "\n".join(chunks)


def apply_unified_diff_to_text(original: str, file_diff: ParsedFileDiff) -> str:
    """Best-effort deterministic hunk applicator for computing patched previews safely."""
    if file_diff.change_type == "deleted":
        return ""
    if file_diff.change_type == "added" and not original:
        return "\n".join(ln.text for ln in file_diff.added_lines) + "\n"

    src_lines = original.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    cursor = 0
    for hunk in file_diff.hunks:
        start_idx = max(0, hunk.old_start - 1)
        if start_idx > cursor:
            out.extend(src_lines[cursor:start_idx])
        idx = start_idx
        for ln in hunk.lines:
            if ln.kind == "ctx":
                if idx < len(src_lines):
                    out.append(src_lines[idx])
                    idx += 1
                else:
                    out.append(ln.text)
            elif ln.kind == "del":
                idx += 1
            elif ln.kind == "add":
                out.append(ln.text)
        cursor = idx
    if cursor < len(src_lines):
        out.extend(src_lines[cursor:])
    return "\n".join(out)


def safe_extract_zip_snapshots(raw_bytes: bytes) -> list[FileSnapshot]:
    """Safely extract text files from an uploaded zip archive with zip-slip and size caps."""
    if len(raw_bytes) > _MAX_ZIP_BYTES:
        raise ValueError(f"ZIP exceeds maximum size of {_MAX_ZIP_BYTES // (1024 * 1024)} MB.")
    snapshots: list[FileSnapshot] = []
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            normalized = info.filename.replace("\\", "/")
            if normalized.startswith("/") or ".." in Path(normalized).parts or ":" in normalized:
                raise ValueError(f"Blocked unsafe zip entry path: {info.filename}")
            if len(snapshots) >= _MAX_ZIP_FILES:
                break
            # Stream-read bounded bytes instead of trusting potentially forged zip header file_size
            with zf.open(info, "r") as zmember:
                data = zmember.read(_MAX_SINGLE_FILE_BYTES + 1)
            if len(data) > _MAX_SINGLE_FILE_BYTES:
                continue
            total_uncompressed += len(data)
            if total_uncompressed > _MAX_ZIP_BYTES * 2:
                raise ValueError("ZIP uncompressed payload exceeds safety limit.")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            snapshots.append(
                FileSnapshot(path=normalized, content=text, role=classify_file_role(normalized))  # type: ignore[arg-type]
            )
    return snapshots


def _validate_public_github_url(url: str) -> tuple[str, str, int]:
    """Strict allowlist validation preventing SSRF against internal/private hosts."""
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        raise ValueError("Only public https://github.com/<owner>/<repo>/pull/<number> URLs are allowed.")
    try:
        ipaddress.ip_address(parsed.hostname)
        raise ValueError("IP-literal URLs are forbidden.")
    except ValueError as exc:
        if "IP-literal" in str(exc):
            raise
    m = _GITHUB_PR_RE.match(url.strip())
    if not m:
        raise ValueError("URL must match https://github.com/<owner>/<repo>/pull/<number>.")
    # Reject dot-dot traversal segments in owner/repo
    if ".." in (m.group(1), m.group(2)):
        raise ValueError("Invalid repository path segments.")
    return m.group(1), m.group(2), int(m.group(3))


async def fetch_public_github_pr(pr_url: str) -> dict[str, Any]:
    """Fetch PR metadata, unified diff, and top-level policy docs from public GitHub API."""
    owner, repo, number = _validate_public_github_url(pr_url)
    cache_key = f"{owner}/{repo}#{number}"
    now = time.monotonic()
    cached = _PR_CACHE.get(cache_key)
    if cached and (now - cached[0]) < _PR_CACHE_TTL_S:
        return cached[1]

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "DriftGuard-AI/1.0 (Zyrelyx Hackathon)",
    }
    diff_headers = {
        "Accept": "application/vnd.github.v3.diff",
        "User-Agent": "DriftGuard-AI/1.0 (Zyrelyx Hackathon)",
    }
    base_api = f"https://api.github.com/repos/{owner}/{repo}"

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        meta_resp = await client.get(f"{base_api}/pulls/{number}", headers=headers)
        if meta_resp.status_code == 404:
            raise ValueError("GitHub PR not found or repository is private.")
        if meta_resp.status_code == 403:
            raise ValueError("GitHub API rate limit reached; try again shortly or paste the diff directly.")
        meta_resp.raise_for_status()
        meta = meta_resp.json()

        diff_resp = await client.get(f"{base_api}/pulls/{number}", headers=diff_headers)
        diff_resp.raise_for_status()
        diff_text = diff_resp.text[:350000]

        policy_docs: list[dict[str, str]] = []
        base_sha = (meta.get("base") or {}).get("sha", "main")
        for doc_name in ("README.md", "SLA.md", "SECURITY.md", "openapi.yaml", "openapi.json"):
            doc_resp = await client.get(
                f"https://raw.githubusercontent.com/{owner}/{repo}/{base_sha}/{doc_name}",
                headers={"User-Agent": "DriftGuard-AI/1.0"},
            )
            if doc_resp.status_code == 200 and len(doc_resp.text) <= 80000:
                policy_docs.append(
                    {"path": doc_name, "content": doc_resp.text[:40000], "role": classify_file_role(doc_name)}
                )

    payload = {
        "title": f"{owner}/{repo}#{number}: {meta.get('title', 'Pull Request')}",
        "description": (meta.get("body") or "")[:12000],
        "diff_text": diff_text,
        "policy_docs": policy_docs,
        "source_url": f"https://github.com/{owner}/{repo}/pull/{number}",
        "stats": {
            "additions": meta.get("additions", 0),
            "deletions": meta.get("deletions", 0),
            "changed_files": meta.get("changed_files", 0),
            "author": (meta.get("user") or {}).get("login", "unknown"),
            "state": meta.get("state", "open"),
        },
    }
    _PR_CACHE[cache_key] = (now, payload)
    return payload
