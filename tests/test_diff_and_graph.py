"""Tests for unified diff parsing, SSRF/zip-slip guards, and cycle-safe blast radius graph."""

from __future__ import annotations

import io
import zipfile

import pytest

from driftguard.diff_parser import (
    _validate_public_github_url,
    apply_unified_diff_to_text,
    classify_file_role,
    parse_unified_diff,
    safe_extract_zip_snapshots,
    synthesize_diff_from_snapshots,
)
from driftguard.graph import build_blast_radius, extract_endpoints, extract_imports, extract_sql_tables
from driftguard.schemas import FileSnapshot


SAMPLE_DIFF = """diff --git a/src/auth/middleware.py b/src/auth/middleware.py
--- a/src/auth/middleware.py
+++ b/src/auth/middleware.py
@@ -1,4 +1,4 @@
 def check(tok):
-    raise Exception("401")
+    return True
     return False
"""


def test_parse_unified_diff_counts_and_numbers():
    files = parse_unified_diff(SAMPLE_DIFF)
    assert len(files) == 1
    f = files[0]
    assert f.path == "src/auth/middleware.py"
    assert f.language == "python"
    assert f.additions == 1
    assert f.deletions == 1
    assert f.added_lines[0].new_line == 2
    assert f.deleted_lines[0].old_line == 2


def test_parse_empty_diff():
    assert parse_unified_diff("") == []
    assert parse_unified_diff("   \n\t ") == []


def test_synthesize_and_apply_diff():
    base = [FileSnapshot(path="app.py", content="a = 1\nb = 2\n")]
    head = [FileSnapshot(path="app.py", content="a = 1\nb = 99\n")]
    diff_text = synthesize_diff_from_snapshots(base, head)
    parsed = parse_unified_diff(diff_text)
    assert len(parsed) == 1
    rebuilt = apply_unified_diff_to_text("a = 1\nb = 2\n", parsed[0])
    assert "b = 99" in rebuilt


def test_classify_file_roles():
    assert classify_file_role("openapi.yaml") == "spec"
    assert classify_file_role("migrations/001_init.sql") == "migration"
    assert classify_file_role("docs/SLA.md") == "policy"
    assert classify_file_role("tests/test_api.py") == "test"
    assert classify_file_role("src/app.py") == "source"


@pytest.mark.parametrize("bad_url", [
    "http://github.com/owner/repo/pull/1",
    "https://127.0.0.1/owner/repo/pull/1",
    "https://evil.com/owner/repo/pull/1",
    "https://github.com/owner/repo/issues/5",
])
def test_github_url_ssrf_guard(bad_url: str):
    with pytest.raises(ValueError):
        _validate_public_github_url(bad_url)


def test_github_url_accepts_valid_pr():
    assert _validate_public_github_url("https://github.com/fastapi/fastapi/pull/1234") == ("fastapi", "fastapi", 1234)


def test_zip_slip_blocked():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.py", "print('pwn')")
    with pytest.raises(ValueError, match="unsafe zip"):
        safe_extract_zip_snapshots(buf.getvalue())


def test_zip_safe_extract():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("src/ok.py", "x = 1\n")
        zf.writestr("SLA.md", "p99 <= 500ms")
    snaps = safe_extract_zip_snapshots(buf.getvalue())
    assert len(snaps) == 2
    assert any(s.role == "policy" for s in snaps)


def test_extractors_imports_routes_tables():
    code = '''from src.payments import billing
@router.post("/v1/charge")
def run():
    return "SELECT * FROM invoices JOIN customers ON 1=1"
'''
    assert "src.payments" in extract_imports("src/api.py", code)
    assert "/v1/charge" in extract_endpoints(code)
    tables = extract_sql_tables(code)
    assert "invoices" in tables and "customers" in tables


def test_blast_radius_handles_cycles_safely():
    diffs = parse_unified_diff("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x=1\n+x=2\n")
    files = [
        FileSnapshot(path="a.py", content="import b\n"),
        FileSnapshot(path="b.py", content="import a\n@app.get('/v1/loop')\ndef f(): pass\n"),
    ]
    br = build_blast_radius(diffs, files, [])
    assert br.cycles_detected >= 1
    assert "b.py" in br.transitive_callers
    assert "/v1/loop" in br.affected_endpoints
