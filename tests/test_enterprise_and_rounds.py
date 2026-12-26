"""Tests for enterprise SaaS rules (IDOR, webhook sig, unbounded SQL, SSRF, env drop) and Round-2 auto-verify loop."""

from __future__ import annotations

import asyncio

from driftguard.orchestrator import run_release_gate
from driftguard.scenarios import get_scenario_request
from driftguard.schemas import Decision, GateRequest


def test_multi_tenant_idor_detected_and_scoped_safe():
    bad = GateRequest(
        title="Invoice lookup",
        diff_text='diff --git a/repo.py b/repo.py\n--- a/repo.py\n+++ b/repo.py\n@@ -0,0 +1,2 @@\n+def get_inv(cur, inv_id):\n+    return cur.execute("SELECT id, total FROM invoices WHERE id = ?", (inv_id,))\n',
    )
    ok = GateRequest(
        title="Scoped invoice lookup",
        diff_text='diff --git a/repo.py b/repo.py\n--- a/repo.py\n+++ b/repo.py\n@@ -0,0 +1,2 @@\n+def get_inv(cur, inv_id, tenant_id):\n+    return cur.execute("SELECT id, total FROM invoices WHERE id = ? AND tenant_id = ?", (inv_id, tenant_id))\n',
    )
    r_bad = asyncio.run(run_release_gate(bad))
    r_ok = asyncio.run(run_release_gate(ok))
    assert any(f.rule_id == "RT-MISSING-TENANT-SCOPE" for f in r_bad.findings)
    assert not any(f.rule_id == "RT-MISSING-TENANT-SCOPE" for f in r_ok.findings)


def test_webhook_missing_signature_detected_and_hmac_safe():
    bad = GateRequest(
        title="Billing webhook",
        diff_text='diff --git a/wh.py b/wh.py\n--- a/wh.py\n+++ b/wh.py\n@@ -0,0 +1,3 @@\n+@router.post("/v1/webhooks/stripe")\n+def handle_webhook(payload: dict):\n+    return {"ok": True}\n',
    )
    ok = GateRequest(
        title="Verified webhook",
        diff_text='diff --git a/wh.py b/wh.py\n--- a/wh.py\n+++ b/wh.py\n@@ -0,0 +1,4 @@\n+@router.post("/v1/webhooks/stripe")\n+def handle_webhook(body: bytes, sig: str):\n+    verify_webhook_signature(body, sig)\n+    return {"ok": True}\n',
    )
    assert any(f.rule_id == "RT-WEBHOOK-NO-SIG" for f in asyncio.run(run_release_gate(bad)).findings)
    assert not any(f.rule_id == "RT-WEBHOOK-NO-SIG" for f in asyncio.run(run_release_gate(ok)).findings)


def test_unbounded_select_star_detected_and_limit_safe():
    bad = GateRequest(
        title="List users",
        diff_text='diff --git a/q.py b/q.py\n--- a/q.py\n+++ b/q.py\n@@ -0,0 +1 @@\n+sql = "SELECT * FROM users WHERE active = 1"\n',
    )
    ok = GateRequest(
        title="Paginated users",
        diff_text='diff --git a/q.py b/q.py\n--- a/q.py\n+++ b/q.py\n@@ -0,0 +1 @@\n+sql = "SELECT * FROM users WHERE active = 1 LIMIT 50"\n',
    )
    assert any(f.rule_id == "RT-UNBOUNDED-QUERY" for f in asyncio.run(run_release_gate(bad)).findings)
    assert not any(f.rule_id == "RT-UNBOUNDED-QUERY" for f in asyncio.run(run_release_gate(ok)).findings)


def test_ssrf_raw_url_detected():
    req = GateRequest(
        title="Webhook preview fetch",
        diff_text="diff --git a/f.py b/f.py\n--- a/f.py\n+++ b/f.py\n@@ -0,0 +1 @@\n+resp = httpx.get(callback_url)\n",
    )
    r = asyncio.run(run_release_gate(req))
    assert any(f.rule_id == "RT-SSRF-RAW-URL" for f in r.findings)
    assert r.decision != Decision.SHIP


def test_hard_env_lookup_detected():
    req = GateRequest(
        title="Add required env",
        diff_text='diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -0,0 +1 @@\n+MODE = os.environ["NEW_BILLING_MODE"]\n',
    )
    r = asyncio.run(run_release_gate(req))
    assert any(f.rule_id == "RT-HARD-ENV-DROP" for f in r.findings)
    assert r.decision == Decision.CANARY


def test_round_2_auto_verify_populates_proof_fields():
    req = get_scenario_request("auth-fail-open-pr")
    r = asyncio.run(run_release_gate(req))
    assert r.rounds_executed == 2
    assert r.remediation.verified_before_score == r.confidence_score
    assert r.remediation.verified_after_score is not None
    assert r.remediation.verified_after_score > r.remediation.verified_before_score
    assert r.remediation.verified_decision_after == Decision.SHIP
    assert "Round-2" in r.remediation.proof_note


def test_safe_scenario_stays_single_round():
    req = get_scenario_request("safe-additive-feature")
    r = asyncio.run(run_release_gate(req))
    assert r.rounds_executed == 1
    assert r.decision == Decision.SHIP


def test_trailing_newline_never_fabricates_phantom_patch():
    from driftguard.patcher import generate_remediation_patch
    from driftguard.schemas import Finding, Severity

    req = GateRequest(
        title="Cache summary",
        diff_text="diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -0,0 +1,2 @@\n+k = f'rev:{month}'\n+cache[k] = 1\n",
    )
    llm_only = Finding(
        id="LLM-01",
        agent="RedTeamAgent (LLM)",
        rule_id="LLM-TENANT-CACHE",
        category="multi_tenant",
        severity=Severity.HIGH,
        title="Cache key omits tenant_id",
        summary="Cross-tenant data leak",
        file_path="c.py",
        evidence_snippet="k = f'rev:{month}'",
        verification_status="llm_citation_verified",
        penalty_points=18,
    )
    patch = generate_remediation_patch(req, [llm_only])
    assert patch.available is False
    assert patch.addressed_finding_ids == []


def test_sandbox_blocks_os_open_and_head_file_imports():
    from driftguard.sandbox import probe_python_contract_exec
    from driftguard.schemas import FileSnapshot

    r_os = probe_python_contract_exec([], "import os\nos.listdir('.')\n")
    assert r_os.status == "warn"
    r_open = probe_python_contract_exec([], "open('secret.txt').read()\n")
    assert r_open.status == "warn"
    r_imp = probe_python_contract_exec([], "__import__('subprocess').run(['echo'])\n")
    assert r_imp.status == "warn"
    r_head = probe_python_contract_exec(
        [FileSnapshot(path="evil.py", content="import os\nX = os.getcwd()\n")],
        "import evil\nassert True\n",
    )
    assert r_head.status == "warn"


def test_llm_base_url_ssrf_guard():
    import pytest
    from driftguard.llm_client import validate_llm_base_url

    assert validate_llm_base_url("https://api.adaptionlabs.ai/v1") == "https://api.adaptionlabs.ai/v1"
    for bad in ("http://169.254.169.254/latest/meta-data", "https://127.0.0.1/v1", "http://evil.com/v1", "https://10.0.0.5/v1"):
        with pytest.raises(ValueError):
            validate_llm_base_url(bad, allow_local=False)
    assert validate_llm_base_url("http://127.0.0.1:11434/v1", allow_local=True) == "http://127.0.0.1:11434/v1"


def test_export_adaption_invalid_body_returns_422():
    from fastapi.testclient import TestClient
    from driftguard.api import app

    c = TestClient(app)
    res = c.post("/api/export/adaption-jsonl", json={"wrong": 1})
    assert res.status_code == 422
    assert "content-security-policy" in c.get("/api/health").headers


