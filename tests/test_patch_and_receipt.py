"""Tests for remediation patch proof-of-improvement, SHA-256 receipt determinism, and exporters."""

from __future__ import annotations

import asyncio
import json

from driftguard.exporters import (
    export_adaption_jsonl,
    export_github_actions_yaml,
    export_pr_comment_markdown,
    export_sarif,
)
from driftguard.orchestrator import run_release_gate, verify_remediation_patch
from driftguard.scenarios import get_scenario_request
from driftguard.schemas import Decision, PatchVerifyRequest


def test_patch_verify_improves_auth_scenario():
    req = get_scenario_request("auth-fail-open-pr")
    res = asyncio.run(verify_remediation_patch(PatchVerifyRequest(original_request=req)))
    assert res.before_decision == Decision.HOLD
    assert res.after_score > res.before_score
    assert res.before_receipt_sha256 != res.after_receipt_sha256


def test_patch_verify_improves_sla_scenario_to_ship():
    req = get_scenario_request("sla-timeout-storm")
    res = asyncio.run(verify_remediation_patch(PatchVerifyRequest(original_request=req)))
    assert res.before_decision == Decision.HOLD
    assert res.after_decision == Decision.SHIP
    assert res.score_delta > 0


def test_patch_verify_improves_openapi_and_sql_and_secret():
    for sid in ("openapi-breaking-v1", "sql-destructive-drop", "sqli-and-secret-leak", "canary-silent-except"):
        req = get_scenario_request(sid)
        res = asyncio.run(verify_remediation_patch(PatchVerifyRequest(original_request=req)))
        assert res.after_score > res.before_score, f"{sid} did not improve: {res.before_score} -> {res.after_score}"


def test_receipt_sha256_format_and_trace_completeness():
    req = get_scenario_request("safe-additive-feature")
    r = asyncio.run(run_release_gate(req))
    assert len(r.receipt_sha256) == 64
    assert r.receipt_id.startswith("DG-")
    assert r.confidence_score == 100
    assert r.decision == Decision.SHIP
    assert len(r.trace) == 6


def test_exporters_produce_valid_outputs():
    req = get_scenario_request("pricing-drift-fee")
    r = asyncio.run(run_release_gate(req))

    md = export_pr_comment_markdown(r)
    assert "DriftGuard AI Release Gate" in md
    assert r.receipt_id in md

    sarif = export_sarif(r)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    jsonl = export_adaption_jsonl(r, req.diff_text)
    rows = [json.loads(line) for line in jsonl.splitlines()]
    assert len(rows) == 2
    assert rows[0]["format"] == "adaption_sft_verified_v1"
    assert rows[1]["format"] == "adaption_dpo_template_v1"
    assert rows[1]["rejected"] is None
    assert rows[1]["rejected_is_synthetic_baseline_placeholder"] is True

    gha = export_github_actions_yaml()
    assert "python -m driftguard gate" in gha
