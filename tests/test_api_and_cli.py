"""API, SSE streaming, security header, and CLI tests for DriftGuard AI."""

from __future__ import annotations

import io
import json
import zipfile

from fastapi.testclient import TestClient

from driftguard.api import app
from driftguard.cli import main as cli_main

client = TestClient(app)


def test_health_and_security_headers():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    body = res.json()
    assert body["status"] == "ok"
    assert "api_key" not in json.dumps(body).lower()


def test_root_serves_html():
    res = client.get("/")
    assert res.status_code == 200
    assert "DriftGuard" in res.text


def test_scenarios_list_and_404():
    res = client.get("/api/scenarios")
    assert res.status_code == 200
    assert len(res.json()) == 10
    assert client.get("/api/scenarios/nonexistent").status_code == 404


def test_gate_rejects_empty_payload():
    res = client.post("/api/gate", json={"title": "Empty", "diff_text": ""})
    assert res.status_code == 400


def test_gate_and_sse_stream():
    sc = client.get("/api/scenarios/sla-timeout-storm").json()
    res = client.post("/api/gate", json=sc)
    assert res.status_code == 200
    assert res.json()["decision"] == "HOLD"

    with client.stream("POST", "/api/gate/stream", json=sc) as stream:
        assert stream.status_code == 200
        events = [
            json.loads(line[6:])
            for line in stream.iter_lines()
            if line and line.startswith("data: ")
        ]
    types = [e["type"] for e in events]
    assert types.count("agent_start") == 6
    assert types.count("agent_done") == 6
    assert "receipt" in types


def test_patch_verify_endpoint():
    sc = client.get("/api/scenarios/sla-timeout-storm").json()
    res = client.post("/api/patch-verify", json={"original_request": sc, "use_llm": False})
    assert res.status_code == 200
    data = res.json()
    assert data["after_score"] > data["before_score"]
    assert data["after_decision"] == "SHIP"


def test_upload_zip_rejects_zip_slip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../pwn.txt", "bad")
    res = client.post("/api/upload-zip", files={"file": ("bad.zip", buf.getvalue(), "application/zip")})
    assert res.status_code == 400


def test_github_pr_rejects_ssrf():
    res = client.post("/api/github-pr", json={"pr_url": "http://127.0.0.1:8000/api/health"})
    assert res.status_code == 400


def test_export_endpoints():
    sc = client.get("/api/scenarios/auth-fail-open-pr").json()
    receipt = client.post("/api/gate", json=sc).json()
    assert client.post("/api/export/markdown", json=receipt).status_code == 200
    assert client.post("/api/export/sarif", json=receipt).status_code == 200
    assert client.post("/api/export/adaption-jsonl", json={"receipt": receipt, "diff_text": sc["diff_text"]}).status_code == 200
    assert client.get("/api/export/github-actions-yaml").status_code == 200


def test_cli_exit_codes(capsys):
    rc_safe = cli_main(["gate", "--scenario", "safe-additive-feature", "--fail-on", "hold"])
    assert rc_safe == 0
    rc_hold = cli_main(["gate", "--scenario", "auth-fail-open-pr", "--fail-on", "hold"])
    assert rc_hold == 1
    out = capsys.readouterr().out
    assert "SHIP" in out and "HOLD" in out
