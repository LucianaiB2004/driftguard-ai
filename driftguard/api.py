"""FastAPI backend + SSE real-time agent trace stream for DriftGuard AI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel, Field, ValidationError

from .llm_client import resolve_llm_config, validate_llm_base_url
from .diff_parser import fetch_public_github_pr, safe_extract_zip_snapshots, synthesize_diff_from_snapshots
from .exporters import (
    export_adaption_jsonl,
    export_github_actions_yaml,
    export_pr_comment_markdown,
    export_sarif,
)
from .llm_client import resolve_llm_config
from .orchestrator import run_release_gate, stream_release_gate, verify_remediation_patch
from .scenarios import get_scenario_request, list_scenarios
from .schemas import (
    GateRequest,
    GitHubPRFetchRequest,
    LLMConfig,
    PatchVerifyRequest,
    ReleaseReceipt,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
ROOT_DIR = BASE_DIR.parent
EVAL_REPORT_PATH = ROOT_DIR / "artifacts" / "eval_report.json"
REAL_PR_AUDIT_PATH = ROOT_DIR / "artifacts" / "real_pr_audit.json"
LLM_ABLATION_PATH = ROOT_DIR / "artifacts" / "llm_ablation.json"

import os
app = FastAPI(
    title="DriftGuard AI — Autonomous Release & SLA Gate",
    version="1.1.0",
    description="6-agent release verification engine with AST blast radius, promise auditing, adversarial review, isolated sandbox probes, and tamper-evident SHA-256 receipts.",
)

_ALLOWED_ORIGINS = [
    o.strip() for o in os.getenv(
        "DRIFTGUARD_ALLOWED_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000,https://lucianaib2004.github.io",
    ).split(",") if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-DG-LLM-Key", "X-DG-LLM-Base-Url", "X-DG-LLM-Model"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next: Any):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self' https://api.github.com https:; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    return response


def _session_llm_override(request: Request) -> LLMConfig | None:
    key = request.headers.get("X-DG-LLM-Key", "").strip()
    if not key:
        return None
    raw_base_url = request.headers.get("X-DG-LLM-Base-Url", "").strip() or None
    allow_local = os.getenv("DRIFTGUARD_ALLOW_LOCAL_LLM", "").lower() in ("1", "true", "yes")
    try:
        base_url = validate_llm_base_url(raw_base_url, allow_local=allow_local)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    model = request.headers.get("X-DG-LLM-Model", "").strip() or "gpt-4o-mini"
    return LLMConfig(enabled=True, api_key=key, base_url=base_url, model=model, provider_label="byok_session")


@app.get("/api/health")
async def health() -> dict[str, Any]:
    cfg = resolve_llm_config()
    return {
        "status": "ok",
        "version": "1.1.0",
        "llm_server_configured": cfg.enabled,
        "llm_provider": cfg.provider_label if cfg.enabled else "deterministic_only",
        "llm_model": cfg.model if cfg.enabled else None,
        "eval_report_available": EVAL_REPORT_PATH.is_file(),
    }


@app.get("/api/scenarios")
async def api_scenarios() -> list[dict[str, Any]]:
    return [s.model_dump(mode="json") for s in list_scenarios()]


@app.get("/api/scenarios/{scenario_id}")
async def api_scenario_detail(scenario_id: str) -> dict[str, Any]:
    try:
        req = get_scenario_request(scenario_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found.")
    return req.model_dump(mode="json")


@app.post("/api/gate")
async def api_gate(payload: GateRequest, request: Request) -> dict[str, Any]:
    if not payload.diff_text.strip() and not payload.head_files and not payload.base_files:
        raise HTTPException(status_code=400, detail="Provide a unified diff, base/head files, or load a scenario.")
    override = _session_llm_override(request)
    receipt = await run_release_gate(payload, llm_config=override)
    return receipt.model_dump(mode="json")


@app.post("/api/gate/stream")
async def api_gate_stream(payload: GateRequest, request: Request) -> StreamingResponse:
    if not payload.diff_text.strip() and not payload.head_files and not payload.base_files:
        raise HTTPException(status_code=400, detail="Provide a unified diff, base/head files, or load a scenario.")
    override = _session_llm_override(request)

    async def _gen():
        async for evt in stream_release_gate(payload, llm_config=override):
            yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/patch-verify")
async def api_patch_verify(payload: PatchVerifyRequest, request: Request) -> dict[str, Any]:
    override = _session_llm_override(request)
    res = await verify_remediation_patch(payload, llm_config=override)
    return res.model_dump(mode="json")


@app.post("/api/github-pr")
async def api_github_pr(payload: GitHubPRFetchRequest) -> dict[str, Any]:
    try:
        return await fetch_public_github_pr(payload.pr_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch GitHub PR: {type(exc).__name__}")


@app.post("/api/upload-zip")
async def api_upload_zip(file: UploadFile = File(...)) -> dict[str, Any]:
    max_bytes = 8 * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="ZIP exceeds maximum upload size of 8 MB.")
        chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        snaps = safe_extract_zip_snapshots(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not snaps:
        raise HTTPException(status_code=400, detail="No readable text source files found inside ZIP.")
    policy = [s for s in snaps if s.role in ("policy", "docs")]
    code = [s for s in snaps if s.role not in ("policy", "docs")] or snaps
    diff = synthesize_diff_from_snapshots([], code)
    return {
        "title": f"ZIP Upload: {file.filename or 'bundle.zip'}",
        "diff_text": diff[:350000],
        "head_files": [s.model_dump(mode="json") for s in code[:25]],
        "policy_docs": [s.model_dump(mode="json") for s in policy[:10]],
        "file_count": len(snaps),
    }


@app.get("/api/benchmarks")
async def api_benchmarks() -> JSONResponse:
    if not EVAL_REPORT_PATH.is_file():
        return JSONResponse({"available": False, "message": "Run `python scripts/run_eval.py` to generate evaluation metrics."})
    data = json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8"))
    if REAL_PR_AUDIT_PATH.is_file():
        data["real_pr_audit"] = json.loads(REAL_PR_AUDIT_PATH.read_text(encoding="utf-8"))
    if LLM_ABLATION_PATH.is_file():
        data["llm_ablation"] = json.loads(LLM_ABLATION_PATH.read_text(encoding="utf-8"))
    return JSONResponse(data)


@app.post("/api/export/markdown")
async def api_export_md(receipt: ReleaseReceipt) -> PlainTextResponse:
    return PlainTextResponse(export_pr_comment_markdown(receipt), media_type="text/markdown")


@app.post("/api/export/sarif")
async def api_export_sarif(receipt: ReleaseReceipt) -> JSONResponse:
    return JSONResponse(export_sarif(receipt))


class _AdaptionExportReq(BaseModel):
    receipt: ReleaseReceipt
    diff_text: str = Field(default="", max_length=400000)


@app.post("/api/export/adaption-jsonl")
async def api_export_adaption(payload: _AdaptionExportReq) -> PlainTextResponse:
    return PlainTextResponse(export_adaption_jsonl(payload.receipt, payload.diff_text), media_type="application/x-ndjson")


@app.get("/api/export/github-actions-yaml")
async def api_export_gh_yaml() -> PlainTextResponse:
    return PlainTextResponse(export_github_actions_yaml(), media_type="text/yaml")


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/styles.css")
async def serve_styles() -> FileResponse:
    return FileResponse(STATIC_DIR / "styles.css", media_type="text/css")


@app.get("/app.js")
async def serve_app_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript")


@app.get("/edge_engine.js")
async def serve_edge_js() -> FileResponse:
    return FileResponse(STATIC_DIR / "edge_engine.js", media_type="application/javascript")


@app.get("/")
async def root() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
