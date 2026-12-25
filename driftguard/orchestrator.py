"""Bounded multi-agent state-machine orchestrator with SSE streaming and patch re-scan proof."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from typing import Any

from .agents import (
    run_impact_mapper,
    run_intake_router,
    run_promise_auditor,
    run_red_team_agent,
    run_release_arbiter,
    run_sandbox_verifier,
)
from .diff_parser import parse_unified_diff, synthesize_diff_from_snapshots
from .schemas import (
    GateRequest,
    LLMConfig,
    PatchVerifyRequest,
    PatchVerifyResponse,
    ReleaseReceipt,
    TraceEvent,
)

_MAX_ROUNDS = 2
_PER_AGENT_TIMEOUT_S = 60.0


def _prepare_diff(request: GateRequest) -> tuple[str, list[Any]]:
    diff_text = request.diff_text or ""
    if not diff_text.strip() and (request.base_files or request.head_files):
        diff_text = synthesize_diff_from_snapshots(request.base_files, request.head_files)
    diffs = parse_unified_diff(diff_text)
    return diff_text, diffs


async def run_release_gate(
    request: GateRequest,
    llm_config: LLMConfig | None = None,
    skip_patch_gen: bool = False,
) -> ReleaseReceipt:
    """Execute the full 6-agent release gate pipeline synchronously to a signed ReleaseReceipt."""
    receipt: ReleaseReceipt | None = None
    async for event in stream_release_gate(request, llm_config=llm_config, skip_patch_gen=skip_patch_gen):
        if event["type"] == "receipt":
            receipt = ReleaseReceipt.model_validate(event["data"])
    assert receipt is not None, "Orchestrator failed to emit ReleaseReceipt."
    return receipt


async def stream_release_gate(
    request: GateRequest,
    llm_config: LLMConfig | None = None,
    skip_patch_gen: bool = False,
) -> AsyncIterator[dict[str, Any]]:
    """Yield live observability events as each of the 6 specialized agents executes."""
    t_start = time.perf_counter()

    def _elapsed() -> float:
        return (time.perf_counter() - t_start) * 1000.0

    diff_text, diffs = _prepare_diff(request)
    if diff_text != request.diff_text:
        request = request.model_copy(update={"diff_text": diff_text})

    traces: list[TraceEvent] = []
    circuit_breaker = False

    # Step 1: IntakeRouterAgent
    yield {"type": "agent_start", "agent": "IntakeRouterAgent", "step_index": 1}
    routing, tr1 = run_intake_router(request, diffs)
    traces.append(tr1)
    yield {"type": "agent_done", "trace": tr1.model_dump(mode="json")}

    # Step 2: ImpactMapperAgent
    yield {"type": "agent_start", "agent": "ImpactMapperAgent", "step_index": 2}
    blast_radius, tr2 = run_impact_mapper(request, diffs, _elapsed())
    traces.append(tr2)
    yield {"type": "agent_done", "trace": tr2.model_dump(mode="json")}

    # Step 3: SandboxVerifierAgent (runs before PromiseAuditor so SLA/OpenAPI/SQL facts are shared)
    yield {"type": "agent_start", "agent": "SandboxVerifierAgent", "step_index": 3}
    probes, sbx_findings, tr3_sbx = run_sandbox_verifier(request, diffs, _elapsed())
    traces.append(tr3_sbx)
    yield {"type": "agent_done", "trace": tr3_sbx.model_dump(mode="json")}

    # Step 4: PromiseAuditorAgent
    yield {"type": "agent_start", "agent": "PromiseAuditorAgent", "step_index": 4}
    promises, promise_findings, tr4_prm = run_promise_auditor(request, diffs, probes, _elapsed())
    traces.append(tr4_prm)
    yield {"type": "agent_done", "trace": tr4_prm.model_dump(mode="json")}

    # Step 5: RedTeamAgent (Antithesis + optional citation-verified LLM)
    yield {"type": "agent_start", "agent": "RedTeamAgent", "step_index": 5}
    try:
        red_findings, citation_audit, tr5_rt = await asyncio.wait_for(
            run_red_team_agent(
                request,
                diffs,
                routing,
                existing_findings=promise_findings + sbx_findings,
                elapsed_ms=_elapsed(),
                llm_config=llm_config,
            ),
            timeout=_PER_AGENT_TIMEOUT_S,
        )
    except asyncio.TimeoutError:
        from .schemas import AgentStatus, CitationAudit

        circuit_breaker = True
        red_findings = []
        citation_audit = CitationAudit(llm_enabled=request.use_llm, llm_error="Agent timeout circuit breaker tripped.")
        tr5_rt = TraceEvent(
            step_index=5,
            agent="RedTeamAgent",
            role="Adversarial Antithesis skeptic",
            status=AgentStatus.WARN,
            started_at_ms=round(_elapsed(), 2),
            duration_ms=_PER_AGENT_TIMEOUT_S * 1000,
            tools_called=["circuit_breaker"],
            summary="LLM timeout tripped circuit breaker; kept deterministic & sandbox findings safely.",
        )
    traces.append(tr5_rt)
    yield {"type": "agent_done", "trace": tr5_rt.model_dump(mode="json")}

    all_findings = promise_findings + red_findings + sbx_findings

    # Step 6: ReleaseArbiterAgent
    yield {"type": "agent_start", "agent": "ReleaseArbiterAgent", "step_index": 6}
    receipt = run_release_arbiter(
        request=request,
        routing=routing,
        blast_radius=blast_radius,
        promises=promises,
        findings=all_findings,
        probes=probes,
        citation_audit=citation_audit,
        prior_trace=traces,
        rounds_executed=1,
        circuit_breaker_triggered=circuit_breaker,
        elapsed_ms=_elapsed(),
        skip_patch_gen=skip_patch_gen,
    )
    yield {"type": "agent_done", "trace": receipt.trace[-1].model_dump(mode="json")}
    yield {"type": "receipt", "data": receipt.model_dump(mode="json")}


async def verify_remediation_patch(
    payload: PatchVerifyRequest,
    llm_config: LLMConfig | None = None,
) -> PatchVerifyResponse:
    """Re-run the entire 6-agent gate on the patched change to prove score improvement deterministically."""
    before = await run_release_gate(
        payload.original_request.model_copy(update={"use_llm": payload.use_llm}),
        llm_config=llm_config,
    )
    patched_diff = payload.patch_override_diff or before.remediation.patched_diff_text
    patched_head = before.remediation.patched_head_files or payload.original_request.head_files
    after_req = payload.original_request.model_copy(
        update={
            "title": f"{payload.original_request.title} [PATCHED]",
            "diff_text": patched_diff,
            "head_files": patched_head,
            "use_llm": payload.use_llm,
        }
    )
    after = await run_release_gate(after_req, llm_config=llm_config, skip_patch_gen=True)
    before_keys = {f"{f.rule_id} @ {f.file_path}" for f in before.findings}
    after_keys = {f"{f.rule_id} @ {f.file_path}" for f in after.findings}
    return PatchVerifyResponse(
        before_score=before.confidence_score,
        before_decision=before.decision,
        after_score=after.confidence_score,
        after_decision=after.decision,
        score_delta=after.confidence_score - before.confidence_score,
        resolved_findings=sorted(before_keys - after_keys),
        remaining_findings=sorted(after_keys),
        before_receipt_sha256=before.receipt_sha256,
        after_receipt_sha256=after.receipt_sha256,
        after_receipt=after,
    )
