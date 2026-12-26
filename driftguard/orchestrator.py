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


def _compute_receipt_sha256(receipt: ReleaseReceipt) -> str:
    import hashlib, json

    payload = json.dumps(
        {
            "receipt_id": receipt.receipt_id,
            "created_at_utc": receipt.created_at_utc,
            "title": receipt.title,
            "decision": receipt.decision.value,
            "confidence_score": receipt.confidence_score,
            "engine_mode": receipt.engine_mode,
            "rounds_executed": receipt.rounds_executed,
            "score_breakdown": [(b.label, b.delta) for b in receipt.score_breakdown],
            "blast_radius_score": receipt.blast_radius.blast_radius_score,
            "promises": [(p.id, p.status) for p in receipt.promises],
            "findings": [(f.rule_id, f.file_path, f.severity.value, f.penalty_points) for f in receipt.findings],
            "probes": [(p.probe_id, p.status) for p in receipt.sandbox_probes],
            "remediation_patch_sha": hashlib.sha256(receipt.remediation.patch_diff.encode("utf-8")).hexdigest()[:16],
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def run_release_gate(
    request: GateRequest,
    llm_config: LLMConfig | None = None,
    skip_patch_gen: bool = False,
    skip_round2: bool = False,
) -> ReleaseReceipt:
    """Execute the full 6-agent release gate pipeline synchronously to a tamper-evident ReleaseReceipt."""
    receipt: ReleaseReceipt | None = None
    async for event in stream_release_gate(request, llm_config=llm_config, skip_patch_gen=skip_patch_gen, skip_round2=skip_round2):
        if event["type"] == "receipt":
            receipt = ReleaseReceipt.model_validate(event["data"])
    assert receipt is not None, "Orchestrator failed to emit ReleaseReceipt."
    return receipt


async def stream_release_gate(
    request: GateRequest,
    llm_config: LLMConfig | None = None,
    skip_patch_gen: bool = False,
    skip_round2: bool = False,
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

    # Step 6 (Round 1): ReleaseArbiterAgent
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

    # Bounded Round 2: Auto-verify generated deterministic remediation patch without ever fake-clearing LLM-only findings!
    if (
        not skip_patch_gen
        and not skip_round2
        and receipt.remediation.available
        and receipt.remediation.addressed_finding_ids
        and receipt.findings
    ):
        r2_t0 = time.perf_counter()
        patched_diff = receipt.remediation.patched_diff_text or request.diff_text
        patched_head = receipt.remediation.patched_head_files or request.head_files
        after_req = request.model_copy(
            update={
                "title": f"{request.title} [AUTO-VERIFY ROUND 2]",
                "diff_text": patched_diff,
                "head_files": patched_head,
                "use_llm": False,
            }
        )
        r2_diff_text, r2_diffs = _prepare_diff(after_req)
        r2_routing, _ = run_intake_router(after_req, r2_diffs)
        r2_br, _ = run_impact_mapper(after_req, r2_diffs, _elapsed())
        r2_probes, r2_sbx, _ = run_sandbox_verifier(after_req, r2_diffs, _elapsed())
        r2_promises, r2_prm, _ = run_promise_auditor(after_req, r2_diffs, r2_probes, _elapsed())
        r2_rt, r2_ca, _ = await run_red_team_agent(after_req, r2_diffs, r2_routing, r2_prm + r2_sbx, _elapsed(), None)
        # Preserve any LLM-only findings from Round 1 because Round 2 runs deterministically (use_llm=False)
        carried_llm_findings = [
            f for f in receipt.findings
            if f.verification_status == "llm_citation_verified" and f.id not in receipt.remediation.addressed_finding_ids
        ]
        r2_receipt = run_release_arbiter(
            request=after_req,
            routing=r2_routing,
            blast_radius=r2_br,
            promises=r2_promises,
            findings=r2_prm + r2_rt + r2_sbx + carried_llm_findings,
            probes=r2_probes,
            citation_audit=r2_ca,
            prior_trace=[],
            rounds_executed=2,
            circuit_breaker_triggered=False,
            elapsed_ms=_elapsed(),
            skip_patch_gen=True,
        )
        r2_ms = round((time.perf_counter() - r2_t0) * 1000.0, 2)
        if r2_receipt.confidence_score > receipt.confidence_score or r2_receipt.decision != receipt.decision:
            note = (
                f"Round-2 auto-verification proved score {receipt.confidence_score} ({receipt.decision.value}) "
                f"-> {r2_receipt.confidence_score} ({r2_receipt.decision.value})."
            )
            if carried_llm_findings:
                note += f" ({len(carried_llm_findings)} LLM finding(s) preserved for manual review.)"
        else:
            note = "Round-2 re-scan did not raise score; manual engineering review required."
        updated_rem = receipt.remediation.model_copy(
            update={
                "verified_before_score": receipt.confidence_score,
                "verified_after_score": r2_receipt.confidence_score,
                "verified_decision_after": r2_receipt.decision,
                "proof_note": note,
            }
        )
        updated_trace = list(receipt.trace)
        arb = updated_trace[-1].model_copy(
            update={
                "duration_ms": round(updated_trace[-1].duration_ms + r2_ms, 2),
                "summary": updated_trace[-1].summary + f" [Round-2 +{r2_ms:.1f}ms: {receipt.confidence_score}->{r2_receipt.confidence_score}]",
            }
        )
        updated_trace[-1] = arb
        receipt = receipt.model_copy(
            update={
                "remediation": updated_rem,
                "rounds_executed": 2,
                "trace": updated_trace,
                "total_duration_ms": round(sum(t.duration_ms for t in updated_trace), 2),
            }
        )
        receipt = receipt.model_copy(update={"receipt_sha256": _compute_receipt_sha256(receipt)})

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
        skip_round2=True,
    )
    patched_diff = payload.patch_override_diff or before.remediation.patched_diff_text
    # If caller supplied a custom override patch diff, do not keep stale head_files
    patched_head = [] if payload.patch_override_diff else (before.remediation.patched_head_files or payload.original_request.head_files)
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
