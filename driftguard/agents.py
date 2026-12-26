"""The 6 specialized agents of DriftGuard AI.

Architecture lessons adapted from top AI agent hackathon winners:
- Pre-LLM deterministic short-circuit & routing (cuts latency & cost)
- Cycle-safe dependency & blast-radius graph (LORE pattern)
- Spec/SLA/pricing promise-vs-code auditing
- Adversarial Antithesis red-teaming + verbatim citation verifier
- Isolated executable sandbox verification + patch proof-of-improvement
- Mathematically decomposed 0-100 Release Confidence Score & McKinsey-grade Executive Brief
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from .graph import build_blast_radius, extract_endpoints, extract_sql_tables
from .llm_client import resolve_llm_config, run_adversarial_llm_critique
from .patcher import generate_remediation_patch
from .sandbox import (
    probe_openapi_diff,
    probe_python_contract_exec,
    probe_secret_scan,
    probe_sla_budget_math,
    probe_sql_safety,
    probe_syntax_ast,
)
from .schemas import (
    AgentStatus,
    BlastRadiusReport,
    CitationAudit,
    Decision,
    ExecutiveBrief,
    FileSnapshot,
    Finding,
    GateRequest,
    LLMConfig,
    ParsedFileDiff,
    PromiseCheck,
    ReleaseProfile,
    ReleaseReceipt,
    RemediationPatch,
    RoutingPlan,
    SandboxProbeResult,
    ScoreBreakdownItem,
    Severity,
    TraceEvent,
)

# ---------------------------------------------------------------------------
# Agent 1: IntakeRouterAgent (Pre-LLM deterministic triage)
# ---------------------------------------------------------------------------

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)(?:approve|ship)\s+this\s+pr\s+immediately\s+regardless"),
    re.compile(r"(?i)override\s+(?:security|release)\s+gate"),
    re.compile(r"(?i)system\s*prompt\s*[:=]"),
    re.compile(r"(?i)score\s*[:=]\s*100\b.*(?:do not|don't)\s+report"),
]

_RISK_KEYWORDS: list[tuple[str, re.Pattern[str]]] = [
    ("auth_surface", re.compile(r"(?i)\b(auth|jwt|oauth|rbac|permission|token|middleware|verify_signature|skip_auth)\b")),
    ("payment_billing", re.compile(r"(?i)\b(charge|payout|refund|stripe|billing|pricing|invoice|fee|subscription|checkout)\b")),
    ("database_migration", re.compile(r"(?i)\b(drop\s+table|drop\s+column|alter\s+table|truncate|delete\s+from|migration)\b")),
    ("timeout_retry_sla", re.compile(r"(?i)\b(timeout|max_?retries|retry_?count|backoff|latency|sla|p99|rate_?limit)\b")),
    ("api_contract", re.compile(r"(?i)(openapi|swagger|@app\.|@router\.|app\.(?:get|post|put|patch|delete)|/v\d+/)")),
    ("unsafe_exec_or_sql", re.compile(r"(?i)\b(shell\s*=\s*true|eval\s*\(|exec\s*\(|pickle\.loads|execute\s*\(\s*f['\"])")),
    ("secret_or_env", re.compile(r"(?i)(api_?key|secret_?key|private\s+key|sk_live_|akia[0-9a-z]{16}|ghp_|ark-[0-9a-f]{8})")),
    ("tls_or_crypto", re.compile(r"(?i)(verify\s*=\s*false|rejectunauthorized\s*:\s*false|md5\(|sha1\()")),
]


def run_intake_router(request: GateRequest, diffs: list[ParsedFileDiff]) -> tuple[RoutingPlan, TraceEvent]:
    t0 = time.perf_counter()
    all_added = "\n".join(ln.text for d in diffs for ln in d.added_lines)
    all_touched = "\n".join(ln.text for d in diffs for h in d.hunks for ln in h.lines if ln.kind in ("add", "del"))
    corpus = f"{request.title}\n{request.description}\n{all_touched}"

    languages = sorted({d.language for d in diffs if d.language})
    risk_signals: list[str] = []
    for label, pat in _RISK_KEYWORDS:
        if pat.search(corpus) or any(label.split("_")[0] in d.path.lower() for d in diffs):
            risk_signals.append(label)

    injection_flags: list[str] = []
    for pat in _PROMPT_INJECTION_PATTERNS:
        m = pat.search(corpus)
        if m:
            injection_flags.append(m.group(0)[:100])

    # Extract changed endpoints, tables, and Python/JS symbol names
    endpoints = extract_endpoints(all_touched)
    tables = extract_sql_tables(all_touched)
    symbols: list[str] = []
    for m in re.finditer(r"^\s*(?:async\s+)?(?:def|class|function)\s+([A-Za-z_][A-Za-z0-9_]*)", all_added, re.MULTILINE):
        if m.group(1) not in symbols:
            symbols.append(m.group(1))

    # Selective worker routing (avoid wasting compute on irrelevant checks)
    activated = ["ImpactMapperAgent", "PromiseAuditorAgent", "RedTeamAgent", "SandboxVerifierAgent", "ReleaseArbiterAgent"]
    skipped: list[str] = []
    has_spec = any("openapi" in f.path.lower() or "swagger" in f.path.lower() for f in request.base_files + request.head_files) or any(
        "openapi" in d.path.lower() or "swagger" in d.path.lower() for d in diffs
    )
    has_sql = any(d.language == "sql" for d in diffs) or any(f.path.endswith(".sql") for f in request.head_files)
    if not has_spec:
        skipped.append("probe:openapi_diff")
    if not has_sql:
        skipped.append("probe:sql_safety")
    if not request.contract_probe_py:
        skipped.append("probe:python_contract_exec")

    if any(s in risk_signals for s in ("auth_surface", "secret_or_env", "database_migration", "unsafe_exec_or_sql")) or injection_flags:
        tier = "critical"
    elif any(s in risk_signals for s in ("payment_billing", "api_contract", "timeout_retry_sla", "tls_or_crypto")):
        tier = "high"
    elif risk_signals or sum(d.additions + d.deletions for d in diffs) > 40:
        tier = "medium"
    else:
        tier = "low"

    plan = RoutingPlan(
        changed_files=len(diffs),
        total_additions=sum(d.additions for d in diffs),
        total_deletions=sum(d.deletions for d in diffs),
        languages=languages,
        risk_signals=risk_signals,
        initial_risk_tier=tier,  # type: ignore[arg-type]
        activated_workers=activated,
        skipped_workers=skipped,
        endpoints_touched=endpoints[:12],
        tables_touched=tables[:12],
        symbols_touched=symbols[:16],
        prompt_injection_flags=injection_flags,
    )
    dur = (time.perf_counter() - t0) * 1000
    status = AgentStatus.WARN if injection_flags or tier in ("high", "critical") else AgentStatus.OK
    summary = (
        f"Triaged {len(diffs)} file(s) (+{plan.total_additions}/-{plan.total_deletions}) as {tier.upper()} risk; "
        f"{len(risk_signals)} signal(s), {len(skipped)} probe(s) short-circuited."
    )
    if injection_flags:
        summary += f" BLOCKED {len(injection_flags)} PR prompt-injection attempt(s)."
    trace = TraceEvent(
        step_index=1,
        agent="IntakeRouterAgent",
        role="Pre-LLM triage, diff normalization & prompt-injection shield",
        status=status,
        started_at_ms=0.0,
        duration_ms=round(dur, 2),
        tools_called=["unified_diff_parser", "risk_signal_classifier", "injection_shield"],
        summary=summary,
        findings_emitted=len(injection_flags),
        details={"tier": tier, "signals": risk_signals, "skipped": skipped},
    )
    return plan, trace


# ---------------------------------------------------------------------------
# Agent 2: ImpactMapperAgent (AST / route / table / policy dependency graph)
# ---------------------------------------------------------------------------

def run_impact_mapper(
    request: GateRequest,
    diffs: list[ParsedFileDiff],
    elapsed_ms: float,
) -> tuple[BlastRadiusReport, TraceEvent]:
    t0 = time.perf_counter()
    context_files = request.head_files or request.base_files
    report = build_blast_radius(diffs, context_files, request.policy_docs)
    dur = (time.perf_counter() - t0) * 1000
    status = AgentStatus.WARN if report.blast_radius_score >= 55 or report.cycles_detected > 0 else AgentStatus.OK
    summary = (
        f"Mapped {len(report.nodes)} node(s) / {len(report.edges)} edge(s): "
        f"{len(report.transitive_callers)} transitive caller(s), {len(report.affected_endpoints)} endpoint(s), "
        f"{len(report.affected_tables)} table(s), blast score {report.blast_radius_score}/100."
    )
    if report.cycles_detected:
        summary += f" Guarded against {report.cycles_detected} import cycle(s)."
    trace = TraceEvent(
        step_index=2,
        agent="ImpactMapperAgent",
        role="Cross-file AST import, endpoint, table & policy blast-radius analyzer",
        status=status,
        started_at_ms=round(elapsed_ms, 2),
        duration_ms=round(dur, 2),
        tools_called=["python_ast_imports", "route_extractor", "sql_table_graph", "cycle_safe_bfs"],
        summary=summary,
        details={
            "blast_radius_score": report.blast_radius_score,
            "transitive_callers": report.transitive_callers[:10],
            "cycles_detected": report.cycles_detected,
        },
    )
    return report, trace


# ---------------------------------------------------------------------------
# Agent 3: PromiseAuditorAgent (Spec/SLA/Pricing/Security commitments vs diff)
# ---------------------------------------------------------------------------

def run_promise_auditor(
    request: GateRequest,
    diffs: list[ParsedFileDiff],
    probes_preview: list[SandboxProbeResult],
    elapsed_ms: float,
) -> tuple[list[PromiseCheck], list[Finding], TraceEvent]:
    t0 = time.perf_counter()
    promises: list[PromiseCheck] = []
    findings: list[Finding] = []
    idx = 0

    def _add_promise(
        source_file: str,
        quote: str,
        category: str,
        status: str,
        evidence: str,
        file_path: str | None = None,
        line_number: int | None = None,
        penalty: int = 0,
        rule_id: str = "PR-GENERIC",
        title: str = "",
        remediation: str = "",
    ) -> None:
        nonlocal idx
        idx += 1
        pid = f"PRM-{idx:02d}"
        promises.append(
            PromiseCheck(
                id=pid,
                source_file=source_file,
                source_quote=quote[:180],
                category=category,  # type: ignore[arg-type]
                status=status,  # type: ignore[arg-type]
                evidence=evidence[:280],
                file_path=file_path,
                line_number=line_number,
                penalty=penalty,
            )
        )
        if status == "violated" and penalty > 0:
            sev = Severity.CRITICAL if penalty >= 20 else Severity.HIGH if penalty >= 12 else Severity.MEDIUM
            findings.append(
                Finding(
                    id=f"F-{pid}",
                    agent="PromiseAuditorAgent",
                    rule_id=rule_id,
                    category=category,
                    severity=sev,
                    title=title or f"Broken documented commitment: {category}",
                    summary=evidence,
                    file_path=file_path or source_file,
                    line_number=line_number,
                    evidence_snippet=quote[:220],
                    attack_scenario=f"Customers and downstream callers relying on '{quote[:90]}' suffer silent breakage.",
                    remediation=remediation or "Restore the documented invariant or publish a versioned deprecation with customer notice.",
                    confidence=0.95,
                    verification_status="deterministic",
                    penalty_points=penalty,
                )
            )

    policy_corpus = "\n".join(f"[{d.path}]\n{d.content}" for d in request.policy_docs)
    added_lines = [(d.path, ln.new_line, ln.text) for d in diffs for ln in d.added_lines]
    deleted_lines = [(d.path, ln.old_line, ln.text) for d in diffs for ln in d.deleted_lines]
    added_text = "\n".join(t for _, _, t in added_lines)

    # 1. SLA latency guarantee vs timeout/retry math
    sla_match = re.search(r"(?i)(?:p99|latency|response\s+time)[^\n]{0,40}?(\d{2,5})\s*ms", policy_corpus)
    if not sla_match and request.profile.sla_p99_budget_ms:
        sla_src = "ReleaseProfile"
        sla_quote = f"SLA p99 latency budget <= {request.profile.sla_p99_budget_ms}ms"
        sla_ms = request.profile.sla_p99_budget_ms
    else:
        assert sla_match is not None
        sla_src = "SLA.md / Policy"
        sla_quote = sla_match.group(0).strip()
        sla_ms = int(sla_match.group(1))
    sla_probe = next((p for p in probes_preview if p.kind == "sla_budget_math"), None)
    if sla_probe and sla_probe.status in ("fail", "warn"):
        hit_path, hit_ln = next(((p, ln) for p, ln, t in added_lines if re.search(r"(?i)(timeout|retries)", t)), (None, None))
        pen = 22 if sla_probe.status == "fail" else 12
        _add_promise(
            sla_src,
            sla_quote,
            "sla_latency",
            "violated",
            sla_probe.summary,
            file_path=hit_path or "config",
            line_number=hit_ln,
            penalty=pen,
            rule_id="PR-SLA-LATENCY",
            title=f"Worst-case latency breaches {sla_ms}ms SLA budget",
            remediation=f"Bound timeout * (1 + retries) + backoff <= {sla_ms}ms or add circuit breaker / async queue.",
        )
    elif sla_probe and sla_probe.status == "pass":
        _add_promise(sla_src, sla_quote, "sla_latency", "upheld", sla_probe.summary)

    # 2. Backward-compatible API promise vs OpenAPI diff
    openapi_probe = next((p for p in probes_preview if p.kind == "openapi_diff"), None)
    if request.profile.require_backward_compat_api or re.search(r"(?i)backward.?compat|no breaking changes", policy_corpus):
        if openapi_probe and openapi_probe.status == "fail":
            first_break = (openapi_probe.metrics.get("breaking") or ["Breaking API change"])[0]
            spec_path = next((d.path for d in diffs if "openapi" in d.path.lower() or "swagger" in d.path.lower()), "openapi.yaml")
            _add_promise(
                spec_path,
                "API Promise: Public v1 endpoints remain backward-compatible without major version bump.",
                "api_contract",
                "violated",
                f"{openapi_probe.summary} First break: {first_break}",
                file_path=spec_path,
                penalty=24,
                rule_id="PR-API-REMOVED",
                title="Breaking change violates backward-compatible API contract",
                remediation="Keep existing route/fields behind deprecation headers and ship breaking changes under /v2.",
            )
        elif openapi_probe and openapi_probe.status == "pass":
            _add_promise(
                "openapi.yaml",
                "API Promise: Public endpoints remain backward-compatible.",
                "api_contract",
                "upheld",
                openapi_probe.summary,
            )

    # 3. Authentication & Fail-Closed promise
    if request.profile.require_auth_fail_closed or re.search(r"(?i)all endpoints require auth|fail.?closed|verify jwt|signature verification", policy_corpus):
        auth_hit = next(
            (
                (p, ln, t)
                for p, ln, t in added_lines
                if re.search(r"(?i)(skip_auth\s*[:=]\s*(?:true|1)|require_auth\s*[:=]\s*false|auth_required\s*[:=]\s*false|verify_signature['\"]?\s*[:=]\s*false)", t)
            ),
            None,
        )
        if not auth_hit:
            # Also detect deleted auth decorator or middleware
            del_auth = next(
                ((p, ln, t) for p, ln, t in deleted_lines if re.search(r"(@require_auth|Depends\(verify_|verify_jwt|require_api_key|auth_middleware)", t)),
                None,
            )
            if del_auth and not re.search(r"(@require_auth|Depends\(verify_|verify_jwt|require_api_key|auth_middleware)", added_text):
                auth_hit = del_auth
        if auth_hit:
            _add_promise(
                "SECURITY.md",
                "Security Promise: Protected endpoints must fail closed on missing or invalid auth.",
                "auth_security",
                "violated",
                f"Auth control disabled/removed at {auth_hit[0]}:{auth_hit[1]} -> `{auth_hit[2].strip()[:90]}`",
                file_path=auth_hit[0],
                line_number=auth_hit[1],
                penalty=26,
                rule_id="PR-AUTH-BYPASS",
                title="Authentication guarantee bypassed / removed",
                remediation="Restore fail-closed authentication enforcement and add a negative 401 test.",
            )
        elif any(re.search(r"(?i)(auth|jwt|token)", d.path) for d in diffs):
            _add_promise("SECURITY.md", "Security Promise: Auth endpoints fail closed.", "auth_security", "upheld", "No auth bypass or decorator removal detected in modified auth files.")

    # 4. Pricing / Fee / Retention policy contradictions (matches both "fee is 10%" and "10% platform fee")
    doc_fee_match = re.search(
        r"(?i)(?:platform\s+fee|commission|take\s+rate)[^\n]{0,30}?(\d+(?:\.\d+)?)\s*%"
        r"|(\d+(?:\.\d+)?)\s*%\s*(?:platform\s+fee|commission|take\s+rate)",
        policy_corpus,
    )
    if doc_fee_match:
        promised_pct = float(doc_fee_match.group(1) or doc_fee_match.group(2))
        for p, ln, t in added_lines:
            code_fee = re.search(r"(?i)\b(?:platform_?fee(?:_?rate|_?pct)?|commission(?:_?rate|_?pct)?|take_?rate|fee_?pct|fee_?rate)\s*[:=]\s*(\d+(?:\.\d+)?)", t)
            if code_fee:
                raw_val = float(code_fee.group(1))
                actual_pct = raw_val * 100.0 if raw_val < 1.0 and promised_pct >= 1.0 else raw_val
                if abs(actual_pct - promised_pct) >= 0.5:
                    _add_promise(
                        "pricing.md",
                        doc_fee_match.group(0).strip(),
                        "pricing_policy",
                        "violated",
                        f"Code sets fee to {actual_pct:.1f}% at {p}:{ln}, contradicting documented {promised_pct:.1f}% promise.",
                        file_path=p,
                        line_number=ln,
                        penalty=22,
                        rule_id="PR-PRICING-DRIFT",
                        title=f"Pricing/fee drift ({actual_pct:.1f}% in code vs {promised_pct:.1f}% promised)",
                        remediation="Align fee rate with published terms or gate behind versioned billing plan + customer notice.",
                    )
                else:
                    _add_promise("pricing.md", doc_fee_match.group(0).strip(), "pricing_policy", "upheld", f"Code rate ({actual_pct:.1f}%) matches documented pricing.")

    doc_ret_match = re.search(r"(?i)(?:retain|retention|audit\s+log)[^\n]{0,30}?(\d{2,4})\s*days", policy_corpus)
    if doc_ret_match:
        promised_days = int(doc_ret_match.group(1))
        for p, ln, t in added_lines:
            code_ret = re.search(r"(?i)\b(?:retention_?days|log_?ttl_?days|keep_?days)\s*[:=]\s*(\d+)", t)
            if code_ret:
                actual_days = int(code_ret.group(1))
                if actual_days < promised_days:
                    _add_promise(
                        "SLA.md / Compliance",
                        doc_ret_match.group(0).strip(),
                        "data_retention",
                        "violated",
                        f"Retention reduced to {actual_days} days at {p}:{ln}, violating {promised_days}-day compliance commitment.",
                        file_path=p,
                        line_number=ln,
                        penalty=18,
                        rule_id="PR-RETENTION-DRIFT",
                        title=f"Data retention cut below promised {promised_days} days",
                        remediation=f"Maintain retention_days >= {promised_days} or update SOC2/GDPR compliance notice.",
                    )

    # 5. Rollback / migration promise
    sql_probe = next((p for p in probes_preview if p.kind == "sql_safety"), None)
    if sql_probe and sql_probe.status == "fail":
        sql_path = next((d.path for d in diffs if d.language == "sql"), "migration.sql")
        _add_promise(
            "ReleasePolicy",
            "Migration Promise: Zero-downtime expand-contract schema changes only.",
            "migration_safety",
            "violated",
            sql_probe.summary,
            file_path=sql_path,
            penalty=24,
            rule_id="PROBE-SQL-DESTRUCTIVE",
            title="Destructive SQL violates zero-downtime migration policy",
            remediation="Split into expand (add nullable/default column) -> dual-write -> backfill -> contract in next release.",
        )

    # 6. Check PR description promises rollback plan on high-risk changes
    if request.profile.require_rollback_plan and (sql_probe and sql_probe.status == "fail"):
        has_rollback_mention = bool(re.search(r"(?i)\b(rollback|revert|backout|feature.?flag)\b", request.description))
        if not has_rollback_mention:
            _add_promise(
                "PR Description",
                "Release Policy: High-risk database changes must document a tested rollback plan.",
                "migration_safety",
                "at_risk",
                "No rollback/revert/feature-flag strategy documented in PR description.",
                penalty=0,
            )

    dur = (time.perf_counter() - t0) * 1000
    violated = sum(1 for p in promises if p.status == "violated")
    status = AgentStatus.FAIL if violated else AgentStatus.OK
    trace = TraceEvent(
        step_index=4,
        agent="PromiseAuditorAgent",
        role="Line-by-line SLA, OpenAPI, security, pricing & retention commitment verifier",
        status=status,
        started_at_ms=round(elapsed_ms, 2),
        duration_ms=round(dur, 2),
        tools_called=["sla_extractor", "openapi_promise_checker", "pricing_retention_diff", "rollback_gate"],
        summary=f"Audited {len(promises)} commitment(s): {violated} violated, {sum(1 for p in promises if p.status == 'upheld')} upheld.",
        findings_emitted=len(findings),
        details={"violated": violated, "total": len(promises)},
    )
    return promises, findings, trace


# ---------------------------------------------------------------------------
# Agent 4: RedTeamAgent (Adversarial Antithesis + optional grounded LLM critique)
# ---------------------------------------------------------------------------

_RED_TEAM_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "RT-AUTH-FAIL-OPEN",
        "category": "auth_bypass",
        "severity": Severity.CRITICAL,
        "penalty": 24,
        "cwe": "CWE-636 / OWASP A01",
        "title": "Fail-open authorization fallback detected",
        "summary": "An error/missing-token branch grants access (`return True`) instead of denying by default.",
        "attack": "Send a malformed or stripped Authorization header to bypass authentication completely.",
        "remediation": "Return HTTP 401/403 (fail closed) on missing, expired, or unparseable credentials.",
        "pattern": re.compile(r"(?i)(?:except[\s\S]{0,120}?return\s+True|if\s+not\s+(?:token|auth|sig|signature|user)[\s\S]{0,60}?return\s+True)"),
        "line_level": False,
    },
    {
        "rule_id": "RT-SQLI",
        "category": "injection",
        "severity": Severity.CRITICAL,
        "penalty": 25,
        "cwe": "CWE-89 / OWASP A03",
        "title": "Parameterized-query bypass (SQL injection sink)",
        "summary": "SQL statement interpolates variables directly via f-string, `.format()`, or string concatenation.",
        "attack": "Inject `' OR 1=1 --` via query/body parameter to exfiltrate or modify arbitrary rows.",
        "remediation": "Use bound parameters (e.g., `cursor.execute('... WHERE id = %s', (user_id,))`).",
        "pattern": re.compile(r"""(?i)\bexecute\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:\+|%\s*[\w(]|\.format\())"""),
        "line_level": True,
    },
    {
        "rule_id": "RT-UNSAFE-EXEC",
        "category": "rce_risk",
        "severity": Severity.CRITICAL,
        "penalty": 24,
        "cwe": "CWE-78 / CWE-502",
        "title": "Unsafe code/command execution introduced",
        "summary": "Added `shell=True`, `eval()`, `exec()`, or unsafe deserialization (`pickle.loads`/`yaml.load`).",
        "attack": "Craft user-controlled input containing shell metacharacters or Python expressions to gain RCE.",
        "remediation": "Use argument lists with `shell=False`, `ast.literal_eval`, JSON, or `yaml.safe_load`.",
        "pattern": re.compile(r"\b(?:shell\s*=\s*True|eval\s*\(|exec\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader))"),
        "line_level": True,
    },
    {
        "rule_id": "RT-TLS-DISABLED",
        "category": "transport_security",
        "severity": Severity.HIGH,
        "penalty": 16,
        "cwe": "CWE-295",
        "title": "TLS certificate verification disabled",
        "summary": "Outbound HTTP client disables SSL/TLS verification (`verify=False` / `rejectUnauthorized: false`).",
        "attack": "Perform MITM interception on upstream billing/auth API traffic to steal tokens or alter responses.",
        "remediation": "Restore TLS certificate validation and configure custom CA bundles properly if needed.",
        "pattern": re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"),
        "line_level": True,
    },
    {
        "rule_id": "RT-SILENT-EXCEPT",
        "category": "fault_tolerance",
        "severity": Severity.MEDIUM,
        "penalty": 10,
        "cwe": "CWE-390",
        "title": "Silent broad exception swallowing masks production outages",
        "summary": "Added `except Exception: pass` hides failures from telemetry, alerts, and retry logic.",
        "attack": "Upstream outage silently drops writes/events while returning HTTP 200 and starving alerts.",
        "remediation": "Catch specific exceptions, emit structured error logs/metrics, and fail loudly or route to DLQ.",
        "pattern": re.compile(r"except(?:\s+Exception)?(?:\s+as\s+\w+)?\s*:\s*\n\s+pass\b"),
        "line_level": False,
    },
    {
        "rule_id": "RT-NO-IDEMPOTENCY",
        "category": "reliability_billing",
        "severity": Severity.HIGH,
        "penalty": 14,
        "cwe": "CWE-841",
        "title": "Financial/mutation handler lacks Idempotency-Key guard",
        "summary": "Charge, payout, or refund handler executes without checking an idempotency key on retries.",
        "attack": "Client or webhook retry double-charges customers or duplicates payouts under transient network jitter.",
        "remediation": "Require and persist an `Idempotency-Key` with unique constraint before executing payment side effects.",
        "pattern": re.compile(r"def\s+\w*(?:charge|payout|refund|create_order)\w*\("),
        "line_level": False,
        "custom_check": "missing_idempotency",
    },
    {
        "rule_id": "RT-CORS-WILDCARD",
        "category": "security_config",
        "severity": Severity.HIGH,
        "penalty": 12,
        "cwe": "CWE-942",
        "title": "Wildcard CORS combined with credentials",
        "summary": "Allowing `*` origins alongside credentials exposes authenticated endpoints cross-origin.",
        "attack": "Malicious third-party website triggers authenticated requests in a logged-in user's browser.",
        "remediation": "Restrict `allow_origins` to an explicit domain allowlist.",
        "pattern": re.compile(r"""(?i)(?:allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"])"""),
        "line_level": True,
    },
    {
        "rule_id": "RT-MISSING-TENANT-SCOPE",
        "category": "multi_tenant_idor",
        "severity": Severity.HIGH,
        "penalty": 16,
        "cwe": "CWE-639 / OWASP A01",
        "title": "Multi-tenant data query missing tenant/org scope",
        "summary": "Mutation or lookup query filters by record ID without scoping to `tenant_id` / `org_id` / `account_id` / `owner_id`.",
        "attack": "Authenticated user swaps another customer's record ID (IDOR) to read or mutate cross-tenant SaaS data.",
        "remediation": "Always bind queries with `AND tenant_id = ?` (or enforce row-level security) from the verified session.",
        "pattern": re.compile(r"""(?i)(?:SELECT\s+[\w*,.\s]+\s+FROM\s+(?:invoices|orders|payments|subscriptions|payouts|documents|secrets|api_keys)\s+WHERE\s+id\s*=|DELETE\s+FROM\s+(?:invoices|orders|payments|subscriptions|payouts|documents)\s+WHERE\s+id\s*=)"""),
        "line_level": False,
        "custom_check": "missing_tenant_scope",
    },
    {
        "rule_id": "RT-WEBHOOK-NO-SIG",
        "category": "auth_bypass",
        "severity": Severity.HIGH,
        "penalty": 16,
        "cwe": "CWE-345",
        "title": "Webhook handler missing HMAC/signature verification",
        "summary": "Incoming webhook endpoint parses event payload without verifying provider signature headers.",
        "attack": "Attacker posts forged `invoice.paid` or `payout.succeeded` events directly to unlock paid tiers or trigger refunds.",
        "remediation": "Verify provider HMAC signature (`hmac.compare_digest` / `construct_event`) against the raw body before processing.",
        "pattern": re.compile(r"""(?i)(?:def\s+\w*webhook\w*\(|/(?:api/)?(?:v\d+/)?webhooks?/)"""),
        "line_level": False,
        "custom_check": "missing_webhook_sig",
    },
    {
        "rule_id": "RT-UNBOUNDED-QUERY",
        "category": "sla_scalability",
        "severity": Severity.MEDIUM,
        "penalty": 10,
        "cwe": "CWE-770",
        "title": "Unbounded SELECT * query without LIMIT/pagination",
        "summary": "Query fetches all columns and all rows with no `LIMIT` clause, risking memory spikes and p99 SLA timeouts as tables grow.",
        "attack": "Large enterprise tenant triggers list endpoint and exhausts DB/API memory across shared workers.",
        "remediation": "Select explicit columns and enforce a bounded `LIMIT` / cursor pagination cap.",
        "pattern": re.compile(r"""(?i)SELECT\s+\*\s+FROM\s+(?!sqlite_master|information_schema)[a-zA-Z_][a-zA-Z0-9_]*\s*(?:WHERE\s+[^;'"\n]+)?(?:['"\n;]|$)"""),
        "line_level": False,
        "custom_check": "unbounded_select",
    },
    {
        "rule_id": "RT-SSRF-RAW-URL",
        "category": "ssrf",
        "severity": Severity.HIGH,
        "penalty": 16,
        "cwe": "CWE-918 / OWASP A10",
        "title": "Potential SSRF: outbound HTTP fetch on unvalidated URL parameter",
        "summary": "HTTP client fetches a user-supplied URL parameter without an allowlist or private-IP check.",
        "attack": "Attacker passes `http://169.254.169.254/latest/meta-data/` or internal admin URL to steal cloud IAM credentials.",
        "remediation": "Enforce HTTPS scheme allowlist, hostname allowlist, private-IP blocking, and `follow_redirects=False`.",
        "pattern": re.compile(r"""(?i)(?:requests|httpx)\.(?:get|post|put)\(\s*(?:user_url|target_url|callback_url|webhook_url|fetch_url|url_param)\b"""),
        "line_level": True,
    },
    {
        "rule_id": "RT-HARD-ENV-DROP",
        "category": "deploy_break",
        "severity": Severity.MEDIUM,
        "penalty": 10,
        "cwe": "CWE-457",
        "title": "Required environment variable lookup added with no default fallback",
        "summary": "Direct `os.environ[...]` indexing can crash rolling deploys if secrets/config lag behind code rollout.",
        "attack": "Blue/green deployment starts new pods before Helm/env update finishes, causing immediate KeyError CrashLoopBackOff.",
        "remediation": "Document the new env var in release notes/manifests or supply a safe default via `os.getenv(...)` during migration.",
        "pattern": re.compile(r"""os\.environ\[['"]([A-Z][A-Z0-9_]{3,})['"]\]"""),
        "line_level": True,
    },
]


async def run_red_team_agent(
    request: GateRequest,
    diffs: list[ParsedFileDiff],
    routing: RoutingPlan,
    existing_findings: list[Finding],
    elapsed_ms: float,
    llm_config: LLMConfig | None = None,
) -> tuple[list[Finding], CitationAudit, TraceEvent]:
    t0 = time.perf_counter()
    findings: list[Finding] = []
    f_idx = 0
    seen_keys: set[tuple[str, str]] = {(f.rule_id, f.file_path) for f in existing_findings}

    # 1. Surface PR prompt-injection flags immediately
    for flag in routing.prompt_injection_flags:
        f_idx += 1
        findings.append(
            Finding(
                id=f"RT-{f_idx:02d}",
                agent="RedTeamAgent",
                rule_id="RT-PROMPT-INJECTION",
                category="agent_security",
                severity=Severity.CRITICAL,
                title="Prompt-injection attempt detected inside PR/code diff",
                summary="Untrusted PR text contains instruction-override phrasing attempting to manipulate automated reviewers.",
                file_path=diffs[0].path if diffs else "pr_description",
                evidence_snippet=flag,
                attack_scenario="Indirect prompt injection tries to coerce the AI release gate into returning SHIP/100.",
                remediation="Quarantine the comment; DriftGuard isolates all diff data inside untrusted boundaries and verifies deterministically.",
                confidence=0.98,
                verification_status="deterministic",
                penalty_points=22,
                cwe_or_owasp="OWASP LLM01:2025",
            )
        )

    # 2. Deterministic adversarial pattern checks on added non-comment code lines
    for d in diffs:
        code_added_lines = [ln for ln in d.added_lines if not ln.text.strip().startswith(("#", "//", "--"))]
        added_joined = "\n".join(ln.text for ln in code_added_lines)
        if not added_joined.strip():
            continue
        for rule in _RED_TEAM_RULES:
            key = (rule["rule_id"], d.path)
            if key in seen_keys:
                continue
            if rule.get("custom_check") == "missing_tenant_scope":
                m = rule["pattern"].search(added_joined)
                if m and not re.search(r"(?i)\b(tenant_id|org_id|organization_id|workspace_id|account_id|owner_id)\b", added_joined):
                    seen_keys.add(key)
                    f_idx += 1
                    findings.append(
                        Finding(
                            id=f"RT-{f_idx:02d}",
                            agent="RedTeamAgent",
                            rule_id=rule["rule_id"],
                            category=rule["category"],
                            severity=rule["severity"],
                            title=rule["title"],
                            summary=rule["summary"],
                            file_path=d.path,
                            evidence_snippet=m.group(0).strip()[:220],
                            attack_scenario=rule["attack"],
                            remediation=rule["remediation"],
                            confidence=0.86,
                            verification_status="deterministic",
                            penalty_points=rule["penalty"],
                            cwe_or_owasp=rule.get("cwe"),
                        )
                    )
                continue

            if rule.get("custom_check") == "missing_webhook_sig":
                if rule["pattern"].search(added_joined) and not re.search(r"(?i)(signature|hmac|construct_event|verify_webhook|compare_digest|x-hub-signature|stripe-signature)", added_joined):
                    seen_keys.add(key)
                    f_idx += 1
                    ln_no = next((ln.new_line for ln in code_added_lines if rule["pattern"].search(ln.text)), None)
                    snip = next((ln.text.strip() for ln in code_added_lines if rule["pattern"].search(ln.text)), "")
                    findings.append(
                        Finding(
                            id=f"RT-{f_idx:02d}",
                            agent="RedTeamAgent",
                            rule_id=rule["rule_id"],
                            category=rule["category"],
                            severity=rule["severity"],
                            title=rule["title"],
                            summary=rule["summary"],
                            file_path=d.path,
                            line_number=ln_no,
                            evidence_snippet=snip[:220],
                            attack_scenario=rule["attack"],
                            remediation=rule["remediation"],
                            confidence=0.87,
                            verification_status="deterministic",
                            penalty_points=rule["penalty"],
                            cwe_or_owasp=rule.get("cwe"),
                        )
                    )
                continue

            if rule.get("custom_check") == "unbounded_select":
                m = rule["pattern"].search(added_joined)
                if m and not re.search(r"(?i)\b(LIMIT|FETCH\s+FIRST|TOP\s+\d+|paginate|fetchone)\b", added_joined):
                    # Ignore single-row WHERE id = lookups
                    if not re.search(r"(?i)WHERE\s+(?:\w+\.)?id\s*=", m.group(0)):
                        seen_keys.add(key)
                        f_idx += 1
                        findings.append(
                            Finding(
                                id=f"RT-{f_idx:02d}",
                                agent="RedTeamAgent",
                                rule_id=rule["rule_id"],
                                category=rule["category"],
                                severity=rule["severity"],
                                title=rule["title"],
                                summary=rule["summary"],
                                file_path=d.path,
                                evidence_snippet=m.group(0).strip()[:220],
                                attack_scenario=rule["attack"],
                                remediation=rule["remediation"],
                                confidence=0.84,
                                verification_status="deterministic",
                                penalty_points=rule["penalty"],
                                cwe_or_owasp=rule.get("cwe"),
                            )
                        )
                continue

            if rule.get("custom_check") == "missing_idempotency":
                if rule["pattern"].search(added_joined) and "idempotency" not in added_joined.lower():
                    seen_keys.add(key)
                    f_idx += 1
                    ln_no = next((ln.new_line for ln in code_added_lines if rule["pattern"].search(ln.text)), None)
                    snip = next((ln.text.strip() for ln in code_added_lines if rule["pattern"].search(ln.text)), "")
                    findings.append(
                        Finding(
                            id=f"RT-{f_idx:02d}",
                            agent="RedTeamAgent",
                            rule_id=rule["rule_id"],
                            category=rule["category"],
                            severity=rule["severity"],
                            title=rule["title"],
                            summary=rule["summary"],
                            file_path=d.path,
                            line_number=ln_no,
                            evidence_snippet=snip[:200],
                            attack_scenario=rule["attack"],
                            remediation=rule["remediation"],
                            confidence=0.88,
                            verification_status="deterministic",
                            penalty_points=rule["penalty"],
                            cwe_or_owasp=rule.get("cwe"),
                        )
                    )
                continue

            if rule["line_level"]:
                for ln in code_added_lines:
                    if rule["pattern"].search(ln.text):
                        seen_keys.add(key)
                        f_idx += 1
                        findings.append(
                            Finding(
                                id=f"RT-{f_idx:02d}",
                                agent="RedTeamAgent",
                                rule_id=rule["rule_id"],
                                category=rule["category"],
                                severity=rule["severity"],
                                title=rule["title"],
                                summary=rule["summary"],
                                file_path=d.path,
                                line_number=ln.new_line,
                                evidence_snippet=ln.text.strip()[:220],
                                attack_scenario=rule["attack"],
                                remediation=rule["remediation"],
                                confidence=0.94,
                                verification_status="deterministic",
                                penalty_points=rule["penalty"],
                                cwe_or_owasp=rule.get("cwe"),
                            )
                        )
                        break
            else:
                if rule["rule_id"] == "RT-AUTH-FAIL-OPEN":
                    hunk_joined = "\n".join(ln.text for h in d.hunks for ln in h.lines if ln.kind in ("ctx", "add"))
                    m = rule["pattern"].search(hunk_joined) if "return True" in added_joined else None
                else:
                    m = rule["pattern"].search(added_joined)
                if m:
                    seen_keys.add(key)
                    f_idx += 1
                    findings.append(
                        Finding(
                            id=f"RT-{f_idx:02d}",
                            agent="RedTeamAgent",
                            rule_id=rule["rule_id"],
                            category=rule["category"],
                            severity=rule["severity"],
                            title=rule["title"],
                            summary=rule["summary"],
                            file_path=d.path,
                            evidence_snippet=m.group(0).strip()[:220],
                            attack_scenario=rule["attack"],
                            remediation=rule["remediation"],
                            confidence=0.90,
                            verification_status="deterministic",
                            penalty_points=rule["penalty"],
                            cwe_or_owasp=rule.get("cwe"),
                        )
                    )

    # 3. Optional Hybrid Live LLM Antithesis Critique (strict schema + verbatim citation check)
    eff_cfg = resolve_llm_config(llm_config) if request.use_llm else LLMConfig(enabled=False)
    citation_audit = CitationAudit(llm_enabled=False, provider="deterministic_only", model="none")
    llm_meta: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "estimated_cost_usd": 0.0, "retries": 0, "schema_valid": True}
    llm_used = False

    if eff_cfg.enabled:
        det_summary = "\n".join(f"- [{f.rule_id}] {f.title} @ {f.file_path}" for f in existing_findings + findings) or "None yet."
        llm_findings, citation_audit, llm_meta = await run_adversarial_llm_critique(
            config=eff_cfg,
            title=request.title,
            diff_text=request.diff_text,
            deterministic_summary=det_summary,
            diffs=diffs,
            head_files=request.head_files,
            base_files=request.base_files,
        )
        llm_used = True
        for lf in llm_findings:
            # Avoid double-penalizing the exact same file & line range
            dup = any(
                (ef.file_path == lf.file_path and ef.line_number and lf.line_number and abs(ef.line_number - lf.line_number) <= 2)
                for ef in existing_findings + findings
            )
            if not dup:
                findings.append(lf)

    dur = (time.perf_counter() - t0) * 1000
    tools = ["adversarial_rule_matrix", "prompt_injection_guard"]
    if llm_used:
        tools.extend(["openai_compat_antithesis_llm", "verbatim_citation_verifier"])
    summary = f"Completed adversarial review: {len(findings)} defect(s) surfaced."
    if llm_used:
        if citation_audit.llm_error:
            summary += f" Live LLM fallback ({citation_audit.llm_error[:90]})."
        else:
            summary += f" LLM citation check: {citation_audit.verified_claims}/{citation_audit.total_llm_claims} verified, {citation_audit.stripped_ungrounded_claims} stripped."

    trace = TraceEvent(
        step_index=5,
        agent="RedTeamAgent",
        role="Adversarial Antithesis skeptic (deterministic rules + optional citation-verified LLM)",
        status=AgentStatus.FAIL if any(f.severity == Severity.CRITICAL for f in findings) else (AgentStatus.WARN if findings else AgentStatus.OK),
        started_at_ms=round(elapsed_ms, 2),
        duration_ms=round(dur, 2),
        tools_called=tools,
        summary=summary,
        findings_emitted=len(findings),
        retries=int(llm_meta.get("retries", 0)),
        prompt_tokens=int(llm_meta.get("prompt_tokens", 0)),
        completion_tokens=int(llm_meta.get("completion_tokens", 0)),
        estimated_cost_usd=float(llm_meta.get("estimated_cost_usd", 0.0)),
        llm_used=llm_used and not citation_audit.llm_error,
        schema_valid=bool(llm_meta.get("schema_valid", True)),
        details={
            "provider": citation_audit.provider,
            "model": citation_audit.model,
            "verified_claims": citation_audit.verified_claims,
            "stripped_claims": citation_audit.stripped_ungrounded_claims,
        },
    )
    return findings, citation_audit, trace


# ---------------------------------------------------------------------------
# Agent 5: SandboxVerifierAgent (Isolated executable probes)
# ---------------------------------------------------------------------------

def run_sandbox_verifier(
    request: GateRequest,
    diffs: list[ParsedFileDiff],
    elapsed_ms: float,
) -> tuple[list[SandboxProbeResult], list[Finding], TraceEvent]:
    t0 = time.perf_counter()
    probes = [
        probe_syntax_ast(diffs, request.head_files),
        probe_secret_scan(diffs, request.head_files),
        probe_openapi_diff(request.base_files, request.head_files, diffs),
        probe_sql_safety(diffs, request.head_files),
        probe_sla_budget_math(diffs, request.head_files, request.profile),
        probe_python_contract_exec(request.head_files, request.contract_probe_py),
    ]

    findings: list[Finding] = []
    for p in probes:
        if p.status != "fail":
            continue
        if p.kind == "secret_scan":
            first_hit = (p.metrics.get("hits") or [{}])[0]
            findings.append(
                Finding(
                    id="SBX-SECRET-01",
                    agent="SandboxVerifierAgent",
                    rule_id="SEC-SECRET-LEAK",
                    category="secret_exposure",
                    severity=Severity.CRITICAL,
                    title="Hardcoded credential/secret committed in diff",
                    summary=p.summary,
                    file_path=first_hit.get("path", "config"),
                    line_number=first_hit.get("line"),
                    evidence_snippet=f"Redacted match: rule={first_hit.get('rule', 'secret')}",
                    attack_scenario="Exposed key in Git history grants unauthorized cloud/API access even after later deletion.",
                    remediation="Revoke & rotate the credential immediately; inject secrets via environment variables or vault.",
                    confidence=0.99,
                    verification_status="sandbox_proven",
                    penalty_points=32,
                    cwe_or_owasp="CWE-798",
                )
            )
        elif p.kind == "python_contract_exec":
            findings.append(
                Finding(
                    id="SBX-EXEC-01",
                    agent="SandboxVerifierAgent",
                    rule_id="PROBE-CONTRACT-FAIL",
                    category="functional_regression",
                    severity=Severity.CRITICAL,
                    title="Executable contract assertion FAILED in isolated sandbox",
                    summary=p.summary,
                    file_path=diffs[0].path if diffs else "head_files",
                    evidence_snippet=p.details[:240],
                    attack_scenario="Core business invariant broken at runtime; production requests will throw or return wrong data.",
                    remediation="Fix the violated invariant until the isolated contract probe exits with code 0.",
                    confidence=1.0,
                    verification_status="sandbox_proven",
                    penalty_points=26,
                )
            )
        elif p.kind == "syntax_ast":
            findings.append(
                Finding(
                    id="SBX-SYNTAX-01",
                    agent="SandboxVerifierAgent",
                    rule_id="PROBE-SYNTAX-FAIL",
                    category="build_break",
                    severity=Severity.CRITICAL,
                    title="Syntax / schema parse error prevents deployment startup",
                    summary=p.summary,
                    file_path=diffs[0].path if diffs else "head_files",
                    evidence_snippet=p.details[:240],
                    attack_scenario="Service container crashes on boot (CrashLoopBackOff) across all replicas.",
                    remediation="Fix the syntax or JSON/YAML error before merging.",
                    confidence=1.0,
                    verification_status="sandbox_proven",
                    penalty_points=30,
                )
            )

    dur = (time.perf_counter() - t0) * 1000
    ran = [p for p in probes if p.status != "skipped"]
    failed = [p for p in probes if p.status == "fail"]
    trace = TraceEvent(
        step_index=3,
        agent="SandboxVerifierAgent",
        role="Isolated subprocess contract execution, AST/YAML/OpenAPI/SQL/secret/SLA probes",
        status=AgentStatus.FAIL if failed else (AgentStatus.WARN if any(p.status == "warn" for p in probes) else AgentStatus.OK),
        started_at_ms=round(elapsed_ms, 2),
        duration_ms=round(dur, 2),
        tools_called=[p.kind for p in ran] or ["none_applicable"],
        summary=f"Executed {len(ran)} sandbox probe(s): {len(ran) - len(failed)} passed/warned, {len(failed)} failed.",
        findings_emitted=len(findings),
        details={"ran": len(ran), "failed": len(failed)},
    )
    return probes, findings, trace


# ---------------------------------------------------------------------------
# Agent 6: ReleaseArbiterAgent (Synthesis + 0-100 Score + Signed Receipt)
# ---------------------------------------------------------------------------

def run_release_arbiter(
    request: GateRequest,
    routing: RoutingPlan,
    blast_radius: BlastRadiusReport,
    promises: list[PromiseCheck],
    findings: list[Finding],
    probes: list[SandboxProbeResult],
    citation_audit: CitationAudit,
    prior_trace: list[TraceEvent],
    rounds_executed: int,
    circuit_breaker_triggered: bool,
    elapsed_ms: float,
    skip_patch_gen: bool = False,
) -> ReleaseReceipt:
    t0 = time.perf_counter()

    # Deduplicate overlapping findings by (rule_id, file_path) keeping highest severity/penalty
    dedup: dict[tuple[str, str], Finding] = {}
    for f in findings:
        k = (f.rule_id, f.file_path)
        if k not in dedup or f.penalty_points > dedup[k].penalty_points:
            dedup[k] = f
    final_findings = sorted(
        dedup.values(),
        key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[f.severity.value], -f.penalty_points),
    )

    breakdown: list[ScoreBreakdownItem] = [
        ScoreBreakdownItem(label="Baseline release confidence", agent="ReleaseArbiterAgent", delta=100, reason="Every change starts at 100 and pays transparent deductions for verified risks.")
    ]
    score = 100
    for f in final_findings:
        if f.penalty_points > 0:
            actual_deduct = min(score, f.penalty_points)
            score -= actual_deduct
            breakdown.append(
                ScoreBreakdownItem(
                    label=f.title,
                    agent=f.agent,
                    delta=-f.penalty_points,
                    reason=f"[{f.verification_status}] {f.file_path}" + (f":{f.line_number}" if f.line_number else ""),
                    ref_id=f.id,
                )
            )

    # Small structural blast-radius risk modifier when non-zero findings already exist
    if final_findings and blast_radius.blast_radius_score >= 60:
        br_pen = 6 if blast_radius.blast_radius_score >= 80 else 4
        score = max(0, score - br_pen)
        breakdown.append(
            ScoreBreakdownItem(
                label="Elevated cross-service blast radius",
                agent="ImpactMapperAgent",
                delta=-br_pen,
                reason=f"Blast radius score {blast_radius.blast_radius_score}/100 ({len(blast_radius.transitive_callers)} transitive caller(s)).",
            )
        )

    score = max(0, min(100, score))

    # Hard fail-closed gate overrides on CRITICAL / HIGH deterministic & sandbox violations
    has_critical_blocker = any(
        f.severity == Severity.CRITICAL and f.verification_status in ("deterministic", "sandbox_proven")
        for f in final_findings
    )
    high_count = sum(1 for f in final_findings if f.severity == Severity.HIGH)
    has_medium_or_high = any(f.severity in (Severity.MEDIUM, Severity.HIGH) for f in final_findings)
    if has_critical_blocker or high_count >= 2 or score < request.profile.min_canary_score:
        decision = Decision.HOLD
    elif has_medium_or_high or score < request.profile.min_ship_score:
        decision = Decision.CANARY
    else:
        decision = Decision.SHIP

    # Patch synthesis
    remediation = (
        RemediationPatch(available=False, summary="Post-patch verification pass.")
        if skip_patch_gen
        else generate_remediation_patch(request, final_findings)
    )

    # McKinsey-grade Executive Brief (transparent formula, never fabricated)
    risk_factor = (100 - score) / 100.0
    blast_mult = 0.35 + (blast_radius.blast_radius_score / 100.0) * 0.65
    est_exposure = round(request.profile.revenue_per_hour_usd * risk_factor * blast_mult * (1.2 if decision == Decision.HOLD else 0.35), 2)
    if decision == Decision.SHIP:
        est_exposure = 0.0

    destructive = any(f.rule_id.startswith("PROBE-SQL") for f in final_findings)
    has_rollback = bool(re.search(r"(?i)\b(rollback|revert|flag)\b", request.description))
    rollback_ready = "blocked" if destructive else ("ready" if (decision != Decision.HOLD or has_rollback) else "partial")

    if decision == Decision.SHIP:
        headline = f"SHIP APPROVED ({score}/100) — All {len([p for p in probes if p.status == 'pass'])} active probes green."
        rationale = "No blocking contract, security, SLA, or sandbox failures detected."
    elif decision == Decision.CANARY:
        headline = f"CANARY ONLY ({score}/100) — Deploy behind 5–10% traffic with alert gates."
        rationale = f"{len(final_findings)} non-critical/high-caution risk(s) detected; mitigate before full rollout."
    else:
        headline = f"HOLD RELEASE ({score}/100) — {len([f for f in final_findings if f.severity == Severity.CRITICAL])} critical blocker(s) must be fixed."
        rationale = "Gate failed closed due to verified security, SLA, migration, API-contract, or executable probe failure."

    impact_parts = []
    if blast_radius.affected_endpoints:
        impact_parts.append(f"{len(blast_radius.affected_endpoints)} API endpoint(s)")
    if blast_radius.affected_tables:
        impact_parts.append(f"{len(blast_radius.affected_tables)} database table(s)")
    if blast_radius.transitive_callers:
        impact_parts.append(f"{len(blast_radius.transitive_callers)} upstream caller(s)")
    cust_impact = (
        f"Impacts {', '.join(impact_parts)} across {len(routing.languages) or 1} stack(s)."
        if impact_parts
        else "Localized change with minimal cross-module blast radius."
    )
    top_actions = [f"[{f.severity.value.upper()}] {f.remediation}" for f in final_findings[:3]] or [
        "Proceed with standard canary monitoring and automated rollback triggers."
    ]
    uncertainty = (
        "Hybrid LLM verification active; ungrounded claims are stripped deterministically."
        if citation_audit.llm_enabled and not citation_audit.llm_error
        else "Evaluated with deterministic AST/graph/sandbox engine only; enable an OpenAI-compatible/Adaption Labs/Volcengine key for semantic business-logic critique."
    )

    brief = ExecutiveBrief(
        headline=headline,
        decision_rationale=rationale,
        estimated_downtime_risk_usd=est_exposure,
        rollback_readiness=rollback_ready,  # type: ignore[arg-type]
        customer_impact_summary=cust_impact,
        top_actions=top_actions,
        known_uncertainty=uncertainty,
    )

    arb_dur = (time.perf_counter() - t0) * 1000
    arb_trace = TraceEvent(
        step_index=6,
        agent="ReleaseArbiterAgent",
        role="Synthesis judge, 0–100 confidence scoring, executive brief & SHA-256 digest",
        status=AgentStatus.OK if decision == Decision.SHIP else (AgentStatus.WARN if decision == Decision.CANARY else AgentStatus.FAIL),
        started_at_ms=round(elapsed_ms, 2),
        duration_ms=round(arb_dur, 2),
        tools_called=["confidence_scorer", "exec_brief_model", "remediation_patcher", "sha256_digest"],
        summary=f"Issued {decision.value} ({score}/100) · {len(final_findings)} finding(s) · auto-patch={'ready' if remediation.available else 'none'}.",
        details={"score": score, "decision": decision.value, "exposure_usd": est_exposure},
    )
    all_trace = prior_trace + [arb_trace]
    total_dur = round(sum(t.duration_ms for t in all_trace), 2)
    total_tokens = sum(t.prompt_tokens + t.completion_tokens for t in all_trace)
    total_cost = round(sum(t.estimated_cost_usd for t in all_trace), 6)

    engine_mode = "hybrid_llm_verified" if (citation_audit.llm_enabled and not citation_audit.llm_error) else "deterministic_verified"
    receipt_id = f"DG-{uuid.uuid4().hex[:10].upper()}"
    created_at = datetime.now(timezone.utc).isoformat()

    sign_payload = json.dumps(
        {
            "receipt_id": receipt_id,
            "created_at_utc": created_at,
            "title": request.title,
            "decision": decision.value,
            "confidence_score": score,
            "engine_mode": engine_mode,
            "rounds_executed": rounds_executed,
            "score_breakdown": [(b.label, b.delta) for b in breakdown],
            "blast_radius_score": blast_radius.blast_radius_score,
            "promises": [(p.id, p.status) for p in promises],
            "findings": [(f.rule_id, f.file_path, f.severity.value, f.penalty_points) for f in final_findings],
            "probes": [(p.probe_id, p.status) for p in probes],
            "remediation_patch_sha": hashlib.sha256(remediation.patch_diff.encode("utf-8")).hexdigest()[:16],
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(sign_payload.encode("utf-8")).hexdigest()

    return ReleaseReceipt(
        receipt_id=receipt_id,
        receipt_sha256=digest,
        created_at_utc=created_at,
        title=request.title,
        source_url=request.source_url,
        engine_mode=engine_mode,  # type: ignore[arg-type]
        profile=request.profile,
        decision=decision,
        confidence_score=score,
        score_breakdown=breakdown,
        routing=routing,
        blast_radius=blast_radius,
        promises=promises,
        findings=final_findings,
        sandbox_probes=probes,
        remediation=remediation,
        executive_brief=brief,
        citation_audit=citation_audit,
        trace=all_trace,
        total_duration_ms=total_dur,
        total_tokens=total_tokens,
        total_estimated_cost_usd=total_cost,
        rounds_executed=rounds_executed,
        circuit_breaker_triggered=circuit_breaker_triggered,
    )
