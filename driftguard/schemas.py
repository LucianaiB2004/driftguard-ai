"""Strict Pydantic v2 data contracts for DriftGuard AI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(str, Enum):
    SHIP = "SHIP"
    CANARY = "CANARY"
    HOLD = "HOLD"


class AgentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    SKIPPED = "skipped"


class ReleaseProfile(BaseModel):
    """Enterprise SLA & governance policy settings evaluated by the gate."""

    name: str = "Enterprise SaaS Default"
    sla_p99_budget_ms: int = Field(default=500, ge=50, le=60000)
    max_allowed_error_budget_drop_pct: float = Field(default=1.0, ge=0.0, le=100.0)
    require_backward_compat_api: bool = True
    require_auth_fail_closed: bool = True
    block_destructive_migrations: bool = True
    require_rollback_plan: bool = True
    min_ship_score: int = Field(default=90, ge=0, le=100)
    min_canary_score: int = Field(default=65, ge=0, le=100)
    revenue_per_hour_usd: float = Field(default=12500.0, ge=0.0, le=10_000_000.0)


class FileSnapshot(BaseModel):
    """Optional repository file context (baseline or modified)."""

    path: str
    content: str
    role: Literal["source", "spec", "policy", "migration", "test", "config", "docs"] = "source"


class LLMConfig(BaseModel):
    """Session-only optional LLM connection config. Never persisted or logged."""

    enabled: bool = False
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    provider_label: str = "disabled"
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    max_tokens: int = Field(default=2400, ge=256, le=8192)
    timeout_s: float = Field(default=45.0, ge=5.0, le=180.0)


class GateRequest(BaseModel):
    """Full release-gate evaluation request."""

    title: str = Field(default="Untitled Release Change", max_length=200)
    description: str = Field(default="", max_length=20000)
    diff_text: str = Field(default="", max_length=400000)
    base_files: list[FileSnapshot] = Field(default_factory=list)
    head_files: list[FileSnapshot] = Field(default_factory=list)
    policy_docs: list[FileSnapshot] = Field(default_factory=list)
    contract_probe_py: str | None = Field(default=None, max_length=30000)
    profile: ReleaseProfile = Field(default_factory=ReleaseProfile)
    use_llm: bool = False
    source_url: str | None = None
    scenario_id: str | None = None


class DiffHunkLine(BaseModel):
    kind: Literal["add", "del", "ctx"]
    old_line: int | None = None
    new_line: int | None = None
    text: str


class DiffHunk(BaseModel):
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    lines: list[DiffHunkLine] = Field(default_factory=list)


class ParsedFileDiff(BaseModel):
    path: str
    old_path: str | None = None
    change_type: Literal["added", "deleted", "modified", "renamed"] = "modified"
    language: str = "text"
    additions: int = 0
    deletions: int = 0
    hunks: list[DiffHunk] = Field(default_factory=list)

    @property
    def added_lines(self) -> list[DiffHunkLine]:
        return [ln for h in self.hunks for ln in h.lines if ln.kind == "add"]

    @property
    def deleted_lines(self) -> list[DiffHunkLine]:
        return [ln for h in self.hunks for ln in h.lines if ln.kind == "del"]


class RoutingPlan(BaseModel):
    """Output of Agent 1: IntakeRouterAgent."""

    changed_files: int = 0
    total_additions: int = 0
    total_deletions: int = 0
    languages: list[str] = Field(default_factory=list)
    risk_signals: list[str] = Field(default_factory=list)
    initial_risk_tier: Literal["low", "medium", "high", "critical"] = "low"
    activated_workers: list[str] = Field(default_factory=list)
    skipped_workers: list[str] = Field(default_factory=list)
    endpoints_touched: list[str] = Field(default_factory=list)
    tables_touched: list[str] = Field(default_factory=list)
    symbols_touched: list[str] = Field(default_factory=list)
    prompt_injection_flags: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    id: str
    label: str
    kind: Literal["changed_file", "caller_file", "endpoint", "table", "policy", "sla"]
    risk_level: Literal["low", "medium", "high", "critical"] = "low"
    hop: int = 0


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str


class BlastRadiusReport(BaseModel):
    """Output of Agent 2: ImpactMapperAgent."""

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    direct_files: list[str] = Field(default_factory=list)
    transitive_callers: list[str] = Field(default_factory=list)
    affected_endpoints: list[str] = Field(default_factory=list)
    affected_tables: list[str] = Field(default_factory=list)
    affected_policies: list[str] = Field(default_factory=list)
    max_hop: int = 0
    blast_radius_score: float = Field(default=0.0, ge=0.0, le=100.0)
    cycles_detected: int = 0


class PromiseCheck(BaseModel):
    """A single commitment extracted from docs/specs/OpenAPI/pricing and verified against code."""

    id: str
    source_file: str
    source_quote: str
    category: Literal["api_contract", "sla_latency", "auth_security", "pricing_policy", "data_retention", "migration_safety"]
    status: Literal["upheld", "violated", "at_risk", "unverifiable"]
    evidence: str
    file_path: str | None = None
    line_number: int | None = None
    penalty: int = Field(default=0, ge=0, le=45)


class Finding(BaseModel):
    """Structured defect, violation, or adversarial critique backed by verbatim evidence."""

    id: str
    agent: str
    rule_id: str
    category: str
    severity: Severity
    title: str
    summary: str
    file_path: str
    line_number: int | None = None
    evidence_snippet: str = ""
    attack_scenario: str = ""
    remediation: str = ""
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    verification_status: Literal["deterministic", "sandbox_proven", "llm_citation_verified", "llm_rejected_ungrounded"] = "deterministic"
    penalty_points: int = Field(default=0, ge=0, le=45)
    cwe_or_owasp: str | None = None


class SandboxProbeResult(BaseModel):
    """Result of a single isolated deterministic/executable probe."""

    probe_id: str
    name: str
    kind: Literal["syntax_ast", "openapi_diff", "sql_safety", "sla_budget_math", "python_contract_exec", "secret_scan", "patch_rescan"]
    status: Literal["pass", "fail", "warn", "skipped"]
    duration_ms: float = 0.0
    summary: str
    details: str = ""
    metrics: dict[str, Any] = Field(default_factory=dict)


class ScoreBreakdownItem(BaseModel):
    label: str
    agent: str
    delta: int
    reason: str
    ref_id: str | None = None


class RemediationPatch(BaseModel):
    """Proposed unified diff patch and optional verification proof."""

    available: bool = False
    summary: str = ""
    patch_diff: str = ""
    target_files: list[str] = Field(default_factory=list)
    addressed_finding_ids: list[str] = Field(default_factory=list)
    patched_head_files: list[FileSnapshot] = Field(default_factory=list)
    patched_diff_text: str = ""
    verified_before_score: int | None = None
    verified_after_score: int | None = None
    verified_decision_after: Decision | None = None
    proof_note: str = ""


class ExecutiveBrief(BaseModel):
    """McKinsey-ready commercial & operational risk summary."""

    headline: str
    decision_rationale: str
    estimated_downtime_risk_usd: float = 0.0
    rollback_readiness: Literal["ready", "partial", "blocked"] = "ready"
    customer_impact_summary: str
    top_actions: list[str] = Field(default_factory=list)
    known_uncertainty: str = ""


class TraceEvent(BaseModel):
    """Immutable observability record for a single agent step."""

    step_index: int
    agent: str
    role: str
    status: AgentStatus
    started_at_ms: float
    duration_ms: float
    tools_called: list[str] = Field(default_factory=list)
    summary: str
    findings_emitted: int = 0
    retries: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    llm_used: bool = False
    schema_valid: bool = True
    details: dict[str, Any] = Field(default_factory=dict)


class CitationAudit(BaseModel):
    """Transparency ledger for grounding LLM critiques against real diff hunks."""

    llm_enabled: bool = False
    provider: str = "deterministic_only"
    model: str = "none"
    total_llm_claims: int = 0
    verified_claims: int = 0
    stripped_ungrounded_claims: int = 0
    stripped_examples: list[str] = Field(default_factory=list)
    llm_error: str | None = None


class ReleaseReceipt(BaseModel):
    """Complete signed verdict returned by DriftGuard AI."""

    receipt_id: str
    receipt_sha256: str
    created_at_utc: str
    title: str
    source_url: str | None = None
    engine_mode: Literal["deterministic_verified", "hybrid_llm_verified"]
    profile: ReleaseProfile
    decision: Decision
    confidence_score: int = Field(ge=0, le=100)
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    routing: RoutingPlan
    blast_radius: BlastRadiusReport
    promises: list[PromiseCheck] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    sandbox_probes: list[SandboxProbeResult] = Field(default_factory=list)
    remediation: RemediationPatch = Field(default_factory=RemediationPatch)
    executive_brief: ExecutiveBrief
    citation_audit: CitationAudit = Field(default_factory=CitationAudit)
    trace: list[TraceEvent] = Field(default_factory=list)
    total_duration_ms: float = 0.0
    total_tokens: int = 0
    total_estimated_cost_usd: float = 0.0
    rounds_executed: int = 1
    circuit_breaker_triggered: bool = False
    disclaimer: str = (
        "DriftGuard AI provides automated release-risk evidence and deterministic checks. "
        "It reduces deployment risk but does not replace kernel sandboxing, staged rollouts, or human sign-off."
    )


class PatchVerifyRequest(BaseModel):
    original_request: GateRequest
    patch_override_diff: str | None = None
    use_llm: bool = False


class PatchVerifyResponse(BaseModel):
    before_score: int
    before_decision: Decision
    after_score: int
    after_decision: Decision
    score_delta: int
    resolved_findings: list[str]
    remaining_findings: list[str]
    before_receipt_sha256: str
    after_receipt_sha256: str
    after_receipt: ReleaseReceipt


class GitHubPRFetchRequest(BaseModel):
    pr_url: str = Field(max_length=500)


class ScenarioSummary(BaseModel):
    id: str
    title: str
    category: str
    expected_decision: Decision
    severity_label: str
    tagline: str
    languages: list[str]
    highlights: list[str]
