# DriftGuard AI — Technical Architecture & Failure-Mode Analysis

## 1. Design Principles

1. **Deterministic Core + Verifiable LLM Augmentation:** Unlike single-prompt PR review wrappers, DriftGuard AI grounds every claim in parsed diff hunks, cross-file AST/route/SQL dependency edges, numeric SLA math, or isolated subprocess execution.
2. **Strict Typed State Contracts (`driftguard/schemas.py`):** Inter-agent payloads use Pydantic v2 models (`RoutingPlan`, `BlastRadiusReport`, `SandboxProbeResult`, `PromiseCheck`, `Finding`, `RemediationPatch`, `ReleaseReceipt`). No prompt-only `"please avoid trailing commas"` parsing fragility.
3. **Fail-Closed Security & Circuit Breakers:**
   - All untrusted PR text is wrapped in `<UNTRUSTED_DIFF_DATA>` boundaries before optional LLM critique.
   - Verbatim citation verifier strips any LLM finding whose `file_path` or `evidence_snippet` fails normalized substring matching.
   - Per-agent `asyncio.wait_for` timeout trips an explicit circuit breaker without dropping deterministic/sandbox evidence.
   - SSRF allowlist restricts `/api/github-pr` to `https://github.com/<owner>/<repo>/pull/<n>` with `follow_redirects=False`.
   - Zip uploads enforce path traversal checks, compression caps, and single-file byte limits.

## 2. Orchestration Order (`driftguard/orchestrator.py`)

```
IntakeRouterAgent (1)
  └─> ImpactMapperAgent (2)
        └─> SandboxVerifierAgent (5 - pre-pass so SLA/OpenAPI/SQL facts feed auditing)
              └─> PromiseAuditorAgent (3)
                    └─> RedTeamAgent (4 - deterministic + optional grounded LLM)
                          └─> ReleaseArbiterAgent (6 - score, brief, patch, SHA-256)
```

Live progress emits Server-Sent Events (`agent_start`, `agent_done`, `receipt`) over `/api/gate/stream`.

## 3. Confidence Score Formula & Fail-Closed Overrides

- Every change starts at **`100`**.
- Deduplicated findings (keyed by `(rule_id, file_path)`) deduct explicit `penalty_points` recorded in `score_breakdown`.
- Elevated cross-service blast radius (`>= 60`) applies a small structural multiplier deduction (`-4` or `-6`) only when verified findings already exist.
- **Fail-closed gate policy:**
  - `HOLD` if any `CRITICAL` deterministic/sandbox finding exists, OR `>= 2` `HIGH` findings exist, OR `score < min_canary_score (65)`.
  - `CANARY` if any `HIGH`/`MEDIUM` finding exists OR `score < min_ship_score (90)`.
  - `SHIP` otherwise.

## 4. Security & Privacy of Optional LLM Keys

- Server-side keys are loaded strictly from local `.env` / environment variables (gitignored).
- Session-only BYOK keys sent via `X-DG-LLM-Key` remain in request memory only and are redacted from any exception message (`safe_msg.replace(api_key, "[REDACTED]")`).
- Secret scanner redacts matched tokens before populating `SandboxProbeResult.details` and `Finding.evidence_snippet`.

## 5. Adaption Labs Continuous-Improvement Loop

`/api/export/adaption-jsonl` exports two lines per receipt:
1. `adaption_dpo_preference_v1`: `prompt`, `chosen` (verified DriftGuard verdict + receipt SHA-256), `rejected` (unverified naive rubber-stamp).
2. `adaption_sft_v1`: OpenAI/chat-formatted supervised fine-tuning record.
