# Devpost Submission Draft — DriftGuard AI

## Project Name
DriftGuard AI

## Tagline (max 200 chars)
Autonomous 6-agent release & SLA gate: verifies promises against PR diffs, runs adversarial critique & isolated sandbox probes, proves patches, and signs SHA-256 confidence receipts.

## Elevator Pitch / Inspiration
AI coding agents let teams ship pull requests 10× faster — which means silent SLA latency storms, broken OpenAPI contracts, destructive SQL migrations, auth fail-open fallbacks, and even prompt injections buried inside PR comments can slip straight past human reviewers or thin single-prompt AI wrappers.

We built **DriftGuard AI** to act as an autonomous, verifiable release gate before code hits production. Rather than outputting vague prose warnings, DriftGuard runs 6 specialized agents that ground every claim in deterministic AST graphs, spec-vs-code audits, isolated subprocess execution, and optional citation-verified LLM red-teaming.

## What It Does
1. **IntakeRouterAgent** triages unified diffs, detects OWASP LLM01 PR prompt-injection attempts, and short-circuits unneeded probes.
2. **ImpactMapperAgent** builds a cycle-safe cross-file AST/route/SQL/policy blast-radius graph.
3. **SandboxVerifierAgent** runs AST/JSON/YAML checks, redacted credential scans, OpenAPI backward-compatibility diffs, SQL migration hazard checks, numeric SLA latency budget math (`timeout × (1 + retries) + backoff`), and isolated Python contract probes (`-I -B`, AST import guard, 4s timeout).
4. **PromiseAuditorAgent** verifies documented commitments in `SLA.md`, `SECURITY.md`, `pricing.md`, and `README.md` directly against code edits.
5. **RedTeamAgent** executes adversarial checks plus optional **Hybrid Live LLM** critique (OpenAI-compatible: **Adaption Labs**, **Volcengine Agent Plan**, OpenAI, Gemini, or Ollama) gated by a **verbatim diff-line citation verifier** that strips hallucinated findings.
6. **ReleaseArbiterAgent** emits a mathematically decomposed `0–100` confidence score (`SHIP` / `CANARY` / `HOLD`), a McKinsey-ready executive risk brief, a re-verified **Before → After Remediation Patch**, a **SHA-256 `ReleaseReceipt`**, and exports for **GitHub PR comments, SARIF 2.1.0, GitHub Actions CI, and Adaption Labs SFT/DPO JSONL**.

## How We Built It
- **Backend & Orchestrator:** Python 3.13, FastAPI, Pydantic v2 strict contracts, SSE real-time trace streaming, `asyncio.wait_for` circuit breakers, isolated subprocess execution.
- **Dual-Engine Design:** Always runs live with zero API keys via its deterministic AST/graph/sandbox engine (`~4.1 ms` mean latency), and seamlessly upgrades to `hybrid_llm_verified` with any OpenAI-compatible provider (verified live against Volcengine Agent Plan `ark-code-latest`: `1/1` citation verified, `0` stripped, `1,284` tokens).
- **Frontend:** Zero-CDN modern HTML/CSS/JS command center with live 6-agent SSE pipeline strip, radial `0–100` confidence gauge, interactive SVG blast-radius graph, Before → After Patch Lab, trace waterfall, empirical benchmark view, and native accessible BYOK modal.
- **Verification & Benchmarks:** `44` passing pytest tests + reproducible 48-case 3-way ablation benchmark (`data/benchmark_cases.json` → `artifacts/eval_report.json`) + Playwright E2E/responsive/zero-console-error QA.

## Empirical Highlights (Honest Scope)
On our curated 48-case deterministic regression corpus (`30` risky across `8` classes + `18` hard-negative safe controls):
- Naive regex baseline: `17.7%` F1 (`5.6%` FPR)
- Static red-team only: `33.3%` F1 (`0.0%` FPR)
- **DriftGuard 6-Agent Gate:** **`100.0%` F1 (`0.0%` FPR, `4.09 ms` mean latency)**
- Auto-remediation patch proof-of-improvement: **`22 / 29`** patchable risky cases strictly raised their score on full 6-agent re-scan.
*(Scope note: open-ended semantic bugs outside deterministic contracts require Hybrid Live LLM critique; benchmark does not substitute for unseen real-world monorepo audits.)*

## Built With
`python` · `fastapi` · `pydantic` · `uvicorn` · `httpx` · `pyyaml` · `openai-sdk` · `sse` · `html5` · `css3` · `javascript` · `svg` · `sarif` · `pytest` · `playwright` · `docker` · `github-actions` · `adaption-labs-compatible` · `volcengine-ark`

## What's Next
- Unseen public GitHub PR corpus benchmarking with Hybrid Live LLM critique
- Firecracker/gVisor microVM execution for arbitrary polyglot test probes
- Automated continuous fine-tuning loop feeding exported DPO JSONL straight into Adaption Labs AutoScientist

## Disclosure
Built from scratch during the Zyrelyx Global AI Hackathon window (December 2026). Conceptual multi-agent architecture lessons credited in `README.md`. AI coding assistants were used during development and testing.
