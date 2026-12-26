# Devpost Submission Draft — DriftGuard AI

## Project Name
DriftGuard AI (`v1.1.0`)

## Tagline (max 200 chars)
Autonomous 6-agent release & SLA gate: catches broken promises, semantic bugs & prompt injections, verifies auto-patches in Round 2, and emits tamper-evident SHA-256 digests.

## Live Demo URL (Zero Login / Zero API Key / Incognito-Ready)
https://lucianaib2004.github.io/driftguard-ai/

## GitHub Repository (Public, MIT)
https://github.com/LucianaiB2004/driftguard-ai

## Inspiration
AI coding agents let engineering teams ship pull requests 10× faster — multiplying the cost of silent SLA latency storms, broken OpenAPI contracts, multi-tenant IDOR leaks, TOCTOU races, destructive SQL migrations, and indirect prompt injections hidden in PR comments. Thin single-prompt AI reviewers cry wolf on harmless helpers or miss arithmetic SLA bugs entirely.

We built **DriftGuard AI** around one principle: *"LLMs propose critiques. Deterministic code, AST graphs, and isolated sandboxes verify and prove them."*

## What It Does
- **6-Agent Bounded Pipeline with Round-2 Auto-Verification:**
  1. `IntakeRouterAgent` — pre-LLM triage, OWASP LLM01 prompt-injection shield, selective probe short-circuiting.
  2. `ImpactMapperAgent` — cycle-safe cross-file AST/import/route/SQL/policy blast-radius graph.
  3. `SandboxVerifierAgent` — AST/JSON/YAML checks, redacted secret scan, OpenAPI backward-compat diff, comment-aware SQL migration safety, numeric SLA budget solver (`timeout × (1 + retries) + backoff × retries`), and isolated Python subprocess probes (`-I -B`, AST import/builtin guard across probe + `head_files`, 4s timeout; toggleable via `DRIFTGUARD_DISABLE_SUBPROCESS_PROBES=1`).
  4. `PromiseAuditorAgent` — line-by-line verification of `SLA.md`, `SECURITY.md`, `pricing.md`, and `README.md` commitments.
  5. `RedTeamAgent` — 12 enterprise SaaS adversarial rules (context-aware auth fail-open, SQLi, RCE, TLS, silent `except`, missing `Idempotency-Key`, CORS `*`, multi-tenant IDOR, webhook HMAC, unbounded `SELECT *`, SSRF, required `os.environ[...]`) + optional **Hybrid Live LLM** critique (SSRF-validated HTTPS endpoint) gated by a **verbatim diff-line citation verifier**.
  6. `ReleaseArbiterAgent` — transparent `0–100` confidence waterfall (`SHIP` / `CANARY` / `HOLD`), exposure brief, **Round-2 auto-patch re-scan** (merges latency, recomputes canonical SHA-256 digest, preserves unresolved LLM findings), and **PR Markdown / SARIF 2.1.0 / GitHub Actions YAML / Adaption Labs SFT + DPO template JSONL** exports.
- **Instant Judge Experience:** Opens on GitHub Pages with a genuine client-side 6-agent edge engine (`Run Judge Tour`, live CORS GitHub PR fetching, WebCrypto SHA-256 digests, interactive ROI estimator, optional BYOK OpenAI-compatible LLM). Full FastAPI/Docker backend unlocks isolated Python subprocess probes.

## Triple-Layer Empirical Highlights (Zero Fabricated Metrics)
1. **Single-Run Live LLM Pilot (`ark-code-latest`, `n=10`, zero spoiler comments):**
   - Naive single-prompt LLM: `87.5%` F1 (`1` FP on `format_cents` + `1` FN missing `sla-01`!) · `3,337` tokens · `5.65 s` mean
   - Deterministic core only: `66.7%` F1 (`0` FP, missed all 4 subtle logic bugs `sem-01..sem-04`)
   - **DriftGuard Hybrid 6-Agent:** **`100.0%` F1 (`8/8` caught, `0/2` FP)** · `10,593` tokens (`3.17×`) · `11.87 s` (`2.10×`) · Citations: **`9/10` verbatim verified, `1` non-verbatim `+`-prefixed quote rejected** (transparency saved verbatim in `artifacts/llm_ablation.json`).
2. **Out-of-Distribution Real GitHub PR Field Audit (8 merged OSS PRs: Flask, Requests, HTTPX, Pydantic):**
   - **`8/8 SHIP (100/100)`** · **`9.76 ms` mean latency** *(scope note: 6/8 are docs/CI/release chores; tests alert-fatigue specificity rather than bug recall)*.
3. **48-Case Curated Deterministic Regression & Ablation Suite:**
   - Naive regex: `17.7%` F1 · Static Red-Team (real `RoutingPlan`): `41.0%` F1 · **DriftGuard 6-Agent: `98.4%` F1 (`100%` recall, `96.8%` prec, `21/21` genuinely auto-patched cases improved, `4.94 ms` mean latency)**.
   - Honest note: `1` conservative `CANARY` flag on `safe-09` (`os.environ["API_KEY"]` missing fallback) intentionally retained.

## How We Built It
Python (`>=3.11`, verified on `3.13.13`; Docker `3.12-slim`), FastAPI, Pydantic v2, SSE streaming, isolated subprocess execution, OpenAI SDK (compatible with **Adaption Labs**, **Volcengine Agent Plan**, OpenAI, Gemini, Ollama), zero-CDN HTML5/CSS3/JS + WebCrypto SHA-256 edge engine on GitHub Pages, `55` passing pytest tests, Playwright E2E/responsive QA, and Docker.

## Built With
`python` · `fastapi` · `pydantic` · `uvicorn` · `httpx` · `pyyaml` · `openai-sdk` · `sse` · `html5` · `css3` · `javascript` · `webcrypto` · `svg` · `sarif` · `pytest` · `playwright` · `docker` · `github-pages` · `adaption-labs-compatible` · `volcengine-ark`

## What's Next
- Firecracker/gVisor microVM execution for polyglot test probes
- Asymmetric Ed25519 receipt signing & GitHub App webhook integration
- Larger multi-run real-world CVE/regression PR benchmark paired with DPO training populated from baseline outputs

## Disclosure
Built from scratch during the Zyrelyx Global AI Hackathon window (December 2026). Conceptual multi-agent architecture references credited in `README.md`. AI coding assistants were used during development, testing, and documentation drafting.
