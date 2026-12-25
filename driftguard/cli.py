"""Command-line interface for DriftGuard AI (`python -m driftguard`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .exporters import export_adaption_jsonl, export_pr_comment_markdown, export_sarif
from .orchestrator import run_release_gate
from .scenarios import get_scenario_request
from .schemas import Decision, GateRequest, ReleaseProfile


def _cmd_gate(args: argparse.Namespace) -> int:
    if args.scenario:
        req = get_scenario_request(args.scenario)
    else:
        diff_path = Path(args.target)
        if not diff_path.is_file():
            print(f"Error: diff file not found: {diff_path}", file=sys.stderr)
            return 2
        diff_text = diff_path.read_text(encoding="utf-8", errors="replace")
        policy_docs = []
        if args.policy:
            from .schemas import FileSnapshot

            for p in args.policy:
                pp = Path(p)
                if pp.is_file():
                    policy_docs.append(FileSnapshot(path=pp.name, content=pp.read_text(encoding="utf-8"), role="policy"))
        req = GateRequest(
            title=args.title or f"CLI Gate: {diff_path.name}",
            description=args.description or "",
            diff_text=diff_text,
            policy_docs=policy_docs,
            profile=ReleaseProfile(sla_p99_budget_ms=args.sla_ms),
            use_llm=args.use_llm,
        )

    receipt = asyncio.run(run_release_gate(req))
    if args.format == "json":
        rendered = receipt.model_dump_json(indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(export_sarif(receipt), indent=2)
    elif args.format == "markdown":
        rendered = export_pr_comment_markdown(receipt)
    elif args.format == "adaption-jsonl":
        rendered = export_adaption_jsonl(receipt, req.diff_text)
    else:
        rendered = f"{receipt.decision.value} ({receipt.confidence_score}/100) — {receipt.executive_brief.headline}\nReceipt: {receipt.receipt_id} sha256:{receipt.receipt_sha256[:16]}"

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on == "hold" and receipt.decision == Decision.HOLD:
        return 1
    if args.fail_on == "canary" and receipt.decision in (Decision.HOLD, Decision.CANARY):
        return 1
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("driftguard.api:app", host=args.host, port=args.port, reload=False)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="driftguard", description="DriftGuard AI — 6-Agent Release & SLA Gate")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gate = sub.add_parser("gate", help="Run the 6-agent release gate against a unified diff or scenario.")
    p_gate.add_argument("target", nargs="?", default="", help="Path to unified diff file (ignored with --scenario).")
    p_gate.add_argument("--scenario", help="Run a built-in scenario ID instead of a file.")
    p_gate.add_argument("--title", help="Release / PR title.")
    p_gate.add_argument("--description", default="", help="PR description text.")
    p_gate.add_argument("--policy", action="append", help="Optional SLA/policy markdown file(s).")
    p_gate.add_argument("--sla-ms", type=int, default=500, help="SLA p99 latency budget in milliseconds.")
    p_gate.add_argument("--use-llm", action="store_true", help="Enable hybrid LLM critique if API key configured.")
    p_gate.add_argument("--format", choices=["summary", "json", "sarif", "markdown", "adaption-jsonl"], default="summary")
    p_gate.add_argument("-o", "--output", help="Write formatted output to a file.")
    p_gate.add_argument("--fail-on", choices=["none", "canary", "hold"], default="none")
    p_gate.set_defaults(func=_cmd_gate)

    p_serve = sub.add_parser("serve", help="Launch the DriftGuard AI web workbench & API server.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)
