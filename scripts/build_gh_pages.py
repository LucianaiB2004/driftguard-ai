"""Build standalone GitHub Pages Live Edge deployment into `gh-pages-dist/`.

Uses the exact same UI assets (`index.html`, `styles.css`, `edge_engine.js`, `app.js`)
plus live JSON exports of all 10 scenarios, curated eval report, real GitHub PR audit,
and live Volcengine ark-code-latest LLM ablation report.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from driftguard.scenarios import get_scenario_request, list_scenarios

OUT = ROOT / "gh-pages-dist"
STATIC = ROOT / "driftguard" / "static"
ART = ROOT / "artifacts"


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "data").mkdir(parents=True, exist_ok=True)

    for fname in ("index.html", "styles.css", "edge_engine.js", "app.js"):
        shutil.copy2(STATIC / fname, OUT / fname)

    # Create .nojekyll so GitHub Pages serves everything raw without Jekyll processing
    (OUT / ".nojekyll").write_text("", encoding="utf-8")

    # Export real scenario summaries + full requests
    summaries = [s.model_dump(mode="json") for s in list_scenarios()]
    details = {s["id"]: get_scenario_request(s["id"]).model_dump(mode="json") for s in summaries}

    # Export real benchmark reports (if present)
    eval_data = json.loads((ART / "eval_report.json").read_text(encoding="utf-8")) if (ART / "eval_report.json").is_file() else {}
    if (ART / "real_pr_audit.json").is_file():
        eval_data["real_pr_audit"] = json.loads((ART / "real_pr_audit.json").read_text(encoding="utf-8"))
    if (ART / "llm_ablation.json").is_file():
        eval_data["llm_ablation"] = json.loads((ART / "llm_ablation.json").read_text(encoding="utf-8"))

    bundle = {
        "mode": "github_pages_edge",
        "version": "1.1.0",
        "scenarios": summaries,
        "scenario_details": details,
        "benchmarks": eval_data,
    }
    (OUT / "data" / "bundle.json").write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    print(f"Built GitHub Pages bundle at {OUT} ({(OUT / 'data' / 'bundle.json').stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
