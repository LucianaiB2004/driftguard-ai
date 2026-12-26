"""Generate crisp PNG assets for DriftGuard AI directly from real eval metrics (Pillow only)."""

from __future__ import annotations

import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "artifacts"
ART.mkdir(exist_ok=True)


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ["C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf", "C:/Windows/Fonts/msyhbd.ttc"]
        if bold
        else ["C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/msyh.ttc"]
    )
    for c in candidates:
        if Path(c).is_file():
            return ImageFont.truetype(c, size)
    return ImageFont.load_default()


def _mono(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for c in ("C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/lucon.ttf"):
        if Path(c).is_file():
            return ImageFont.truetype(c, size)
    return _font(size)


def make_thumbnail() -> None:
    w, h = 1280, 720
    img = Image.new("RGB", (w, h), "#0b0f17")
    draw = ImageDraw.Draw(img)

    # Subtle layered slate grid
    for x in range(0, w, 64):
        draw.line([(x, 0), (x, h)], fill="#111a2b", width=1)
    for y in range(0, h, 64):
        draw.line([(0, y), (w, y)], fill="#111a2b", width=1)

    # Top accent line
    draw.rectangle([0, 0, w, 6], fill="#2dd4bf")

    # Left badge
    draw.rounded_rectangle([72, 82, 410, 124], radius=21, fill="#10292b", outline="#2dd4bf", width=2)
    draw.text((94, 91), "ZYRELYX GLOBAL AI HACKATHON", fill="#5eead4", font=_font(17, True))

    # Title
    draw.text((72, 165), "DriftGuard AI", fill="#f1f5f9", font=_font(82, True))
    draw.text((72, 272), "6-Agent Autonomous Release & SLA Gate", fill="#2dd4bf", font=_font(36, True))
    draw.text(
        (72, 342),
        "Before code hits production: verify promises against diffs,\n"
        "attack with adversarial review, run isolated sandbox probes,\n"
        "and prove remediation patches with SHA-256 receipts.",
        fill="#94a3b8",
        font=_font(25),
        spacing=12,
    )

    # Read real metrics from eval_report.json
    report = json.loads((ART / "eval_report.json").read_text(encoding="utf-8"))
    dg = report["variants"]["driftguard_6_agent"]
    pp = report["patch_proof"]
    kpis = [
        (f"{dg['f1']*100:.1f}%", "Curated Suite F1"),
        (f"{dg['fpr']*100:.1f}%", "False Positive Rate"),
        (f"{dg['mean_latency_ms']:.1f}ms", "Mean Gate Latency"),
        (f"{pp['improved']}/{pp['patched']}", "Patches Proven"),
    ]
    x0 = 72
    for val, lbl in kpis:
        draw.rounded_rectangle([x0, 520, x0 + 205, 622], radius=14, fill="#131c2b", outline="#24324a", width=2)
        draw.text((x0 + 20, 536), val, fill="#e8eef7", font=_font(34, True))
        draw.text((x0 + 20, 583), lbl, fill="#8ea0ba", font=_font(16))
        x0 += 224

    # Right side floating verdict card (shows actual SLA scenario patch jump 56 -> 100 or eval example)
    ex = next((e for e in pp.get("examples", []) if e.get("delta", 0) >= 30), pp["examples"][0])
    b_sc, a_sc = ex["before_score"], ex["after_score"]
    cx, cy = 995, 290
    draw.rounded_rectangle([cx - 196, cy - 170, cx + 196, cy + 190], radius=24, fill="#131c2b", outline="#324461", width=2)
    draw.ellipse([cx - 105, cy - 125, cx + 105, cy + 85], outline="#1e2a3f", width=18)
    arc_end = -90 + int(3.6 * a_sc)
    draw.arc([cx - 105, cy - 125, cx + 105, cy + 85], start=-90, end=arc_end, fill="#10b981", width=18)
    draw.text((cx, cy - 34), str(a_sc), fill="#f1f5f9", font=_font(64, True), anchor="mm")
    draw.text((cx, cy + 20), "SHIP" if a_sc >= 90 else "IMPROVED", fill="#10b981", font=_font(22, True), anchor="mm")
    draw.rounded_rectangle([cx - 166, cy + 112, cx + 166, cy + 158], radius=10, fill="#0c121d", outline="#233047", width=1)
    draw.text((cx, cy + 135), f"HOLD {b_sc}  ->  PATCH  ->  {a_sc}/100", fill="#5eead4", font=_mono(15), anchor="mm")

    img.save(ART / "devpost_thumbnail.png")


def make_architecture() -> None:
    w, h = 1400, 740
    img = Image.new("RGB", (w, h), "#0b0f17")
    draw = ImageDraw.Draw(img)

    draw.text((52, 34), "DriftGuard AI — 6-Agent Bounded Orchestration Architecture", fill="#f1f5f9", font=_font(32, True))
    draw.text((52, 78), "Pre-LLM deterministic short-circuiting  •  Cycle-safe blast-radius graph  •  Verbatim citation verifier  •  Subprocess sandbox proof", fill="#8ea0ba", font=_font(18))

    boxes = [
        (52, 165, 250, 315, "1. Intake Router", "Pre-LLM Triage\nUnified Diff Parser\nPrompt-Injection Shield", "#2dd4bf"),
        (295, 165, 495, 315, "2. Impact Mapper", "Python AST + JS/TS\nRoute & SQL Tables\nCycle-Safe BFS Graph", "#f59e0b"),
        (540, 165, 740, 315, "3. Sandbox Probes", "AST/JSON/YAML\nOpenAPI & SQL Diff\nSLA Math & Py Exec", "#38bdf8"),
        (785, 165, 985, 315, "4. Promise Auditor", "SLA.md / SECURITY.md\npricing.md / README\nContract Drift Audit", "#fb7185"),
        (1030, 165, 1230, 315, "5. Red-Team Critic", "Adversarial Antithesis\nOptional Hybrid LLM\nCitation Verifier", "#818cf8"),
    ]
    for x1, y1, x2, y2, title, body, color in boxes:
        draw.rounded_rectangle([x1, y1, x2, y2], radius=16, fill="#131c2b", outline=color, width=2)
        draw.text((x1 + 16, y1 + 16), title, fill=color, font=_font(18, True))
        draw.line([(x1 + 16, y1 + 48), (x2 - 16, y1 + 48)], fill="#233047", width=1)
        draw.text((x1 + 16, y1 + 60), body, fill="#cbd5e1", font=_font(15), spacing=8)

    for i in range(len(boxes) - 1):
        ax1 = boxes[i][2]
        ax2 = boxes[i + 1][0]
        ay = 240
        draw.line([(ax1 + 2, ay), (ax2 - 8, ay)], fill="#475569", width=3)
        draw.polygon([(ax2 - 2, ay), (ax2 - 12, ay - 7), (ax2 - 12, ay + 7)], fill="#94a3b8")

    # Hybrid LLM box feeding Agent 5
    draw.rounded_rectangle([995, 375, 1345, 505], radius=16, fill="#131830", outline="#818cf8", width=2)
    draw.text((1015, 392), "Optional Hybrid LLM Layer", fill="#c7d2fe", font=_font(18, True))
    draw.text((1015, 424), "Volcengine Agent Plan / Adaption Labs\nOpenAI / Gemini / Ollama (OpenAI-compat)\nStrict Pydantic Schema + Verbatim Stripper", fill="#94a3b8", font=_font(14), spacing=6)
    draw.line([(1130, 375), (1130, 322)], fill="#818cf8", width=3)
    draw.polygon([(1130, 316), (1123, 328), (1137, 328)], fill="#818cf8")

    # Arbiter box
    draw.rounded_rectangle([320, 385, 920, 525], radius=18, fill="#112228", outline="#10b981", width=3)
    draw.text((350, 405), "6. Release Arbiter  (Synthesis + Signer)", fill="#34d399", font=_font(22, True))
    draw.text((350, 443), "0–100 Release Confidence Score  •  SHIP / CANARY / HOLD\nExecutive Exposure Brief  •  Auto-Remediation Patch  •  SHA-256 Receipt", fill="#d1fae5", font=_font(16), spacing=8)

    # Arrows down to Arbiter from Sandbox, Promise Auditor, and Red-Team Critic
    for x_mid in (640, 885):
        draw.line([(x_mid, 315), (x_mid, 378)], fill="#475569", width=3)
        draw.polygon([(x_mid, 384), (x_mid - 7, 372), (x_mid + 7, 372)], fill="#94a3b8")
    draw.line([(1055, 315), (1055, 348), (915, 348), (915, 378)], fill="#475569", width=3)
    draw.polygon([(915, 384), (908, 372), (922, 372)], fill="#94a3b8")

    # Outputs bar
    outputs = [
        (52, 585, 330, 685, "Live SSE Workbench", "6-Agent Pipeline + Trace\nInteractive SVG Graph"),
        (372, 585, 650, 685, "Before -> After Patch Lab", "Re-runs full gate on patch\nCryptographic score delta"),
        (692, 585, 970, 685, "CI / GitHub Security", "PR Markdown + Actions YAML\nSARIF 2.1.0 Exit Gate"),
        (1012, 585, 1345, 685, "Adaption Labs Feedback", "Self-improving SFT + DPO\npreference pairs JSONL"),
    ]
    for x1, y1, x2, y2, t, b in outputs:
        draw.rounded_rectangle([x1, y1, x2, y2], radius=12, fill="#131c2b", outline="#324461", width=2)
        draw.text((x1 + 16, y1 + 14), t, fill="#e8eef7", font=_font(17, True))
        draw.text((x1 + 16, y1 + 42), b, fill="#8ea0ba", font=_font(14), spacing=4)

    for ox in (190, 510, 830, 1170):
        src_x = max(360, min(880, ox))
        draw.line([(src_x, 525), (ox, 578)], fill="#334155", width=2)
        draw.polygon([(ox, 584), (ox - 6, 574), (ox + 6, 574)], fill="#64748b")

    img.save(ART / "architecture_diagram.png")


def make_ablation_chart() -> None:
    report = json.loads((ART / "eval_report.json").read_text(encoding="utf-8"))
    w, h = 1200, 600
    img = Image.new("RGB", (w, h), "#0b0f17")
    draw = ImageDraw.Draw(img)

    n_cases = report["summary"]["total_cases"]
    draw.text((54, 34), f"3-Way Ablation Benchmark ({n_cases} Labelled Release Cases)", fill="#f1f5f9", font=_font(30, True))
    draw.text((54, 76), "Curated deterministic regression suite  •  Measured by python scripts/run_eval.py  •  Zero fabricated metrics", fill="#8ea0ba", font=_font(17))

    variants = [
        ("Naive Regex Baseline", report["variants"]["naive_regex_baseline"], "#64748b"),
        ("Static Red-Team Only", report["variants"]["static_redteam_only"], "#818cf8"),
        ("DriftGuard 6-Agent Gate", report["variants"]["driftguard_6_agent"], "#2dd4bf"),
    ]
    metrics = [("Precision", "precision"), ("Recall", "recall"), ("F1 Score", "f1")]

    base_y = 465
    top_y = 165
    chart_h = base_y - top_y
    for pct in (0, 25, 50, 75, 100):
        y = base_y - int((pct / 100) * chart_h)
        draw.line([(95, y), (1120, y)], fill="#1c273b", width=1)
        draw.text((42, y - 10), f"{pct}%", fill="#64748b", font=_mono(15))

    group_xs = [250, 600, 950]
    for gx, (m_label, m_key) in zip(group_xs, metrics):
        for idx, (v_name, v_data, color) in enumerate(variants):
            val = float(v_data[m_key])
            bx = gx - 95 + idx * 70
            bh = int(val * chart_h)
            draw.rounded_rectangle([bx, base_y - bh, bx + 54, base_y], radius=6, fill=color)
            draw.text((bx + 2, base_y - bh - 26), f"{val*100:.0f}%", fill="#e8eef7", font=_mono(15))
        draw.text((gx - 38, base_y + 18), m_label, fill="#cbd5e1", font=_font(19, True))

    # Legend
    lx = 95
    for v_name, _, color in variants:
        draw.rounded_rectangle([lx, 535, lx + 20, 555], radius=4, fill=color)
        draw.text((lx + 30, 534), v_name, fill="#cbd5e1", font=_font(17))
        lx += 290

    img.save(ART / "ablation_chart.png")


def make_llm_chart() -> None:
    llm_path = ART / "llm_ablation.json"
    if not llm_path.is_file():
        return
    la = json.loads(llm_path.read_text(encoding="utf-8"))
    w, h = 1200, 620
    img = Image.new("RGB", (w, h), "#0b0f17")
    draw = ImageDraw.Draw(img)
    draw.text((54, 34), f"Live Head-to-Head Benchmark ({la['model']})", fill="#f1f5f9", font=_font(30, True))
    cv = la["citation_verifier_totals"]
    draw.text((54, 76), f"{la['total_cases']}-case single-run pilot (no spoiler comments)  •  Citations: {cv['verified']}/{cv['total_claims']} verbatim verified, {cv['stripped_ungrounded']} non-verbatim rejected", fill="#8ea0ba", font=_font(15))

    variants = [
        ("Naive Single-Prompt LLM", la["variants"]["naive_single_prompt_llm"], "#64748b"),
        ("Deterministic Core Only", la["variants"]["driftguard_deterministic_only"], "#f59e0b"),
        ("DriftGuard Hybrid 6-Agent", la["variants"]["driftguard_hybrid_6_agent"], "#2dd4bf"),
    ]
    metrics = [("Precision", "precision"), ("Recall", "recall"), ("F1 Score", "f1")]
    base_y, top_y = 475, 175
    chart_h = base_y - top_y
    for pct in (0, 25, 50, 75, 100):
        y = base_y - int((pct / 100) * chart_h)
        draw.line([(95, y), (1120, y)], fill="#1c273b", width=1)
        draw.text((42, y - 10), f"{pct}%", fill="#64748b", font=_mono(15))
    for gx, (m_label, m_key) in zip([250, 600, 950], metrics):
        for idx, (v_name, v_data, color) in enumerate(variants):
            val = float(v_data[m_key])
            bx = gx - 95 + idx * 70
            bh = int(val * chart_h)
            draw.rounded_rectangle([bx, base_y - bh, bx + 54, base_y], radius=6, fill=color)
            draw.text((bx + 27, base_y - bh - 16), f"{val*100:.0f}%", fill="#e8eef7", font=_mono(15), anchor="mm")
        draw.text((gx, base_y + 28), m_label, fill="#cbd5e1", font=_font(19, True), anchor="mm")
    lx = 95
    for v_name, _, color in variants:
        draw.rounded_rectangle([lx, 545, lx + 20, 565], radius=4, fill=color)
        draw.text((lx + 30, 544), v_name, fill="#cbd5e1", font=_font(16))
        lx += 335
    img.save(ART / "llm_benchmark_chart.png")


if __name__ == "__main__":
    make_thumbnail()
    make_architecture()
    make_ablation_chart()
    make_llm_chart()
    print("Generated devpost_thumbnail.png, architecture_diagram.png, ablation_chart.png, llm_benchmark_chart.png")
