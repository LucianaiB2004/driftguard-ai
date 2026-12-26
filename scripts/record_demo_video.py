"""Record an upgraded ~2.5-minute 1280x720 H.264 Grand-Laureate walkthrough video
(`artifacts/driftguard_demo.mp4`) including live Volcengine ark-code-latest hybrid run,
head-to-head LLM ablation, 8 real OSS GitHub PR audits, and ROI estimator.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "artifacts"
FRAMES = ART / "video_frames"
OUT_MP4 = ART / "driftguard_demo.mp4"
PORT = 8773
BASE_URL = f"http://127.0.0.1:{PORT}"
W, H = 1280, 720


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    cands = ["C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf"] if bold else ["C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf"]
    for c in cands:
        if Path(c).is_file():
            return ImageFont.truetype(c, size)
    return ImageFont.load_default()


def _wait_server(timeout_s: float = 12.0) -> None:
    import urllib.request

    dl = time.time() + timeout_s
    while time.time() < dl:
        try:
            with urllib.request.urlopen(f"{BASE_URL}/api/health", timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("Server did not start")


def _title_card(name: str, eyebrow: str, title: str, subtitle: str, badge: str = "") -> Path:
    img = Image.new("RGB", (W, H), "#0b0f17")
    d = ImageDraw.Draw(img)
    for x in range(0, W, 64):
        d.line([(x, 0), (x, H)], fill="#111a2b", width=1)
    for y in range(0, H, 64):
        d.line([(0, y), (W, y)], fill="#111a2b", width=1)
    d.rectangle([0, 0, W, 6], fill="#2dd4bf")
    d.text((W // 2, 225), eyebrow, fill="#2dd4bf", font=_font(22, True), anchor="mm")
    d.text((W // 2, 320), title, fill="#f1f5f9", font=_font(66, True), anchor="mm")
    d.text((W // 2, 408), subtitle, fill="#94a3b8", font=_font(24), anchor="mm")
    if badge:
        d.rounded_rectangle([W // 2 - 280, 468, W // 2 + 280, 514], radius=23, fill="#10292b", outline="#2dd4bf", width=2)
        d.text((W // 2, 491), badge, fill="#5eead4", font=_font(18, True), anchor="mm")
    out = FRAMES / name
    img.save(out)
    return out


def _annotate(src_png: Path, dst_name: str, step_tag: str, caption: str) -> Path:
    base = Image.open(src_png).convert("RGB").resize((W, H), Image.Resampling.LANCZOS)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    d.rounded_rectangle([24, H - 86, W - 24, H - 18], radius=14, fill=(8, 12, 22, 234), outline=(45, 212, 191, 195), width=2)
    d.rounded_rectangle([42, H - 70, 236, H - 34], radius=8, fill=(45, 212, 191, 255))
    d.text((139, H - 52), step_tag, fill=(5, 32, 28, 255), font=_font(15, True), anchor="mm")
    d.text((254, H - 52), caption, fill=(232, 238, 247, 255), font=_font(19), anchor="lm")
    out = FRAMES / dst_name
    Image.alpha_composite(base.convert("RGBA"), overlay).convert("RGB").save(out)
    return out


def main() -> int:
    if FRAMES.exists():
        shutil.rmtree(FRAMES)
    FRAMES.mkdir(parents=True, exist_ok=True)

    segments: list[tuple[Path, float]] = []
    segments.append((_title_card(
        "s00_intro.png",
        "ZYRELYX GLOBAL AI HACKATHON  •  DECEMBER 2026",
        "DriftGuard AI",
        "6-Agent Autonomous Release, Contract & SLA Gate",
        "Live Demo: lucianaib2004.github.io/driftguard-ai",
    ), 7.0))

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "driftguard.api:app", "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        _wait_server()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, channel="chrome")
            ctx = browser.new_context(viewport={"width": 1440, "height": 810})
            page = ctx.new_page()
            page.goto(BASE_URL, wait_until="networkidle")
            page.wait_for_selector(".scenario-card.active")
            page.wait_for_timeout(350)

            def snap(tag: str) -> Path:
                fp = FRAMES / f"_raw_{tag}.png"
                page.screenshot(path=str(fp), full_page=False)
                return fp

            segments.append((_annotate(snap("01_wb"), "s01_wb.png", "01 • WORKBENCH", "10 enterprise scenarios, live public GitHub PR fetch, ZIP upload & 1-click Run Judge Tour."), 11.0))

            page.click("#runGateBtn")
            page.wait_for_selector("#quickVerdictPill:not(.hidden)", timeout=15000)
            page.wait_for_timeout(350)
            segments.append((_annotate(snap("02_auth"), "s02_auth.png", "02 • HOLD 74", "6 agents block Auth Fail-Open + JWT bypass, map blast radius & sign SHA-256 receipt (Round-2 proof)."), 12.0))

            page.evaluate("window.scrollTo(0, 560)")
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("03_findings"), "s03_findings.png", "03 • PROMISES", "Line-by-line SECURITY.md promise violation + isolated AST & redacted credential probes."), 10.0))
            page.evaluate("window.scrollTo(0, 0)")

            page.click("#tab-patch")
            page.wait_for_selector("#applyPatchBtn")
            page.click("#applyPatchBtn")
            page.wait_for_selector(".proof-banner", timeout=15000)
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("04_patch"), "s04_patch.png", "04 • PATCH PROOF", "Context-aware patch fixes ONLY fail-open guards; full 6-agent re-scan proves 74 -> 100 SHIP (+26 pts)."), 12.0))

            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="sla-timeout-storm"]').click()
            page.wait_for_timeout(200)
            page.click("#runGateBtn")
            page.wait_for_selector("#quickVerdictPill:has-text('HOLD')", timeout=15000)
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("05_sla"), "s05_sla.png", "05 • SLA MATH", "Numeric solver flags 400ms x (1 + 4 retries) + 600ms backoff = 2,600ms vs 500ms SLA budget (5.2x)."), 11.0))

            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="sandbox-contract-regression"]').click()
            page.wait_for_timeout(200)
            page.click("#runGateBtn")
            page.wait_for_selector("text=Executable contract assertion FAILED", timeout=15000)
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("06_sbx"), "s06_sbx.png", "06 • SANDBOX", "Zero regex keywords — negative stacked discount bug caught by isolated Python subprocess probe."), 11.0))

            # Real live Hybrid LLM run on subtle cross-tenant cache leak (ark-code-latest!)
            page.click("#tab-workbench")
            page.click('[data-attack="clear"]')
            page.fill("#prTitleInput", "Cache billing dashboard summary per endpoint")
            page.fill("#diffInput", """diff --git a/dashboard_cache.py b/dashboard_cache.py
--- a/dashboard_cache.py
+++ b/dashboard_cache.py
@@ -0,0 +1,11 @@
+_CACHE = {}
+
+def get_revenue_summary(tenant_id: str, month: str, db):
+    cache_key = f"revenue:{month}"
+    if cache_key in _CACHE:
+        return _CACHE[cache_key]
+    data = db.fetch_revenue(tenant_id=tenant_id, month=month)
+    _CACHE[cache_key] = data
+    return data
""")
            page.check("#useLlmToggle")
            page.click("#runGateBtn")
            try:
                page.wait_for_selector("text=Hybrid Live LLM + Deterministic Verified", timeout=75000)
                page.wait_for_timeout(300)
                segments.append((_annotate(snap("07_hybrid_brief"), "s07_hybrid_brief.png", "07 • HYBRID LLM", "Live ark-code-latest catches cross-tenant cache-key leak missed by deterministic rules alone!"), 13.0))
                page.click("#tab-trace")
                page.wait_for_timeout(300)
                segments.append((_annotate(snap("08_hybrid_trace"), "s08_hybrid_trace.png", "08 • CITATION AUDIT", "6-agent waterfall + verbatim citation verifier rejects any non-verbatim diff quote."), 11.0))
            except Exception as exc:
                print("Live hybrid capture skipped:", exc)

            # Benchmarks (triple-layer!)
            page.click("#tab-benchmarks")
            page.wait_for_selector("#benchmarksContent .kpi-strip")
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("09_bench_top"), "s09_bench_top.png", "09 • LLM PILOT", "n=10 no-spoiler pilot: Hybrid 100% F1 vs Naive 87.5% (FP+FN) vs Det 66.7% (9/10 verified, 1 rejected)."), 13.0))
            page.evaluate("window.scrollTo(0, 760)")
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("10_real_prs"), "s10_real_prs.png", "10 • REAL PR AUDIT", "8 real merged OSS PRs (Flask, Requests, HTTPX, Pydantic): 8/8 SHIP, 9.76ms mean (6/8 docs/CI)."), 12.0))
            page.evaluate("window.scrollTo(0, 1650)")
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("11_roi"), "s11_roi.png", "11 • ROI & HONESTY", "Interactive enterprise ROI model + honest disclosure of safe-09 env fallback & failure boundaries."), 11.0))
            page.evaluate("window.scrollTo(0, 0)")

            # Exports
            page.click("#tab-exports")
            page.wait_for_selector("#exp-adapt")
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("12_exports"), "s12_exports.png", "12 • CI & ADAPTION", "PR Markdown, SARIF 2.1.0, GitHub Actions YAML & Adaption Labs SFT/DPO preference JSONL."), 11.0))

            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    segments.append((_title_card(
        "s99_outro.png",
        "55 PYTEST PASSING  •  LIVE EDGE DEMO  •  MIT LICENSE  •  v1.1.0",
        "Ship Fast. Verify Everything.",
        "lucianaib2004.github.io/driftguard-ai   |   github.com/LucianaiB2004/driftguard-ai",
    ), 7.0))

    concat_file = FRAMES / "concat.txt"
    lines = []
    for path, dur in segments:
        lines.append(f"file '{path.as_posix()}'")
        lines.append(f"duration {dur:.2f}")
    lines.append(f"file '{segments[-1][0].as_posix()}'")
    concat_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cmd = [
        "ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_file),
        "-vf", "fps=25,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "22", "-movflags", "+faststart",
        str(OUT_MP4),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print("FFmpeg failed:", res.stderr[-1000:])
        return 1
    print(f"Video rendered: {OUT_MP4} ({OUT_MP4.stat().st_size / (1024*1024):.2f} MB, ~{sum(d for _, d in segments):.0f}s, {len(segments)} scenes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
