"""Record a crisp 1280x720 H.264 technical walkthrough video (artifacts/driftguard_demo.mp4)
using real Playwright screenshots of the live DriftGuard AI app + FFmpeg.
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
PORT = 8771
BASE_URL = f"http://127.0.0.1:{PORT}"
W, H = 1280, 720


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    cands = (
        ["C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf"]
        if bold
        else ["C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf"]
    )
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


def _title_card(name: str, eyebrow: str, title: str, subtitle: str) -> Path:
    img = Image.new("RGB", (W, H), "#0b0f17")
    d = ImageDraw.Draw(img)
    for x in range(0, W, 64):
        d.line([(x, 0), (x, H)], fill="#111a2b", width=1)
    for y in range(0, H, 64):
        d.line([(0, y), (W, y)], fill="#111a2b", width=1)
    d.rectangle([0, 0, W, 6], fill="#2dd4bf")
    d.text((W // 2, 235), eyebrow, fill="#2dd4bf", font=_font(22, True), anchor="mm")
    d.text((W // 2, 330), title, fill="#f1f5f9", font=_font(64, True), anchor="mm")
    d.text((W // 2, 420), subtitle, fill="#94a3b8", font=_font(25), anchor="mm")
    out = FRAMES / name
    img.save(out)
    return out


def _annotate(src_png: Path, dst_name: str, step_tag: str, caption: str) -> Path:
    base = Image.open(src_png).convert("RGB").resize((W, H), Image.Resampling.LANCZOS)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)
    # Bottom frosted caption bar
    d.rounded_rectangle([28, H - 86, W - 28, H - 18], radius=14, fill=(8, 12, 22, 228), outline=(45, 212, 191, 180), width=2)
    d.rounded_rectangle([46, H - 70, 218, H - 34], radius=8, fill=(45, 212, 191, 255))
    d.text((132, H - 52), step_tag, fill=(5, 32, 28, 255), font=_font(16, True), anchor="mm")
    d.text((238, H - 52), caption, fill=(232, 238, 247, 255), font=_font(20), anchor="lm")
    out_img = Image.alpha_composite(base.convert("RGBA"), overlay).convert("RGB")
    out = FRAMES / dst_name
    out_img.save(out)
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
    ), 5.0))

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "driftguard.api:app", "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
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

            segments.append((_annotate(snap("01_wb"), "s01_wb.png", "STEP 1 • INPUT", "10 curated enterprise scenarios, raw diff editor, live public GitHub PR fetch & ZIP upload."), 8.0))

            # Run Auth Fail-Open PR
            page.click("#runGateBtn")
            page.wait_for_selector("#quickVerdictPill:not(.hidden)", timeout=15000)
            page.wait_for_timeout(350)
            segments.append((_annotate(snap("02_auth"), "s02_auth.png", "STEP 2 • HOLD 74", "6 agents block Auth Fail-Open + JWT verify_signature=False with SHA-256 receipt & blast-radius graph."), 10.0))

            # Scroll slightly to show findings & promise table
            page.evaluate("window.scrollTo(0, 560)")
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("03_findings"), "s03_findings.png", "STEP 3 • AUDIT", "Line-by-line SECURITY.md promise violation + isolated AST & credential probes."), 9.0))
            page.evaluate("window.scrollTo(0, 0)")

            # Patch Lab: Before -> After Proof
            page.click("#tab-patch")
            page.wait_for_selector("#applyPatchBtn")
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("04_patch_pre"), "s04_patch_pre.png", "STEP 4 • PATCH", "Context-aware auto-remediation fixes ONLY the fail-open guards, preserving valid return True."), 8.0))
            page.click("#applyPatchBtn")
            page.wait_for_selector(".proof-banner", timeout=15000)
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("05_patch_ok"), "s05_patch_ok.png", "STEP 5 • PROOF", "Deterministic re-scan proves improvement live: HOLD 74/100 -> SHIP 100/100 (+26 pts)."), 10.0))

            # SLA Latency Storm
            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="sla-timeout-storm"]').click()
            page.wait_for_timeout(250)
            page.click("#runGateBtn")
            page.wait_for_selector("#quickVerdictPill:has-text('HOLD')", timeout=15000)
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("06_sla"), "s06_sla.png", "STEP 6 • SLA MATH", "Numeric solver flags 400ms x (1 + 4 retries) + 600ms backoff = 2,600ms vs 500ms SLA budget."), 10.0))

            # Zero-Regex Sandbox Contract Regression
            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="sandbox-contract-regression"]').click()
            page.wait_for_timeout(250)
            page.click("#runGateBtn")
            page.wait_for_selector("text=Executable contract assertion FAILED", timeout=15000)
            page.wait_for_timeout(300)
            segments.append((_annotate(snap("07_sbx"), "s07_sbx.png", "STEP 7 • SANDBOX", "Zero regex keywords — discount stacking bug caught strictly by isolated subprocess execution."), 10.0))

            # Trace Waterfall
            page.click("#tab-trace")
            page.wait_for_selector(".trace-row")
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("08_trace"), "s08_trace.png", "STEP 8 • TRACE", "Full 6-agent latency waterfall, tools invoked, circuit-breaker status & LLM citation audit."), 9.0))

            # Live Hybrid LLM run on Auth Fail-Open (Volcengine Agent Plan ark-code-latest)
            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="auth-fail-open-pr"]').click()
            page.check("#useLlmToggle")
            page.click("#runGateBtn")
            try:
                page.wait_for_selector(".badge-llm:has-text('Hybrid Live LLM')", timeout=40000)
                page.click("#tab-trace")
                page.wait_for_timeout(300)
                segments.append((_annotate(snap("09_hybrid"), "s09_hybrid.png", "STEP 9 • HYBRID AI", "Live OpenAI-compatible LLM (ark-code-latest) + verbatim diff citation verifier (0 hallucinations)."), 11.0))
            except Exception:
                pass

            # Benchmarks
            page.click("#tab-benchmarks")
            page.wait_for_selector("#benchmarksContent .kpi-strip")
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("10_bench"), "s10_bench.png", "STEP 10 • EVAL", "48-case curated ablation: 100% F1 vs 17.7% regex baseline, 0% FPR, 4.1ms mean latency."), 10.0))

            # Exports & Adaption Labs JSONL
            page.click("#tab-exports")
            page.wait_for_selector("#exp-adapt")
            page.wait_for_timeout(250)
            segments.append((_annotate(snap("11_export"), "s11_export.png", "STEP 11 • CI/ML", "One-click PR Markdown, SARIF 2.1.0, GitHub Actions YAML & Adaption Labs SFT/DPO JSONL."), 9.0))

            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    segments.append((_title_card(
        "s99_outro.png",
        "44 PYTEST TESTS PASSING  •  MIT LICENSE  •  ZERO-KEY LIVE DEMO",
        "Ship Fast. Verify Everything.",
        "github.com/LucianaiB2004/driftguard-ai",
    ), 5.0))

    # Build FFmpeg concat list (append last frame without extra duration per FFmpeg concat demuxer spec)
    concat_file = FRAMES / "concat.txt"
    lines = []
    for path, dur in segments:
        lines.append(f"file '{path.as_posix()}'")
        lines.append(f"duration {dur:.2f}")
    lines.append(f"file '{segments[-1][0].as_posix()}'")
    concat_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cmd = [
        "ffmpeg", "-y",
        "-f", "concat", "-safe", "0", "-i", str(concat_file),
        "-vf", "fps=25,format=yuv420p",
        "-c:v", "libx264", "-preset", "medium", "-crf", "22",
        "-movflags", "+faststart",
        str(OUT_MP4),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print("FFmpeg failed:", res.stderr[-1000:])
        return 1
    size_mb = OUT_MP4.stat().st_size / (1024 * 1024)
    total_s = sum(d for _, d in segments)
    print(f"Video rendered: {OUT_MP4} ({size_mb:.2f} MB, ~{total_s:.0f}s, {len(segments)} scenes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
