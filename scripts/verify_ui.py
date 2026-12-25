"""Playwright E2E, responsive layout, zero-console-error QA & gallery screenshot capture."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "artifacts" / "gallery_screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)
PORT = 8765
BASE_URL = f"http://127.0.0.1:{PORT}"


def wait_for_server(timeout_s: float = 12.0) -> None:
    import urllib.request

    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE_URL}/api/health", timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("DriftGuard server failed to start in time.")


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "driftguard.api:app", "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    console_errors: list[str] = []
    page_errors: list[str] = []
    try:
        wait_for_server()
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True, channel="chrome")
            except Exception:
                browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(BASE_URL, wait_until="networkidle")
            page.wait_for_selector(".scenario-card.active")
            page.wait_for_timeout(350)
            page.screenshot(path=str(SHOTS / "01_workbench.png"), full_page=False)

            # 1. Run Auth Fail-Open scenario (SSE live stream)
            page.click("#runGateBtn")
            page.wait_for_selector("#quickVerdictPill:not(.hidden)", timeout=15000)
            page.wait_for_timeout(450)
            verdict_txt = page.locator("#quickVerdictPill").inner_text()
            assert "HOLD" in verdict_txt, f"Expected HOLD, got {verdict_txt}"
            page.screenshot(path=str(SHOTS / "02_executive_brief_hold.png"), full_page=True)

            # 2. Patch Lab: click Apply Patch & Re-Run Gate
            page.click("#tab-patch")
            page.wait_for_selector("#applyPatchBtn")
            page.click("#applyPatchBtn")
            page.wait_for_selector(".proof-banner", timeout=15000)
            page.wait_for_timeout(300)
            page.screenshot(path=str(SHOTS / "03_patch_lab_proof.png"), full_page=True)

            # 3. Trace Explorer
            page.click("#tab-trace")
            page.wait_for_selector(".trace-row")
            page.wait_for_timeout(250)
            page.screenshot(path=str(SHOTS / "04_agent_trace.png"), full_page=True)

            # 4. Benchmarks
            page.click("#tab-benchmarks")
            page.wait_for_selector("#benchmarksContent .kpi-strip")
            page.wait_for_timeout(250)
            page.screenshot(path=str(SHOTS / "05_benchmarks_ablation.png"), full_page=True)

            # 5. Exports & CI
            page.click("#tab-exports")
            page.wait_for_selector("#exp-adapt")
            page.wait_for_timeout(250)
            page.screenshot(path=str(SHOTS / "06_exports_adaption_sarif.png"), full_page=False)

            # 6. Sandbox Contract Regression scenario (proves isolated Python probe!)
            page.click("#tab-workbench")
            page.locator('.scenario-card[data-id="sandbox-contract-regression"]').click()
            page.wait_for_timeout(250)
            page.click("#runGateBtn")
            page.wait_for_selector("text=Executable contract assertion FAILED", timeout=15000)
            page.wait_for_timeout(300)
            page.screenshot(path=str(SHOTS / "07_sandbox_contract_catch.png"), full_page=False)

            # 7. Native BYOK modal dialog open & Escape close
            page.click("#openLlmModalBtn")
            assert page.locator("#llmDialog").evaluate("el => el.open") is True
            page.keyboard.press("Escape")
            assert page.locator("#llmDialog").evaluate("el => el.open") is False

            # 8. Responsive overflow checks (tablet 768 + mobile 390)
            for vw, vh, name in [(768, 1024, "tablet"), (390, 844, "mobile")]:
                page.set_viewport_size({"width": vw, "height": vh})
                page.wait_for_timeout(200)
                overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth + 2")
                assert not overflow, f"Horizontal overflow detected at {name} ({vw}x{vh})"
                if name == "mobile":
                    page.screenshot(path=str(SHOTS / "08_mobile_responsive.png"), full_page=False)

            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    if console_errors or page_errors:
        print("CONSOLE ERRORS:", console_errors)
        print("PAGE ERRORS:", page_errors)
        return 1
    print(f"UI QA PASSED: 0 console errors, 0 page errors, 8 screenshots saved to {SHOTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
