"""Build an energetic, broadcast-quality narrated walkthrough video (artifacts/driftguard_demo.mp4)
with Microsoft Neural TTS voiceover (`edge-tts`), subtle Ken Burns motion, fade transitions,
live progress bar, loudness normalization, and exact printed YouTube chapter timestamps.
"""

from __future__ import annotations

import asyncio
import json
import math
import shutil
import subprocess
from pathlib import Path

import edge_tts
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "artifacts"
FRAMES = ART / "video_frames"
BUILD = ART / "video_frames" / "_narrated_build"
OUT_MP4 = ART / "driftguard_demo.mp4"

VOICE = "en-US-AndrewMultilingualNeural"
RATE = "+6%"
W, H = 1280, 720
FPS = 25

# Tight, YC Demo Day-style narration script matching our 14 verified scenes
SCENES: list[dict[str, str]] = [
    {
        "img": "s00_intro.png",
        "chapter": "Intro — DriftGuard AI Overview",
        "text": (
            "AI coding agents let teams ship pull requests ten times faster, "
            "but that also multiplies the cost of silent outages. "
            "Meet DriftGuard AI: a six-agent autonomous release and SLA gate "
            "built from scratch for the Zyrelyx Global AI Hackathon."
        ),
    },
    {
        "img": "s01_wb.png",
        "chapter": "Workbench & 10 Enterprise Scenarios",
        "text": (
            "Here is the live zero-key workbench. You can pick from ten realistic enterprise scenarios, "
            "paste any unified diff, upload a repository zip, or fetch any live public GitHub pull request. "
            "And judges can click Run Judge Tour right at the top to see the whole system in seconds."
        ),
    },
    {
        "img": "s02_auth.png",
        "chapter": "Auth Fail-Open Blocked (HOLD 74/100)",
        "text": (
            "Let us run a sneaky JWT middleware PR that turns verification failures into return True. "
            "Within milliseconds, all six agents stream live: mapping downstream callers, checking endpoints, "
            "and failing closed at HOLD seventy-four out of one hundred with a tamper-evident SHA-256 receipt."
        ),
    },
    {
        "img": "s03_findings.png",
        "chapter": "Promise-vs-Code Audit & Probes",
        "text": (
            "Instead of vague prose, DriftGuard quotes the exact SECURITY.md commitment violated, "
            "pins the offending diff line, runs AST and redacted credential probes, "
            "and shows concrete business exposure in dollars."
        ),
    },
    {
        "img": "s04_patch.png",
        "chapter": "Context-Aware Auto-Patch (74 -> 100 SHIP)",
        "text": (
            "In the Patch Lab, DriftGuard generates a surgical, context-aware fix: "
            "it restores fail-closed exceptions ONLY on the error branches while leaving the valid return True intact. "
            "Re-running all six agents proves the score jumps from seventy-four HOLD straight to one hundred SHIP."
        ),
    },
    {
        "img": "s05_sla.png",
        "chapter": "Silent SLA Latency Storm (2,600ms vs 500ms)",
        "text": (
            "Now watch a three-line config change that fools most human reviewers. "
            "Four hundred milliseconds with four retries and backoff mathematically creates a "
            "two thousand six hundred millisecond worst-case latency storm—over five times the five hundred millisecond SLA budget. "
            "DriftGuard catches and blocks it immediately."
        ),
    },
    {
        "img": "s06_sbx.png",
        "chapter": "Isolated Subprocess Sandbox Catch",
        "text": (
            "What about pure logic bugs with zero security keywords? "
            "Here, stackable promo discounts add up to negative invoice totals. "
            "Our isolated Python subprocess probe—protected with AST import guards and a four-second cap—"
            "executes the contract assertion and catches the regression at runtime."
        ),
    },
    {
        "img": "s07_hybrid_brief.png",
        "chapter": "Live Hybrid LLM Catches Cross-Tenant Leak",
        "text": (
            "When we enable Hybrid Live LLM critique—powered here by an OpenAI-compatible model endpoint—"
            "the red-team agent catches a subtle cross-tenant cache-key leak that pure deterministic rules missed, "
            "flagging it CANARY eighty-two out of one hundred. "
            "And notice: Round One stays honest—no fake auto-patch claim for unresolved semantic bugs."
        ),
    },
    {
        "img": "s08_hybrid_trace.png",
        "chapter": "Latency Waterfall & Citation Verifier",
        "text": (
            "Every run logs a complete six-agent latency waterfall, token cost ledger, and circuit-breaker state. "
            "Crucially, our verbatim citation verifier checks every LLM claim against the real diff "
            "and rejects any quote that does not match verbatim."
        ),
    },
    {
        "img": "s09_bench_top.png",
        "chapter": "Unbiased n=10 Live LLM Pilot",
        "text": (
            "In our unbiased ten-case pilot with zero spoiler comments, "
            "a naive single-prompt LLM hit eighty-seven point five percent F1—missing the SLA timeout bug and crying wolf on a harmless helper. "
            "Deterministic rules alone scored sixty-six point seven percent. "
            "DriftGuard Hybrid caught eight out of eight risky cases with zero false positives, "
            "honestly disclosing higher token and latency cost."
        ),
    },
    {
        "img": "s10_real_prs.png",
        "chapter": "8 Real Merged OSS GitHub PR Audit",
        "text": (
            "We also ran read-only audits against eight real merged pull requests across Flask, Requests, HTTPX, and Pydantic. "
            "All eight returned SHIP one hundred in under ten milliseconds on average—zero alert fatigue. "
            "We note honestly that six of eight were docs, CI, or maintenance chores."
        ),
    },
    {
        "img": "s11_roi.png",
        "chapter": "Enterprise ROI Estimator & Limitations",
        "text": (
            "For engineering leaders, an interactive ROI calculator estimates annual outage exposure avoided "
            "versus measured token spend, paired right below with explicit known limitations and failure boundaries."
        ),
    },
    {
        "img": "s12_exports.png",
        "chapter": "CI/CD, SARIF & Adaption Labs Exports",
        "text": (
            "One click exports a GitHub PR comment, standard SARIF 2.1.0 for code scanning, "
            "a GitHub Actions CI gate workflow, and verified SFT plus DPO template JSONL ready for Adaption Labs."
        ),
    },
    {
        "img": "s99_outro.png",
        "chapter": "Outro & Live Demo Links",
        "text": (
            "Fifty-five passing tests, zero console errors on desktop and mobile, and instant zero-key access on GitHub Pages. "
            "Try DriftGuard AI right now at lucianaib2004 dot github dot io slash driftguard dash ai. "
            "Ship fast. Verify everything."
        ),
    },
]


def _probe_duration(path: Path) -> float:
    out = subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "json", str(path)],
        text=True,
    )
    return float(json.loads(out)["format"]["duration"])


async def _synthesize_all() -> list[tuple[dict[str, str], Path, float]]:
    results = []
    for i, sc in enumerate(SCENES):
        mp3 = BUILD / f"voice_{i:02d}.mp3"
        try:
            comm = edge_tts.Communicate(sc["text"], voice=VOICE, rate=RATE)
            await comm.save(str(mp3))
        except Exception:
            # Fallback voice if multilingual neural voice fails transiently
            comm = edge_tts.Communicate(sc["text"], voice="en-US-ChristopherNeural", rate=RATE)
            await comm.save(str(mp3))
        dur = _probe_duration(mp3)
        results.append((sc, mp3, dur))
        print(f"  TTS [{i:02d}] {dur:5.2f}s | {sc['chapter']}")
    return results


def _make_bar_png(path: Path) -> None:
    img = Image.new("RGBA", (W, 5), (45, 212, 191, 255))
    img.save(path)


def _render_segment(idx: int, img_path: Path, mp3_path: Path, bar_png: Path, audio_dur: float, start_frac: float, seg_frac: float) -> tuple[Path, float]:
    # Gentle breathing pause after narration
    pad = 0.55 if idx < len(SCENES) - 1 else 0.90
    total_dur = audio_dur + pad
    frames_n = max(10, int(round(total_dur * FPS)))
    seg_out = BUILD / f"seg_{idx:02d}.mp4"

    # Subtle zoompan motion alternating zoom-in / zoom-out so visuals feel alive without dizzying movement
    zoom_expr = (
        f"1+0.028*on/{frames_n}"
        if idx % 2 == 0
        else f"1.028-0.028*on/{frames_n}"
    )
    fade_out_st = max(0.1, total_dur - 0.25)

    # Smooth animated bottom progress bar via overlay sliding horizontally from -W to 0
    x_expr = f"-{W}+{W}*({start_frac:.5f}+{seg_frac:.5f}*(t/{total_dur:.3f}))"
    fc = (
        f"[0:v]scale=2560:1440,"
        f"zoompan=z='{zoom_expr}':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames_n}:s={W}x{H}:fps={FPS},"
        f"drawbox=x=0:y={H-5}:w={W}:h=5:color=#1e293b@0.85:t=fill[bg];"
        f"[bg][2:v]overlay=x='{x_expr}':y={H-5}:shortest=1,"
        f"fade=t=in:st=0:d=0.22,fade=t=out:st={fade_out_st:.3f}:d=0.25,"
        f"format=yuv420p[vout];"
        f"[1:a]apad=pad_dur={pad:.3f},afade=t=in:st=0:d=0.06,afade=t=out:st={fade_out_st:.3f}:d=0.18,aresample=44100[aout]"
    )

    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-loop", "1", "-i", str(img_path),
        "-i", str(mp3_path),
        "-loop", "1", "-i", str(bar_png),
        "-filter_complex", fc,
        "-map", "[vout]", "-map", "[aout]",
        "-t", f"{total_dur:.3f}",
        "-c:v", "libx264", "-preset", "veryfast", "-crf", "22", "-r", str(FPS),
        "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "44100",
        str(seg_out),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"FFmpeg seg {idx} failed:\n{res.stderr}")
    return seg_out, total_dur


def main() -> int:
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True, exist_ok=True)

    # Verify all source scene frames exist
    for sc in SCENES:
        if not (FRAMES / sc["img"]).is_file():
            raise FileNotFoundError(f"Missing frame {FRAMES / sc['img']}; run scripts/record_demo_video.py first.")

    print(f"Synthesizing {len(SCENES)} neural voiceover tracks ({VOICE}, {RATE})...")
    items = asyncio.run(_synthesize_all())

    est_total = sum(d + (0.55 if i < len(items) - 1 else 0.90) for i, (_, _, d) in enumerate(items))
    seg_paths: list[Path] = []
    chapters: list[tuple[float, str]] = []
    cursor = 0.0

    bar_png = BUILD / "progress_bar.png"
    _make_bar_png(bar_png)

    for i, (sc, mp3, dur) in enumerate(items):
        pad = 0.55 if i < len(items) - 1 else 0.90
        seg_dur = dur + pad
        chapters.append((cursor, sc["chapter"]))
        seg_out, actual_d = _render_segment(
            i, FRAMES / sc["img"], mp3, bar_png, dur, cursor / est_total, seg_dur / est_total
        )
        seg_paths.append(seg_out)
        cursor += actual_d
        print(f"  Rendered seg [{i:02d}] ({actual_d:5.2f}s)")

    concat_txt = BUILD / "concat.txt"
    concat_txt.write_text("\n".join(f"file '{p.as_posix()}'" for p in seg_paths) + "\n", encoding="utf-8")

    # Concat + broadcast loudness normalization (-16 LUFS) + faststart for YouTube streaming
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "concat", "-safe", "0", "-i", str(concat_txt),
        "-c:v", "copy",
        "-af", "loudnorm=I=-16:TP=-1.5:LRA=11",
        "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "44100",
        "-movflags", "+faststart",
        str(OUT_MP4),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Final concat failed:\n{res.stderr}")

    final_dur = _probe_duration(OUT_MP4)
    size_mb = OUT_MP4.stat().st_size / (1024 * 1024)
    print(f"\nDONE! {OUT_MP4} | {size_mb:.2f} MB | {final_dur:.1f}s ({int(final_dur//60)}:{int(final_dur%60):02d})")
    print("\n=== EXACT YOUTUBE CHAPTERS ===")
    chap_lines = []
    for ts, title in chapters:
        mm, ss = int(ts // 60), int(ts % 60)
        line = f"{mm}:{ss:02d} {title}"
        chap_lines.append(line)
        print(" ", line)
    (ART / "youtube_chapters.txt").write_text("\n".join(chap_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
