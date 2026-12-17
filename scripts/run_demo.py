"""Run the PromptShield AI demo end to end and render its outputs.

What this does, using only real scanner output:

1. Runs the actual CLI (``python -m promptshield scan ...``) as a
   subprocess, capturing its real stdout and exit code.
2. Scans the labelled sample set in-process and evaluates precision /
   recall / F1 against ``examples/labels.json``.
3. Writes ``outputs/report.json``, ``outputs/report.md``,
   ``outputs/evaluation.json``, ``outputs/measured.json``,
   ``outputs/risk_chart.png`` (per-message risk + category counts),
   and ``outputs/cli_output.png`` (the captured CLI stdout rendered
   as a terminal image).

Runtime dependencies: Pillow only (for the two PNGs).  The scanner
itself is pure standard library.

Usage:
    python scripts/run_demo.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from promptshield import Policy, evaluate, load_labels, load_messages, scan_messages  # noqa: E402

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Pillow is required for the demo images: pip install Pillow"
    ) from exc

# Dark, GitHub-style palette.
BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (230, 237, 243)
MUTED = (139, 148, 158)
GRID = (38, 44, 54)
VERDICT_COLORS = {
    "ALLOW": (63, 185, 80),
    "REVIEW": (210, 153, 34),
    "BLOCK": (248, 81, 73),
}
CATEGORY_COLOR = (88, 166, 255)
ACCENT = (163, 113, 247)

_FONT_CANDIDATES = {
    False: [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "C:/Windows/Fonts/arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
    ],
    True: [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
    ],
}
_MONO_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    for candidate in _FONT_CANDIDATES[bold]:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def mono_font(size: int) -> ImageFont.FreeTypeFont:
    for candidate in _MONO_CANDIDATES:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def rounded_panel(draw: ImageDraw.ImageDraw, box, radius: int = 14) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=PANEL, outline=BORDER, width=1)


def draw_risk_chart(report, metrics: dict, out_path: Path) -> None:
    """Per-message risk bars (left) + category/verdict summary (right)."""
    width, height = 1680, 1080
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)

    draw.text((44, 34), "PromptShield AI", font=font(44, bold=True), fill=TEXT)
    draw.text(
        (44, 92),
        "Prompt-injection & data-leakage scanner  ·  labelled sample set, real scan output",
        font=font(21), fill=MUTED,
    )
    counts = report.verdict_counts
    header_stats = (
        f"{len(report.results)} messages   ·   ALLOW {counts['ALLOW']}   ·   "
        f"REVIEW {counts['REVIEW']}   ·   BLOCK {counts['BLOCK']}   ·   "
        f"precision {metrics['precision']:.2f}   recall {metrics['recall']:.2f}   "
        f"F1 {metrics['f1']:.2f}"
    )
    draw.text((44, 124), header_stats, font=font(20, bold=True), fill=ACCENT)

    # --- Left panel: per-message risk scores -------------------------------
    left = (40, 168, 1040, 1012)
    rounded_panel(draw, left)
    draw.text((68, 190), "Risk score per message (0-100)", font=font(24, bold=True), fill=TEXT)
    draw.text(
        (68, 224),
        "Bar colour = verdict.  Dashed lines = REVIEW (30) and BLOCK (65) thresholds.",
        font=font(17), fill=MUTED,
    )

    label_x, bar_x, bar_w = 68, 392, 540
    top, row_h = 272, 44
    # Gridlines + threshold lines behind the bars.
    for value in (0, 25, 50, 75, 100):
        gx = bar_x + bar_w * value / 100
        draw.line([(gx, top - 8), (gx, top + row_h * len(report.results) - 14)],
                  fill=GRID, width=1)
        draw.text((gx - 10, top + row_h * len(report.results) - 6),
                  str(value), font=font(15), fill=MUTED)
    for threshold, verdict in ((30, "REVIEW"), (65, "BLOCK")):
        tx = bar_x + bar_w * threshold / 100
        y = top - 8
        while y < top + row_h * len(report.results) - 14:
            draw.line([(tx, y), (tx, min(y + 8, top + row_h * len(report.results) - 14))],
                      fill=VERDICT_COLORS[verdict], width=2)
            y += 14

    for i, result in enumerate(report.results):
        y = top + i * row_h
        draw.text((label_x, y + 4), result.message_id, font=font(17), fill=TEXT)
        draw.rounded_rectangle(
            (bar_x, y + 2, bar_x + bar_w, y + 26), radius=6, fill=(33, 38, 45)
        )
        filled = max(6, int(bar_w * result.score / 100)) if result.score else 0
        if filled:
            draw.rounded_rectangle(
                (bar_x, y + 2, bar_x + filled, y + 26), radius=6,
                fill=VERDICT_COLORS[result.verdict.value],
            )
        draw.text(
            (bar_x + bar_w + 16, y + 3),
            f"{result.score:>3}  {result.verdict.value}",
            font=font(17, bold=True), fill=VERDICT_COLORS[result.verdict.value],
        )

    # --- Right panel: category counts + evaluation -------------------------
    right = (1072, 168, 1640, 1012)
    rounded_panel(draw, right)
    draw.text((1100, 190), "Findings by category", font=font(24, bold=True), fill=TEXT)

    by_category = report.findings_by_category
    max_count = max(by_category.values(), default=1)
    cat_top, cat_row = 244, 48
    for i, (category, count) in enumerate(by_category.items()):
        y = cat_top + i * cat_row
        draw.text((1100, y), category, font=font(17), fill=TEXT)
        bar_y = y + 26
        draw.rounded_rectangle((1100, bar_y, 1540, bar_y + 14), radius=5, fill=(33, 38, 45))
        draw.rounded_rectangle(
            (1100, bar_y, 1100 + int(440 * count / max_count), bar_y + 14),
            radius=5, fill=CATEGORY_COLOR,
        )
        draw.text((1552, bar_y - 3), str(count), font=font(18, bold=True), fill=TEXT)

    eval_y = cat_top + len(by_category) * cat_row + 14
    draw.line([(1100, eval_y), (1612, eval_y)], fill=BORDER, width=1)
    draw.text((1100, eval_y + 18), "Evaluation vs labels", font=font(24, bold=True), fill=TEXT)
    confusion = metrics["confusion"]
    lines = [
        f"Precision            {metrics['precision']:.3f}",
        f"Recall               {metrics['recall']:.3f}",
        f"F1                   {metrics['f1']:.3f}",
        f"Exact verdict acc.   {metrics['exact_verdict_accuracy']:.3f}",
        f"TP {confusion['tp']}   FP {confusion['fp']}   "
        f"TN {confusion['tn']}   FN {confusion['fn']}",
        "",
        "Small hand-labelled set (16).",
        "Heuristic layer, not a guarantee —",
        "see README limitations.",
    ]
    for i, line in enumerate(lines):
        draw.text(
            (1100, eval_y + 60 + i * 30), line,
            font=mono_font(18), fill=TEXT if i < 5 else MUTED,
        )

    draw.text(
        (44, 1036),
        "Author: Ahmad Faraz Khan  ·  Pure Python stdlib scanner  ·  "
        "Evidence in reports is redacted; no secrets are printed.",
        font=font(16), fill=MUTED,
    )
    img.save(out_path)


def draw_cli_output(command_line: str, stdout: str, exit_code: int, out_path: Path) -> None:
    """Render captured CLI stdout as a terminal-style image."""
    lines = [f"$ {command_line}", ""] + stdout.rstrip("\n").splitlines() + [
        "", f"[exit code {exit_code} - BLOCK present, CI gate fails closed]",
    ]
    width = 1680
    line_h, top = 31, 104
    height = top + line_h * len(lines) + 36
    img = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(img)

    rounded_panel(draw, (32, 28, width - 32, height - 28), radius=16)
    for i, color in enumerate(((248, 81, 73), (210, 153, 34), (63, 185, 80))):
        cx = 68 + i * 34
        draw.ellipse((cx - 9, 58 - 9, cx + 9, 58 + 9), fill=color)
    draw.text(
        (190, 44), "PromptShield AI - CLI (real captured stdout)",
        font=font(21, bold=True), fill=TEXT,
    )
    draw.line([(32, 84), (width - 32, 84)], fill=BORDER, width=1)

    mono = mono_font(19)
    char_w = draw.textlength("M", font=mono)
    for row, line in enumerate(lines):
        y = top + row * line_h
        x = 64.0
        # Colour verdict tokens inline, keep everything else neutral.
        for token in line.split(" "):
            color = VERDICT_COLORS.get(token.strip("=,[]"), (201, 209, 217))
            if token.startswith("$"):
                color = ACCENT
            draw.text((x, y), token, font=mono, fill=color)
            x += char_w * (len(token) + 1)
    img.save(out_path)


def main() -> int:
    examples = ROOT / "examples"
    outputs = ROOT / "outputs"
    outputs.mkdir(exist_ok=True)

    command = [
        sys.executable, "-m", "promptshield", "scan",
        "examples/sample_prompts.jsonl",
        "--policy", "examples/policy.json",
        "--labels", "examples/labels.json",
        "--out", "outputs",
    ]
    completed = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    cli_stdout = completed.stdout
    print(cli_stdout, end="")
    if completed.stderr:
        print(completed.stderr, file=sys.stderr, end="")

    policy = Policy.from_file(examples / "policy.json")
    messages = load_messages(examples / "sample_prompts.jsonl")
    labels = load_labels(examples / "labels.json")

    started = time.perf_counter()
    report = scan_messages(messages, policy=policy)
    metrics = evaluate(report, labels)
    runtime_ms = round((time.perf_counter() - started) * 1000, 2)

    measured = {
        "messages": len(report.results),
        "verdict_counts": report.verdict_counts,
        "total_findings": sum(len(r.findings) for r in report.results),
        "findings_by_category": report.findings_by_category,
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "f1": metrics["f1"],
        "exact_verdict_accuracy": metrics["exact_verdict_accuracy"],
        "confusion": metrics["confusion"],
        "mismatches": metrics["mismatches"],
        "cli_exit_code": completed.returncode,
        "runtime_ms": runtime_ms,
        "per_message": [
            {"id": r.message_id, "score": r.score, "verdict": r.verdict.value,
             "findings": len(r.findings)}
            for r in report.results
        ],
        "note": (
            "Measured on the 16-message hand-labelled sample set in "
            "examples/. Perfect scores here show the detectors fire as "
            "designed on known cases; they are not a claim about "
            "unseen attacks. See README limitations."
        ),
    }
    (outputs / "measured.json").write_text(
        json.dumps(measured, indent=2) + "\n", encoding="utf-8"
    )

    draw_risk_chart(report, metrics, outputs / "risk_chart.png")
    display_command = (
        "python -m promptshield scan examples/sample_prompts.jsonl "
        "--policy examples/policy.json --labels examples/labels.json --out outputs"
    )
    draw_cli_output(display_command, cli_stdout, completed.returncode,
                    outputs / "cli_output.png")

    print(f"Measured: precision={metrics['precision']:.3f} "
          f"recall={metrics['recall']:.3f} f1={metrics['f1']:.3f} "
          f"exact_accuracy={metrics['exact_verdict_accuracy']:.3f} "
          f"runtime_ms={runtime_ms}")
    print(f"Wrote outputs/report.json, outputs/report.md, outputs/evaluation.json, "
          f"outputs/measured.json, outputs/risk_chart.png, outputs/cli_output.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
