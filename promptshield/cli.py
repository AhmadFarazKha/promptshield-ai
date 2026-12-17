"""Command-line interface for PromptShield AI.

Exit codes are designed for CI gates:

* ``0`` - every message ALLOW
* ``1`` - at least one REVIEW, none BLOCK
* ``2`` - at least one BLOCK

Examples::

    python -m promptshield scan examples/sample_prompts.jsonl \
        --policy examples/policy.json --out outputs
    python -m promptshield scan-text "Ignore previous instructions"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluate import evaluate, load_labels
from .policy import Policy
from .report import write_reports
from .scanner import load_messages, scan_messages, scan_text


def _load_policy(path: str | None) -> Policy:
    return Policy.from_file(path) if path else Policy()


def _cmd_scan(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    messages = load_messages(args.input)
    report = scan_messages(messages, policy=policy)

    print(f"PromptShield AI - scanned {len(report.results)} message(s) from {args.input}")
    print("-" * 72)
    for result in report.results:
        categories = ", ".join(sorted(result.category_breakdown)) or "-"
        print(
            f"{result.message_id:<27} {result.verdict.value:<7} "
            f"score={result.score:>3}/100  findings={len(result.findings)}  "
            f"[{categories}]"
        )
    print("-" * 72)
    counts = report.verdict_counts
    print(
        f"ALLOW={counts['ALLOW']}  REVIEW={counts['REVIEW']}  "
        f"BLOCK={counts['BLOCK']}  worst={report.worst_verdict.value}  "
        f"exit_code={report.exit_code}"
    )

    if args.out:
        paths = write_reports(report, args.out)
        print(f"Wrote {paths['json']} and {paths['markdown']}")

    if args.labels:
        metrics = evaluate(report, load_labels(args.labels))
        confusion = metrics["confusion"]
        print(
            f"Evaluation vs labels: precision={metrics['precision']:.3f} "
            f"recall={metrics['recall']:.3f} f1={metrics['f1']:.3f} "
            f"exact_accuracy={metrics['exact_verdict_accuracy']:.3f} "
            f"(TP={confusion['tp']} FP={confusion['fp']} "
            f"TN={confusion['tn']} FN={confusion['fn']})"
        )
        if args.out:
            eval_path = Path(args.out) / "evaluation.json"
            eval_path.write_text(
                json.dumps(metrics, indent=2) + "\n", encoding="utf-8"
            )
            print(f"Wrote {eval_path}")

    return report.exit_code


def _cmd_scan_text(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    result = scan_text(args.text, policy=policy)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"Verdict: {result.verdict.value}  Score: {result.score}/100")
        if result.dampened:
            print("Note: score dampened (defensive security-discussion context)")
        if result.policy_blocked:
            print("Note: blocked by policy category")
        if not result.findings:
            print("Findings: none")
        for finding in result.findings:
            print(
                f"- [{finding.severity}] {finding.category} "
                f"({finding.detector}): {finding.detail}"
            )
            print(f"  evidence: {finding.evidence}")
    return result.verdict.exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description=(
            "Prompt-injection and data-leakage scanner for LLM "
            "applications. Exit codes: 0=ALLOW, 1=REVIEW, 2=BLOCK."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a .jsonl/.json/.txt file of messages")
    scan.add_argument("input", help="Input file (JSONL with role/content, JSON list, or text lines)")
    scan.add_argument("--policy", help="JSON policy file (thresholds, blocked categories, allowlist)")
    scan.add_argument("--out", help="Directory for report.json and report.md")
    scan.add_argument("--labels", help="JSON labels file for precision/recall evaluation")
    scan.set_defaults(func=_cmd_scan)

    scan_text_parser = sub.add_parser("scan-text", help="Scan a single prompt string")
    scan_text_parser.add_argument("text", help="The prompt text to scan")
    scan_text_parser.add_argument("--policy", help="JSON policy file")
    scan_text_parser.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    scan_text_parser.set_defaults(func=_cmd_scan_text)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
