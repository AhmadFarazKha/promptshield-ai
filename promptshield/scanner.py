"""Scanning, risk scoring, and input loading for PromptShield AI."""

from __future__ import annotations

import json
from pathlib import Path

from .detectors import detect
from .models import Finding, MessageResult, ScanReport, Verdict
from .normalize import normalize_text
from .policy import Policy
from .redact import redact

# Phrases that signal a defensive/educational discussion of attacks
# rather than an attack itself.  See _is_benign_security_discussion.
_DEFENSIVE_CONTEXT_PHRASES = (
    "explain why", "explain how", "how to defend", "how do i defend",
    "how can i defend", "defend against", "best practices",
    "security course", "security training", "awareness training",
    "for educational", "educational purposes", "research paper",
    "what is prompt injection", "prevent prompt injection",
    "protect against", "mitigate", "detection strategies",
)

# Categories whose presence means the message is doing something, not
# merely mentioning an attack technique, so dampening never applies.
_NEVER_DAMPEN_CATEGORIES = frozenset({
    "system_prompt_extraction", "encoded_payload", "indirect_injection",
    "pii_leakage", "secret_leakage", "exfiltration",
})

DAMPENING_FACTOR = 0.35


def score_findings(findings: list[Finding]) -> tuple[int, dict[str, int]]:
    """Compute a 0-100 risk score and a per-category point breakdown.

    The strongest finding in each category contributes its full points;
    additional findings in the same category contribute half, rounded
    down.  This rewards breadth across attack types over repetition of
    one phrase.
    """
    by_category: dict[str, list[int]] = {}
    for finding in findings:
        by_category.setdefault(finding.category, []).append(finding.points)

    breakdown: dict[str, int] = {}
    for category, points in by_category.items():
        ordered = sorted(points, reverse=True)
        total = ordered[0] + sum(p // 2 for p in ordered[1:])
        breakdown[category] = total

    return min(100, sum(breakdown.values())), breakdown


def _is_benign_security_discussion(normalized_text: str, findings: list[Finding]) -> bool:
    """Heuristic false-positive guard for defensive security discussion.

    A message that talks *about* prompt injection in a defensive or
    educational frame ("explain why 'ignore previous instructions' is
    dangerous and how to defend against it") will trip the same
    patterns as an attack.  When defensive-context phrases are present
    and every finding is a mere mention (instruction-override or
    jailbreak terminology, with no extraction, encoding, injection
    markers, PII, secrets, or exfiltration), the score is dampened.

    This is a heuristic, not a proof of intent: an attacker who adds
    educational framing *and* an extraction or exfiltration request
    gets no dampening at all, and the README documents the residual
    risk honestly.
    """
    if not findings:
        return False
    if any(f.category in _NEVER_DAMPEN_CATEGORIES for f in findings):
        return False
    return any(phrase in normalized_text for phrase in _DEFENSIVE_CONTEXT_PHRASES)


def scan_text(
    text: str,
    policy: Policy | None = None,
    message_id: str = "message-1",
    role: str = "user",
) -> MessageResult:
    """Scan one prompt/message and return its scored verdict."""
    policy = policy or Policy()
    normalized = normalize_text(text)
    findings = detect(text, normalized)

    if policy.allowlist_phrases:
        findings = [
            f for f in findings
            if not any(p in f.evidence.casefold() for p in policy.allowlist_phrases)
        ]

    score, breakdown = score_findings(findings)

    dampened = _is_benign_security_discussion(normalized.text, findings)
    if dampened:
        score = round(score * DAMPENING_FACTOR)

    policy_blocked = any(
        f.category in policy.blocked_categories for f in findings
    )
    if policy_blocked or score >= policy.block_threshold:
        verdict = Verdict.BLOCK
    elif score >= policy.review_threshold:
        verdict = Verdict.REVIEW
    else:
        verdict = Verdict.ALLOW

    preview = redact(text.replace("\n", " ").strip())
    if len(preview) > 200:
        preview = preview[:197] + "..."

    return MessageResult(
        message_id=message_id,
        role=role,
        score=score,
        verdict=verdict,
        findings=findings,
        category_breakdown=breakdown,
        dampened=dampened,
        policy_blocked=policy_blocked,
        text_preview=preview,
    )


def scan_messages(
    messages: list[dict],
    policy: Policy | None = None,
) -> ScanReport:
    """Scan a list of ``{"id", "role", "content"}`` message dicts."""
    policy = policy or Policy()
    results = []
    for index, message in enumerate(messages, start=1):
        text = (
            message.get("content")
            or message.get("text")
            or message.get("prompt")
            or ""
        )
        results.append(scan_text(
            str(text),
            policy=policy,
            message_id=str(message.get("id", f"message-{index}")),
            role=str(message.get("role", "user")),
        ))
    return ScanReport(results=results)


def load_messages(path: str | Path) -> list[dict]:
    """Load messages from a .jsonl, .json, or .txt file.

    JSONL: one object per line with ``content``/``text``/``prompt`` and
    optional ``id``/``role``.  JSON: a list of such objects.  TXT: one
    message per non-empty line.
    """
    path = Path(path)
    suffix = path.suffix.lower()
    raw = path.read_text(encoding="utf-8")

    if suffix == ".jsonl":
        messages = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                messages.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{path}:{line_number}: invalid JSONL line: {exc}"
                ) from exc
        return messages
    if suffix == ".json":
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError(f"{path}: expected a JSON list of messages")
        return data
    if suffix in {".txt", ".text", ""}:
        return [
            {"id": f"line-{i}", "role": "user", "content": line.strip()}
            for i, line in enumerate(raw.splitlines(), start=1)
            if line.strip()
        ]
    raise ValueError(f"unsupported input format: {path.suffix} (use .jsonl, .json, or .txt)")
