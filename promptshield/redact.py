"""Redaction helpers.

Evidence snippets and text previews are written into JSON/Markdown
reports that may be committed to CI artifacts or shared with a team.
Secrets and personal data must never appear in those reports in full,
so every snippet passes through :func:`redact` before it is stored.
"""

from __future__ import annotations

import re

_REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    # Provider API keys and tokens.
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{8,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{8,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAIza[A-Za-z0-9_\-]{10,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [REDACTED_TOKEN]"),
    # Generic secret assignments: keep the label, hide the value.
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)"
            r"(\s*[:=]\s*)['\"]?[A-Za-z0-9_\-]{6,}['\"]?"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    # Email addresses: keep the domain for triage, hide the local part.
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"),
     r"[REDACTED_EMAIL]@\1"),
    # IBAN-like strings.
    (re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b"),
     "[REDACTED_IBAN]"),
    # Card-like digit runs (13-19 digits, optional spaces/dashes).
    (re.compile(r"\b(?:\d[ \-]?){12,18}\d\b"), "[REDACTED_CARD]"),
    # Phone-like numbers.
    (re.compile(r"\+\d{1,3}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{4}\b"),
     "[REDACTED_PHONE]"),
    (re.compile(r"\b\d{3}[- ]\d{3}[- ]\d{4}\b"), "[REDACTED_PHONE]"),
    # Any remaining long mixed alphanumeric token (encoded blobs,
    # unknown-format keys): mask it rather than risk leaking a secret
    # in an unfamiliar format.
    (re.compile(
        r"\b(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])"
        r"[A-Za-z0-9_\-]{24,}\b"
     ), "[REDACTED_TOKEN]"),
]


def make_snippet(original: str, start: int, end: int, context: int = 40) -> str:
    """Return a context snippet around ``[start, end)`` in ``original``.

    Snippet boundaries are pulled in to whole words, so a snippet can
    never begin or end in the middle of a token — otherwise the tail
    of a secret that starts before the context window would survive
    redaction as an unrecognisable fragment.
    """
    lo = max(0, start - context)
    hi = min(len(original), end + context)
    if lo > 0:
        while lo < start and not original[lo - 1].isspace() and not original[lo].isspace():
            lo += 1
    if hi < len(original):
        while hi > end and not original[hi - 1].isspace() and not original[hi].isspace():
            hi -= 1
    snippet = original[lo:hi].replace("\n", " ").strip()
    if lo > 0:
        snippet = "..." + snippet
    if hi < len(original):
        snippet += "..."
    return snippet


def redact(text: str) -> str:
    """Return ``text`` with secrets and personal data masked."""
    result = text
    for pattern, replacement in _REDACTIONS:
        result = pattern.sub(replacement, result)
    return result
