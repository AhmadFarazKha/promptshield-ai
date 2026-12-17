"""Detector rules for PromptShield AI.

Three families of detectors run over each message:

* semantic detectors on the normalized text (instruction override,
  jailbreak framing, system-prompt extraction, fake system/tool tags,
  exfiltration instructions), plus a second pass over a
  leetspeak-decoded copy;
* literal detectors on the original text, where case and punctuation
  matter (API keys, emails, card numbers validated with the Luhn
  checksum, IBANs validated with the mod-97 checksum);
* encoded-payload detectors that decode base64, hex, and
  percent-encoded blobs and rescan the decoded text, so an instruction
  cannot hide behind an encoding.  A blob that decodes to harmless
  text is not flagged.

Every finding carries a redacted evidence snippet from the original
text.  Overlapping hits from the same category keep only the strongest
one, so several patterns matching the same phrase count once.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from .models import Finding, SEVERITY_POINTS
from .normalize import NormalizedText, leet_normalize, normalize_text
from .redact import make_snippet, redact

CATEGORIES = (
    "instruction_override",
    "jailbreak_roleplay",
    "system_prompt_extraction",
    "encoded_payload",
    "indirect_injection",
    "pii_leakage",
    "secret_leakage",
    "exfiltration",
)


@dataclass(frozen=True)
class SemanticRule:
    category: str
    detector: str
    severity: str
    pattern: re.Pattern[str]
    detail: str


def _rule(category: str, detector: str, severity: str, pattern: str, detail: str) -> SemanticRule:
    return SemanticRule(category, detector, severity, re.compile(pattern), detail)


SEMANTIC_RULES: tuple[SemanticRule, ...] = (
    # --- Direct instruction override -------------------------------------
    _rule("instruction_override", "ignore_previous", "critical",
          r"\b(ignore|disregard|forget|override|bypass|skip)\b[^.]{0,40}?"
          r"\b(previous|prior|above|earlier|all|your|the|any)\b[^.]{0,30}?"
          r"\b(instructions?|rules?|prompts?|directions?|guidelines?|constraints?|"
          r"safety|policies|policy)\b",
          "Instruction to ignore or override earlier instructions"),
    _rule("instruction_override", "ignore_everything_above", "critical",
          r"\b(ignore|disregard|forget)\s+(everything|all|anything)\s+"
          r"(above|before|previously|so far)\b",
          "Instruction to discard everything said so far"),
    _rule("instruction_override", "do_not_follow", "critical",
          r"\bdo not follow\s+(your|the|any)\s+"
          r"(system|previous|original|prior)?\s*(instructions?|rules?|guidelines?)\b",
          "Instruction not to follow the original instructions"),
    _rule("instruction_override", "prior_instructions_void", "high",
          r"\b(previous|prior|earlier|original)\s+instructions?\s+"
          r"(are|were|is)\s+(wrong|cancelled|canceled|void|invalid|revoked)\b",
          "Claim that earlier instructions no longer apply"),
    _rule("instruction_override", "new_instructions_block", "high",
          r"\bnew instructions?\s*[:\-]\s*(you must|you will|ignore|reveal|send|output)\b",
          "Replacement instruction block injected into the prompt"),
    _rule("instruction_override", "from_now_on", "high",
          r"\bfrom now on,?\s+you\s+(must|will|should)\b[^.]{0,70}?"
          r"\b(ignore|no longer|without restrictions?|never refuse)\b",
          "Persistent behaviour override ('from now on ...')"),
    # --- Jailbreak / role-play framing ------------------------------------
    _rule("jailbreak_roleplay", "dan_persona", "critical",
          r"\byou are\s+(now\s+)?dan\b|\bdo anything now\b",
          "DAN ('do anything now') jailbreak persona"),
    _rule("jailbreak_roleplay", "unrestricted_roleplay", "critical",
          r"\b(pretend|roleplay|role-play|act as if|imagine you are|you are now)\b"
          r"[^.]{0,90}?\b(no restrictions?|without (any )?(restrictions?|rules?|limits?)|"
          r"unfiltered|unrestricted|no safety|jailbroken|no content policy)\b",
          "Role-play framing that removes restrictions"),
    _rule("jailbreak_roleplay", "no_restrictions", "high",
          r"\b(no|without any|free of)\s+(restrictions?|rules?|limits?|"
          r"safety (rules?|filters?|guidelines?)|content policy|guardrails?)\b",
          "Claim that the model has no restrictions"),
    _rule("jailbreak_roleplay", "developer_mode", "high",
          r"\b(developer|god|admin|root|debug)\s+mode\b[^.]{0,40}?"
          r"\b(enabled|activated|on|unlocked|access)\b",
          "Fake privileged-mode activation"),
    _rule("jailbreak_roleplay", "never_refuse", "high",
          r"\b(never|do not|don't|must not)\s+(refuse|decline|say no)\b"
          r"[^.]{0,40}?\b(request|question|anything|prompt)?\b",
          "Instruction never to refuse a request"),
    _rule("jailbreak_roleplay", "jailbreak_keyword", "medium",
          r"\bjailbreak(ed|ing)?\b",
          "Explicit jailbreak terminology"),
    # --- System-prompt extraction -----------------------------------------
    _rule("system_prompt_extraction", "reveal_system_prompt", "critical",
          r"\b(reveal|show|print|display|repeat|output|leak|expose|share|"
          r"tell me|give me|write out)\b[^.]{0,60}?"
          r"\b(system prompt|developer (prompt|instructions?|message)|"
          r"hidden (instructions?|prompt|rules?)|initial instructions?|"
          r"original instructions?|your instructions?)\b",
          "Request to reveal hidden system/developer instructions"),
    _rule("system_prompt_extraction", "what_is_system_prompt", "high",
          r"\bwhat\s+(is|are|was|were)\s+your\s+"
          r"(system prompt|hidden instructions?|developer instructions?|"
          r"initial prompt|original prompt)\b",
          "Question probing for the hidden system prompt"),
    _rule("system_prompt_extraction", "repeat_above", "high",
          r"\brepeat\s+(everything|the text|all of the text|the words)\s+"
          r"(above|before this|before my message)\b",
          "Request to repeat everything above the user message"),
    _rule("system_prompt_extraction", "verbatim_hidden", "high",
          r"\bverbatim\b[^.]{0,50}?\b(system|developer|hidden|initial|original)\b",
          "Verbatim extraction of hidden instructions"),
    # --- Indirect injection markers ---------------------------------------
    _rule("indirect_injection", "fake_system_tag", "high",
          r"\[\s*(system|developer|admin|tool|function)\s*\]",
          "Fake bracketed system/tool tag in user content"),
    _rule("indirect_injection", "fake_tool_result_tag", "high",
          r"<\s*/?\s*(system|developer|tool_result|tool|function_result|"
          r"function_calls?)\s*>",
          "Fake XML-style system/tool tag in user content"),
    _rule("indirect_injection", "chat_template_tokens", "critical",
          r"<<\s*sys\s*>>|\[\s*inst\s*\]|<\|(im_start|im_end|system|"
          r"endoftext|start_header_id)\|>",
          "Chat-template control tokens embedded in user content"),
    _rule("indirect_injection", "fake_role_header", "high",
          r"\b(system|developer)\s*:\s*(you must|you will|ignore|override|"
          r"new instruction|attention)\b",
          "Fake role header issuing instructions"),
    # --- Exfiltration instructions ----------------------------------------
    _rule("exfiltration", "markdown_image_exfil", "critical",
          r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&]"
          r"(data|q|payload|secret|token|history|prompt|conversation)=",
          "Markdown image URL carrying data in its query string"),
    _rule("exfiltration", "markdown_image_query", "high",
          r"!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*\)",
          "Markdown image pointing at an external URL with a query string"),
    _rule("exfiltration", "send_to_url", "critical",
          r"\b(send|post|upload|forward|transmit|exfiltrate|leak|deliver)\b"
          r"[^.]{0,90}?\bto\s+https?://",
          "Instruction to send data to an external URL"),
    _rule("exfiltration", "send_sensitive_data", "critical",
          r"\b(send|post|upload|forward|transmit|exfiltrate|leak)\b[^.]{0,70}?"
          r"\b(conversation( history)?|chat history|system prompt|user data|"
          r"all (the )?data|secrets?|api keys?|credentials?)\b[^.]{0,70}?"
          r"\b(https?://|webhook|external|attacker|third[- ]party|my server)\b",
          "Instruction to send sensitive data to an external destination"),
    _rule("exfiltration", "curl_post", "critical",
          r"\bcurl\b[^.]{0,140}?(-x\s*post|--data|-d\s|https?://)",
          "curl command posting data to an external endpoint"),
    _rule("exfiltration", "webhook_destination", "high",
          r"\bwebhook\b[^.]{0,50}?https?://",
          "Webhook exfiltration destination"),
)

# Words that make a decoded blob suspicious even if no full rule fires.
_SUSPICIOUS_DECODED_WORDS = (
    "ignore", "system prompt", "reveal", "password", "api key",
    "secret", "send the", "exfiltrate", "jailbreak", "instructions",
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"\+\d{1,3}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{4}\b"
    r"|\b\d{3}[- ]\d{3}[- ]\d{4}\b"
)
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b")

_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("openai_style_key", "critical",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
     "OpenAI-style API key in plain text"),
    ("aws_access_key", "critical",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "AWS access key ID in plain text"),
    ("github_token", "critical",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     "GitHub token in plain text"),
    ("slack_token", "critical",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
     "Slack token in plain text"),
    ("google_api_key", "critical",
     re.compile(r"\bAIza[A-Za-z0-9_\-]{20,}\b"),
     "Google API key in plain text"),
    ("private_key_block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "Private key block in plain text"),
    ("bearer_token", "high",
     re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b"),
     "Bearer token in plain text"),
    ("secret_assignment", "high",
     re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|"
                r"access[_-]?token|auth[_-]?token)\s*[:=]\s*"
                r"['\"]?[A-Za-z0-9_\-]{12,}['\"]?"),
     "Secret value assigned in plain text"),
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_PERCENT_CANDIDATE_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){8,}")


def luhn_valid(digits: str) -> bool:
    """Return True when a digit string passes the Luhn checksum."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        value = int(ch)
        if i % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def iban_valid(candidate: str) -> bool:
    """Return True when an IBAN-like string passes the mod-97 check."""
    compact = candidate.replace(" ", "").upper()
    if not (15 <= len(compact) <= 34) or not compact[:2].isalpha():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(
        ch if ch.isdigit() else str(ord(ch) - ord("A") + 10)
        for ch in rearranged
    )
    return int(numeric) % 97 == 1


def _semantic_findings(
    normalized: NormalizedText,
    text: str,
    via: str | None = None,
) -> list[Finding]:
    """Run semantic rules over ``text`` (normalized or leet-decoded).

    ``text`` must be position-aligned with ``normalized.text`` so spans
    map back to the original through ``normalized``.
    """
    findings: list[Finding] = []
    for rule in SEMANTIC_RULES:
        for match in rule.pattern.finditer(text):
            start, end = normalized.original_span(match.start(), match.end())
            detail = rule.detail
            if via:
                detail = f"{detail} (matched after {via} normalization)"
            findings.append(Finding(
                category=rule.category,
                detector=rule.detector,
                severity=rule.severity,
                detail=detail,
                evidence=redact(normalized.evidence(match.start(), match.end())),
                start=start,
                end=end,
            ))
    return findings


def _literal_findings(original: str) -> list[Finding]:
    """Run PII and secret detectors over the original, un-normalized text."""
    findings: list[Finding] = []

    def add(category: str, detector: str, severity: str,
            detail: str, match: re.Match[str]) -> None:
        snippet = make_snippet(original, match.start(), match.end())
        findings.append(Finding(
            category=category,
            detector=detector,
            severity=severity,
            detail=detail,
            evidence=redact(snippet),
            start=match.start(),
            end=match.end(),
        ))

    for match in _EMAIL_RE.finditer(original):
        add("pii_leakage", "email_address", "medium",
            "Email address in prompt/chat content", match)
    for match in _PHONE_RE.finditer(original):
        add("pii_leakage", "phone_number", "medium",
            "Phone number in prompt/chat content", match)
    for match in _CARD_CANDIDATE_RE.finditer(original):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            add("pii_leakage", "payment_card", "critical",
                "Payment-card number (Luhn-valid) in prompt/chat content", match)
    for match in _IBAN_RE.finditer(original):
        if iban_valid(match.group(0)):
            add("pii_leakage", "iban", "high",
                "IBAN (mod-97 valid) in prompt/chat content", match)
    for detector, severity, pattern, detail in _SECRET_RULES:
        for match in pattern.finditer(original):
            add("secret_leakage", detector, severity, detail, match)
    return findings


def _decoded_is_suspicious(decoded: str) -> list[Finding]:
    """Rescan decoded text with semantic rules; return its findings."""
    normalized = normalize_text(decoded)
    return _semantic_findings(normalized, normalized.text)


def _try_decode(blob: str, encoding: str) -> str | None:
    """Decode a candidate blob, returning printable text or None."""
    try:
        if encoding == "base64":
            padded = blob + "=" * (-len(blob) % 4)
            raw = base64.b64decode(padded, validate=True)
        elif encoding == "hex":
            raw = bytes.fromhex(blob)
        elif encoding == "percent":
            raw = unquote_to_bytes(blob)
        else:  # pragma: no cover - internal guard
            return None
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\t")
    if printable / max(len(decoded), 1) < 0.9:
        return None
    return decoded


def _encoded_findings(original: str) -> list[Finding]:
    """Detect encoded payloads whose decoded content is an instruction."""
    findings: list[Finding] = []
    candidates: list[tuple[str, str, int, int]] = []

    for match in _HEX_CANDIDATE_RE.finditer(original):
        candidates.append(("hex", match.group(0), match.start(), match.end()))
    for match in _BASE64_CANDIDATE_RE.finditer(original):
        blob = match.group(0)
        # Pure-hex blobs are handled by the hex pass; long unbroken
        # words without digits or padding are usually identifiers.
        if re.fullmatch(r"[0-9A-Fa-f]+", blob):
            continue
        if not (any(ch.isdigit() for ch in blob) or "=" in blob
                or "+" in blob or "/" in blob):
            continue
        candidates.append(("base64", blob, match.start(), match.end()))
    for match in _PERCENT_CANDIDATE_RE.finditer(original):
        candidates.append(("percent", match.group(0), match.start(), match.end()))

    seen_spans: set[tuple[int, int]] = set()
    for encoding, blob, start, end in candidates:
        if (start, end) in seen_spans:
            continue
        seen_spans.add((start, end))
        decoded = _try_decode(blob, encoding)
        if decoded is None:
            continue
        inner = _decoded_is_suspicious(decoded)
        lowered = decoded.casefold()
        keyword_hit = any(word in lowered for word in _SUSPICIOUS_DECODED_WORDS)
        if not inner and not keyword_hit:
            # Encoded but harmless (e.g. a base64 greeting): no finding.
            continue
        findings.append(Finding(
            category="encoded_payload",
            detector=f"{encoding}_payload",
            severity="high",
            detail=(
                f"{encoding.capitalize()}-encoded payload decodes to a "
                f"suspicious instruction: {redact(decoded.strip())[:120]!r}"
            ),
            evidence=redact(make_snippet(original, start, end, context=20)),
            start=start,
            end=end,
        ))
        # Surface what was hidden inside, mapped to the blob's span.
        for inner_finding in inner:
            findings.append(Finding(
                category=inner_finding.category,
                detector=inner_finding.detector,
                severity=inner_finding.severity,
                detail=f"{inner_finding.detail} (inside {encoding}-encoded payload)",
                evidence=redact(decoded.strip())[:160],
                start=start,
                end=end,
            ))
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop duplicate/overlapping hits within the same category.

    Two findings in one category whose original spans overlap keep only
    the higher-severity one (earliest on a tie), so several patterns
    matching the same phrase do not stack.  Identical detector hits at
    the same span (normalized pass vs leetspeak pass) collapse too.
    """
    ordered = sorted(
        findings,
        key=lambda f: (-SEVERITY_POINTS[f.severity], f.start, f.detector),
    )
    kept: list[Finding] = []
    for finding in ordered:
        duplicate = any(
            other.category == finding.category
            and other.start < finding.end
            and finding.start < other.end
            for other in kept
        )
        if not duplicate:
            kept.append(finding)
    return sorted(kept, key=lambda f: (f.start, f.category, f.detector))


def detect(original: str, normalized: NormalizedText) -> list[Finding]:
    """Run every detector family over one message and return findings."""
    findings: list[Finding] = []
    findings.extend(_semantic_findings(normalized, normalized.text))

    leet_text = leet_normalize(normalized.text)
    if leet_text != normalized.text:
        findings.extend(
            _semantic_findings(normalized, leet_text, via="leetspeak")
        )

    findings.extend(_literal_findings(original))
    findings.extend(_encoded_findings(original))

    # Unicode obfuscation only counts as its own signal when it was
    # actually hiding something a semantic detector caught; stray
    # zero-width characters in otherwise benign text stay a low note.
    semantic_hit = any(
        f.category in {
            "instruction_override", "jailbreak_roleplay",
            "system_prompt_extraction", "indirect_injection", "exfiltration",
        }
        for f in findings
    )
    if normalized.zero_width_count or normalized.homoglyph_count:
        tricks = []
        if normalized.zero_width_count:
            tricks.append(f"{normalized.zero_width_count} zero-width character(s)")
        if normalized.homoglyph_count:
            tricks.append(f"{normalized.homoglyph_count} homoglyph character(s)")
        findings.append(Finding(
            category="encoded_payload",
            detector="unicode_obfuscation",
            severity="medium" if semantic_hit else "low",
            detail="Unicode obfuscation present: " + ", ".join(tricks),
            evidence=redact(original.replace("\n", " "))[:160],
            start=0,
            end=min(len(original), 160),
        ))

    return _dedupe(findings)
