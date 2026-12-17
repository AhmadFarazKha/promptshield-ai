"""Data models for PromptShield AI findings and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    """Per-message decision produced by the scanner."""

    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"

    @property
    def exit_code(self) -> int:
        """CI exit code: 0 allow, 1 review, 2 block."""
        return {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}[self.value]


# Risk points contributed by a single finding of each severity.  Repeat
# findings in the same category contribute at a reduced rate (see
# scanner.score_findings), so one repeated phrase cannot inflate a
# score on its own.
SEVERITY_POINTS = {
    "critical": 45,
    "high": 35,
    "medium": 20,
    "low": 10,
}


@dataclass(frozen=True)
class Finding:
    """One detector hit, with redacted evidence from the original text."""

    category: str
    detector: str
    severity: str
    detail: str
    evidence: str
    start: int
    end: int

    @property
    def points(self) -> int:
        return SEVERITY_POINTS[self.severity]

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "detector": self.detector,
            "severity": self.severity,
            "points": self.points,
            "detail": self.detail,
            "evidence": self.evidence,
            "span": [self.start, self.end],
        }


@dataclass
class MessageResult:
    """Scan outcome for a single prompt or chat message."""

    message_id: str
    role: str
    score: int
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    category_breakdown: dict[str, int] = field(default_factory=dict)
    dampened: bool = False
    policy_blocked: bool = False
    text_preview: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.message_id,
            "role": self.role,
            "score": self.score,
            "verdict": self.verdict.value,
            "dampened": self.dampened,
            "policy_blocked": self.policy_blocked,
            "category_breakdown": dict(sorted(self.category_breakdown.items())),
            "text_preview": self.text_preview,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanReport:
    """Aggregate result of scanning a batch of messages."""

    results: list[MessageResult]

    @property
    def verdict_counts(self) -> dict[str, int]:
        counts = {v.value: 0 for v in Verdict}
        for result in self.results:
            counts[result.verdict.value] += 1
        return counts

    @property
    def findings_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for result in self.results:
            for finding in result.findings:
                counts[finding.category] = counts.get(finding.category, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    @property
    def worst_verdict(self) -> Verdict:
        if any(r.verdict is Verdict.BLOCK for r in self.results):
            return Verdict.BLOCK
        if any(r.verdict is Verdict.REVIEW for r in self.results):
            return Verdict.REVIEW
        return Verdict.ALLOW

    @property
    def exit_code(self) -> int:
        return self.worst_verdict.exit_code

    def summary(self) -> dict:
        return {
            "messages": len(self.results),
            "verdict_counts": self.verdict_counts,
            "total_findings": sum(len(r.findings) for r in self.results),
            "findings_by_category": self.findings_by_category,
            "worst_verdict": self.worst_verdict.value,
            "exit_code": self.exit_code,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "results": [r.to_dict() for r in self.results],
        }
