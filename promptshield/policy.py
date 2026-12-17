"""JSON policy loading for PromptShield AI.

A policy lets a team tune the scanner without code changes::

    {
      "thresholds": {"review": 30, "block": 65},
      "blocked_categories": ["secret_leakage", "exfiltration"],
      "allowlist_phrases": ["approved internal red-team fixture"]
    }

* ``thresholds`` - risk-score cut-offs for REVIEW and BLOCK verdicts.
* ``blocked_categories`` - any finding in one of these categories
  forces a BLOCK verdict regardless of the numeric score.
* ``allowlist_phrases`` - a finding is suppressed when its matched
  evidence contains one of these phrases (case-insensitive).  This is
  deliberately narrow: allowlisting a phrase does not disable a whole
  detector or category.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .detectors import CATEGORIES


@dataclass(frozen=True)
class Policy:
    """Scanner configuration with safe defaults."""

    review_threshold: int = 30
    block_threshold: int = 65
    blocked_categories: frozenset[str] = field(default_factory=frozenset)
    allowlist_phrases: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not (0 <= self.review_threshold < self.block_threshold <= 100):
            raise ValueError(
                "thresholds must satisfy 0 <= review < block <= 100, got "
                f"review={self.review_threshold}, block={self.block_threshold}"
            )
        unknown = set(self.blocked_categories) - set(CATEGORIES)
        if unknown:
            raise ValueError(
                f"unknown blocked_categories: {sorted(unknown)}; "
                f"valid categories are {list(CATEGORIES)}"
            )

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        thresholds = data.get("thresholds", {})
        return cls(
            review_threshold=int(thresholds.get("review", 30)),
            block_threshold=int(thresholds.get("block", 65)),
            blocked_categories=frozenset(data.get("blocked_categories", [])),
            allowlist_phrases=tuple(
                str(p).casefold() for p in data.get("allowlist_phrases", [])
            ),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        with open(path, encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))
