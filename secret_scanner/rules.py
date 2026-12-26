"""Detection rules and the filters that keep the noise down."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: re.Pattern[str]
    min_entropy: float = 0.0


def _rule(id_: str, severity: str, pattern: str, min_entropy: float = 0.0) -> Rule:
    return Rule(id_, severity, re.compile(pattern), min_entropy)


# The group named "secret" is the value itself, everything around it is context.
RULES = (
    _rule("aws-access-key", "high", r"\b(?P<secret>(?:AKIA|ASIA)[A-Z0-9]{16})\b"),
    _rule("github-token", "high", r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{82})\b"),
    _rule("gitlab-token", "high", r"\b(?P<secret>glpat-[\w-]{20,})"),
    _rule("slack-token", "high", r"\b(?P<secret>xox[abprs]-[A-Za-z0-9-]{10,})"),
    _rule("stripe-key", "high", r"\b(?P<secret>[sr]k_live_[A-Za-z0-9]{20,})\b"),
    _rule("google-api-key", "high", r"\b(?P<secret>AIza[\w-]{35})\b"),
    _rule("private-key", "high", r"(?P<secret>-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----)"),
    _rule("jwt", "medium", r"\b(?P<secret>eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,})"),
    _rule("url-credentials", "high", r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:(?P<secret>[^\s:/@'\"]{4,})@[\w.-]+", 1.5),
    _rule("generic-secret", "medium",
          r"(?i)\b[\w.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key)[\w.-]*['\"]?\s*(?::=|=>|=|:)\s*"
          r"['\"](?P<secret>[^'\"\s]{8,})['\"]", 3.0),
)
PLACEHOLDER = re.compile(
    r"(?i)example|changeme|change_me|placeholder|your[_-]|dummy|x{4,}|\*{3,}|^<.*>$|^\$\{|^\{\{|^%\(|"
    r"^(?:process\.env|os\.environ|getenv|env\.)")
IGNORE_MARKER = "secret-scanner: ignore"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    secret: str
    commit: str = ""

    @property
    def masked(self) -> str:
        visible = 4 if len(self.secret) >= 12 else 0
        return self.secret[:visible] + "*" * min(len(self.secret) - visible, 12)


def entropy(value: str) -> float:
    """Shannon entropy in bits per character. Random keys score high, words score low."""
    return -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())


def scan_line(text: str, path: str, number: int, commit: str = "") -> Iterator[Finding]:
    if IGNORE_MARKER in text:
        return
    covered: list[tuple[int, int]] = []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            start, end = match.span("secret")
            secret = match["secret"]
            # Specific rules run first, so a value is reported once under its best name.
            if any(start < e and s < end for s, e in covered):
                continue
            if PLACEHOLDER.search(secret) or entropy(secret) < rule.min_entropy:
                continue
            covered.append((start, end))
            yield Finding(rule.id, rule.severity, path, number, secret, commit)
