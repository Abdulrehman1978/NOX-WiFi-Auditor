"""Findings and risk scoring shared by every module."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_WEIGHTS = {"info": 0, "low": 1, "medium": 4, "high": 10, "critical": 20}
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    """A single security observation about a target (or the environment)."""

    severity: str
    title: str
    detail: str = ""
    target: str = ""
    evidence: str = ""

    def __post_init__(self) -> None:
        self.severity = (self.severity or "info").lower()
        if self.severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"unknown severity: {self.severity!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "target": self.target,
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            severity=data.get("severity", "info"),
            title=data.get("title", ""),
            detail=data.get("detail", ""),
            target=data.get("target", ""),
            evidence=data.get("evidence", ""),
        )

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self.severity]


def worst(findings: Iterable[Finding]) -> str:
    best = "info"
    for finding in findings:
        if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]:
            best = finding.severity
    return best


def risk_score(findings: Iterable[Finding]) -> int:
    """0-100 risk score, saturating so many low findings cannot hide one critical."""
    total = sum(finding.weight for finding in findings)
    return min(100, total)


def grade(score: int) -> str:
    if score >= 60:
        return "F"
    if score >= 40:
        return "E"
    if score >= 25:
        return "D"
    if score >= 12:
        return "C"
    if score >= 4:
        return "B"
    return "A"


def summarize(findings: Iterable[Finding]) -> Dict[str, Any]:
    items = list(findings)
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in items:
        counts[finding.severity] += 1
    score = risk_score(items)
    return {"counts": counts, "score": score, "grade": grade(score), "worst": worst(items), "total": len(items)}


@dataclass
class ModuleResult:
    """What one module did in one run."""

    module: str
    findings: List[Finding] = field(default_factory=list)
    executed: bool = True
    skipped_reason: str = ""
    commands: List[str] = field(default_factory=list)
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "executed": self.executed,
            "skipped_reason": self.skipped_reason,
            "commands": list(self.commands),
            "dry_run": self.dry_run,
            "findings": [finding.to_dict() for finding in self.findings],
        }
