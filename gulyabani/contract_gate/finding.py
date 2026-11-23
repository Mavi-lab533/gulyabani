"""Shared result types for the Contract Gate.

Every rule returns ``Finding`` objects. A scan never says "clean": the verdict
is one of three values (see ``Verdict``), and "no findings" always carries the
reminder that only a fixed set of rules ran.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

# "likely": the rule saw the dangerous shape itself.
# "uncertain": the rule saw something that needs a human to verify.
LIKELY = "likely"
UNCERTAIN = "uncertain"


class Verdict:
    FINDINGS = "findings"
    NO_FINDINGS = "no_findings_by_these_rules"
    COULD_NOT_BE_CHECKED = "could_not_be_checked"


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    title: str
    explanation: str
    severity: str
    confidence: str
    # Verbatim quotes from the original source: (line number, text).
    evidence: Tuple[Tuple[int, str], ...]

    def evidence_text(self) -> str:
        return "\n".join(f"  line {n}: {t}" for n, t in self.evidence)


@dataclass
class ScanResult:
    file: str
    verdict: str
    findings: List[Finding] = field(default_factory=list)
    rules_run: List[str] = field(default_factory=list)
    rules_failed: List[Tuple[str, str]] = field(default_factory=list)
    reason: Optional[str] = None
    # Ordering aid only (see scoring.py). None when the file could not be checked.
    score: Optional[int] = None
    band: Optional[str] = "unscored"
