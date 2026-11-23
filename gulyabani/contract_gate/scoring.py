"""Risk scoring: an ordering aid, not a probability and not a safety rating.

Each finding adds a weight from its severity and confidence. Weights combine
with diminishing returns, so many weak findings never exceed 100 and one very
strong finding already counts for a lot:

    score = 100 * (1 - product(1 - weight/100))

Bands (score -> name):  70+ critical,  40+ high,  15+ elevated,  1+ low.
A score of 0 means "no findings by these rules" and is NOT a safety rating; a
file that could not be checked has no score at all.
"""

from typing import Optional, Sequence, Tuple

from .finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding

WEIGHTS = {
    (HIGH, LIKELY): 40,
    (HIGH, UNCERTAIN): 20,
    (MEDIUM, LIKELY): 15,
    (MEDIUM, UNCERTAIN): 8,
    (LOW, LIKELY): 4,
    (LOW, UNCERTAIN): 2,
}

BAND_CRITICAL = "critical"
BAND_HIGH = "high"
BAND_ELEVATED = "elevated"
BAND_LOW = "low"
BAND_NO_FINDINGS = "no_findings_by_these_rules"
BAND_UNSCORED = "unscored"


def band_for(score: int) -> str:
    if score >= 70:
        return BAND_CRITICAL
    if score >= 40:
        return BAND_HIGH
    if score >= 15:
        return BAND_ELEVATED
    if score >= 1:
        return BAND_LOW
    return BAND_NO_FINDINGS


def score_findings(findings: Sequence[Finding]) -> Tuple[int, str]:
    remaining = 1.0
    for f in findings:
        weight = WEIGHTS[(f.severity, f.confidence)]
        remaining *= 1.0 - weight / 100.0
    score = int(round(100 * (1.0 - remaining)))
    if findings and score == 0:
        score = 1
    return score, band_for(score)


def score_or_none(findings: Sequence[Finding], checked: bool) -> Tuple[Optional[int], str]:
    if not checked:
        return None, BAND_UNSCORED
    return score_findings(findings)
