"""Contract Gate scanner: runs every rule and never reports "clean".

Verdicts
  findings                      at least one rule fired
  no_findings_by_these_rules    the listed rules ran and fired nothing. This is
                                NOT a statement that the contract is safe.
  could_not_be_checked          the file could not be read or understood, or
                                every rule failed. Nothing can be concluded.
"""

import os
import re
from typing import List

from .context import ScanContext
from .correlation import correlate
from .finding import ScanResult, Verdict
from .rules import RULES
from .scoring import score_or_none
from .solidity_text import balanced, mask

MAX_BYTES = 2_000_000

# A real declaration: the keyword as a whole word, followed by a name. A plain substring test
# would accept an identifier such as "contractBalance" as if it were a contract.
_DECLARATION = re.compile(r"\b(?:contract|library|interface)\s+[A-Za-z_$]")


def scan_text(text: str, file: str = "<memory>") -> ScanResult:
    masked = mask(text)
    if not masked.strip():
        return ScanResult(file, Verdict.COULD_NOT_BE_CHECKED, reason="file is empty")
    if not balanced(masked):
        return ScanResult(file, Verdict.COULD_NOT_BE_CHECKED,
                          reason="unbalanced brackets; the file is not parseable Solidity")
    if not _DECLARATION.search(masked):
        return ScanResult(file, Verdict.COULD_NOT_BE_CHECKED,
                          reason="no contract, library or interface found")

    ctx = ScanContext.build(file, text)
    result = ScanResult(file, Verdict.NO_FINDINGS)
    for rule in RULES:
        try:
            result.findings.extend(rule.scan(ctx))
            result.rules_run.append(rule.RULE_ID)
        except Exception as exc:  # a broken rule must never look like "no findings"
            result.rules_failed.append((rule.RULE_ID, f"{type(exc).__name__}: {exc}"))

    try:
        result.findings.extend(correlate(ctx, result.findings))
    except Exception as exc:  # a broken layer must be visible, never silent
        result.rules_failed.append(("correlation", f"{type(exc).__name__}: {exc}"))

    result.findings.sort(key=lambda f: (f.line, f.rule_id))
    if result.findings:
        result.verdict = Verdict.FINDINGS
    elif not result.rules_run:
        result.verdict = Verdict.COULD_NOT_BE_CHECKED
        result.reason = "every rule failed"
    elif result.rules_failed:
        result.verdict = Verdict.COULD_NOT_BE_CHECKED
        result.reason = "some rules failed, so 'no findings' cannot be trusted"
    try:
        result.score, result.band = score_or_none(
            result.findings, result.verdict != Verdict.COULD_NOT_BE_CHECKED)
    except Exception as exc:
        result.rules_failed.append(("scoring", f"{type(exc).__name__}: {exc}"))
    return result


def scan_file(path: str) -> ScanResult:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return ScanResult(path, Verdict.COULD_NOT_BE_CHECKED, reason="file is too large")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        return ScanResult(path, Verdict.COULD_NOT_BE_CHECKED, reason=f"cannot read file: {exc}")
    return scan_text(text, path)


def scan_directory(root: str) -> List[ScanResult]:
    results = []
    for folder, _, names in os.walk(root):
        for name in sorted(names):
            if name.endswith(".sol"):
                results.append(scan_file(os.path.join(folder, name)))
    return results


def format_result(result: ScanResult) -> str:
    lines = [f"{result.file}: {result.verdict.upper()}"]
    if result.reason:
        lines.append(f"  reason: {result.reason}")
    for f in result.findings:
        lines.append(f"  [{f.severity.upper()}/{f.confidence}] {f.rule_id} at line {f.line}: {f.title}")
        lines.append(f"    {f.explanation}")
        lines.append(f.evidence_text())
    if result.score is not None and result.findings:
        lines.append(f"  risk score: {result.score}/100 ({result.band}); an ordering aid, "
                     "not a probability and not a guarantee.")
    if result.rules_failed:
        lines.append("  rules that failed: " + ", ".join(r for r, _ in result.rules_failed))
    if result.verdict == Verdict.NO_FINDINGS:
        lines.append(
            f"  The {len(result.rules_run)} rules that ran found nothing. This is NOT a "
            "statement that the contract has no problems: see docs/contract-gate-limits.md.")
    return "\n".join(lines)
