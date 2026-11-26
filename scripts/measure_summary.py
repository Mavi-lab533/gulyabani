"""Print raw counts from one or more measurement result files (Group 29).

    uv run python scripts/measure_summary.py measurements/run-20250101T000000Z-noai.jsonl

For each label it prints the number of samples and how many of them were flagged. It prints no
percentages and makes no claim. "Flagged" means an extension verdict of malicious or suspicious, or a
contract verdict of findings. Samples whose verdict is could_not_be_checked or error are counted on their
own line and are never flagged and never clean. Unlabelled samples are listed and never counted in any
label line.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

FLAGGED_VERDICTS = frozenset({"malicious", "suspicious", "findings"})
RATE_LABELS = ("known_bad", "known_good")
UNLABELLED = "unlabelled"
FLAGGED_DEFINITION = (
    "Flagged = verdict malicious or suspicious (extension) or findings (contract). "
    "could_not_be_checked and error are counted separately, never as flagged and never as clean."
)


def read_records(path: Path) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """(the run header or None, the sample records). A line that is not JSON raises ValueError."""
    header: dict[str, Any] | None = None
    samples: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            raise ValueError(f"line {number} of {path.name} is not valid JSON") from None
        if record.get("record") == "run":
            header = record
        elif record.get("record") == "sample":
            samples.append(record)
    return header, samples


def summarize(header: dict[str, Any] | None, samples: Iterable[dict[str, Any]], name: str) -> list[str]:
    """The lines to print for one result file."""
    items = list(samples)
    lines = [FLAGGED_DEFINITION, f"File: {name}"]
    if header is not None:
        lines.append(
            f"Manifest SHA-256: {header.get('manifest_sha256')}; ruleset version: {header.get('ruleset_version')}; "
            f"AI court enabled: {header.get('ai_enabled')}; started (UTC): {header.get('started_utc')}"
        )
    else:
        lines.append("No run header was found in this file.")
    for label in RATE_LABELS:
        group = [s for s in items if s.get("label") == label]
        verdicts = Counter(str(s.get("verdict")) for s in group)
        flagged = sum(count for verdict, count in verdicts.items() if verdict in FLAGGED_VERDICTS)
        lines.append(f"{label}: {len(group)} samples, {flagged} flagged")
        others = ", ".join(f"{verdict}: {count}" for verdict, count in sorted(verdicts.items()))
        lines.append(f"  verdicts: {others or 'none'}")
        lines.append(f"  could_not_be_checked: {verdicts['could_not_be_checked']}, error: {verdicts['error']}")
    loose = [s for s in items if s.get("label") == UNLABELLED]
    lines.append(f"{UNLABELLED}: {len(loose)} samples listed, not counted in any label line above")
    lines += [f"  {s.get('sample_id')}: {s.get('verdict')}" for s in loose]
    return lines


def main(argv: list[str] | None = None) -> int:
    paths = [Path(a) for a in (sys.argv[1:] if argv is None else argv)]
    if not paths:
        print("Usage: python scripts/measure_summary.py <result.jsonl> [<result.jsonl> ...]", file=sys.stderr)
        return 2
    for path in paths:
        try:
            header, samples = read_records(path)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print("\n".join(summarize(header, samples, path.name)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
