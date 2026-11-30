"""Prepare hand-review sheets for the extensions a measurement run flagged.

Reads one result file (run-*.jsonl) from scripts/measure.py, picks every extension sample whose verdict is
`malicious` or `suspicious`, scans the saved archive again offline (rules only, no AI, never runs anything) and
writes one Markdown sheet per extension into reviews/packs/. Each sheet holds the evidence the card shows and the
checklist from docs/review-criteria.md, so every extension is reviewed the same way.

    uv run python scripts/review_pack.py measurements/run-<time>-noai.jsonl

The sheet is the start of a review, not a decision. The decision is written by a person into
reviews/review-log.jsonl (format in docs/review-criteria.md). Nothing here sends anything anywhere.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FLAGGED = ("malicious", "suspicious")

CHECKLIST = """\
## Checklist (one line each, written by the reviewer)

- What does the flagged code do, in plain words?
  -
- Does the behaviour match what the extension says it does (name, description, README)?
  -
- Where does the data go: a fixed host the extension is about, or a host chosen at run time?
  -
- Does it read things an extension for this purpose has no need for (credentials, SSH keys, browser data, environment variables, other folders)?
  -
- Is the code hidden on purpose (encoded strings, built-up names, code fetched and run later)?
  -
- Does it start by itself at install, with no user action?
  -
- Is there a harmless, common reason (telemetry the user can switch off, updater, language server download, bundler output)?
  -

## Outcome (pick one)

- [ ] confirmed malicious (needs at least two independent hard indicators, each quoted with file and line)
- [ ] suspicious, not confirmed (write the open question)
- [ ] false alarm (write the harmless reason; if the shape is common, fix the rule first)
- [ ] expected behaviour (write the matching purpose)

## Reason

"""


def flagged_samples(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The extension samples of a run that ended flagged, in file order. Errors and unchecked ones are not flagged."""
    return [r for r in rows if r.get("record") == "sample" and r.get("kind") == "extension"
            and r.get("verdict") in FLAGGED]


def safe_name(sample_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", sample_id).strip("_")[:120] or "sample"


def render_pack(row: dict[str, Any], card_text: str) -> str:
    findings = row.get("findings") or []
    listed = "\n".join(f"- {f.get('rule_id')} ({f.get('severity')})" for f in findings) or "- none listed"
    return (
        f"# Review sheet: {row.get('sample_id')}\n\n"
        f"- Verdict from the run: **{row.get('verdict')}**\n"
        f"- Archive: `{row.get('path')}`\n"
        f"- Archive SHA-256: `{row.get('file_sha256')}`\n"
        f"- Run time: {row.get('timestamp_utc')}\n"
        f"- Rules that fired:\n{listed}\n\n"
        "Read the real files around each line below. Never run the extension.\n\n"
        "## Card (rules only, offline)\n\n```\n" + card_text.rstrip() + "\n```\n\n" + CHECKLIST
    )


def load_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write hand-review sheets for the flagged extensions of one run.")
    parser.add_argument("result", type=Path, help="a run-*.jsonl file from scripts/measure.py")
    parser.add_argument("--out", type=Path, default=ROOT / "reviews" / "packs")
    args = parser.parse_args(argv)
    if str(Path(__file__).resolve().parent) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    import measure  # noqa: PLC0415  (imports the whole engine, so it is loaded only when needed)
    from gulyabani.config import Settings  # noqa: PLC0415

    rows = flagged_samples(load_rows(args.result))
    if not rows:
        print("No flagged extension in this run. Nothing to review.")
        return 0
    settings = Settings(_env_file=None)
    args.out.mkdir(parents=True, exist_ok=True)
    written = 0
    for row in rows:
        path = Path(row["path"])
        path = path if path.is_absolute() else ROOT / path
        try:
            card = measure.scan_extension_file(path, settings, no_ai=True, adapter_factory=lambda _s: None)
            text = card.to_text()
        except Exception as error:  # noqa: BLE001  (a sheet is still written, saying the archive could not be read)
            text = f"The archive could not be scanned again ({type(error).__name__})."
        target = args.out / f"{safe_name(str(row.get('sample_id')))}.md"
        target.write_text(render_pack(row, text), encoding="utf-8", newline="\n")
        written += 1
    print(f"Wrote {written} review sheet(s) to {args.out}. Fill them in, then log each decision in reviews/review-log.jsonl.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
