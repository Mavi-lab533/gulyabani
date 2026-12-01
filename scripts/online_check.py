"""Online check: the same rules as the harness, run with the network on.

The measurement harness (scripts/measure.py) reads local .vsix files offline on purpose, so its cards can never
say "clean": the version diff, the name collision check, the Evil Twin check and the fresh malicious list are all
skipped. This script scans the first N extensions of a frozen manifest the way `gulyabani scan` does, with the
network on and the AI court off, so the two results can be read side by side.

    uv run python scripts/online_check.py --manifest measurements/live-window-2-manifest.json --limit 50

Rules it keeps:
- The first N samples in manifest order. Nothing is picked by hand and nothing is skipped.
- No rule changes. The ruleset version is written on the first line of the result file.
- The AI court is off. Nothing is executed. Archives are read as text, as in `gulyabani scan`.
- A scan that fails is recorded as "error" with its reason. It is never counted as clean.
- It uses a temporary database, so the user's own database is not touched.
- The result file is new for every run (`measurements/online-run-<time>-noai.jsonl`) and is never overwritten.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `python scripts/online_check.py` from the repository root
    sys.path.insert(0, str(ROOT))

from gulyabani.cli import output_verdict  # noqa: E402
from gulyabani.config import Settings  # noqa: E402
from gulyabani.constants import RULESET_VERSION  # noqa: E402
from gulyabani.pipeline import PipelineError, run_scan  # noqa: E402

ID_PATTERN = re.compile(r"^live:(?P<ext>[^@]+)@(?P<version>.+)$")
MAX_TEXT_CHARS = 300


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT_CHARS else text[: MAX_TEXT_CHARS - 1] + "…"


def reason_group(text: str) -> str:
    """A short, path-free label for one reason, so the summary can count them."""
    lower = text.lower()
    for key, label in (
        ("larger than", "a file is larger than the size limit (not read)"),
        ("binary", "a binary file (not read)"),
        ("could not be read", "a file could not be read"),
        ("earlier version", "version diff: no earlier version"),
        ("version diff", "version diff did not run"),
        ("name collision", "name collision check did not run"),
        ("evil twin", "evil twin check did not run"),
        ("malicious list", "malicious list copy out of date or missing"),
        ("--no-ai", "flagged code not reviewed (AI court off)"),
    ):
        if key in lower:
            return label
    return text[:80]


def load_samples(manifest_path: Path, limit: int) -> tuple[list[tuple[str, str, str]], str]:
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw)
    samples = []
    for entry in manifest["samples"]:
        if entry.get("kind") != "extension":
            continue
        match = ID_PATTERN.match(entry["id"])
        if not match:
            raise SystemExit(f"cannot read the sample id: {entry['id']}")
        samples.append((entry["id"], match["ext"], match["version"]))
        if len(samples) == limit:
            break
    return samples, hashlib.sha256(raw).hexdigest()


def check_one(sample_id: str, extension: str, version: str, settings: Settings) -> dict:
    started = datetime.now(UTC)
    record: dict = {
        "record": "sample", "mode": "online", "sample_id": sample_id, "verdict": "error", "error": None,
        "findings": [], "skipped_checks": [], "verdict_reasons": [], "malicious_list_status": None,
        "timestamp_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "duration_ms": None,
    }
    clock = time.perf_counter()
    try:
        card = run_scan(extension, version, True, settings)
        record["verdict"] = output_verdict(card)
        record["findings"] = [{"rule_id": f.technical, "severity": f.severity} for f in card.findings]
        record["skipped_checks"] = [_cut(s) for s in card.skipped_checks]
        record["verdict_reasons"] = [_cut(r) for r in card.verdict.reasons]
        if card.malicious_list is not None:
            record["malicious_list_status"] = card.malicious_list.status
    except PipelineError as error:
        record["error"] = _cut(str(error))
    except Exception as error:  # any failure is an "error" sample, never a clean one
        record["error"] = _cut(f"{type(error).__name__}: {error}")
    record["duration_ms"] = round((time.perf_counter() - clock) * 1000, 3)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan the first N samples of a frozen manifest with the network on.")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "measurements")
    args = parser.parse_args(argv)

    samples, manifest_sha = load_samples(args.manifest, args.limit)
    moment = datetime.now(UTC)
    out_file = args.out_dir / f"online-run-{moment.strftime('%Y%m%dT%H%M%SZ')}-noai.jsonl"
    if out_file.exists():
        raise SystemExit(f"{out_file} already exists; a run never overwrites a result file")
    args.out_dir.mkdir(parents=True, exist_ok=True)

    verdicts: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    with tempfile.TemporaryDirectory(prefix="gulyabani-online-") as folder:
        settings = Settings().model_copy(update={"database_path": str(Path(folder) / "scan.db")})
        with out_file.open("w", encoding="utf-8") as handle:
            header = {
                "record": "header", "mode": "online", "ai": False, "ruleset_version": RULESET_VERSION,
                "manifest": str(args.manifest), "manifest_sha256": manifest_sha, "limit": args.limit,
                "samples": len(samples), "started_utc": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            handle.write(json.dumps(header) + "\n")
            for number, (sample_id, extension, version) in enumerate(samples, 1):
                record = check_one(sample_id, extension, version, settings)
                handle.write(json.dumps(record) + "\n")
                handle.flush()
                verdicts[record["verdict"]] += 1
                if record["verdict"] in ("could_not_be_checked", "error"):
                    texts = record["verdict_reasons"] or record["skipped_checks"] or [record["error"] or "no reason recorded"]
                    for label in {reason_group(text) for text in texts}:  # once per sample and label
                        reasons[label] += 1
                print(f"{number}/{len(samples)} {sample_id} -> {record['verdict']} ({record['duration_ms'] / 1000:.1f}s)",
                      flush=True)
    print()
    print(f"Result file: {out_file}")
    print(f"Scanned {len(samples)}: " + ", ".join(f"{count} {name}" for name, count in verdicts.most_common()))
    print("Reasons behind could_not_be_checked / error (a sample can have several):")
    for text, count in reasons.most_common(8):
        print(f"  {count:3d}  {text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
