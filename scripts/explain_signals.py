"""Developer tool: show the Stage 1 text signals of local .vsix files, with the lines that caused them.

It reads archives in memory the same way the measurement harness does. It never runs extension code, never
downloads anything and never writes inside an archive. It is for reading evidence by hand, not for measuring.

    uv run python scripts/explain_signals.py --out samples/explain.txt samples/extensions-good/*.vsix
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gulyabani.archive_reader import read_archive  # noqa: E402
from gulyabani.config import Settings  # noqa: E402
from gulyabani.filter import ai_patterns, archive_shape, static_rules  # noqa: E402

MEGABYTE = 1024 * 1024


def describe(path: Path, settings: Settings, per_kind: int) -> list[str]:
    archive = read_archive(
        path.read_bytes(), max_text_file_bytes=settings.max_text_file_bytes,
        max_unpacked_bytes=settings.max_unpacked_size_mb * MEGABYTE,
    )
    signals = [*static_rules.scan_archive(archive, settings), *ai_patterns.scan_archive(archive),
               *archive_shape.scan_archive(archive)]
    groups: dict[tuple[str, str], list] = defaultdict(list)
    for signal in signals:
        groups[(signal.signal_type, signal.severity)].append(signal)
    lines = [f"=== {path.name}: {len(signals)} signals"]
    for (kind, severity), items in sorted(groups.items()):
        lines.append(f"-- {kind} / {severity}: {len(items)} lines")
        for signal in items[:per_kind]:
            evidence = " ".join(signal.evidence_text.split())[:150]
            extra = {k: v for k, v in signal.extra.items() if k in ("codepoints", "address", "loopback_only", "host", "function", "pattern", "matches_on_line")}
            lines.append(f"   {signal.file_path}:{signal.line_number} {extra} | {evidence}")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Explain Stage 1 signals of local .vsix files.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--per-kind", type=int, default=4)
    args = parser.parse_args()
    settings = Settings(_env_file=None)
    out: list[str] = []
    for path in args.files:
        out.extend(describe(path, settings, args.per_kind))
    args.out.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
