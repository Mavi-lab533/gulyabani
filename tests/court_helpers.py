"""Small helpers shared by the GulyabaniGrimoire tests. Synthetic data only."""

from __future__ import annotations

import json
from typing import Any

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.models import ArchiveContents, Excerpt, Signal
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
MAIN = "extension/src/main.js"


def settings_with(**changes: Any) -> Settings:
    return Settings(_env_file=None, **changes)


def archive_of(
    files: dict[str, str | bytes] | None = None,
    manifest: dict[str, Any] | str | None = None,
    **read_options: Any,
) -> ArchiveContents:
    """A synthetic archive. The manifest defaults to a small valid one."""
    body = manifest if isinstance(manifest, str) else json.dumps(manifest or {"name": "demo", "main": "./src/main.js"})
    return read_archive(make_vsix({MANIFEST_PATH: body, **(files or {})}), **read_options)


def numbered(count: int, prefix: str = "line") -> str:
    """`count` short lines: line1, line2, ..."""
    return "\n".join(f"{prefix}{i}" for i in range(1, count + 1))


def sig(
    signal_type: str = "raw_ip",
    severity: str = "medium",
    path: str | None = MAIN,
    line: int | None = 1,
    text: str = "evidence",
    **extra: Any,
) -> Signal:
    return Signal(signal_type, severity, path, line, text, dict(extra))  # type: ignore[arg-type]


def of_kind(excerpts: list[Excerpt], kind: str) -> list[Excerpt]:
    return [e for e in excerpts if e.kind == kind]
