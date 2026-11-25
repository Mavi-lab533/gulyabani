"""A synthetic archive that holds exactly the lines a card test talks about (task 24.1).

The X-Ray Card re-verifies every quote against the file text, so a card test must give the card the
file text. `archive_for` writes each signal's evidence and each excerpt's code lines onto their line
numbers in a synthetic, harmless archive. When two sources name the same line, the first one wins
(excerpts first, then signals), so a test that quotes something else on that line sees it dropped.
"""

from __future__ import annotations

from collections.abc import Iterable

from gulyabani.court.render import METADATA_PATH
from gulyabani.models import ArchiveContents, GulyabaniGrimoire, Signal
from gulyabani.quotes import strip_marks, unshow_invisible
from gulyabani.xray_card import numbered_code_lines
from tests.court_helpers import archive_of


def archive_for(signals: Iterable[Signal] = (), bundle: GulyabaniGrimoire | None = None) -> ArchiveContents:
    files: dict[str, dict[int, str]] = {}

    def put(path: str, number: int, text: str) -> None:
        files.setdefault(path, {}).setdefault(number, unshow_invisible(strip_marks(text)))

    for excerpt in bundle.excerpts if bundle is not None else []:
        if excerpt.file_path != METADATA_PATH and excerpt.kind != "decoded":
            for number, text in numbered_code_lines(excerpt):
                put(excerpt.file_path, number, text.strip())
    for signal in signals:
        lines = signal.evidence_text.strip().splitlines()
        if signal.file_path and signal.line_number and lines:
            put(signal.file_path, signal.line_number, lines[0])
    texts: dict[str, str | bytes] = {}
    for path, lines_by_number in files.items():
        last = max(lines_by_number)
        texts[path] = "\n".join(lines_by_number.get(n, "") for n in range(1, last + 1)) + "\n"
    return archive_of(texts)
