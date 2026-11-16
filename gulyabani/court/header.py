"""The bundle header (Requirement 21.4).

One line per section, in this order: coverage values, unread files, new files, the
largest files. Lists show whole items only, as many leading items as fit, followed
by `(+N more)` when items are left out. The header ends with a newline and is at
most `HEADER_MAX_CHARS` characters.
"""

from __future__ import annotations

from gulyabani.archive_reader import entry_size
from gulyabani.constants import HEADER_MAX_CHARS, LARGEST_FILES_LISTED
from gulyabani.court.render import short_name
from gulyabani.models import ArchiveContents, Coverage


def coverage_line(coverage: Coverage) -> str:
    return (
        f"Coverage: sensitive lines shown {coverage.sensitive_lines_shown} of "
        f"{coverage.sensitive_lines_total}; signals not shown {len(coverage.signals_dropped)}; "
        f"unread files {len(coverage.unread_files)}; code bytes {coverage.code_bytes_total}\n"
    )


def _line(label: str, items: list[str], count: int) -> str:
    """`label: item, item (+N more)` with the first `count` items."""
    text = ", ".join(items[:count])
    if count < len(items):
        text = (text + " " if text else "") + f"(+{len(items) - count} more)"
    return f"{label}: {text if items else 'none'}\n"


def fit_list(label: str, items: list[str], budget: int, max_items: int | None = None) -> str:
    """The longest line with whole leading items that fits `budget` characters.

    At most `max_items` items are shown (items beyond it count as "more"). If even
    the shortest form does not fit, the shortest form is returned.
    """
    top = len(items) if max_items is None else min(len(items), max_items)
    for count in range(top, -1, -1):
        line = _line(label, items, count)
        if len(line) <= budget:
            return line
    return _line(label, items, 0)


def largest_files(archive: ArchiveContents) -> list[tuple[str, int]]:
    """Every entry, text and binary: size descending, then path ascending."""
    sizes = [(path, entry_size(entry)) for path, entry in archive.entries.items()]
    return sorted(sizes, key=lambda item: (-item[1], item[0]))


def build_header(
    coverage: Coverage,
    new_files: list[tuple[str, int]],
    largest: list[tuple[str, int]],
    limit: int = HEADER_MAX_CHARS,
) -> str:
    """The header text. Later sections keep room for their shortest form, so the total fits."""
    sections: list[tuple[str, list[str], int | None]] = [
        ("Unread files", [f"{short_name(u.path)} ({u.reason})" for u in coverage.unread_files], None),
        ("New files", [f"{short_name(p)} ({size})" for p, size in new_files], None),
        ("Largest files", [f"{short_name(p)} ({size})" for p, size in largest], LARGEST_FILES_LISTED),
    ]
    header = coverage_line(coverage)
    for index, (label, items, most) in enumerate(sections):
        later = sum(len(fit_list(name, rest, 0, m)) for name, rest, m in sections[index + 1 :])
        header += fit_list(label, items, limit - len(header) - later, most)
    return header
