"""Version diff: which lines are really new in this version (Req 20).

`compute_added_lines` compares two archives line by line, ignoring where a line
sits. A line that only moved, or a file that was renamed, is not "added".
`locate_class_lines` then finds the added lines that introduce a Possession
capability class, so the Possession signal can point at exact lines.

Everything here reads text that is already in memory. Nothing is executed.

Known limits (also listed in the docs):
- Comparison ignores spaces, tabs and carriage returns inside a line, so a change
  that only adds or removes whitespace is never reported.
- A line is "added" by count, not by position. When a line appears 3 times in the
  new version and once in the old one, the first two occurrences in path/line
  order are reported, even if the genuinely new ones come later.
- A minified file compared with a formatted copy of the same code is compared
  statement by statement (virtual lines). Re-splitting that differs from the
  old version's splitting shows up as added lines.
- The eval-chain check works on one line at a time. An eval chain spread over
  several lines is not located (the Possession signal still names the class).
- Hosts are found in added lines with the same pattern the fingerprint uses, so
  a host inside a comment is located too.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from gulyabani.archive_reader import MANIFEST_PATH, entry_size, extension_of
from gulyabani.config import Settings
from gulyabani.filter.fingerprint import (
    EXECUTABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    extract_endpoints,
    has_eval_chain,
)
from gulyabani.filter.static_rules import DEFAULT_URL_ALLOWLIST, manifest_hosts, scan_archive
from gulyabani.models import ArchiveContents, Fingerprint
from gulyabani.patterns import RISK_CATEGORIES

_KEY_REMOVED = str.maketrans("", "", " \t\r")


@dataclass(frozen=True)
class AddedLine:
    """One line that is new in the target archive.

    `line_number` is the number used everywhere else for this file: the virtual
    line number for dense JS/TS files and the physical line number otherwise.
    """

    path: str
    line_number: int
    text: str


def line_key(text: str) -> str:
    """The comparison key of a line: the text without spaces, tabs and carriage returns."""
    return text.translate(_KEY_REMOVED)


def _keyed_lines(archive: ArchiveContents) -> list[tuple[str, int, str, str]]:
    """(path, line number, text, key) of every non-empty-key line, in path then line order."""
    result: list[tuple[str, int, str, str]] = []
    for path in sorted(archive.entries):
        view = archive.view(path)
        if view is None:
            continue
        for line in view.lines:
            key = line_key(line.text)
            if key:
                result.append((path, line.number, line.text, key))
    return result


def compute_added_lines(target: ArchiveContents, prior: ArchiveContents | None) -> list[AddedLine]:
    """Lines of `target` that are not in `prior` (Req 20.2). Sorted by path, then line number.

    For each key, with T lines in the target and P in the prior: when T > P the
    first T - P lines (in path then line order) are added. Without a prior
    archive the result is empty.
    """
    if prior is None:
        return []
    prior_counts = Counter(key for _, _, _, key in _keyed_lines(prior))
    target_lines = _keyed_lines(target)
    remaining = Counter(key for _, _, _, key in target_lines)
    for key in remaining:
        remaining[key] = max(0, remaining[key] - prior_counts.get(key, 0))
    added: list[AddedLine] = []
    for path, number, text, key in target_lines:
        if remaining[key] > 0:
            remaining[key] -= 1
            added.append(AddedLine(path, number, text))
    return added


# --- added runs, ranking, new files (Req 20.3, 20.4) ---------------------------------


@dataclass(frozen=True)
class AddedRun:
    """Added lines with consecutive line numbers in one file."""

    path: str
    start_line: int
    end_line: int
    lines: tuple[AddedLine, ...]

    @property
    def length(self) -> int:
        """Total length of the run's lines in code points."""
        return sum(len(line.text) for line in self.lines)


def added_runs(added: Iterable[AddedLine]) -> list[AddedRun]:
    """Maximal runs of consecutive added lines in one file, sorted by path then start line."""
    runs: list[list[AddedLine]] = []
    for line in sorted(added, key=lambda a: (a.path, a.line_number)):
        last = runs[-1][-1] if runs else None
        if last and last.path == line.path and line.line_number == last.line_number + 1:
            runs[-1].append(line)
        elif not (last and last.path == line.path and line.line_number == last.line_number):
            runs.append([line])
    return [AddedRun(r[0].path, r[0].line_number, r[-1].line_number, tuple(r)) for r in runs]


def run_categories(run: AddedRun, categories: dict[str, tuple[str, ...]] | None = None) -> set[str]:
    """Risk categories matched by any line of the run (a category counts once)."""
    table = RISK_CATEGORIES if categories is None else categories
    return {
        name
        for name, patterns in table.items()
        if any(pattern in line.text for line in run.lines for pattern in patterns)
    }


def rank_runs(
    runs: Iterable[AddedRun],
    archive: ArchiveContents,
    categories: dict[str, tuple[str, ...]] | None = None,
) -> list[AddedRun]:
    """Runs in executable-code files, best first (Req 20.3).

    Order: more distinct risk categories, then shorter total length, then file
    path, then start line. A run without any keyword is still eligible and ranks last.
    """
    eligible = [r for r in runs if r.path in archive.entries and _is_code(r.path)]
    return sorted(
        eligible,
        key=lambda r: (-len(run_categories(r, categories)), r.length, r.path, r.start_line),
    )


def new_files(target: ArchiveContents, prior: ArchiveContents | None) -> list[tuple[str, int]]:
    """(path, size in bytes) of entries absent from the prior archive: largest first, then path.

    Text and binary entries both count. Without a prior archive the list is empty.
    """
    if prior is None:
        return []
    found = [(path, entry_size(entry)) for path, entry in target.entries.items() if path not in prior.entries]
    return sorted(found, key=lambda item: (-item[1], item[0]))


# --- URL allowlist ----------------------------------------------------------------


def _manifest_of(archive: ArchiveContents) -> dict[str, Any]:
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return {}
    try:
        data = json.loads(entry.content.lstrip("\ufeff"))  # type: ignore[union-attr]
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def url_allowlist(
    archive: ArchiveContents | None = None, extra: Iterable[str] = (), prior: ArchiveContents | None = None
) -> frozenset[str]:
    """Hosts that never count as a new network host (Req 5.3).

    The default list, `extra`, and the hosts of the manifest's own `repository` and `homepage` when an
    archive is given. The manifest is written by the extension's author, so a new version could name its own
    server there. When the earlier version's archive (`prior`) is given, only a host that the earlier manifest
    already declared is exempt (audit finding 4a, rule 8).
    """
    hosts = {h.lower() for h in (*DEFAULT_URL_ALLOWLIST, *extra)}
    if archive is not None:
        own = manifest_hosts(_manifest_of(archive))
        if prior is not None:
            own &= manifest_hosts(_manifest_of(prior))
        hosts |= own
    return frozenset(hosts)


# --- activationEvents span --------------------------------------------------------


def _string_end(text: str, start: int) -> int:
    """Index just after the JSON string that opens at `start` (an unterminated one ends at the end)."""
    i = start + 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            return i + 1
        else:
            i += 1
    return len(text)


def _skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return i


def activation_events_span(text: str) -> tuple[int, int] | None:
    """Offsets (start, end) of the `activationEvents` array, brackets included.

    Starts at the first `"activationEvents"` key that is followed by `: [` and
    matches brackets while skipping JSON strings. An array that never closes ends
    at the end of the text. Returns None when there is no such key.
    """
    i = 0
    while i < len(text):
        if text[i] != '"':
            i += 1
            continue
        end = _string_end(text, i)
        if text[i:end] == '"activationEvents"':
            j = _skip_space(text, end)
            if j < len(text) and text[j] == ":":
                j = _skip_space(text, j + 1)
                if j < len(text) and text[j] == "[":
                    return j, _matching_bracket(text, j)
        i = end
    return None


def _matching_bracket(text: str, start: int) -> int:
    depth = 0
    i = start
    while i < len(text):
        char = text[i]
        if char == '"':
            i = _string_end(text, i)
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def wildcard_event_lines(manifest_text: str) -> set[int]:
    """Physical line numbers of `"*"` and `"onStartupFinished"` strings inside `activationEvents`."""
    span = activation_events_span(manifest_text)
    if span is None:
        return set()
    start, end = span
    lines: set[int] = set()
    i = start
    while i < end:
        if manifest_text[i] == '"':
            literal_end = _string_end(manifest_text, i)
            if manifest_text[i:literal_end] in ('"*"', '"onStartupFinished"'):
                lines.add(manifest_text.count("\n", 0, i) + 1)
            i = literal_end
        else:
            i += 1
    return lines


# --- locating the lines that introduce a class -------------------------------------


def _added_by_path(added: Iterable[AddedLine]) -> set[tuple[str, int]]:
    return {(a.path, a.line_number) for a in added}


def _is_code(path: str) -> bool:
    return extension_of(path) in EXECUTABLE_EXTENSIONS


def _network_lines(added: list[AddedLine], allowed: frozenset[str], prior_fp: Fingerprint | None) -> set[tuple[str, int]]:
    known = set(prior_fp.network_refs) if prior_fp else set()
    found: set[tuple[str, int]] = set()
    for line in added:
        if not _is_code(line.path):
            continue
        if any(h not in allowed and h not in known for h in extract_endpoints(line.text)):
            found.add((line.path, line.line_number))
    return found


def _child_process_lines(added: list[AddedLine], target: ArchiveContents, settings: Settings) -> set[tuple[str, int]]:
    wanted = _added_by_path(added)
    return {
        (s.file_path, s.line_number)
        for s in scan_archive(target, settings)
        if s.signal_type == "child_process" and s.file_path and s.line_number and (s.file_path, s.line_number) in wanted
    }


def _obfuscation_lines(added: list[AddedLine], target: ArchiveContents, settings: Settings) -> set[tuple[str, int]]:
    wanted = {(a.path, a.line_number) for a in added if _is_code(a.path)}
    found = {
        (s.file_path, s.line_number)
        for s in scan_archive(target, settings)
        if s.signal_type == "encoded_blob" and s.file_path and s.line_number and (s.file_path, s.line_number) in wanted
    }
    for line in added:
        if extension_of(line.path) in SCRIPT_EXTENSIONS and has_eval_chain(line.text):
            found.add((line.path, line.line_number))
    return found


def _wildcard_lines(added: list[AddedLine], target: ArchiveContents) -> set[tuple[str, int]]:
    entry = target.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return set()
    wanted = _added_by_path(added)
    return {
        (MANIFEST_PATH, number)
        for number in wildcard_event_lines(entry.content)  # type: ignore[arg-type]
        if (MANIFEST_PATH, number) in wanted
    }


def locate_class_lines(
    cls: str,
    added: list[AddedLine],
    target: ArchiveContents,
    prior_fp: Fingerprint | None,
    settings: Settings,
    *,
    allowlist: frozenset[str] | None = None,
) -> list[tuple[str, int]]:
    """Added lines that introduce capability class `cls`, sorted by path then line (Req 20.5).

    `new_native_binary` never has lines: a binary is a file. An unknown class
    gives an empty list. `allowlist` defaults to the default hosts plus the
    manifest's own repository and homepage hosts.
    """
    if not added:
        return []
    if cls == "new_network_host":
        found = _network_lines(added, url_allowlist(target) if allowlist is None else allowlist, prior_fp)
    elif cls == "new_child_process":
        found = _child_process_lines(added, target, settings)
    elif cls == "new_obfuscation":
        found = _obfuscation_lines(added, target, settings)
    elif cls == "new_wildcard_activation":
        found = _wildcard_lines(added, target)
    else:
        found = set()
    return sorted(found)
