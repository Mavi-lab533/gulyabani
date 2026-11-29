"""Stage 1 static rules: fixed patterns that are bad news in extension source.

`scan_archive` reads every text entry of an archive, line by line, and returns
signals. It never runs extension code and never writes to disk. The same
archive and the same settings always give the same signals, in the same order.

Line numbers follow the text view (Req 19.6): for a dense JS/TS file a signal
cites a virtual line, for any other file a physical line. Signals from dense
files also carry the physical line and column range in `extra`.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Rules read one line at a time. A string, blob or URL split over several lines
  is not seen as one.
- Comments are found with a simple scanner. A JavaScript regex literal that
  contains a quote or `//` can fool it; a URL it wrongly takes for a comment is
  missed, a comment it wrongly takes for code is flagged.
- Names built at run time (`"ht" + "tp://"`) are not seen.
- Python `'''docstrings'''` are not treated as comments.
- "Invisible Unicode" follows Python's `str.isprintable()`, except that the no-break
  space U+00A0 is not flagged. Zero-width joiners in emoji, which are harmless, still are.
- IP addresses in loopback or private ranges are reported like any other. The only
  exempt address is the exact text `0.0.0.0`. A loopback-only line is marked `loopback_only`, and an
  address in a line that starts with `//` and a space is not reported.
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from gulyabani.archive_reader import MANIFEST_PATH, extension_of, unread_reason
from gulyabani.config import Settings
from gulyabani.filter.fingerprint import (
    BARE_IPV4_PATTERN,
    EXECUTABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    URL_HOST_PATTERN,
    blob_decoded_size,
    BLOB_MIN_CHARS,
    BLOB_MIN_DISTINCT_CHARS,
    find_child_process_call_spans,
)
from gulyabani.models import ArchiveContents, Severity, Signal
from gulyabani.quotes import ELLIPSIS, clip_from, clip_head
from gulyabani.text_view import TextView, physical_lines, to_physical, to_virtual

EVIDENCE_MAX_CHARS = 200  # Req 5.8

# Req 5.3: hosts that are never reported as external URLs (exact match).
DEFAULT_URL_ALLOWLIST: tuple[str, ...] = (
    "github.com",
    "raw.githubusercontent.com",
    "microsoft.com",
    "visualstudio.com",
    "open-vsx.org",
    "npmjs.com",
)
# Req 5.4: a hostname that contains one of these is a tunnel or request-catcher service.
DEFAULT_TUNNEL_PATTERNS: tuple[str, ...] = (
    "ngrok",
    "pipedream",
    "requestcatcher",
    "webhook.site",
    "localtunnel",
    "serveo",
)
# Req 5.7: a string literal that contains one of these points at stored credentials.
DEFAULT_CREDENTIAL_PATTERNS: tuple[str, ...] = (
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".aws/credentials",
    "~/.config",
    "Login Data",
    "Cookies",
    "keychain",
)
# Req 5.5
THEME_CATEGORIES = frozenset({"themes", "keymaps", "language packs", "snippets"})
CODE_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})

_ACTIVATE_EXPORT = re.compile(
    r"(?<![\w$.])exports\s*\.\s*activate\b"
    r"|(?<![\w$.])exports\s*\[\s*['\"]activate['\"]\s*\]"
    r"|\bexports\s*,\s*['\"]activate['\"]"
    r"|\bexport\s+(?:async\s+)?function\s+activate\b"
    r"|\bexport\s+(?:const|let|var)\s+activate\b"
    r"|\bexport\s*\{[^}]*\bactivate\b[^}]*\}"
    r"|\bmodule\s*\.\s*exports\s*=\s*\{[^}]*\bactivate\b[^}]*\}"
)
_VSCODE_ACTIVATION_CALL = re.compile(
    r"\bregisterCommand\s*\("
    r"|\bcontext\s*\.\s*subscriptions\b"
    r"|\bvscode\s*\.\s*(?:commands|window|workspace|languages|extensions)\s*\.\s*\w+\s*\("
)

# A run of base64 or hex characters (same shape as the fingerprint's blob test).
_BLOB = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % BLOB_MIN_CHARS)
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.])\[?((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})\]?(?![\w:])")
_HOST_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
_URL_TAIL = re.compile(r"[^\s'\"`<>)\]}]*")
# Group 28b: XML/SVG namespace identifiers are names, not network requests. A URL
# is skipped only when its whole text is exactly one of these (case-sensitive).
NAMESPACE_IDENTIFIERS: frozenset[str] = frozenset({
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/2000/xmlns/",
    "http://www.w3.org/XML/1998/namespace",
})
_QUOTES = "'\"`"

# Comment scanners. Strings come first in each pattern so a `//` or `#` inside a
# string is not taken for a comment.
_JS_COMMENTS = re.compile(
    r"'(?:[^'\\\n]++|\\.)*+'"
    r'|"(?:[^"\\\n]++|\\.)*+"'
    r"|`(?:[^`\\]++|\\.)*+`"
    r"|(?P<c>//[^\n]*|/\*[\s\S]*?\*/|/\*[\s\S]*)",
    re.DOTALL,
)
_PY_COMMENTS = re.compile(
    r"'(?:[^'\\\n]++|\\.)*+'" r'|"(?:[^"\\\n]++|\\.)*+"' r"|(?P<c>#[^\n]*)", re.DOTALL
)
_SH_COMMENTS = re.compile(
    r"'(?:[^'\\\n]++|\\.)*+'" r'|"(?:[^"\\\n]++|\\.)*+"' r"|(?P<c>(?<!\S)#[^\n]*)", re.DOTALL
)
_PS_COMMENTS = re.compile(
    r"'(?:[^'\n]++|'')*+'" r'|"(?:[^"\\\n]++|\\.)*+"' r"|(?P<c><#[\s\S]*?#>|<#[\s\S]*|(?<!\S)#[^\n]*)",
    re.DOTALL,
)
_COMMENT_SCANNERS: dict[str, re.Pattern[str]] = {
    **{ext: _JS_COMMENTS for ext in CODE_EXTENSIONS},
    ".py": _PY_COMMENTS,
    ".sh": _SH_COMMENTS,
    ".ps1": _PS_COMMENTS,
}


@dataclass(frozen=True)
class Hit:
    """One match inside one line. Columns are 0-based, `end` is exclusive."""

    start: int
    end: int
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class _File:
    path: str
    text: str
    ext: str
    view: TextView
    line_starts: list[int]  # offset of each physical line in `text`
    comments: list[tuple[int, int]]

    def in_comment(self, offset: int) -> bool:
        index = bisect.bisect_right(self.comments, (offset, float("inf"))) - 1
        return index >= 0 and self.comments[index][0] <= offset < self.comments[index][1]

    def locate(self, offset: int) -> tuple[int, int] | None:
        """(virtual line number, 0-based column) of a text offset, or None for a line break."""
        index = bisect.bisect_right(self.line_starts, offset) - 1
        try:
            number, col = to_virtual(self.view, index + 1, offset - self.line_starts[index] + 1)
        except ValueError:
            return None
        return number, col - 1


# --- helpers ------------------------------------------------------------------------


def comment_spans(text: str, ext: str) -> list[tuple[int, int]]:
    """Character ranges (start, end) of comments in executable code, in order."""
    scanner = _COMMENT_SCANNERS.get(ext)
    if scanner is None:
        return []
    return [m.span("c") for m in scanner.finditer(text) if m.group("c") is not None]


def _line_starts(text: str) -> list[int]:
    starts, offset = [], 0
    for content, line_break in physical_lines(text):
        starts.append(offset)
        offset += len(content) + len(line_break)
    return starts


def _manifest_dict(archive: ArchiveContents) -> dict[str, Any]:
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return {}
    try:
        data = json.loads(entry.content.lstrip("\ufeff"))  # type: ignore[union-attr]
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _host_of(url: str) -> str | None:
    """Host name of a URL such as `git+https://github.com/a/b.git` or `git@github.com:a/b`."""
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        host = None
    if host:
        return host.lower().rstrip(".")
    scp = re.match(r"^[\w.-]+@([\w.-]+):", url.strip())
    return scp.group(1).lower() if scp else None


def manifest_hosts(manifest: dict[str, Any]) -> set[str]:
    """Hosts of the extension's own `repository` and `homepage` (Req 5.3)."""
    urls: list[str] = []
    repository = manifest.get("repository")
    if isinstance(repository, str):
        urls.append(repository)
    elif isinstance(repository, dict) and isinstance(repository.get("url"), str):
        urls.append(repository["url"])
    if isinstance(manifest.get("homepage"), str):
        urls.append(manifest["homepage"])
    return {h for h in (_host_of(u) for u in urls) if h}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _clip_evidence(line: str, start: int) -> str:
    """The line from the hit column, at most EVIDENCE_MAX_CHARS characters.

    A text that starts after column 1 begins with `…`, and a cut end ends with `…` (task 24.2).
    """
    return clip_from(line, start, EVIDENCE_MAX_CHARS)


def _manifest_line(file: _File | None, needle: str) -> int | None:
    if file is None:
        return None
    for line in file.view.lines:
        if needle in line.text:
            return line.number
    return None


# --- per-line rules -------------------------------------------------------------------
# Each rule takes the text of one line and returns its hits. Comment filtering and
# line numbering happen in the runner.


def _hit_at(index: int, **extra: Any) -> Hit:
    return Hit(index, index + 1, extra)


NO_BREAK_SPACE = "\u00a0"  # shown as a plain space by every editor; the one exempt character


def _is_invisible(char: str) -> bool:
    """True for a character the invisible-Unicode rule flags (not printable, and not U+00A0)."""
    return char != NO_BREAK_SPACE and not char.isprintable()


def invisible_hits(line: str, line_offset: int) -> list[Hit]:
    """Req 5.1. `line_offset` is the line's offset in the file, for the U+FEFF test."""
    if line.replace("\t", "").replace("\r", "").isprintable():
        return []
    hits: list[Hit] = []
    for index, char in enumerate(line):
        if char in "\t\r" or not _is_invisible(char):
            continue
        if char == "\ufeff" and line_offset + index == 0:
            continue  # a byte-order mark at the very start of the file is normal
        hits.append(_hit_at(index, codepoint=f"U+{ord(char):04X}"))
    return hits


def render_invisible(line: str, start: int) -> str:
    """Evidence text with invisible characters shown as <U+XXXX>, at most 200 characters.

    A text that starts after column 1 begins with `…`, and a cut end ends with `…` (task 24.2).
    """
    lead = ELLIPSIS if start > 0 else ""
    room = EVIDENCE_MAX_CHARS - len(lead)
    parts: list[str] = []
    length = 0
    rest = line[start:]
    for index, char in enumerate(rest):
        piece = char if (char in "\t\r" or not _is_invisible(char)) else f"<U+{ord(char):04X}>"
        if length + len(piece) > room - (1 if index + 1 < len(rest) else 0):
            return lead + "".join(parts) + ELLIPSIS
        parts.append(piece)
        length += len(piece)
    return lead + "".join(parts)


def blob_hits(line: str, min_decoded_bytes: int) -> list[Hit]:
    """Req 5.2: base64 or hex runs of 64+ characters that decode to more than the minimum."""
    hits = []
    for match in _BLOB.finditer(line):
        run = match.group()
        if len(set(run)) < BLOB_MIN_DISTINCT_CHARS:
            continue  # a banner such as "=====" is not data
        size = blob_decoded_size(run)
        if size > min_decoded_bytes:
            hits.append(Hit(match.start(), match.end(), {"decoded_bytes": size}))
    return hits


def url_hits(line: str, allowed_hosts: frozenset[str]) -> list[Hit]:
    """Req 5.3: URLs whose host is not an IP address and not on the allowlist."""
    hits = []
    for match in URL_HOST_PATTERN.finditer(line):
        host = match.group(1).lower().rstrip(".")
        if _is_ip(host) or host in allowed_hosts:
            continue
        tail = _URL_TAIL.match(line, match.end())
        end = tail.end() if tail else match.end()
        if line[match.start():end] in NAMESPACE_IDENTIFIERS:
            continue
        hits.append(Hit(match.start(), end, {"host": host}))
    return hits


# "All interfaces" or "unknown", not a destination. Matched as the exact text only.
UNSPECIFIED_IPV4 = "0.0.0.0"


# A line that starts with `//` and a space is prose. The comment scanner can lose track after a stray
# backtick, so an address in such a line (for example a step number "12.1.1.3") is not reported.
# `//203.0.113.9/x` (no space) is a protocol-relative address and is still reported.
_LINE_COMMENT_PROSE = re.compile(r"\s*//\s")


def _in_comment_prose(line: str, start: int) -> bool:
    match = _LINE_COMMENT_PROSE.match(line)
    return match is not None and start >= match.end()


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def ip_hits(line: str) -> list[Hit]:
    """Req 5.3: IPv4 and IPv6 literals. The exact text `0.0.0.0` is not reported."""
    hits = [
        Hit(m.start(), m.end(), {"address": m.group()})
        for m in BARE_IPV4_PATTERN.finditer(line)
        if m.group() != UNSPECIFIED_IPV4
    ]
    for match in _IPV6_CANDIDATE.finditer(line):
        candidate = match.group(1)
        if candidate.strip(":") == "":
            continue  # "::" alone is not an address worth reporting
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        hits.append(Hit(match.start(), match.end(), {"address": candidate}))
    return sorted(hits, key=lambda h: h.start)


def tunnel_hits(line: str, patterns: Iterable[str]) -> list[Hit]:
    """Req 5.4: host names that contain a tunnel-service pattern.

    A word counts as a host name when it contains a dot or follows `://` or `@`,
    so the plain word "ngrok" in a sentence is not reported.
    """
    lowered = [p.lower() for p in patterns if p]
    hits = []
    for match in _HOST_TOKEN.finditer(line):
        token = match.group().rstrip(".-")
        before = line[max(0, match.start() - 3) : match.start()]
        if "." not in token and not before.endswith(("://", "@")):
            continue
        low = token.lower()
        for pattern in lowered:
            if pattern in low:
                hits.append(Hit(match.start(), match.start() + len(token), {"pattern": pattern, "host": low}))
                break
    return hits


def credential_hits(line: str, patterns: Iterable[str]) -> list[Hit]:
    """Req 5.7: string literals that contain a credential-path pattern.

    Backslashes are read as slashes, so `.ssh\\id_rsa` matches `.ssh/id_rsa`.
    Linear time: once a quote character has no closing quote on the line, it is
    not tried again on that line.
    """
    wanted = [p for p in patterns if p]
    hits = []
    dead: set[str] = set()
    i, n = 0, len(line)
    while i < n:
        quote = line[i]
        if quote not in _QUOTES or quote in dead:
            i += 1
            continue
        j = i + 1
        while j < n and line[j] != quote:
            j += 2 if line[j] == "\\" else 1
        if j >= n:
            dead.add(quote)
            i += 1
            continue
        literal = line[i + 1 : j].replace("\\\\", "/").replace("\\", "/")
        for pattern in wanted:
            if pattern in literal:
                hits.append(Hit(i, j + 1, {"pattern": pattern}))
                break
        i = j + 1
    return hits


# --- the runner ---------------------------------------------------------------------------


def _build_signal(file: _File, line_number: int, signal_type: str, severity: Severity, hit: Hit,
                  hit_count: int, evidence: str | None = None) -> Signal:
    line = file.view.lines[line_number - 1]
    extra: dict[str, Any] = dict(hit.extra)
    extra["matches_on_line"] = hit_count
    if file.view.dense:
        end_col = max(hit.end, hit.start + 1)
        physical, col_start = to_physical(file.view, line_number, hit.start + 1)
        _, col_end = to_physical(file.view, line_number, min(end_col, len(line.text)))
        extra.update(dense=True, physical_line=physical, col_start=col_start, col_end=col_end)
    text = _clip_evidence(line.text, hit.start) if evidence is None else evidence
    return Signal(signal_type, severity, file.path, line_number, text, extra)


def _open_file(path: str, text: str, archive: ArchiveContents) -> _File:
    ext = extension_of(path)
    return _File(path, text, ext, archive.view(path), _line_starts(text), comment_spans(text, ext))


def _scan_lines(file: _File, settings: Settings, allowed: frozenset[str],
                tunnels: tuple[str, ...], credentials: tuple[str, ...]) -> list[Signal]:
    signals: list[Signal] = []
    executable = file.ext in EXECUTABLE_EXTENSIONS
    for line in file.view.lines:
        if not line.text:
            continue
        offset = file.line_starts[line.physical_line - 1] + line.start_col - 1

        def visible(hits: list[Hit]) -> list[Hit]:
            return [h for h in hits if not file.in_comment(offset + h.start)]

        def add(kind: str, severity: Severity, hits: list[Hit], evidence: str | None = None) -> None:
            if hits:
                signals.append(_build_signal(file, line.number, kind, severity, hits[0], len(hits), evidence))

        invisible = invisible_hits(line.text, offset)
        if invisible:
            extra_codes = sorted({h.extra["codepoint"] for h in invisible})[:5]
            first = Hit(invisible[0].start, invisible[0].end, {"codepoints": extra_codes})
            add("invisible_unicode", "medium", [first] * len(invisible), render_invisible(line.text, first.start))
        add("encoded_blob", "low", blob_hits(line.text, settings.min_blob_decoded_bytes))
        if executable:
            add("external_url", "low", visible(url_hits(line.text, allowed)))
            addresses = [h for h in visible(ip_hits(line.text)) if not _in_comment_prose(line.text, h.start)]
            if addresses and all(_is_loopback(h.extra["address"]) for h in addresses):
                # Still a raw_ip signal, but marked: a loopback address cannot be an outside destination.
                addresses[0] = Hit(addresses[0].start, addresses[0].end, {**addresses[0].extra, "loopback_only": True})
            add("raw_ip", "medium", addresses)
        add("tunnel_service", "medium", tunnel_hits(line.text, tunnels))
        add("credential_path", "low", credential_hits(line.text, credentials))
    return signals


def _child_process_signals(file: _File) -> list[Signal]:
    per_line: dict[int, list[Hit]] = {}
    for name, start, end in find_child_process_call_spans(file.text):
        if file.in_comment(start):
            continue
        where = file.locate(start)
        if where is None:
            continue
        number, col = where
        per_line.setdefault(number, []).append(Hit(col, col + (end - start), {"function": name}))
    return [
        _build_signal(file, number, "child_process", "medium", hits[0], len(hits))
        for number, hits in sorted(per_line.items())
    ]


def _scan_error(path: str, reason: str, max_bytes: int) -> Signal:
    """A skipped check for one file, not a finding: the file could not be read.

    The signal is marked `could_not_be_checked`, so the Judge lists it as a check that did not run
    and never turns it into a verdict by itself. Findings from other files decide as before.
    """
    if reason == "too_large":
        why = f"it is larger than {max_bytes} bytes"
    else:
        why = "it is not valid UTF-8 text"
    text = f"{path} could not be read: {why}."
    extra = {"reason": reason, "could_not_be_checked": True}
    return Signal("scan_error", "low", path, None, clip_head(text, EVIDENCE_MAX_CHARS), extra)


def _first_activation(files: list[_File]) -> tuple[_File, int, int] | None:
    """The first `activate` export or VS Code activation call outside comments."""
    for file in files:
        if file.ext not in CODE_EXTENSIONS or file.path.endswith(".d.ts"):
            continue
        for line in file.view.lines:
            offset = file.line_starts[line.physical_line - 1] + line.start_col - 1
            for pattern in (_ACTIVATE_EXPORT, _VSCODE_ACTIVATION_CALL):
                for match in pattern.finditer(line.text):
                    if not file.in_comment(offset + match.start()):
                        return file, line.number, match.start()
    return None


def theme_with_code(
    manifest: dict[str, Any], files: list[_File], signals: list[Signal]
) -> Signal | None:
    """Req 5.5: a theme, keymap, language pack or snippet pack that ships activation code."""
    categories = manifest.get("categories")
    if not isinstance(categories, list) or not categories:
        return None
    names = [c.strip().lower() for c in categories if isinstance(c, str)]
    if len(names) != len(categories) or not all(n in THEME_CATEGORIES for n in names):
        return None
    found = _first_activation(files)
    if found is None:
        return None
    file, number, col = found
    outbound = any(s.signal_type in ("external_url", "raw_ip") for s in signals)
    manifest_file = next((f for f in files if f.path == MANIFEST_PATH), None)
    hit = Hit(col, col + 1, {
        "categories": [c for c in categories if isinstance(c, str)],
        "has_outbound_network": outbound,
        "manifest_line": _manifest_line(manifest_file, '"categories"'),
    })
    return _build_signal(file, number, "theme_with_code", "high" if outbound else "low", hit, 1)


def scan_archive(
    archive: ArchiveContents,
    settings: Settings,
    *,
    tunnel_patterns: Iterable[str] = DEFAULT_TUNNEL_PATTERNS,
    credential_patterns: Iterable[str] = DEFAULT_CREDENTIAL_PATTERNS,
    extra_allowed_hosts: Iterable[str] = (),
) -> list[Signal]:
    """Run every static rule over every entry of `archive`.

    Entries are read in path order. An entry that is kept as bytes because it
    is not valid UTF-8 (or is over the size limit) gives a `scan_error` signal
    with no line number, marked as a skipped check ("could not be read"), and
    scanning goes on with the other entries.
    """
    manifest = _manifest_dict(archive)
    allowed = frozenset(
        {h.lower() for h in (*DEFAULT_URL_ALLOWLIST, *extra_allowed_hosts)} | manifest_hosts(manifest)
    )
    tunnels, credentials = tuple(tunnel_patterns), tuple(credential_patterns)
    signals: list[Signal] = []
    files: list[_File] = []
    for path in sorted(archive.entries):
        entry = archive.entries[path]
        if not entry.is_text:
            reason = unread_reason(path, entry, settings.max_text_file_bytes)
            if reason in ("undecodable", "too_large"):
                signals.append(_scan_error(path, reason, settings.max_text_file_bytes))
            continue
        file = _open_file(path, entry.content, archive)  # type: ignore[arg-type]
        files.append(file)
        found = _scan_lines(file, settings, allowed, tunnels, credentials)
        if file.ext in SCRIPT_EXTENSIONS:
            found.extend(_child_process_signals(file))
        found.sort(key=lambda s: (s.line_number or 0, s.signal_type))
        signals.extend(found)
    theme = theme_with_code(manifest, files, signals)
    if theme is not None:
        signals.append(theme)
    return signals
