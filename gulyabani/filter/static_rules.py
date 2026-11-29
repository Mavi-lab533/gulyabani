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
  space U+00A0 is not flagged. How serious a line is depends on what the characters are: a bidirectional
  override or isolate (the Trojan Source trick) is medium, a run of 8 or more characters that show nothing
  and can carry hidden data (zero-width characters, variation selectors, tag characters) is medium, and
  everything else (a lone emoji joiner, a control character in a data table, an unassigned code point) is low.
  A payload hidden in fewer than 8 characters per line is not rated medium.
- IP addresses are reported like any other, except `0.0.0.0` and an address in a line that starts with `//`
  and a space. A line whose addresses are all local (loopback, link-local, private ranges, carrier-grade
  shared space) is low, because such an address cannot be an outside destination; it still counts as an
  address for the wallet rule. A loopback-only line is also marked `loopback_only`. An IPv6 look-alike such as a
  slice `[::2]` is not an address: it needs three groups, or a group of four digits, or to be `::1`.
- A tunnel service name must start a host label (`x.ngrok.io`, `abc.serveo.net`), so `preserveOriginal` is not one.
- A child-process call is low by itself: starting a tool is normal for a language server. It is medium only
  when its own arguments contain a download or shell-execution marker (`curl`, `powershell -enc`, `sh -c`,
  a URL, an address, `base64`, `shell: true` and similar). A command built in a variable before the call, and
  the arguments of a call split by comments, are not read.
- `Cookies`, `Login Data` and `keychain` count as credential paths only as a whole path part, not inside
  another word. A credential path next to a network signal (within 5 lines, same file) is one medium
  `credential_near_network` signal. A reader and a sender more than 5 lines apart are not connected.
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


# Trojan Source: characters that reorder how code is shown. U+200E/U+200F (LRM, RLM) are not here: right-to-left
# text uses them every day.
BIDI_CONTROLS: frozenset[str] = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))
# Characters that show nothing and can carry hidden data. One of them is ordinary text (an emoji joiner, a soft
# hyphen); a long run of them is the shape of a hidden payload.
HIDDEN_RUN_MIN = 8
_HIDDEN_POINTS: frozenset[int] = frozenset({
    0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF, 0xFFA0,
    *range(0x200B, 0x2010), *range(0x2060, 0x2065),
})


def _is_hidden_format(char: str) -> bool:
    point = ord(char)
    return (point in _HIDDEN_POINTS or 0xFE00 <= point <= 0xFE0F
            or 0xE0000 <= point <= 0xE007F or 0xE0100 <= point <= 0xE01EF)


def invisible_severity(line: str, hits: list[Hit]) -> Severity:
    """medium for a bidirectional control or a run of HIDDEN_RUN_MIN hidden-format characters, else low."""
    positions = sorted(h.start for h in hits)
    if any(line[p] in BIDI_CONTROLS for p in positions):
        return "medium"
    run = longest = 0
    last_hidden = -2
    for position in positions:
        if _is_hidden_format(line[position]):
            run = run + 1 if last_hidden == position - 1 else 1
            longest = max(longest, run)
            last_hidden = position
    return "medium" if longest >= HIDDEN_RUN_MIN else "low"


# Variation selectors are "printable" to Python, but a long run of them is how a payload is hidden in plain
# sight (the GlassWorm shape). A run is treated like any other invisible character; one or two are ordinary text.
_VARIATION_SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{%d,}" % HIDDEN_RUN_MIN)


def _variation_run_positions(line: str) -> frozenset[int]:
    return frozenset(i for m in _VARIATION_SELECTOR_RUN.finditer(line) for i in range(m.start(), m.end()))


def invisible_hits(line: str, line_offset: int) -> list[Hit]:
    """Req 5.1. `line_offset` is the line's offset in the file, for the U+FEFF test."""
    run_positions = _variation_run_positions(line)
    if not run_positions and line.replace("\t", "").replace("\r", "").isprintable():
        return []
    hits: list[Hit] = []
    for index, char in enumerate(line):
        if char in "\t\r" or not (_is_invisible(char) or index in run_positions):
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
    run_positions = _variation_run_positions(rest)
    for index, char in enumerate(rest):
        piece = char if (char in "\t\r" or not (_is_invisible(char) or index in run_positions)) else f"<U+{ord(char):04X}>"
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


# Addresses that cannot be reached from the public internet. Written out one by one on purpose:
# `ipaddress.is_private` would also take the documentation ranges (203.0.113.0/24), which test fixtures use
# as stand-ins for an attacker's address.
LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fe80::/10", "fc00::/7",
))


def is_local_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in LOCAL_NETWORKS if network.version == ip.version)


def _plausible_ipv6(candidate: str) -> bool:
    """A real-looking IPv6 literal. `[::2]` or `5::` in code or data are not."""
    if candidate == "::1":
        return True
    groups = [g for g in candidate.split(":") if g]
    return len(groups) >= 3 or any(len(g) >= 4 for g in groups)


# A four-part version number (`__version__ = "3.0.0.0"`, `== 1.2.3.0`) looks like an IPv4 address. It is read as a
# version only when the text just before it says so; the same digits after `connect(` stay an address.
_VERSION_CONTEXT = re.compile(r"(?:version\w*\s*[:=(]*\s*[\"'`]?|(?:===|==|>=|<=|~=|!=)\s*[\"'`]?)\s*$", re.IGNORECASE)


def _is_version_number(line: str, start: int) -> bool:
    return _VERSION_CONTEXT.search(line[max(0, start - 30) : start]) is not None


# Numbers in a run (SVG path data, tables) can contain "4.95.75.75". An address is read as part of a number run only when
# two more number-like tokens sit on the same side of it; `nc 203.0.113.9 4444` and `connect("203.0.113.9", 80)` are not.
_NUMBERS_BEFORE = re.compile(r"(?:[-\d.]+[\s,]+){2}$")
_NUMBERS_AFTER = re.compile(r"(?:[\s,]+[-\d.]+){2}")


def _in_number_run(line: str, start: int, end: int) -> bool:
    return bool(_NUMBERS_BEFORE.search(line[max(0, start - 24) : start]) or _NUMBERS_AFTER.match(line[end : end + 24]))


def ip_hits(line: str) -> list[Hit]:
    """Req 5.3: IPv4 and IPv6 literals. The exact text `0.0.0.0` is not reported."""
    hits = [
        Hit(m.start(), m.end(), {"address": m.group()})
        for m in BARE_IPV4_PATTERN.finditer(line)
        if m.group() != UNSPECIFIED_IPV4 and not _is_version_number(line, m.start())
        and not _in_number_run(line, m.start(), m.end())
    ]
    for match in _IPV6_CANDIDATE.finditer(line):
        candidate = match.group(1)
        if candidate.strip(":") == "":
            continue  # "::" alone is not an address worth reporting
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        if not _plausible_ipv6(candidate):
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
        if len(low.split(".")) == 2 and not before.endswith(("://", "@")):
            continue  # a bare `ngrok.io` in a list of domain suffixes is data; a tunnel is used as `name.ngrok.io` or a URL
        for pattern in lowered:
            if re.search(r"(?:^|[.\-_])" + re.escape(pattern), low):  # the name starts a label
                hits.append(Hit(match.start(), match.start() + len(token), {"pattern": pattern, "host": low}))
                break
    return hits


def _credential_in(pattern: str, literal: str) -> bool:
    """A path pattern counts as a substring; a bare name (`Cookies`) only as a whole path part."""
    if "/" in pattern or pattern.startswith("~"):
        return pattern in literal
    return re.search(r"(?:^|/)" + re.escape(pattern) + r"(?:$|/)", literal) is not None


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
            if _credential_in(pattern, literal):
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
            add("invisible_unicode", invisible_severity(line.text, invisible), [first] * len(invisible),
                render_invisible(line.text, first.start))
        add("encoded_blob", "low", blob_hits(line.text, settings.min_blob_decoded_bytes))
        if executable:
            add("external_url", "low", visible(url_hits(line.text, allowed)))
            addresses = [h for h in visible(ip_hits(line.text)) if not _in_comment_prose(line.text, h.start)]
            ip_severity: Severity = "medium"
            if addresses and all(_is_loopback(h.extra["address"]) for h in addresses):
                # Still a raw_ip signal, but marked: a loopback address cannot be an outside destination.
                addresses[0] = Hit(addresses[0].start, addresses[0].end, {**addresses[0].extra, "loopback_only": True})
            if addresses and all(is_local_address(h.extra["address"]) for h in addresses):
                ip_severity = "low"  # no outside destination on this line
            add("raw_ip", ip_severity, addresses)
        add("tunnel_service", "medium", tunnel_hits(line.text, tunnels))
        add("credential_path", "low", credential_hits(line.text, credentials))
    return signals


# A child-process call is a capability, not evidence: language servers and formatters start tools every day.
# It is medium only when the call's own arguments carry a marker of downloading or running something from a
# shell. The arguments are read up to the closing bracket (at most CALL_ARGUMENT_CHARS characters).
CALL_ARGUMENT_CHARS = 600
_SHELL_MARKER = re.compile(
    r"\b(?:curl|wget|powershell|pwsh|certutil|mshta|bitsadmin|regsvr32|rundll32|invoke-webrequest|"
    r"invoke-expression|iex|encodedcommand|base64|atob)\b"
    r"|\bcmd(?:\.exe)?[\"'`,\s\[]+/[ck]\b"
    r"|\b(?:ba|z)?sh[\"'`,\s\[]+-c\b"
    r"|\|\s*(?:ba|z)?sh\b"
    r"|\bchmod\s+\+x\b"
    r"|\bshell\s*:\s*true\b"
    r"|https?://"
    r"|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])",
    re.IGNORECASE,
)


def call_arguments(text: str, end: int) -> str:
    """The text inside the brackets that follow `end`, or "" when no bracket follows. Quotes are respected."""
    i = end
    while i < len(text) and text[i] in " \t":
        i += 1
    if i >= len(text) or text[i] != "(":
        return ""
    depth, quote, j = 0, "", i
    limit = min(len(text), i + CALL_ARGUMENT_CHARS)
    while j < limit:
        char = text[j]
        if quote:
            if char == "\\":
                j += 1
            elif char == quote:
                quote = ""
        elif char in _QUOTES:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[i + 1 : j]
        j += 1
    return text[i + 1 : limit]


def _child_process_signals(file: _File) -> list[Signal]:
    per_line: dict[int, list[Hit]] = {}
    dangerous: set[int] = set()
    for name, start, end in find_child_process_call_spans(file.text):
        if file.in_comment(start):
            continue
        where = file.locate(start)
        if where is None:
            continue
        number, col = where
        per_line.setdefault(number, []).append(Hit(col, col + (end - start), {"function": name}))
        if _SHELL_MARKER.search(call_arguments(file.text, end - 1)):  # the span ends just after the bracket
            dangerous.add(number)
    signals = []
    for number, hits in sorted(per_line.items()):
        severity: Severity = "medium" if number in dangerous else "low"
        first = Hit(hits[0].start, hits[0].end, {**hits[0].extra, "shell_or_download_marker": number in dangerous})
        signals.append(_build_signal(file, number, "child_process", severity, first, len(hits)))
    return signals


# A reader of stored credentials next to something that can send data out is the shape of a stealer.
CREDENTIAL_NETWORK_LINES = 5
_NETWORK_TYPES = ("external_url", "raw_ip", "tunnel_service")


def credential_network_signals(file: _File, found: list[Signal]) -> list[Signal]:
    """One medium signal per credential path that has a network signal within CREDENTIAL_NETWORK_LINES lines.

    A raw_ip signal that is only local (low) is not a network destination and does not count."""
    network = [s for s in found if s.signal_type in _NETWORK_TYPES and s.line_number is not None
               and not (s.signal_type == "raw_ip" and s.severity == "low")]
    out: list[Signal] = []
    for credential in (s for s in found if s.signal_type == "credential_path" and s.line_number is not None):
        near = [n for n in network if abs(n.line_number - credential.line_number) <= CREDENTIAL_NETWORK_LINES]  # type: ignore[operator]
        if not near:
            continue
        other = min(near, key=lambda n: (abs(n.line_number - credential.line_number), n.line_number))  # type: ignore[operator]
        extra = {**credential.extra, "network_signal": other.signal_type, "network_line": other.line_number}
        out.append(Signal("credential_near_network", "medium", file.path, credential.line_number,
                          credential.evidence_text, extra))
    return out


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
        found.extend(credential_network_signals(file, found))
        found.sort(key=lambda s: (s.line_number or 0, s.signal_type))
        signals.extend(found)
    theme = theme_with_code(manifest, files, signals)
    if theme is not None:
        signals.append(theme)
    return signals
