"""Stage 1 checks on odd files and odd archive entries (task 24.4).

Signals:
- `svg_active_content`: an SVG file (read as text, never rendered) holds a script element, a
  `javascript:` URL, an event handler, a foreignObject, or a reference to an outside address.
  One signal per line, with the line number and the clipped line as evidence.
- `disguised_file`: a file whose name says one thing but whose first bytes say another: a Windows,
  Linux or macOS program, a `#!` script or a ZIP archive under an image, font or text name, or plain
  text under an image or font name. The evidence names the file and the detected type; the first
  bytes are kept as hex in `extra["byte_evidence"]`.
- `duplicate_entry`: the same name appears more than once in the archive. Every copy is read (see
  archive_reader.py); the evidence names the entry and the names the earlier copies were read as.
- `unsafe_archive_path`: an entry name with `../`, an absolute path or a drive letter.
- `symlink_entry`: a symbolic link entry, with its target text.

Nothing here runs, renders, extracts or follows anything. Files are read as bytes or text in memory.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The magic-byte table is short: PE, ELF, Mach-O, `#!`, ZIP, and the common image and font headers.
  A disguised type that is not in the table is not found.
- A native program without a file extension, or with one that names no image, font or text type (`python3.14`,
  `Tool.Worker`), is not flagged as disguised (its name claims nothing).
- SVG matching is line by line, like the other rules; a script tag split over lines is still found
  by its opening `<script`, but an event handler split from its tag is not.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import PurePosixPath

from gulyabani.archive_reader import IMAGE_FONT_EXTENSIONS, TEXT_EXTENSIONS, extension_of
from gulyabani.models import ArchiveContents, Severity, Signal
from gulyabani.quotes import clip_head, clip_window

EVIDENCE_MAX_CHARS = 200
BYTE_EVIDENCE_COUNT = 8

NATIVE_EXTENSIONS = frozenset({".exe", ".dll", ".node", ".so", ".dylib", ".bin", ".o", ".a", ".pyd", ".sys", ".wasm", ".bare"})
SCRIPT_OK_EXTENSIONS = frozenset({"", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".pl", ".rb",
                                  ".php", ".ps1", ".command"})
ARCHIVE_OK_EXTENSIONS = frozenset({".zip", ".vsix", ".jar", ".nupkg", ".whl", ".docx", ".xlsx", ".pptx", ".odt",
                                   ".apk", ".xpi", ".crx", ".epub"})
# Headers of the image and font types; a file of these types that starts with none of them is checked
# for plain text. ".eot" and ".tif" are left out: their headers are not fixed at the start.
IMAGE_FONT_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".bmp": (b"BM",),
    ".ico": (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"),
    ".webp": (b"RIFF",),
    ".woff": (b"wOFF",), ".woff2": (b"wOF2",),
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO"), ".otf": (b"OTTO", b"\x00\x01\x00\x00"),
}

WINDOWS_PROGRAM = "Windows program (PE)"
LINUX_PROGRAM = "Linux program (ELF)"
MACOS_PROGRAM = "macOS program (Mach-O)"
MACOS_UNIVERSAL = "macOS universal program or Java class file"
SCRIPT = "script (starts with #!)"
ZIP_ARCHIVE = "ZIP archive"
PLAIN_TEXT = "plain text, not an image"
NATIVE_TYPES = (WINDOWS_PROGRAM, LINUX_PROGRAM, MACOS_PROGRAM, MACOS_UNIVERSAL)


@dataclass(frozen=True)
class _SvgRule:
    what: str
    pattern: re.Pattern[str]
    severity: Severity


SVG_RULES: tuple[_SvgRule, ...] = (
    _SvgRule("script element", re.compile(r"<\s*script\b", re.IGNORECASE), "medium"),
    _SvgRule("javascript: URL", re.compile(r"javascript\s*:", re.IGNORECASE), "medium"),
    _SvgRule("event handler", re.compile(r"\son[a-z]+\s*=", re.IGNORECASE), "medium"),
    _SvgRule("foreignObject element", re.compile(r"<\s*foreignObject\b", re.IGNORECASE), "medium"),
    _SvgRule("external reference", re.compile(
        r"(?:xlink:)?href\s*=\s*[\"']\s*(?:https?:)?//|url\(\s*[\"']?\s*(?:https?:)?//|@import\b", re.IGNORECASE), "low"),
)


# --- disguised files ------------------------------------------------------------------------------------------


def _is_pe(data: bytes) -> bool:
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return False
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    return data[offset : offset + 4] == b"PE\x00\x00"


def detect_type(data: bytes) -> str | None:
    """What the first bytes say the file is, from a short fixed table, or None."""
    if _is_pe(data):
        return WINDOWS_PROGRAM
    if data.startswith(b"\x7fELF"):
        return LINUX_PROGRAM
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return MACOS_PROGRAM
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return MACOS_UNIVERSAL
    if data.startswith(b"#!"):
        return SCRIPT
    if data.startswith(b"PK\x03\x04"):
        return ZIP_ARCHIVE
    return None


def _looks_like_text(data: bytes) -> bool:
    if not data.strip():
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(c.isprintable() or c in "\t\r\n" for c in text)


def _raw(archive: ArchiveContents, path: str) -> bytes:
    content = archive.entries[path].content
    return content.encode("utf-8") if isinstance(content, str) else content


def _claimed(ext: str) -> str:
    return f'a "{ext}" file' if ext else "a file with no extension"


def disguised_type(path: str, data: bytes) -> str | None:
    """The detected type when it contradicts the file name, or None."""
    ext = extension_of(path)
    name = PurePosixPath(path).name
    found = detect_type(data)
    if found in NATIVE_TYPES:
        # Flagged only under a name that claims an image, a font or text. A version suffix (`python3.14`) or a word
        # (`Tool.Worker`) claims no type, so a program under such a name is just a program (live-window review, 2026-11-30).
        claims_other = ext in IMAGE_FONT_EXTENSIONS or ext in TEXT_EXTENSIONS
        return found if claims_other and ext not in NATIVE_EXTENSIONS and ".so." not in name else None
    if found == SCRIPT:
        # A script is "disguised" only under a name that claims text, an image or a font. A data file with its own
        # odd extension can start with `#!` (cspell dictionaries start with `#!/usr/bin/env cspell-trie`).
        claims_other = ext in IMAGE_FONT_EXTENSIONS or ext in TEXT_EXTENSIONS
        return found if ext not in SCRIPT_OK_EXTENSIONS and claims_other else None
    if found == ZIP_ARCHIVE:
        return found if ext in IMAGE_FONT_EXTENSIONS or ext in TEXT_EXTENSIONS else None
    magic = IMAGE_FONT_MAGIC.get(ext)
    if magic is not None and not data.startswith(magic) and _looks_like_text(data):
        return PLAIN_TEXT
    return None


def disguised_signals(archive: ArchiveContents) -> list[Signal]:
    signals: list[Signal] = []
    for path in sorted(archive.entries):
        data = _raw(archive, path)
        found = disguised_type(path, data)
        if found is None:
            continue
        hex_bytes = " ".join(f"{b:02X}" for b in data[:BYTE_EVIDENCE_COUNT])
        severity: Severity = "high" if found in NATIVE_TYPES else "medium"
        text = f"{path}: the name says {_claimed(extension_of(path))}, but the content starts like a {found}."
        signals.append(Signal("disguised_file", severity, path, None, clip_head(text, EVIDENCE_MAX_CHARS),
                              {"detected": found, "byte_evidence": hex_bytes}))
    return signals


# --- SVG ----------------------------------------------------------------------------------------------------


def svg_signals(archive: ArchiveContents) -> list[Signal]:
    signals: list[Signal] = []
    for path in sorted(archive.entries):
        if extension_of(path) != ".svg" or not archive.entries[path].is_text:
            continue
        for line in archive.view(path).lines:
            hits = sorted(
                ((m.start(), m.end(), rule) for rule in SVG_RULES for m in rule.pattern.finditer(line.text)),
                key=lambda hit: hit[0],
            )
            if not hits:
                continue
            start, end, rule = hits[0]
            quote = clip_window(line.text, start, end, EVIDENCE_MAX_CHARS).quote
            signals.append(Signal("svg_active_content", rule.severity, path, line.number, quote,
                                  {"what": rule.what, "matches_on_line": len(hits)}))
    return signals


# --- odd entries ------------------------------------------------------------------------------------------------


def entry_signals(archive: ArchiveContents) -> list[Signal]:
    signals: list[Signal] = []
    for problem in archive.problems:
        if problem.kind == "duplicate":
            others = ", ".join(f'"{p}"' for p in problem.other_paths)
            text = (f'"{problem.path}" appears {len(problem.other_paths) + 1} times in the archive. Every copy was '
                    f'read: the last as "{problem.path}", the others as {others}.')
            signals.append(Signal("duplicate_entry", "medium", None, None, clip_head(text, EVIDENCE_MAX_CHARS),
                                  {"entry": problem.path, "read_as": [problem.path, *problem.other_paths]}))
        elif problem.kind == "unsafe_path":
            text = (f'Archive entry name "{problem.path}" is unsafe: {problem.detail}. '
                    "It was read as data, never extracted.")
            signals.append(Signal("unsafe_archive_path", "high", None, None, clip_head(text, EVIDENCE_MAX_CHARS),
                                  {"entry": problem.path, "reason": problem.detail}))
        elif problem.kind == "symlink":
            text = (f'Archive entry "{problem.path}" is a symbolic link to "{problem.detail}". '
                    "It was read as data, never followed.")
            signals.append(Signal("symlink_entry", "medium", None, None, clip_head(text, EVIDENCE_MAX_CHARS),
                                  {"entry": problem.path, "target": problem.detail}))
    return signals


def scan_archive(archive: ArchiveContents) -> list[Signal]:
    """Every odd-file and odd-entry signal, in a fixed order: entries, disguised files, SVG."""
    return [*entry_signals(archive), *disguised_signals(archive), *svg_signals(archive)]
