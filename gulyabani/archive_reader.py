"""In-memory .vsix reader.

The archive is opened from bytes with zipfile and BytesIO only. Nothing is
extracted, written to disk, or executed (Req 2.1).

Odd entries (task 24.4) are read like any other entry and recorded in
`ArchiveContents.problems`:
- A name that appears more than once: every copy is read. The last copy keeps the
  name; each earlier copy is read as `<name>.duplicate-N.<ext>`.
- An unsafe name (`../`, an absolute path, a drive letter): recorded, read as data.
- A symbolic link entry: recorded with its target text, read as data, never followed.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import PurePosixPath
from typing import Literal

from gulyabani.models import ArchiveContents, ArchiveEntry, EntryProblem, GulyabaniError

MANIFEST_PATH = "extension/package.json"
DEFAULT_MAX_TEXT_FILE_BYTES = 5_242_880

# Req 2.2: entries with these extensions are decoded as UTF-8 text.
TEXT_EXTENSIONS = frozenset(
    {
        ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json", ".html", ".css",
        ".md", ".txt", ".xml", ".yml", ".yaml", ".sh", ".ps1", ".py",
        ".svg",  # task 24.4: SVG is text that can hold script; it is read as text, never rendered
    }
)
# Req 3.1: image and font files are never reported as unread. SVG is not in this list: it is text.
IMAGE_FONT_EXTENSIONS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
    }
)
# Req 2.2: native binary extensions. Entries with these extensions are never read as text.
# (The similar sets in filter/fingerprint.py and filter/archive_shape.py are separate on purpose.)
NATIVE_BINARY_EXTENSIONS = frozenset({".exe", ".dll", ".node", ".wasm", ".so", ".dylib"})
# Files added by the VSIX packager, not by the extension author.
PACKAGING_FILES = frozenset({"extension.vsixmanifest", "[Content_Types].xml"})

DEFAULT_MAX_UNPACKED_BYTES = 500 * 1024 * 1024  # 500 MB

ErrorKind = Literal["not_a_zip", "manifest_missing", "manifest_unparseable", "too_large"]
UnreadReason = Literal["binary", "too_large", "undecodable"]


class ArchiveReadError(GulyabaniError):
    """The archive cannot be read. `kind` is machine-readable, `description` is plain English."""

    def __init__(self, kind: ErrorKind, description: str) -> None:
        super().__init__(description)
        self.kind = kind
        self.description = description


def extension_of(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def is_text_path(path: str) -> bool:
    return extension_of(path) in TEXT_EXTENSIONS


def _kept_as_bytes(path: str, data: bytes, max_text_file_bytes: int) -> bool:
    """True when an entry without a known text extension must not be read as text."""
    if extension_of(path) in IMAGE_FONT_EXTENSIONS | NATIVE_BINARY_EXTENSIONS:
        return True
    return len(data) > max_text_file_bytes or b"\x00" in data


def _decode(path: str, data: bytes, max_text_file_bytes: int) -> str | bytes:
    """Decode an entry as UTF-8 text, or keep it as bytes if it is binary, too large or not UTF-8.

    A known text extension is always tried (a NUL byte is allowed). Any other entry is read as
    text only if it is not an image, font or native binary, is within the size cap, has no NUL
    byte and is valid UTF-8.
    """
    if is_text_path(path):
        if len(data) > max_text_file_bytes:
            return data
    elif _kept_as_bytes(path, data, max_text_file_bytes):
        return data
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data


def _check_manifest(archive: zipfile.ZipFile) -> None:
    try:
        data = archive.read(MANIFEST_PATH)
    except KeyError:
        raise ArchiveReadError(
            "manifest_missing", f"The archive has no {MANIFEST_PATH}, so it is not a valid extension."
        ) from None
    try:
        manifest = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        manifest = None
    if not isinstance(manifest, dict):
        raise ArchiveReadError(
            "manifest_unparseable", f"The archive's {MANIFEST_PATH} is not a valid JSON object."
        )


def _check_unpacked_size(archive: zipfile.ZipFile, max_unpacked_bytes: int) -> None:
    """Refuse archives whose files add up to more than the cap once unpacked ("zip bombs").

    Uses the sizes in the ZIP directory, before anything is unpacked. zipfile
    never returns more bytes for an entry than its recorded size (a mismatch
    fails the CRC check), so the recorded total bounds the memory used.
    """
    total = sum(info.file_size for info in archive.infolist())
    if total > max_unpacked_bytes:
        raise ArchiveReadError(
            "too_large",
            f"The archive unpacks to {total} bytes, over the {max_unpacked_bytes}-byte limit.",
        )


def read_archive(
    raw_bytes: bytes,
    *,
    max_text_file_bytes: int = DEFAULT_MAX_TEXT_FILE_BYTES,
    max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES,
) -> ArchiveContents:
    """Read a .vsix entirely in memory. Raises ArchiveReadError for broken archives.

    The unpacked-size cap and then the manifest are checked before any other
    entry is read. Over the cap, the error kind is "too_large" (never clean).
    """
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as archive:
            _check_unpacked_size(archive, max_unpacked_bytes)
            _check_manifest(archive)
            entries: dict[str, ArchiveEntry] = {}
            problems: list[EntryProblem] = []
            files = [info for info in archive.infolist() if not info.is_dir()]
            keys = _entry_keys(files)
            for info, key in zip(files, keys, strict=True):
                data = archive.read(info)
                # A symbolic link's content is only its target text. It stays raw bytes, never decoded.
                content = data if _is_symlink(info) else _decode(key, data, max_text_file_bytes)
                entries[key] = ArchiveEntry(key, content)
                problems += _name_problems(info, data)
            problems += _duplicate_problems(files, keys)
    except ArchiveReadError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError,
            ValueError, EOFError, OSError) as exc:
        raise ArchiveReadError(
            "not_a_zip", f"The file could not be opened as a ZIP archive: {exc}"
        ) from None
    return ArchiveContents(entries=entries, raw_bytes=raw_bytes, size_bytes=len(raw_bytes), problems=problems)


# --- odd entry names (task 24.4) --------------------------------------------------------------------

_DRIVE = re.compile(r"^[A-Za-z]:")
SYMLINK_MODE = 0o120000


def duplicate_name(path: str, copy: int, taken: set[str]) -> str:
    """The name an earlier copy of a duplicate entry is read as: `main.js` -> `main.duplicate-1.js`."""
    parent, _, name = path.rpartition("/")
    stem, dot, suffix = name.partition(".") if not name.startswith(".") else (name, "", "")
    base = f"{stem}.duplicate-{copy}{dot}{suffix}"
    candidate = f"{parent}/{base}" if parent else base
    while candidate in taken:  # a real file already has that name
        copy += 1000
        base = f"{stem}.duplicate-{copy}{dot}{suffix}"
        candidate = f"{parent}/{base}" if parent else base
    return candidate


def _entry_keys(files: list[zipfile.ZipInfo]) -> list[str]:
    """One unique key per entry. The last copy of a name keeps the name (that copy wins when the
    archive is unpacked); every earlier copy is read under a `.duplicate-N` name, so no copy is skipped."""
    total: dict[str, int] = {}
    for info in files:
        total[info.filename] = total.get(info.filename, 0) + 1
    taken = set(total)
    seen: dict[str, int] = {}
    keys: list[str] = []
    for info in files:
        name = info.filename
        seen[name] = seen.get(name, 0) + 1
        if seen[name] == total[name]:
            keys.append(name)
        else:
            key = duplicate_name(name, seen[name], taken)
            taken.add(key)
            keys.append(key)
    return keys


def unsafe_path_reason(name: str) -> str | None:
    """Why an entry name could escape the extension folder, or None when it is safe."""
    if name.startswith(("/", "\\")):
        return "absolute path"
    if _DRIVE.match(name):
        return "Windows drive path"
    if ".." in re.split(r"[\\/]", name):
        return "climbs out of its folder (../)"
    return None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return (info.external_attr >> 16) & 0o170000 == SYMLINK_MODE


def _name_problems(info: zipfile.ZipInfo, data: bytes) -> list[EntryProblem]:
    """Unsafe names and symbolic links. The names are only recorded; nothing is extracted or followed."""
    found: list[EntryProblem] = []
    for name in dict.fromkeys((info.orig_filename, info.filename)):
        reason = unsafe_path_reason(name)
        if reason is not None:
            found.append(EntryProblem("unsafe_path", name, reason))
            break
    if _is_symlink(info):
        target = data[:200].decode("utf-8", errors="replace")
        found.append(EntryProblem("symlink", info.filename, target))
    return found


def _duplicate_problems(files: list[zipfile.ZipInfo], keys: list[str]) -> list[EntryProblem]:
    copies: dict[str, list[str]] = {}
    for info, key in zip(files, keys, strict=True):
        copies.setdefault(info.filename, []).append(key)
    return [
        EntryProblem("duplicate", name, f"{len(read_as)} copies", [k for k in read_as if k != name])
        for name, read_as in copies.items() if len(read_as) > 1
    ]


def unread_reason(
    path: str, entry: ArchiveEntry, max_text_file_bytes: int = DEFAULT_MAX_TEXT_FILE_BYTES
) -> UnreadReason | None:
    """Why an entry was not read as text, or None if it was read (or is an image/font)."""
    if entry.is_text:
        return None
    if is_text_path(path):
        return "too_large" if len(entry.content) > max_text_file_bytes else "undecodable"
    if extension_of(path) in IMAGE_FONT_EXTENSIONS:
        return None
    if extension_of(path) in NATIVE_BINARY_EXTENSIONS or b"\x00" in entry.content:
        return "binary"  # an oversized file with a NUL byte is binary too (NUL is checked before size)
    if len(entry.content) > max_text_file_bytes:
        return "too_large"
    return "undecodable"


def entry_size(entry: ArchiveEntry) -> int:
    """Original size of an entry in bytes (a decoded text entry is encoded back to UTF-8)."""
    return len(entry.content.encode("utf-8")) if isinstance(entry.content, str) else len(entry.content)


def _has_readable_source(archive: ArchiveContents) -> bool:
    for path, entry in archive.entries.items():
        if entry.is_text and path != MANIFEST_PATH and PurePosixPath(path).name not in PACKAGING_FILES:
            return True
    return False


def _has_unread_entry(archive: ArchiveContents) -> bool:
    return any(
        unread_reason(path, entry) is not None and PurePosixPath(path).name not in PACKAGING_FILES
        for path, entry in archive.entries.items()
    )


def unscanned_reason(
    too_large: bool,
    read_error: ArchiveReadError | None,
    archive: ArchiveContents | None,
    *,
    max_archive_size_mb: int = 50,
) -> str | None:
    """Plain-language reason the version cannot be judged, or None if it can (Req 1.9, 2.6)."""
    if too_large:
        return f"Archive too large to scan (over {max_archive_size_mb} MB)"
    if read_error is not None and read_error.kind == "too_large":
        return "Archive too large to scan (too big once unpacked)"
    if read_error is not None or archive is None:
        return "Archive could not be read"
    if _has_unread_entry(archive) and not _has_readable_source(archive):
        return "No readable source files found"
    return None
