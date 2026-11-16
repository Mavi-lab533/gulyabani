"""In-memory .vsix reader.

The archive is opened from bytes with zipfile and BytesIO only. Nothing is
extracted, written to disk, or executed (Req 2.1).
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import PurePosixPath
from typing import Literal

from gulyabani.models import ArchiveContents, ArchiveEntry, GulyabaniError

MANIFEST_PATH = "extension/package.json"
DEFAULT_MAX_TEXT_FILE_BYTES = 5_242_880

# Req 2.2: entries with these extensions are decoded as UTF-8 text.
TEXT_EXTENSIONS = frozenset(
    {
        ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json", ".html", ".css",
        ".md", ".txt", ".xml", ".yml", ".yaml", ".sh", ".ps1", ".py",
    }
)
# Req 3.1: image and font files are never reported as unread.
IMAGE_FONT_EXTENSIONS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".tif", ".tiff",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
    }
)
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


def _decode(path: str, data: bytes, max_text_file_bytes: int) -> str | bytes:
    """Decode a text-extension entry, or keep it as bytes if too large or not UTF-8."""
    if not is_text_path(path) or len(data) > max_text_file_bytes:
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
            for info in archive.infolist():
                if info.is_dir():
                    continue
                data = archive.read(info)
                entries[info.filename] = ArchiveEntry(
                    info.filename, _decode(info.filename, data, max_text_file_bytes)
                )
    except ArchiveReadError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError,
            ValueError, EOFError, OSError) as exc:
        raise ArchiveReadError(
            "not_a_zip", f"The file could not be opened as a ZIP archive: {exc}"
        ) from None
    return ArchiveContents(entries=entries, raw_bytes=raw_bytes, size_bytes=len(raw_bytes))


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
    return "binary"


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
