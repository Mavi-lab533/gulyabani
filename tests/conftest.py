"""Shared test helpers and pytest configuration."""

import io
import zipfile


def make_vsix(files: dict[str, str | bytes]) -> bytes:
    """Build a synthetic .vsix (ZIP) archive in memory.

    `files` maps an archive path (for example "extension/package.json") to its
    content. Text is stored as UTF-8. Nothing is written to disk.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            archive.writestr(path, data)
    return buffer.getvalue()


def pytest_configure(config) -> None:
    config.addinivalue_line(
        "markers", "integration: slower tests that exercise several modules together"
    )
