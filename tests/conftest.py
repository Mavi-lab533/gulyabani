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


def _block_real_llm_providers() -> None:
    """Make every real provider in the default table fail loudly, so no test can reach a real AI.

    Done once for the whole test run (a per-test fixture would trip Hypothesis health checks).
    """
    from gulyabani import ai_adapter

    def blocked(name: str):  # type: ignore[no-untyped-def]
        def factory(settings):  # type: ignore[no-untyped-def]
            raise AssertionError(f"A test tried to use the real '{name}' provider.")

        return factory

    for name in list(ai_adapter.DEFAULT_PROVIDERS):
        ai_adapter.DEFAULT_PROVIDERS[name] = blocked(name)


def pytest_configure(config) -> None:
    _block_real_llm_providers()
    config.addinivalue_line(
        "markers", "integration: slower tests that exercise several modules together"
    )
