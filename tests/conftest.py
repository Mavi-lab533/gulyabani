"""Shared test helpers and pytest configuration."""

import io
import zipfile


# Every entry gets this time, so the same files always give the same archive bytes. A plain-name
# `writestr` stamps the current time instead, and two archives built across a clock tick differ.
FIXED_ZIP_TIME = (2024, 1, 1, 0, 0, 0)


def fixed_zip_entry(path: str, compress_type: int = zipfile.ZIP_DEFLATED) -> zipfile.ZipInfo:
    """A zip entry header with a fixed time and the permissions `writestr` would give a plain name."""
    info = zipfile.ZipInfo(path, date_time=FIXED_ZIP_TIME)
    info.compress_type = compress_type
    info.external_attr = (0o40775 << 16) | 0x10 if path.endswith("/") else 0o600 << 16
    return info


def make_vsix(files: dict[str, str | bytes]) -> bytes:
    """Build a synthetic .vsix (ZIP) archive in memory.

    `files` maps an archive path (for example "extension/package.json") to its
    content. Text is stored as UTF-8. Nothing is written to disk. The result is
    deterministic: the same `files` always give the same bytes.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            archive.writestr(fixed_zip_entry(path), data)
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


LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "0.0.0.0"})  # noqa: S104


def _block_real_network() -> None:
    """No test may build a real HTTP transport or connect to a non-local address (Req 11.1, task 19.9).

    Tests give `SafeHttp` an `httpx.MockTransport`. A connection to the machine itself is still allowed,
    because asyncio uses one internally on Windows.
    """
    import socket

    import httpx

    def refuse_transport(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("A test built a real HTTP transport. Use httpx.MockTransport.")

    httpx.HTTPTransport.__init__ = refuse_transport  # type: ignore[method-assign]
    httpx.AsyncHTTPTransport.__init__ = refuse_transport  # type: ignore[method-assign]

    def guarded(original):  # type: ignore[no-untyped-def]
        def connect(self, address, *args, **kwargs):  # type: ignore[no-untyped-def]
            host = address[0] if isinstance(address, tuple) else None
            if host is not None and str(host) not in LOCAL_HOSTS:
                raise AssertionError(f"A test opened a real network connection to {host}.")
            return original(self, address, *args, **kwargs)

        return connect

    socket.socket.connect = guarded(socket.socket.connect)  # type: ignore[method-assign]
    socket.socket.connect_ex = guarded(socket.socket.connect_ex)  # type: ignore[method-assign]


def _ignore_local_env_file() -> None:
    """Tests must not read a developer's local `.env` (an API key there would switch the AI court on).

    Environment variables still work, so tests that set them with `monkeypatch` are not affected.
    """
    from gulyabani.config import Settings

    Settings.model_config["env_file"] = None


def pytest_configure(config) -> None:
    _ignore_local_env_file()
    _block_real_llm_providers()
    _block_real_network()
    config.addinivalue_line(
        "markers", "integration: slower tests that exercise several modules together"
    )
