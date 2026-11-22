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


def pytest_configure(config) -> None:
    _block_real_llm_providers()
    _block_real_network()
    config.addinivalue_line(
        "markers", "integration: slower tests that exercise several modules together"
    )
