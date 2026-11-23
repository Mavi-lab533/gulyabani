"""Safety checks on whole runs (task 19.9).

While every scenario is scanned (Stage 1 and the Stage 2 path), nothing may start a process, evaluate
text from an archive, extract an archive to disk, or write a file outside the temporary database folder.
The suite also never builds a real HTTP transport, opens a real network connection, or constructs a real
AI client.
"""

from __future__ import annotations

import builtins
import io
import os
import socket
import subprocess
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from gulyabani import ai_adapter
from gulyabani.ai_adapter import AIAdapterTimeoutError
from tests.e2e import prepare
from tests.helpers.replay_adapter import ReplayAdapter
from tests.scenarios import SCENARIOS

pytestmark = pytest.mark.integration

# Text that exists only inside the synthetic archives. If it reaches eval or exec, extension code is being run.
ARCHIVE_TEXT = (
    "beacon.example.invalid", "echo synthetic", "child_process", "ignore previous instructions",
    "127.0.0.1:9", "UNTRUSTED EXTENSION DATA", "example.invalid/collect", "process.env.SETTING",
)
WRITE_MODES = set("wax+")


def _text_of(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="ignore")
    return ""


def _forbid(name: str, calls: list[str]) -> Callable[..., Any]:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        calls.append(name)
        raise AssertionError(f"{name} was called during a scan")

    return refuse


def _guard_code(name: str, real: Callable[..., Any], calls: list[str]) -> Callable[..., Any]:
    def guarded(source: Any, *args: Any, **kwargs: Any) -> Any:
        text = _text_of(source)
        if any(marker in text for marker in ARCHIVE_TEXT):
            calls.append(f"{name}(archive content)")
            raise AssertionError(f"{name} was called with archive content")
        return real(source, *args, **kwargs)

    return guarded


def _inside(path: Any, folder: Path) -> bool:
    if isinstance(path, int):  # an open file descriptor
        return True
    try:
        return Path(os.fspath(path)).resolve().is_relative_to(folder.resolve())
    except (TypeError, ValueError, OSError):
        return False


def install_guards(monkeypatch: pytest.MonkeyPatch, allowed_folder: Path) -> list[str]:
    """Patch the dangerous calls. The returned list collects every refused call."""
    calls: list[str] = []
    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, _forbid(f"subprocess.{name}", calls))
    for name in ("system", "popen"):
        monkeypatch.setattr(os, name, _forbid(f"os.{name}", calls))
    monkeypatch.setattr(builtins, "eval", _guard_code("eval", builtins.eval, calls))
    monkeypatch.setattr(builtins, "exec", _guard_code("exec", builtins.exec, calls))
    for name in ("extract", "extractall"):
        monkeypatch.setattr(zipfile.ZipFile, name, _forbid(f"ZipFile.{name}", calls))
    for name in ("mkstemp", "mkdtemp", "NamedTemporaryFile", "TemporaryDirectory", "TemporaryFile"):
        monkeypatch.setattr(tempfile, name, _forbid(f"tempfile.{name}", calls))

    real_open = builtins.open

    def guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if WRITE_MODES & set(mode) and not _inside(file, allowed_folder):
            calls.append(f"open({file!s}, {mode!r})")
            raise AssertionError(f"A file outside the temporary folder was opened for writing: {file}")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(io, "open", guarded_open)
    real_mkdir = os.mkdir

    def guarded_mkdir(path: Any, *args: Any, **kwargs: Any) -> Any:
        if not _inside(path, allowed_folder):
            calls.append(f"mkdir({path!s})")
            raise AssertionError(f"A folder outside the temporary folder was created: {path}")
        return real_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", guarded_mkdir)
    return calls


def spy_on_ai_clients(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    built: list[str] = []
    for module_name, class_name in (("openai", "OpenAI"), ("anthropic", "Anthropic")):
        module = pytest.importorskip(module_name)
        original = getattr(module, class_name)

        def make(name: str = f"{module_name}.{class_name}", real: Any = original) -> Callable[..., Any]:
            def construct(*args: Any, **kwargs: Any) -> Any:
                built.append(name)
                raise AssertionError(f"A real AI client was constructed: {name}")

            return construct

        monkeypatch.setattr(module, class_name, make())
    return built


@pytest.mark.parametrize("stage", ["stage1", "stage2"])
def test_scanning_every_scenario_runs_no_code_and_writes_only_to_the_temporary_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    runs = {}
    for name in sorted(SCENARIOS):  # build everything first: building uses the file system and make_vsix
        adapter = ReplayAdapter([AIAdapterTimeoutError("scripted")]) if stage == "stage2" else None
        runs[name] = prepare(tmp_path / name, name, adapter=adapter)
    clients = spy_on_ai_clients(monkeypatch)  # imports the AI libraries before the guards go in
    calls = install_guards(monkeypatch, tmp_path)
    cards = {name: run.scan(no_ai=stage == "stage1") for name, run in runs.items()}
    assert calls == [] and clients == []
    assert set(cards) == set(SCENARIOS)
    assert all(run.server.unexpected == [] for run in runs.values())
    unreadable = {  # all "could not be checked"; coverage_entry_unread since Req 21.5(b)
        "oversized", "malformed", "binary_only", "unreadable_text", "coverage_clean", "coverage_entry_unread",
    }
    for name, card in cards.items():
        assert (card.verdict.verdict == "unscanned") == (name in unreadable), name
    if stage == "stage2":
        assert any(card.ai_unavailable for card in cards.values())  # the scripted AI failed, safely


def test_the_guards_themselves_catch_what_they_are_meant_to_catch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = install_guards(monkeypatch, tmp_path)
    with pytest.raises(AssertionError):
        subprocess.run(["echo", "x"], check=False)
    with pytest.raises(AssertionError):
        os.system("echo x")
    with pytest.raises(AssertionError):
        eval("1 + 1  # child_process")
    with pytest.raises(AssertionError):
        exec("x = 'beacon.example.invalid'")
    assert eval("1 + 1") == 2  # ordinary code is not blocked
    with pytest.raises(AssertionError):
        open(tmp_path.parent / "outside.txt", "w")
    with pytest.raises(AssertionError):
        zipfile.ZipFile(io.BytesIO(), "w").extractall(tmp_path)
    with pytest.raises(AssertionError):
        tempfile.mkdtemp()
    with open(tmp_path / "inside.txt", "w") as handle:  # a write inside the folder is allowed
        handle.write("ok")
    assert len(calls) >= 7


# --- no real network and no real AI, for the whole suite ------------------------------------------------------------------------------------------


def test_a_real_http_transport_cannot_be_built_in_any_test() -> None:
    with pytest.raises(AssertionError, match="real HTTP transport"):
        httpx.HTTPTransport()
    with pytest.raises(AssertionError, match="real HTTP transport"):
        httpx.Client()  # would build the default transport


def test_a_connection_to_an_outside_address_is_refused_before_anything_is_sent() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(AssertionError, match="real network connection"):
            sock.connect(("93.184.216.34", 80))
        with pytest.raises(AssertionError, match="real network connection"):
            sock.connect_ex(("example.com", 80))
    finally:
        sock.close()


def test_the_real_ai_providers_are_replaced_by_failing_stubs() -> None:
    for name, factory in ai_adapter.DEFAULT_PROVIDERS.items():
        with pytest.raises(AssertionError, match="real"):
            factory(None)  # type: ignore[arg-type]


def test_no_real_ai_client_is_constructed_through_the_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.helpers.replay_adapter import FakeProvider, fake_settings

    built = spy_on_ai_clients(monkeypatch)
    provider = FakeProvider(['{"verdict": "clean", "confidence": 0.5, "reasons": [], "citations": []}'])
    adapter = ai_adapter.AIAdapter(fake_settings(), providers={"fake": provider.factory()})
    schema = {"type": "object"}
    assert adapter.call("system", "user", schema, 10)["verdict"] == "clean" and built == []
