"""Fakes for pipeline tests: a fake Open VSX, fake archives, a mock network, a scripted AI.

Nothing here touches the network or a real model.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from gulyabani.config import Settings
from gulyabani.ingester import IngestResult, SafeHttp, VersionRecord
from gulyabani.pipeline import PipelineDeps
from tests.conftest import make_vsix
from tests.test_identity import make_meta

MANIFEST = {"name": "tool", "publisher": "acme", "version": "1.0.0", "main": "./main.js"}
HARMLESS = {"extension/main.js": "console.log('hello');\n"}
RISKY = {"extension/main.js": 'const cp = require("child_process");\ncp.exec("curl " + userInput);\n'}

# A real list is never empty and the parser rejects an empty one, so the fake list always has one unrelated entry.
FIXTURE_LIST_ENTRY = "fixture.unrelated-entry"


def vsix(files: dict[str, str | bytes], manifest: dict[str, Any] | None = None) -> bytes:
    return make_vsix({"extension/package.json": json.dumps(manifest or MANIFEST), **files})


def scan_settings(tmp_path: Path, **changes: Any) -> Settings:
    values: dict[str, Any] = {"database_path": str(tmp_path / "gulyabani.db"), "network_max_retries": 1}
    return Settings(_env_file=None, **{**values, **changes})


def llm_settings(tmp_path: Path, **changes: Any) -> Settings:
    """Settings for Stage 2 tests. The key is a made-up value, never a real one."""
    return scan_settings(
        tmp_path, llm_provider="fake", llm_model="fake-model", llm_api_key="sk-test-not-a-real-key-12345", **changes
    )


def record(version: str, raw: bytes | None, *, verified: bool, too_large: bool = False) -> VersionRecord:
    meta = make_meta(version, verified=verified)
    sha = hashlib.sha256(raw).hexdigest() if raw is not None else None
    return VersionRecord(version, meta, sha, raw, unscanned_too_large=too_large)


def ingest_result(
    target_raw: bytes | None, prior_raw: bytes | None = None, *, verified: bool = True, too_large: bool = False,
    version: str = "1.0.0", prior_version: str = "0.9.0",
) -> IngestResult:
    target = record(version, target_raw, verified=verified, too_large=too_large)
    prior = record(prior_version, prior_raw, verified=verified) if prior_raw is not None else None
    return IngestResult(target.meta, target, prior)


def network(
    listed: list[str] | None = None, *, list_fails: bool = False, marketplace_status: int = 200, log: list[str] | None = None
) -> Callable[[Settings], SafeHttp]:
    """An http factory backed by a mock Open VSX list, search and Marketplace. No real connection."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if log is not None:
            log.append(url)
        if "extension-control/extensions.json" in url:
            return httpx.Response(500) if list_fails else httpx.Response(200, json={"malicious": listed or [FIXTURE_LIST_ENTRY]})
        if "/-/search" in url:
            return httpx.Response(200, json={"extensions": []})
        if "extensionquery" in url:
            if marketplace_status != 200:
                return httpx.Response(marketplace_status)
            return httpx.Response(200, json={"results": [{"extensions": []}]})
        return httpx.Response(404)

    def factory(settings: Settings) -> SafeHttp:
        return SafeHttp(settings, httpx.MockTransport(handler), resolver=lambda host: ["8.8.8.8"], sleep=lambda s: None)

    return factory


class ScriptedAdapter:
    """A fake AI that reads the prompt it gets and answers from it, so excerpt numbers always match.

    The Hunter (first call) accuses the excerpt that holds `needle` and quotes it. The Devil's
    Advocate (second call) answers `advocate_verdict` and quotes the same excerpt. Nothing is real.
    """

    def __init__(self, needle: str = "child_process", advocate_verdict: str = "malicious") -> None:
        self.needle = needle
        self.advocate_verdict = advocate_verdict
        self.calls: list[dict[str, Any]] = []

    def call(self, system_prompt: str, user_prompt: str, schema: dict[str, Any], max_tokens: int) -> dict[str, Any]:
        self.calls.append({"system_prompt": system_prompt, "user_prompt": user_prompt})
        number, quote = self._find(user_prompt)
        verdict = "malicious" if len(self.calls) == 1 else self.advocate_verdict
        return {"verdict": verdict, "confidence": 0.8, "reasons": [f"It contains `{quote}`."], "citations": [number]}

    def _find(self, prompt: str) -> tuple[int, str]:
        lines = prompt.split("\n")
        for index, line in enumerate(lines):
            match = re.match(r"^\[#(\d+)\] (?:code|sensitive|diff) ", line)
            if not match:
                continue
            for text in lines[index + 1 :]:  # the excerpt text runs up to the next blank line
                if not text:
                    break
                if self.needle in text:
                    return int(match.group(1)), text.strip()
        raise AssertionError("The scripted AI found no excerpt with the needle in its prompt.")


def forbidden_adapter(settings: Settings) -> Any:
    raise AssertionError("An AI adapter was created on a path that must not use the AI.")


def make_deps(
    target: dict[str, str | bytes] | bytes | None = None,
    prior: dict[str, str | bytes] | None = None,
    *,
    verified: bool = True,
    listed: list[str] | None = None,
    list_fails: bool = False,
    marketplace_status: int = 200,
    adapter: Any = None,
    too_large: bool = False,
    manifest: dict[str, Any] | None = None,
    log: list[str] | None = None,
    ingest_calls: list[tuple[Any, ...]] | None = None,
) -> PipelineDeps:
    raw_target = target if isinstance(target, bytes) or target is None else vsix(target, manifest)
    raw_prior = vsix(prior, manifest) if prior is not None else None
    result = ingest_result(raw_target, raw_prior, verified=verified, too_large=too_large)

    def ingest(namespace: str, name: str, version: str | None, settings: Settings, http: SafeHttp) -> IngestResult:
        if ingest_calls is not None:
            ingest_calls.append((namespace, name, version))
        return result

    return PipelineDeps(
        ingest=ingest,
        http_factory=network(listed, list_fails=list_fails, marketplace_status=marketplace_status, log=log),
        adapter_factory=(lambda settings: adapter) if adapter is not None else forbidden_adapter,
    )
