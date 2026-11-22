"""A fake Open VSX, Marketplace and malicious-list server for end-to-end tests (task 19.2).

It is an `httpx.MockTransport` handler: no socket is ever opened. It serves:
- extension metadata (the recorded `openvsx_extension.json`, adjusted per scenario),
- `.sha256` files and `.vsix` bytes,
- the synthetic malicious list,
- the recorded Marketplace response (for the extensions that were given one),
- an empty popular-extensions search.

Any other URL is recorded in `unexpected` and raises AssertionError, so a test fails if the code reaches
for an address nobody planned for.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from gulyabani.config import Settings
from gulyabani.ingester import SafeHttp
from gulyabani.malicious_list import MALICIOUS_LIST_URL
from tests.scenarios import API, derive_version_metadata

FIXTURES = Path(__file__).parent.parent / "fixtures"
MARKETPLACE_URL = "https://marketplace.visualstudio.com/_apis/public/gallery"
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def recorded_marketplace() -> dict[str, Any]:
    return json.loads((FIXTURES / "marketplace_response.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def synthetic_malicious_list() -> list[str]:
    return list(json.loads((FIXTURES / "malicious_list.json").read_text(encoding="utf-8"))["malicious"])


@dataclass
class _Published:
    metadata: dict[str, Any]
    vsix: bytes
    sha_override: str | None = None


@dataclass
class FakeOpenVsx:
    """The whole outside world of one test."""

    malicious: list[str] = field(default_factory=synthetic_malicious_list)
    list_status: int = 200  # any other status makes the malicious-list download fail
    marketplace: dict[str, dict[str, Any]] = field(default_factory=dict)  # extension id -> response
    popular: list[dict[str, Any]] = field(default_factory=list)
    requests: list[tuple[str, str]] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    _versions: dict[tuple[str, str], dict[str, _Published]] = field(default_factory=dict)
    _latest: dict[tuple[str, str], str] = field(default_factory=dict)

    # --- setting the stage ---------------------------------------------------------------------------------------

    def publish(self, metadata: dict[str, Any], target: bytes, prior: bytes | None = None) -> str:
        """Publish the target version (and the prior version when `prior` bytes are given). Returns `ns.name`."""
        ns, name, version = metadata["namespace"], metadata["name"], metadata["version"]
        versions = self._versions.setdefault((ns, name), {})
        versions[version] = _Published(copy.deepcopy(metadata), target)
        if prior is not None:
            earlier = self.prior_version_of(metadata)
            versions[earlier] = _Published(derive_version_metadata(metadata, earlier), prior)
        self._latest[(ns, name)] = version
        return f"{ns}.{name}"

    @staticmethod
    def prior_version_of(metadata: dict[str, Any]) -> str:
        others = [v for v in metadata["allVersions"] if _SEMVER.match(v) and v != metadata["version"]]
        if not others:
            raise ValueError("The metadata lists no earlier version.")
        return max(others, key=lambda v: tuple(int(p) for p in v.split(".")))

    def corrupt_sha(self, namespace: str, name: str, version: str) -> None:
        """Make the published SHA-256 differ from the archive, as if the download were damaged."""
        self._versions[(namespace, name)][version].sha_override = "0" * 64

    # --- looking back --------------------------------------------------------------------------------------------

    def count(self, fragment: str) -> int:
        return sum(1 for _, url in self.requests if fragment in url)

    def downloads(self) -> list[str]:
        return [url for _, url in self.requests if url.endswith(".vsix")]

    # --- the transport ---------------------------------------------------------------------------------------------

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests.append((request.method, url))
        if url == MALICIOUS_LIST_URL:
            if self.list_status != 200:
                return httpx.Response(self.list_status)
            return httpx.Response(200, json={"malicious": self.malicious, "deprecated": {}})
        if url == f"{MARKETPLACE_URL}/extensionquery" and request.method == "POST":
            return self._marketplace(request)
        if url.startswith(f"{API}/") and request.method == "GET":
            response = self._open_vsx(url[len(API) + 1 :].split("?", 1)[0].split("/"))
            if response is not None:
                return response
        self.unexpected.append(f"{request.method} {url}")
        raise AssertionError(f"The fake server got an unexpected request: {request.method} {url}")

    def _marketplace(self, request: httpx.Request) -> httpx.Response:
        wanted = json.loads(request.content)["filters"][0]["criteria"][0]["value"]
        return httpx.Response(200, json=self.marketplace.get(wanted, {"results": [{"extensions": []}]}))

    def _open_vsx(self, parts: list[str]) -> httpx.Response | None:
        if parts[:2] == ["-", "search"]:
            return httpx.Response(200, json={"extensions": self.popular})
        if len(parts) == 2:  # the extension itself: its latest version
            latest = self._latest.get((parts[0], parts[1]))
            if latest is None:
                return httpx.Response(404)
            return httpx.Response(200, json=self._versions[(parts[0], parts[1])][latest].metadata)
        if len(parts) == 3:  # one version
            published = self._versions.get((parts[0], parts[1]), {}).get(parts[2])
            return httpx.Response(200, json=published.metadata) if published else httpx.Response(404)
        if len(parts) == 5 and parts[3] == "file":  # an archive or its hash
            return self._file(parts)
        return None

    def _file(self, parts: list[str]) -> httpx.Response | None:
        ns, name, version, _, filename = parts
        published = self._versions.get((ns, name), {}).get(version)
        if published is None or not filename.startswith(f"{ns}.{name}-{version}."):
            return None
        if filename.endswith(".vsix"):
            return httpx.Response(200, content=published.vsix)
        if filename.endswith(".sha256"):
            digest = published.sha_override or hashlib.sha256(published.vsix).hexdigest()
            return httpx.Response(200, text=f"{digest}  {filename.removesuffix('.sha256')}.vsix\n")
        return None

    def http_factory(self) -> Callable[[Settings], SafeHttp]:
        """A factory for `PipelineDeps.http_factory`: a SafeHttp whose only network is this fake."""

        def factory(settings: Settings) -> SafeHttp:
            return SafeHttp(settings, httpx.MockTransport(self.handle), resolver=lambda host: ["8.8.8.8"], sleep=lambda s: None)

        return factory
