"""Audit findings 4a and 4b (docs/kiro-cli-audit.md): text the extension author controls is not evidence of innocence."""

from __future__ import annotations

import json
from typing import Any

import httpx

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.filter import marketplace
from gulyabani.filter.fingerprint import detect_possession
from gulyabani.ingester import SafeHttp
from gulyabani.models import ArchiveContents, Fingerprint
from gulyabani.version_diff import url_allowlist
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
EVIL = "evil.example.invalid"
DOCS = "docs.example.invalid"


def archive(homepage: str) -> ArchiveContents:
    manifest = {"name": "tool", "publisher": "acme", "version": "1.0.0", "main": "./main.js", "homepage": f"https://{homepage}/p"}
    raw = make_vsix({"extension/package.json": json.dumps(manifest), "extension/main.js": "console.log(1);\n"})
    return read_archive(raw, max_text_file_bytes=SETTINGS.max_text_file_bytes, max_unpacked_bytes=SETTINGS.max_unpacked_size_mb * 1024 * 1024)


def fingerprint(hosts: list[str]) -> Fingerprint:
    return Fingerprint(
        extension_id="acme.tool@1.0.0", network_refs=hosts, file_path_refs=[], child_process_calls=[],
        activation_events=[], has_obfuscation=False, has_native_binary=False, published_with_trusted_publishing=False,
    )


# --- 4a: the manifest's own hosts -----------------------------------------------------------------------------------


def test_a_host_the_new_version_names_itself_is_not_exempt() -> None:
    allowed = url_allowlist(archive(EVIL), prior=archive(DOCS))
    assert EVIL not in allowed


def test_a_host_the_earlier_version_already_declared_stays_exempt() -> None:
    allowed = url_allowlist(archive(DOCS), prior=archive(DOCS))
    assert DOCS in allowed


def test_a_new_homepage_that_the_extension_starts_contacting_is_a_possession_signal() -> None:
    signal = detect_possession(
        fingerprint([]), fingerprint([EVIL]), target_archive=archive(EVIL), prior_archive=archive(DOCS)
    )
    assert signal is not None and "new_network_host" in signal.extra["gained_classes"]


def test_contacting_its_long_declared_homepage_is_still_quiet() -> None:
    signal = detect_possession(
        fingerprint([]), fingerprint([DOCS]), target_archive=archive(DOCS), prior_archive=archive(DOCS)
    )
    assert signal is None


# --- 4b: a copied display name ----------------------------------------------------------------------------------------


def twin(own_name: str, own_repo: str) -> Any:
    body = {
        "results": [{"extensions": [{
            "displayName": "Real Tool", "publisher": {"publisherName": "realco"},
            "versions": [{"properties": [
                {"key": "Microsoft.VisualStudio.Services.Links.Source", "value": "https://github.com/realco/tool"}
            ]}],
        }]}]
    }
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    http = SafeHttp(SETTINGS, transport, resolver=lambda host: ["8.8.8.8"], sleep=lambda s: None)
    return marketplace.check_evil_twin("acme", "tool", False, own_name, own_repo, SETTINGS, http)


def test_copying_the_display_name_with_another_repository_is_an_evil_twin() -> None:
    outcome = twin("Real Tool", "https://github.com/fake/tool")
    assert outcome.signal is not None and outcome.signal.signal_type == "evil_twin"


def test_the_same_repository_link_still_clears_the_check() -> None:
    assert twin("Some Other Name", "https://github.com/realco/tool").signal is None
