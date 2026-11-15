"""Unit tests for ingester.py. HTTP is served by httpx.MockTransport only."""

from __future__ import annotations

import copy
import hashlib
import json
import random
from pathlib import Path

import httpx
import pytest

from gulyabani.ingester import (
    ArchiveTooLargeError,
    BlockedAddressError,
    ExtensionNotFoundError,
    IngestError,
    InvalidVersionError,
    VersionNotFoundError,
    backoff_delay,
    check_url_is_public,
    download_archive,
    fetch_extension_meta,
    fetch_sha256,
    ingest,
    is_blocked_address,
    parse_extension_meta,
    parse_semver,
    select_versions,
    verify_archive,
    version_list,
)
from tests.conftest import make_vsix
from tests.http_helpers import fake_resolver, make_http, make_settings

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "openvsx_extension.json").read_text(encoding="utf-8")
)
API = "https://open-vsx.org/api"


# --- 2.1 SSRF address check ----------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "not-an-ip",
    ],
)
def test_blocked_addresses(ip: str) -> None:
    assert is_blocked_address(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "172.32.0.1", "2001:4860:4860::8888"])
def test_public_addresses_allowed(ip: str) -> None:
    assert not is_blocked_address(ip)


def test_public_url_passes() -> None:
    check_url_is_public("https://open-vsx.org/api", fake_resolver())


def test_hostname_resolving_to_private_is_rejected() -> None:
    resolver = fake_resolver({"sneaky.example.invalid": ["8.8.8.8", "192.168.0.10"]})
    with pytest.raises(BlockedAddressError):
        check_url_is_public("https://sneaky.example.invalid/x", resolver)


def test_ip_literal_url_is_checked_without_resolver() -> None:
    def no_dns(host: str) -> list[str]:
        raise AssertionError("resolver must not be called for an IP literal")

    with pytest.raises(BlockedAddressError):
        check_url_is_public("http://[::1]:8080/", no_dns)


def test_non_http_scheme_rejected() -> None:
    with pytest.raises(BlockedAddressError):
        check_url_is_public("file:///etc/passwd", fake_resolver())


def test_unresolvable_host_is_an_ingest_error() -> None:
    def fail(host: str) -> list[str]:
        raise OSError("no such host")

    with pytest.raises(IngestError, match="Could not resolve"):
        check_url_is_public("https://missing.example.invalid/", fail)


# --- 2.2 HTTP helper ------------------------------------------------------


def test_retry_then_success() -> None:
    replies = iter([503, 429, 200])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(next(replies), content=b"ok")

    http, rec, sleeps = make_http(handler)
    assert http.get("https://open-vsx.org/x").body == b"ok"
    assert len(rec.urls) == 3
    assert sleeps == [1.0, 2.0]


def test_retries_exhausted_reports_status() -> None:
    http, rec, sleeps = make_http(lambda r: httpx.Response(502))
    with pytest.raises(IngestError) as info:
        http.get("https://open-vsx.org/x")
    assert info.value.status_code == 502
    assert "HTTP 502" in str(info.value)
    assert len(rec.urls) == 6  # first try + 5 retries
    assert sleeps == [1.0, 2.0, 4.0, 8.0, 16.0]


def test_backoff_is_capped_at_30_seconds() -> None:
    assert [backoff_delay(i) for i in range(7)] == [1, 2, 4, 8, 16, 30, 30]


def test_404_is_not_retried() -> None:
    http, rec, _ = make_http(lambda r: httpx.Response(404))
    with pytest.raises(IngestError) as info:
        http.get("https://open-vsx.org/x")
    assert info.value.status_code == 404
    assert len(rec.urls) == 1


def test_timeout_is_retried_then_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    http, rec, _ = make_http(handler, network_max_retries=2)
    with pytest.raises(IngestError, match="ReadTimeout") as info:
        http.get("https://open-vsx.org/x")
    assert info.value.status_code is None
    assert len(rec.urls) == 3


def test_timeout_comes_from_settings() -> None:
    http, _, _ = make_http(lambda r: httpx.Response(200), network_timeout_s=7)
    assert http._client.timeout.read == 7


def test_redirect_to_loopback_rejected_before_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://127.0.0.1:9/steal"})

    http, rec, _ = make_http(handler)
    with pytest.raises(BlockedAddressError):
        http.get("https://open-vsx.org/x")
    assert rec.urls == ["https://open-vsx.org/x"]


def hop_handler(final_hop: int):
    def handler(request: httpx.Request) -> httpx.Response:
        n = int(request.url.path.rsplit("/", 1)[1])
        if n < final_hop:
            return httpx.Response(302, headers={"location": f"/hop/{n + 1}"})
        return httpx.Response(200, content=b"arrived")

    return handler


def test_ten_hops_allowed() -> None:
    http, rec, _ = make_http(hop_handler(10))
    assert http.get("https://open-vsx.org/hop/0").body == b"arrived"
    assert len(rec.urls) == 11


def test_eleven_hops_rejected() -> None:
    http, rec, _ = make_http(hop_handler(11))
    with pytest.raises(IngestError, match="redirected more than 10 times"):
        http.get("https://open-vsx.org/hop/0")
    assert len(rec.urls) == 11


# --- 2.4 fetch_extension_meta --------------------------------------------


def json_handler(payload: object, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)

    return handler


def test_meta_fields_parsed_from_fixture() -> None:
    http, rec, _ = make_http(json_handler(FIXTURE))
    meta = fetch_extension_meta("redhat", "vscode-yaml", http, make_settings())
    assert rec.urls == [f"{API}/redhat/vscode-yaml"]
    assert meta.namespace == "redhat" and meta.name == "vscode-yaml"
    assert meta.version == FIXTURE["version"]
    assert meta.display_name == FIXTURE["displayName"]
    assert meta.description == FIXTURE["description"]
    assert meta.verified is FIXTURE["verified"]
    assert meta.published_by == FIXTURE["publishedBy"]["loginName"]
    assert meta.published_with_trusted_publishing is FIXTURE["publishedWithTrustedPublishing"]
    assert meta.timestamp == FIXTURE["timestamp"]
    assert meta.repository == FIXTURE["repository"]
    assert meta.download_url == FIXTURE["files"]["download"]
    assert meta.sha256_url == FIXTURE["files"]["sha256"]
    assert meta.all_versions == FIXTURE["allVersions"]


def test_meta_404_is_not_found() -> None:
    http, _, _ = make_http(json_handler({"error": "not found"}, 404))
    with pytest.raises(ExtensionNotFoundError, match="was not found"):
        fetch_extension_meta("nobody", "nothing", http, make_settings())


def test_meta_malformed_json() -> None:
    http, _, _ = make_http(lambda r: httpx.Response(200, content=b"{not json"))
    with pytest.raises(IngestError, match="invalid JSON") as info:
        fetch_extension_meta("redhat", "vscode-yaml", http, make_settings())
    assert not isinstance(info.value, ExtensionNotFoundError)


def test_meta_missing_required_field() -> None:
    broken = {k: v for k, v in FIXTURE.items() if k != "version"}
    http, _, _ = make_http(json_handler(broken))
    with pytest.raises(IngestError, match="missing"):
        fetch_extension_meta("redhat", "vscode-yaml", http, make_settings())


@pytest.mark.parametrize("bad", ["../etc", "a/b", "", "x?y"])
def test_meta_rejects_unsafe_id_parts(bad: str) -> None:
    http, rec, _ = make_http(json_handler(FIXTURE))
    with pytest.raises(IngestError):
        fetch_extension_meta(bad, "vscode-yaml", http, make_settings())
    assert rec.urls == []


# --- 2.5 semver selection -------------------------------------------------

SPEC_ORDER = [
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
]


def test_single_version_has_no_prior() -> None:
    assert select_versions(["1.2.3"]) == ("1.2.3", None)


def test_prerelease_ordering_matches_semver_spec() -> None:
    shuffled = SPEC_ORDER[:]
    random.Random(4).shuffle(shuffled)
    assert sorted(shuffled, key=parse_semver) == SPEC_ORDER
    assert select_versions(shuffled) == ("1.0.0", "1.0.0-rc.1")


def test_numeric_not_lexical_ordering() -> None:
    assert select_versions(["1.9.0", "1.10.0", "1.2.0"]) == ("1.10.0", "1.9.0")


def test_requested_version_and_the_one_below() -> None:
    versions = ["2.0.0", "1.5.0", "1.4.9", "1.0.0"]
    assert select_versions(versions, "1.5.0") == ("1.5.0", "1.4.9")
    assert select_versions(versions, "1.0.0") == ("1.0.0", None)


def test_unknown_requested_version() -> None:
    with pytest.raises(VersionNotFoundError):
        select_versions(["1.0.0"], "9.9.9")


@pytest.mark.parametrize("bad", ["1.0", "v1.0.0", "1.0.0-", "01.0.0", "1.0.0-01", "latest"])
def test_invalid_requested_version(bad: str) -> None:
    with pytest.raises(InvalidVersionError):
        select_versions(["1.0.0"], bad)


def test_empty_version_list() -> None:
    with pytest.raises(VersionNotFoundError):
        select_versions([])


def test_version_list_skips_aliases_in_fixture() -> None:
    http, _, _ = make_http(json_handler(FIXTURE))
    meta = fetch_extension_meta("redhat", "vscode-yaml", http, make_settings())
    versions = version_list(meta)
    assert "latest" not in versions and "pre-release" not in versions
    assert FIXTURE["version"] in versions
    assert select_versions(versions)[0] == FIXTURE["version"]


# --- 2.7 sha256, download, verify -----------------------------------------


def test_fetch_sha256_parses_digest() -> None:
    digest = hashlib.sha256(b"abc").hexdigest()
    body = f"{digest.upper()}  ext.vsix\n".encode()
    http, _, _ = make_http(lambda r: httpx.Response(200, content=body))
    assert fetch_sha256("https://open-vsx.org/x.sha256", http) == digest


@pytest.mark.parametrize("body", [b"", b"nothex", b"abc123", "é".encode()])
def test_fetch_sha256_rejects_bad_digest(body: bytes) -> None:
    http, _, _ = make_http(lambda r: httpx.Response(200, content=body))
    with pytest.raises(IngestError):
        fetch_sha256("https://open-vsx.org/x.sha256", http)


def test_verify_archive_match_and_mismatch() -> None:
    raw = make_vsix({"extension/package.json": "{}"})
    verify_archive(raw, hashlib.sha256(raw).hexdigest())
    verify_archive(raw, hashlib.sha256(raw).hexdigest().upper())
    with pytest.raises(IngestError, match="hash mismatch"):
        verify_archive(raw, hashlib.sha256(b"other").hexdigest())


def test_download_within_limit() -> None:
    raw = make_vsix({"extension/a.js": "console.log(1)"})
    http, _, _ = make_http(lambda r: httpx.Response(200, content=raw))
    assert download_archive("https://open-vsx.org/a.vsix", len(raw), http) == raw


def test_oversized_stream_aborted_early() -> None:
    chunk = b"x" * 65536
    produced: list[int] = []

    def body():
        for i in range(100):
            produced.append(i)
            yield chunk

    http, _, _ = make_http(lambda r: httpx.Response(200, content=body()))
    with pytest.raises(ArchiveTooLargeError):
        download_archive("https://open-vsx.org/big.vsix", 200_000, http)
    assert len(produced) < 10


def test_oversized_content_length_rejected_before_reading() -> None:
    http, _, _ = make_http(lambda r: httpx.Response(200, content=b"x" * 1000))
    with pytest.raises(ArchiveTooLargeError):
        download_archive("https://open-vsx.org/big.vsix", 10, http)


# --- 2.8 ingest() ---------------------------------------------------------

ALL_VERSIONS = sorted(version_list(parse_extension_meta(FIXTURE)), key=parse_semver, reverse=True)
TARGET, PRIOR, THIRD = ALL_VERSIONS[:3]


def version_payload(version: str) -> dict:
    """The fixture rewritten as the per-version response for `version`."""
    payload = copy.deepcopy(FIXTURE)
    payload["version"] = version
    base = f"{API}/redhat/vscode-yaml/{version}/file/redhat.vscode-yaml-{version}"
    payload["files"]["download"] = base + ".vsix"
    payload["files"]["sha256"] = base + ".sha256"
    payload["timestamp"] = "2026-11-06T08:00:00Z"
    return payload


class FakeOpenVsx:
    """Serves the fixture, per-version metadata, digests and archives."""

    def __init__(self, archives: dict[str, bytes], digests: dict[str, str] | None = None):
        self.archives = archives
        self.digests = digests or {v: hashlib.sha256(b).hexdigest() for v, b in archives.items()}
        self.downloads: list[str] = []
        self.meta_requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/redhat/vscode-yaml":
            self.meta_requests.append("latest")
            return httpx.Response(200, json=FIXTURE)
        for version, raw in self.archives.items():
            stem = f"/api/redhat/vscode-yaml/{version}/file/redhat.vscode-yaml-{version}"
            if path == stem + ".vsix":
                self.downloads.append(version)
                return httpx.Response(200, content=raw)
            if path == stem + ".sha256":
                return httpx.Response(200, content=f"{self.digests[version]}  x.vsix".encode())
        prefix = "/api/redhat/vscode-yaml/"
        if path.startswith(prefix) and "/" not in path[len(prefix):]:
            version = path[len(prefix):]
            self.meta_requests.append(version)
            return httpx.Response(200, json=version_payload(version))
        return httpx.Response(404)


def archives() -> dict[str, bytes]:
    return {
        TARGET: make_vsix({"extension/package.json": '{"version": "new"}'}),
        PRIOR: make_vsix({"extension/package.json": '{"version": "old"}'}),
    }


def test_ingest_downloads_exactly_two_archives() -> None:
    fake = FakeOpenVsx(archives())
    http, _, _ = make_http(fake)
    result = ingest("redhat", "vscode-yaml", None, make_settings(), http=http)
    assert sorted(fake.downloads) == sorted([TARGET, PRIOR])
    assert fake.meta_requests == ["latest", PRIOR]  # per-version meta only for the prior
    assert result.target.version == TARGET and result.prior.version == PRIOR
    assert result.target_bytes == archives()[TARGET]
    assert result.prior_bytes == archives()[PRIOR]
    assert result.expected_sha256 == hashlib.sha256(archives()[TARGET]).hexdigest()
    assert result.unscanned_too_large is False
    assert result.target.publisher == FIXTURE["publishedBy"]["loginName"]
    assert result.prior.published_at == "2026-11-06T08:00:00Z"
    assert result.meta.verified is True


def test_ingest_oversized_target_sets_flag() -> None:
    files = archives()
    files[TARGET] = b"x" * (1024 * 1024 + 1)
    fake = FakeOpenVsx(files)
    http, _, _ = make_http(fake)
    result = ingest("redhat", "vscode-yaml", None, make_settings(max_archive_size_mb=1), http=http)
    assert result.unscanned_too_large is True
    assert result.target_bytes is None
    assert result.expected_sha256 is not None
    assert result.prior_bytes == files[PRIOR]


def test_ingest_hash_mismatch_halts() -> None:
    files = archives()
    digests = {v: hashlib.sha256(b).hexdigest() for v, b in files.items()}
    digests[TARGET] = hashlib.sha256(b"tampered").hexdigest()
    http, _, _ = make_http(FakeOpenVsx(files, digests))
    with pytest.raises(IngestError, match="hash mismatch"):
        ingest("redhat", "vscode-yaml", None, make_settings(), http=http)


def test_ingest_unknown_extension() -> None:
    http, _, _ = make_http(lambda r: httpx.Response(404))
    with pytest.raises(ExtensionNotFoundError):
        ingest("nobody", "nothing", None, make_settings(), http=http)


def test_ingest_requested_version_uses_it_and_the_one_below() -> None:
    files = archives()
    files[THIRD] = make_vsix({"extension/package.json": '{"version": "older"}'})
    fake = FakeOpenVsx(files)
    http, _, _ = make_http(fake)
    result = ingest("redhat", "vscode-yaml", PRIOR, make_settings(), http=http)
    assert result.target.version == PRIOR and result.prior.version == THIRD
    assert fake.meta_requests == ["latest", PRIOR, THIRD]
    assert sorted(fake.downloads) == sorted([PRIOR, THIRD])
