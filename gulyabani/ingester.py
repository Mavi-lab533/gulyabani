"""Open VSX client: metadata, version selection, and in-memory archive download.

Safety rules for every request (Req 1.6, 1.7):
- a timeout on every request,
- retries with exponential backoff on 429/500/502/503/504 and network errors,
- redirects followed by hand, at most 10 hops,
- the first URL and every redirect target must resolve to public addresses only.

Archives are only downloaded into memory. Nothing here runs extension code.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import total_ordering
from typing import Any
from urllib.parse import quote

import httpx

from gulyabani.config import Settings
from gulyabani.models import GulyabaniError

# --- Errors ---------------------------------------------------------------


class IngestError(GulyabaniError):
    """A network or Open VSX problem. Carries the HTTP status when there is one."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ExtensionNotFoundError(IngestError):
    """Open VSX has no extension with this ID."""


class VersionNotFoundError(IngestError):
    """The requested version is not in the extension's version list."""


class InvalidVersionError(IngestError):
    """A version string is not valid semver."""


class ArchiveTooLargeError(IngestError):
    """The archive is bigger than the configured maximum size."""


class BlockedAddressError(IngestError):
    """A URL points at a private, loopback or link-local address."""


class ChecksumMismatchError(IngestError):
    """The downloaded archive does not match its published SHA-256 (Req 1.10)."""


# --- SSRF address check (task 2.1) ----------------------------------------

BLOCKED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local
        "10.0.0.0/8",  # RFC 1918
        "172.16.0.0/12",  # RFC 1918
        "192.168.0.0/16",  # RFC 1918
        "::1/128",  # IPv6 loopback
        "fe80::/10",  # IPv6 link-local
    )
]

Resolver = Callable[[str], list[str]]


def is_blocked_address(ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if `ip` is not a public address.

    Blocks the ranges required by Req 1.7, plus anything else that is not
    globally routable (for example 0.0.0.0 or unique-local IPv6), because the
    project rule is "public addresses only". IPv4 addresses wrapped in IPv6
    (::ffff:127.0.0.1) are checked as IPv4. Unparseable input is blocked.
    """
    try:
        address = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
    except ValueError:
        return True
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if any(address in network for network in BLOCKED_NETWORKS):
        return True
    return not address.is_global


def system_resolver(host: str) -> list[str]:
    """Resolve `host` to IP address strings with the operating system resolver."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def check_url_is_public(url: str, resolver: Resolver = system_resolver) -> None:
    """Raise BlockedAddressError unless every address of the URL's host is public."""
    parsed = httpx.URL(url)
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise BlockedAddressError(f"Refusing to fetch {url}: only http(s) URLs are allowed.")
    host = parsed.host
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        try:
            addresses = resolver(host)
        except (OSError, UnicodeError) as exc:
            raise IngestError(f"Could not resolve host {host}: {exc}") from None
    if not addresses:
        raise IngestError(f"Host {host} did not resolve to any address.")
    for address in addresses:
        if is_blocked_address(address):
            raise BlockedAddressError(
                f"Refusing to fetch {url}: host {host} resolves to non-public "
                f"address {address}."
            )


# --- HTTP helper (task 2.2) -----------------------------------------------

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 10
BACKOFF_START_S = 1.0
BACKOFF_CAP_S = 30.0


def backoff_delay(retry_number: int) -> float:
    """Delay before retry `retry_number` (0-based): 1, 2, 4, 8, ... capped at 30 s."""
    return min(BACKOFF_START_S * (2**retry_number), BACKOFF_CAP_S)


@dataclass
class FetchResult:
    url: str  # final URL after redirects
    status_code: int
    body: bytes


class SafeHttp:
    """The one HTTP client the ingester uses. See the module docstring for the rules."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.BaseTransport | None = None,
        resolver: Resolver = system_resolver,
        sleep: Callable[[float], None] = time.sleep,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.max_retries = settings.network_max_retries
        self.resolver = resolver
        self.sleep = sleep
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=settings.network_timeout_s,
            transport=transport,
            headers={"User-Agent": "gulyabani", **(extra_headers or {})},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttp:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get(self, url: str, max_bytes: int | None = None) -> FetchResult:
        """GET `url`, following redirects by hand. Raises IngestError on failure.

        If `max_bytes` is set, the body is streamed and the download stops with
        ArchiveTooLargeError as soon as it grows past the limit.
        """
        return self._request("GET", url, max_bytes, None)

    def post_json(self, url: str, payload: dict[str, Any]) -> FetchResult:
        """POST a JSON body with the same safety rules as `get`."""
        return self._request("POST", url, None, payload)

    def _request(
        self, method: str, url: str, max_bytes: int | None, payload: dict[str, Any] | None
    ) -> FetchResult:
        current = url
        for _hop in range(MAX_REDIRECT_HOPS + 1):
            check_url_is_public(current, self.resolver)
            result, location = self._get_one_hop(current, max_bytes, method, payload)
            if location is None:
                if not 200 <= result.status_code < 300:
                    raise IngestError(
                        f"Request to {current} failed with HTTP {result.status_code}.",
                        status_code=result.status_code,
                    )
                return result
            current = location
        raise IngestError(
            f"Request to {url} was redirected more than {MAX_REDIRECT_HOPS} times; stopped."
        )

    def _get_one_hop(
        self,
        url: str,
        max_bytes: int | None,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
    ) -> tuple[FetchResult, str | None]:
        """One hop with retries. Returns the result and the redirect target, if any."""
        attempts = self.max_retries + 1  # first try plus up to max_retries retries
        last_problem = ""
        last_status: int | None = None
        for attempt in range(attempts):
            if attempt:
                self.sleep(backoff_delay(attempt - 1))
            try:
                with self._client.stream(method, url, json=payload) as response:
                    status = response.status_code
                    if status in RETRY_STATUSES:
                        last_problem, last_status = f"HTTP {status}", status
                        continue
                    if status in REDIRECT_STATUSES and "location" in response.headers:
                        target = str(response.url.join(response.headers["location"]))
                        return FetchResult(url, status, b""), target
                    if not 200 <= status < 300:
                        return FetchResult(url, status, b""), None
                    body = _read_limited(response, url, max_bytes)
                    return FetchResult(url, status, body), None
            except httpx.TransportError as exc:
                last_problem = f"network error: {type(exc).__name__}: {exc}"
                last_status = None
        raise IngestError(
            f"Request to {url} failed after {attempts} attempts ({last_problem}).",
            status_code=last_status,
        )


def _read_limited(response: httpx.Response, url: str, max_bytes: int | None) -> bytes:
    if max_bytes is None:
        return response.read()
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise ArchiveTooLargeError(
            f"Archive at {url} is {declared} bytes, over the {max_bytes}-byte limit."
        )
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > max_bytes:
            raise ArchiveTooLargeError(
                f"Archive at {url} is over the {max_bytes}-byte limit; download stopped."
            )
        chunks.append(chunk)
    return b"".join(chunks)


# --- Extension metadata (task 2.4) ----------------------------------------

_ID_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]*\Z")  # \Z: `$` would allow a trailing newline


@dataclass
class ExtensionMeta:
    """The Open VSX fields the pipeline uses, under their API names (see the fixture)."""

    namespace: str
    name: str
    version: str  # "version"
    display_name: str  # "displayName"
    description: str  # "description"
    verified: bool  # "verified": namespace owner verified on Open VSX
    published_by: str | None  # "publishedBy.loginName"
    published_with_trusted_publishing: bool  # "publishedWithTrustedPublishing"
    timestamp: str | None  # "timestamp", ISO-8601 publication time
    repository: str | None  # "repository"
    download_url: str | None  # "files.download"
    sha256_url: str | None  # "files.sha256" (a URL, not the hash)
    all_versions: dict[str, str]  # "allVersions": version or alias -> API URL


def _check_id_part(label: str, value: str) -> None:
    if not _ID_PART.match(value):
        raise IngestError(
            f"Invalid extension {label} {value!r}: use letters, digits, '-' or '_'."
        )


def parse_extension_meta(data: Any) -> ExtensionMeta:
    """Turn an Open VSX JSON object into ExtensionMeta. Raises IngestError if malformed."""
    if not isinstance(data, dict):
        raise IngestError("Open VSX returned metadata that is not a JSON object.")
    try:
        files = data.get("files") or {}
        published_by = data.get("publishedBy") or {}
        all_versions = data.get("allVersions") or {}
        if not isinstance(files, dict) or not isinstance(all_versions, dict):
            raise TypeError("files/allVersions must be objects")
        return ExtensionMeta(
            namespace=str(data["namespace"]),
            name=str(data["name"]),
            version=str(data["version"]),
            display_name=str(data.get("displayName") or ""),
            description=str(data.get("description") or ""),
            verified=bool(data.get("verified", False)),
            published_by=published_by.get("loginName") if isinstance(published_by, dict) else None,
            published_with_trusted_publishing=bool(
                data.get("publishedWithTrustedPublishing", False)
            ),
            timestamp=data.get("timestamp"),
            repository=data.get("repository"),
            download_url=files.get("download"),
            sha256_url=files.get("sha256"),
            all_versions={str(k): str(v) for k, v in all_versions.items()},
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise IngestError(f"Open VSX metadata is missing or has a bad field: {exc}") from None


def _get_json(http: SafeHttp, url: str, not_found: str) -> Any:
    try:
        result = http.get(url)
    except IngestError as exc:
        if exc.status_code == 404:
            raise ExtensionNotFoundError(not_found, status_code=404) from None
        raise
    try:
        return json.loads(result.body)
    except (ValueError, UnicodeDecodeError):
        raise IngestError(f"Open VSX returned invalid JSON from {url}.") from None


def fetch_extension_meta(
    namespace: str, name: str, http: SafeHttp, settings: Settings
) -> ExtensionMeta:
    """GET {openvsx_api_url}/{namespace}/{name}."""
    _check_id_part("namespace", namespace)
    _check_id_part("name", name)
    url = f"{settings.openvsx_api_url.rstrip('/')}/{quote(namespace)}/{quote(name)}"
    data = _get_json(http, url, f"Extension {namespace}.{name} was not found on Open VSX.")
    return parse_extension_meta(data)


def fetch_version_meta(
    namespace: str, name: str, version: str, http: SafeHttp, settings: Settings
) -> ExtensionMeta:
    """GET {openvsx_api_url}/{namespace}/{name}/{version}."""
    _check_id_part("namespace", namespace)
    _check_id_part("name", name)
    parse_semver(version)
    url = (
        f"{settings.openvsx_api_url.rstrip('/')}/{quote(namespace)}/{quote(name)}"
        f"/{quote(version)}"
    )
    not_found = f"Version {version} of {namespace}.{name} was not found on Open VSX."
    try:
        data = _get_json(http, url, not_found)
    except ExtensionNotFoundError:
        raise VersionNotFoundError(not_found, status_code=404) from None
    return parse_extension_meta(data)


# --- Semver (task 2.5) ----------------------------------------------------

_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@total_ordering
@dataclass(frozen=True)
class SemVer:
    """A semver 2.0.0 version. Ordering follows semver precedence (build ignored)."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    text: str = ""

    def _key(self) -> tuple:
        # A release ranks above any of its pre-releases. Pre-release identifiers:
        # numbers compare numerically and rank below text identifiers.
        pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in self.prerelease)
        return (self.major, self.minor, self.patch, not self.prerelease, pre)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._key() < other._key()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())


def parse_semver(text: str) -> SemVer:
    match = _SEMVER.match(text) if isinstance(text, str) else None
    if not match:
        raise InvalidVersionError(f"{text!r} is not a valid semver version (like 1.2.3).")
    major, minor, patch, pre, _build = match.groups()
    prerelease = tuple(pre.split(".")) if pre else ()
    return SemVer(int(major), int(minor), int(patch), prerelease, text)


def version_list(meta: ExtensionMeta) -> list[str]:
    """Version strings from allVersions. Aliases such as "latest" are skipped."""
    versions = []
    for key in meta.all_versions:
        if _SEMVER.match(key):
            versions.append(key)
    return versions


def select_versions(
    versions: list[str], requested: str | None = None
) -> tuple[str, str | None]:
    """Return (target, prior) by semver precedence.

    Without `requested`, target is the highest version. With it, target is the
    requested version. Prior is the highest version ranked below the target, or
    None if there is none.
    """
    parsed = sorted((parse_semver(v) for v in versions), reverse=True)
    if not parsed:
        raise VersionNotFoundError("The extension has no published versions.")
    if requested is None:
        target = parsed[0]
    else:
        wanted = parse_semver(requested)
        if requested not in versions:
            raise VersionNotFoundError(f"Version {requested} is not published for this extension.")
        target = wanted
    lower = [v for v in parsed if v < target]
    return target.text, (lower[0].text if lower else None)


# --- Archive download (task 2.7) ------------------------------------------

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
SHA256_FILE_MAX_BYTES = 4096


def fetch_sha256(url: str, http: SafeHttp) -> str:
    """Fetch the small .sha256 file and return its lowercase hex digest."""
    try:
        body = http.get(url, max_bytes=SHA256_FILE_MAX_BYTES).body
    except ArchiveTooLargeError:
        raise IngestError(f"The SHA-256 file at {url} is unexpectedly large.") from None
    try:
        text = body.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    digest = text.split()[0].lower() if text else ""
    if not _SHA256_HEX.match(digest):
        raise IngestError(f"The SHA-256 file at {url} does not contain a valid hex digest.")
    return digest


def download_archive(url: str, max_bytes: int, http: SafeHttp) -> bytes:
    """Download a .vsix into memory. Raises ArchiveTooLargeError past `max_bytes`."""
    return http.get(url, max_bytes=max_bytes).body


def verify_archive(raw_bytes: bytes, expected_sha256: str) -> None:
    """Raise IngestError if the archive's SHA-256 does not match the expected digest."""
    actual = hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        raise ChecksumMismatchError(
            f"Archive hash mismatch: expected {expected_sha256}, got {actual}. "
            "The download may be corrupted or tampered with; stopping."
        )


# --- ingest() (task 2.8) --------------------------------------------------


@dataclass
class VersionRecord:
    """One version that was analyzed: its metadata and its archive (if downloaded)."""

    version: str
    meta: ExtensionMeta
    expected_sha256: str | None
    raw_bytes: bytes | None  # None when too large or no archive is published
    unscanned_too_large: bool = False

    @property
    def published_at(self) -> str | None:
        return self.meta.timestamp

    @property
    def publisher(self) -> str | None:
        return self.meta.published_by


@dataclass
class IngestResult:
    meta: ExtensionMeta  # metadata of the extension (latest version)
    target: VersionRecord
    prior: VersionRecord | None

    @property
    def target_bytes(self) -> bytes | None:
        return self.target.raw_bytes

    @property
    def prior_bytes(self) -> bytes | None:
        return self.prior.raw_bytes if self.prior else None

    @property
    def expected_sha256(self) -> str | None:
        return self.target.expected_sha256

    @property
    def unscanned_too_large(self) -> bool:
        return self.target.unscanned_too_large


def _fetch_version(
    meta: ExtensionMeta, version: str, http: SafeHttp, settings: Settings, required: bool
) -> VersionRecord:
    if version == meta.version:
        vmeta = meta
    else:
        vmeta = fetch_version_meta(meta.namespace, meta.name, version, http, settings)
    if not vmeta.download_url or not vmeta.sha256_url:
        if required:
            raise IngestError(f"Open VSX publishes no archive for version {version}.")
        return VersionRecord(version, vmeta, None, None)
    expected = fetch_sha256(vmeta.sha256_url, http)
    max_bytes = settings.max_archive_size_mb * 1024 * 1024
    try:
        raw = download_archive(vmeta.download_url, max_bytes, http)
    except ArchiveTooLargeError:
        # Recorded as "unscanned-too-large"; never treated as clean (Req 1.3, 1.9).
        return VersionRecord(version, vmeta, expected, None, unscanned_too_large=True)
    verify_archive(raw, expected)
    return VersionRecord(version, vmeta, expected, raw)


def ingest(
    namespace: str,
    name: str,
    requested_version: str | None,
    settings: Settings,
    http: SafeHttp | None = None,
) -> IngestResult:
    """Fetch metadata and download only the target and prior archives (Req 1.2)."""
    owned = http is None
    client = http or SafeHttp(settings)
    try:
        meta = fetch_extension_meta(namespace, name, client, settings)
        target, prior = select_versions(version_list(meta), requested_version)
        target_record = _fetch_version(meta, target, client, settings, required=True)
        prior_record = (
            _fetch_version(meta, prior, client, settings, required=False) if prior else None
        )
        return IngestResult(meta, target_record, prior_record)
    finally:
        if owned:
            client.close()
