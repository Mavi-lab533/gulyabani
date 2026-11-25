"""VS Code Marketplace client and the `evil_twin` check (Req 4.3, 4.7).

An Evil Twin is an Open VSX extension that copies a real Marketplace extension
but points to a different project. The check compares the repository link and
the display name, never the raw publisher strings (the two registries use
different publisher naming).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx

from gulyabani.config import Settings
from gulyabani.ingester import IngestError, SafeHttp
from gulyabani.models import Signal

MARKETPLACE_TIMEOUT_S = 10
MARKETPLACE_MAX_RETRIES = 1
MARKETPLACE_HEADERS = {
    "Accept": "application/json;api-version=3.0-preview.1",
    "Content-Type": "application/json",
}
# Marketplace query filter type 7 means "extension name" (publisher.name).
FILTER_BY_EXTENSION_NAME = 7
# Flags: include versions (1), version properties (16), statistics (256), latest only (512).
QUERY_FLAGS = 785
SOURCE_LINK_KEYS = (
    "Microsoft.VisualStudio.Services.Links.Source",
    "Microsoft.VisualStudio.Services.Links.GitHub",
)
EVIDENCE_MAX_CHARS = 200


@dataclass(frozen=True)
class MarketplaceExtension:
    display_name: str
    publisher: str
    repository: str | None


def build_query(namespace: str, name: str) -> dict[str, Any]:
    return {
        "filters": [
            {
                "criteria": [
                    {"filterType": FILTER_BY_EXTENSION_NAME, "value": f"{namespace}.{name}"}
                ],
                "pageNumber": 1,
                "pageSize": 1,
            }
        ],
        "flags": QUERY_FLAGS,
    }


def make_marketplace_http(settings: Settings, transport: httpx.BaseTransport | None = None) -> SafeHttp:
    """An SSRF-safe client with the fixed 10 s timeout and the headers the API needs.

    `transport` is only for tests (a mock transport); the real one is used when it is None.
    """
    limited = settings.model_copy(
        update={
            "network_timeout_s": MARKETPLACE_TIMEOUT_S,
            "network_max_retries": MARKETPLACE_MAX_RETRIES,
        }
    )
    return SafeHttp(limited, transport=transport, extra_headers=MARKETPLACE_HEADERS)


def parse_marketplace_response(data: Any) -> MarketplaceExtension | None:
    """The first extension in a Marketplace response, or None if there is none."""
    try:
        extensions = data["results"][0]["extensions"]
    except (KeyError, IndexError, TypeError):
        raise IngestError("The Marketplace response has an unexpected shape.") from None
    if not extensions:
        return None
    ext = extensions[0]
    try:
        repository = None
        versions = ext.get("versions") or []
        for prop in (versions[0].get("properties") or []) if versions else []:
            if prop.get("key") in SOURCE_LINK_KEYS and prop.get("value"):
                repository = str(prop["value"])
                break
        return MarketplaceExtension(
            display_name=str(ext.get("displayName") or ""),
            publisher=str((ext.get("publisher") or {}).get("publisherName") or ""),
            repository=repository,
        )
    except (AttributeError, TypeError):
        raise IngestError("The Marketplace response has an unexpected shape.") from None


def fetch_marketplace_extension(
    namespace: str, name: str, settings: Settings, http: SafeHttp | None = None
) -> MarketplaceExtension | None:
    """Ask the Marketplace about `namespace.name`. None means it has no such extension."""
    owned = http is None
    client = http or make_marketplace_http(settings)
    try:
        url = f"{settings.marketplace_api_url.rstrip('/')}/extensionquery"
        body = client.post_json(url, build_query(namespace, name)).body
        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise IngestError("The Marketplace returned invalid JSON.") from None
        return parse_marketplace_response(data)
    finally:
        if owned:
            client.close()


def normalize_repo_url(url: str | None) -> str:
    """Lower-case host/path form so that equal repositories compare equal."""
    if not url:
        return ""
    text = url.strip().casefold()
    for prefix in ("git+", "git://", "ssh://", "https://", "http://", "git@"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    text = text.replace("www.", "", 1) if text.startswith("www.") else text
    text = text.replace(":", "/", 1) if text.startswith("github.com:") else text
    text = text.split("#", 1)[0].rstrip("/")
    return text[:-4] if text.endswith(".git") else text


def _norm_name(text: str | None) -> str:
    return " ".join((text or "").casefold().split())


@dataclass(frozen=True)
class TwinResult:
    signal: Signal | None
    note: str | None  # set when the check was skipped


def check_evil_twin(
    namespace: str,
    name: str,
    verified: bool,
    own_display_name: str | None,
    own_repository: str | None,
    settings: Settings,
    http: SafeHttp | None = None,
) -> TwinResult:
    """Medium `evil_twin` signal when the Marketplace extension is a different project.

    Verified namespaces are not checked. If the Marketplace fails or times out,
    the result carries a "check skipped" note and no signal.
    """
    if verified:
        return TwinResult(None, None)
    try:
        original = fetch_marketplace_extension(namespace, name, settings, http)
    except IngestError as exc:
        return TwinResult(None, f"Evil Twin check skipped: the Marketplace could not be reached ({exc})")
    if original is None:
        return TwinResult(None, None)
    same_repo = bool(
        normalize_repo_url(own_repository)
        and normalize_repo_url(own_repository) == normalize_repo_url(original.repository)
    )
    same_name = bool(
        _norm_name(own_display_name) and _norm_name(own_display_name) == _norm_name(original.display_name)
    )
    if same_repo or same_name:
        return TwinResult(None, None)
    text = (
        f"The Marketplace has '{namespace}.{name}' ('{original.display_name}', source "
        f"{original.repository or 'not listed'}); this extension points to "
        f"{own_repository or 'no repository'} and is named '{own_display_name or ''}'."
    )
    from gulyabani.quotes import clip_head

    text = clip_head(text, EVIDENCE_MAX_CHARS)  # task 24.2: one shared helper, "…" marks the cut
    signal = Signal("evil_twin", "medium", None, None, text, {"marketplace_publisher": original.publisher})
    return TwinResult(signal, None)
