"""Tests for the Marketplace fixture and the evil_twin check (tasks 4.5, 4.6). No network."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from gulyabani.filter.marketplace import (
    MARKETPLACE_TIMEOUT_S,
    SOURCE_LINK_KEYS,
    build_query,
    check_evil_twin,
    fetch_marketplace_extension,
    make_marketplace_http,
    normalize_repo_url,
    parse_marketplace_response,
)
from tests.http_helpers import make_http, make_settings

FIXTURE = Path(__file__).parent / "fixtures" / "marketplace_response.json"
REAL_REPO = "https://github.com/redhat-developer/vscode-yaml.git"


def serve_fixture(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=FIXTURE.read_bytes())


def run_check(own_name, own_repo, handler=serve_fixture, verified=False):
    http, recorder, _ = make_http(handler, network_max_retries=1)
    result = check_evil_twin(
        "redhat", "vscode-yaml", verified, own_name, own_repo, make_settings(), http
    )
    return result, recorder


# --- 4.5 fixture ----------------------------------------------------------


def test_fixture_has_the_fields_the_client_reads() -> None:
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    extension = data["results"][0]["extensions"][0]
    assert extension["displayName"]
    assert extension["publisher"]["publisherName"]
    keys = {p["key"] for p in extension["versions"][0]["properties"]}
    assert keys & set(SOURCE_LINK_KEYS)


def test_parse_fixture() -> None:
    parsed = parse_marketplace_response(json.loads(FIXTURE.read_text(encoding="utf-8")))
    assert parsed is not None
    assert parsed.display_name == "YAML"
    assert parsed.publisher == "redhat"
    assert parsed.repository == REAL_REPO


def test_parse_response_without_extensions_or_with_bad_shape() -> None:
    assert parse_marketplace_response({"results": [{"extensions": []}]}) is None
    for bad in ({}, {"results": []}, [], {"results": [{"extensions": [5]}]}):
        try:
            parse_marketplace_response(bad)
        except Exception as exc:  # noqa: BLE001 - any IngestError is acceptable here
            assert type(exc).__name__ == "IngestError"
        else:
            raise AssertionError(f"expected IngestError for {bad!r}")


# --- 4.6 client and evil_twin ---------------------------------------------


def test_query_is_posted_for_the_extension_id() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return serve_fixture(request)

    http, _, _ = make_http(handler)
    fetch_marketplace_extension("redhat", "vscode-yaml", make_settings(), http)
    assert seen[0].method == "POST"
    assert str(seen[0].url).endswith("/extensionquery")
    assert json.loads(seen[0].content) == build_query("redhat", "vscode-yaml")


def test_default_client_uses_fixed_ten_second_timeout() -> None:
    import httpx

    http = make_marketplace_http(make_settings(network_timeout_s=120), httpx.MockTransport(lambda request: httpx.Response(404)))
    try:
        assert MARKETPLACE_TIMEOUT_S == 10
        assert http._client.timeout.read == 10
        assert "api-version" in http._client.headers["accept"]
    finally:
        http.close()


def test_same_repository_is_not_a_twin() -> None:
    result, _ = run_check("Totally Different Name", "git+https://github.com/Redhat-Developer/vscode-yaml")
    assert result.signal is None and result.note is None


def test_same_display_name_with_another_repository_is_a_twin() -> None:
    """Audit finding 4b: copying the display name proves nothing, so it no longer clears the check."""
    result, _ = run_check("yaml", "https://github.com/someone-else/fork")
    assert result.signal is not None and result.signal.signal_type == "evil_twin"


def test_different_repository_and_name_is_a_twin() -> None:
    result, _ = run_check("YAML Pro", "https://github.com/someone-else/fork")
    assert result.signal is not None
    assert (result.signal.signal_type, result.signal.severity) == ("evil_twin", "medium")
    assert result.signal.file_path is None
    assert len(result.signal.evidence_text) <= 200
    assert "someone-else/fork" in result.signal.evidence_text


def test_extension_without_any_repository_or_name_match_is_a_twin() -> None:
    result, _ = run_check(None, None)
    assert result.signal is not None


def test_timeout_skips_the_check_with_a_note() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("too slow")

    result, _ = run_check("YAML Pro", "https://example.invalid/x", handler)
    assert result.signal is None
    assert result.note is not None and "skipped" in result.note


def test_http_500_skips_the_check_with_a_note() -> None:
    result, _ = run_check(
        "YAML Pro", "https://example.invalid/x", lambda r: httpx.Response(500)
    )
    assert result.signal is None
    assert result.note is not None and "skipped" in result.note


def test_garbage_response_skips_the_check() -> None:
    result, _ = run_check(
        "YAML Pro", None, lambda r: httpx.Response(200, content=b"<html>not json</html>")
    )
    assert result.signal is None and result.note is not None


def test_verified_namespace_is_not_checked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("the Marketplace must not be queried for a verified namespace")

    result, recorder = run_check("YAML Pro", None, handler, verified=True)
    assert result.signal is None and result.note is None
    assert recorder.urls == []


def test_unknown_on_marketplace_is_not_a_twin() -> None:
    empty = json.dumps({"results": [{"extensions": []}]}).encode()
    result, _ = run_check("Anything", None, lambda r: httpx.Response(200, content=empty))
    assert result.signal is None and result.note is None


def test_normalize_repo_url_forms() -> None:
    forms = [
        "https://github.com/Owner/Repo.git",
        "git+https://github.com/owner/repo.git",
        "git@github.com:owner/repo.git",
        "http://www.github.com/owner/repo/",
    ]
    assert len({normalize_repo_url(f) for f in forms}) == 1
    assert normalize_repo_url(None) == ""
