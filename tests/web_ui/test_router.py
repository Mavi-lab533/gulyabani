"""Web UI spec, Requirements 5, 6.3, 6.4 and 8.4 (tasks 5.1 to 5.3): GET-only routes and security headers.

Code path: gulyabani/web_ui/__init__.py (`router`, `UIHeaders`, `install`), mounted in gulyabani/api.py.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from gulyabani import store
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.web_ui import CONTENT_SECURITY_POLICY
from tests.web_ui.helpers import client_for, connect, contract_card, extension_card, save_extension

EXPECTED_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def _seed(tmp_path: Path) -> tuple[int, int]:
    conn = connect(tmp_path)
    save_extension(conn, extension_card())
    contract_id = store.save_contract_card(conn, contract_card(GateVerdict.FINDINGS), None)
    scan_id = store.list_scan_rows(conn)[0].id
    conn.close()
    return scan_id, contract_id


def _routes(scan_id: int, contract_id: int) -> list[str]:
    return ["/ui", f"/ui/extension/{scan_id}", f"/ui/contract/{contract_id}", "/ui/static/ui.css",
            "/ui/static/ui.js", "/ui/extension/999", "/ui/contract/999", "/ui/extension/abc", "/ui/static/x.js",
            "/ui/nothing-here"]


def test_every_ui_response_carries_the_security_headers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    for route in _routes(*_seed(tmp_path)):
        response = client.get(route)
        for name, value in EXPECTED_HEADERS.items():
            assert response.headers.get(name) == value, (route, name)


def test_the_policy_is_strict() -> None:
    directives = dict(part.strip().split(" ", 1) for part in CONTENT_SECURITY_POLICY.split(";"))
    assert directives["default-src"] == "'none'"
    for name in ("script-src", "style-src", "img-src", "connect-src"):
        assert directives[name] == "'self'"
    assert directives["frame-ancestors"] == "'none'"
    assert directives["base-uri"] == "'none'" and directives["form-action"] == "'none'"
    for loose in ("unsafe-inline", "unsafe-eval", "unsafe-hashes", "data:", "http:", "https:", "*"):
        assert loose not in CONTENT_SECURITY_POLICY


def test_pages_answer_200_with_html(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    scan_id, contract_id = _seed(tmp_path)
    for route in ("/ui", f"/ui/extension/{scan_id}", f"/ui/contract/{contract_id}"):
        response = client.get(route)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
    assert client.get("/ui/static/ui.css").headers["content-type"].startswith("text/css")
    assert client.get("/ui/static/ui.js").headers["content-type"].startswith("text/javascript")


@pytest.mark.parametrize("route", ["/ui/extension/999", "/ui/contract/999", "/ui/extension/abc", "/ui/extension/-1",
                                   "/ui/static/../api.py", "/ui/static/render.py"])
def test_unknown_ids_and_files_give_the_404_page(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, route: str) -> None:
    response = client_for(monkeypatch, tmp_path).get(route)
    assert response.status_code == 404
    if response.headers["content-type"].startswith("text/html"):
        assert "There is no stored scan with this id." in response.text


def test_an_extension_id_does_not_open_a_contract_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    contract_id = store.save_contract_card(conn, contract_card(GateVerdict.FINDINGS), None)
    conn.close()
    assert client.get(f"/ui/extension/{contract_id}").status_code == 404


def test_an_unreadable_card_shows_no_partial_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    scan_id, _ = _seed(tmp_path)
    conn = connect(tmp_path)
    conn.execute("UPDATE xray_cards SET card_json = '{\"broken\": true}'")
    conn.close()
    response = client.get(f"/ui/extension/{scan_id}")
    assert response.status_code == 500
    assert "The stored card could not be read" in response.text
    assert "Findings" not in response.text


def test_list_page_failure_says_it_could_not_load(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)

    def broken(*args: object, **kwargs: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "list_contract_cards", broken)
    response = client.get("/ui")
    assert response.status_code == 500
    assert "The scan history could not be loaded." in response.text
    assert "No scans are stored yet." not in response.text


def test_list_page_empty_and_with_rows(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    assert "No scans are stored yet." in client.get("/ui").text
    scan_id, contract_id = _seed(tmp_path)
    text = client.get("/ui").text
    assert f'href="/ui/extension/{scan_id}"' in text and f'href="/ui/contract/{contract_id}"' in text


@pytest.mark.parametrize("method", ["post", "put", "delete", "patch"])
def test_other_methods_answer_405_with_the_headers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, method: str
) -> None:
    client = client_for(monkeypatch, tmp_path)
    scan_id, contract_id = _seed(tmp_path)
    for route in ("/ui", f"/ui/extension/{scan_id}", f"/ui/contract/{contract_id}", "/ui/static/ui.js"):
        response = getattr(client, method)(route)
        assert response.status_code == 405, (method, route)
        assert response.headers.get("content-security-policy") == EXPECTED_HEADERS["content-security-policy"]


def test_ui_routes_write_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    scan_id, contract_id = _seed(tmp_path)
    conn = connect(tmp_path)
    before = list(conn.iterdump())
    for route in _routes(scan_id, contract_id):
        client.get(route)
    assert list(conn.iterdump()) == before
    conn.close()


def test_ui_routes_are_get_only_in_the_app() -> None:
    from gulyabani.web_ui import router

    ui = list(router.routes)
    assert {r.path for r in ui} == {"/ui", "/ui/extension/{row_id}", "/ui/contract/{row_id}", "/ui/static/{name}"}
    assert all(r.methods == {"GET"} for r in ui)


def test_api_routes_do_not_get_ui_headers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    response = client_for(monkeypatch, tmp_path).get("/scans")
    assert "content-security-policy" not in response.headers
