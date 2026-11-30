"""The public demo app (gulyabani/demo_app.py) and the demo database builder (scripts/build_demo_db.py).

The demo app must show recorded cards and nothing else: no route that scans, uploads or writes, and no API docs.
The builder must store the synthetic fixtures as cards without any network or AI.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import build_demo_db  # noqa: E402

from gulyabani.demo_app import app  # noqa: E402


@pytest.fixture()
def demo_client(tmp_path, monkeypatch):
    database = tmp_path / "demo.db"
    monkeypatch.setenv("DATABASE_PATH", str(database))
    stored = build_demo_db.build(database)
    return TestClient(app), stored


def _methods(routes) -> set[str]:
    """Every HTTP method any route accepts, looking into included routers."""
    found: set[str] = set()
    for route in routes:
        found |= set(getattr(route, "methods", None) or ())
        found |= _methods(getattr(route, "routes", ()) or ())
    return found


def test_the_app_accepts_only_get_and_head() -> None:
    assert _methods(app.routes) <= {"GET", "HEAD"}


@pytest.mark.parametrize("method, path", [
    ("post", "/scan"), ("post", "/scan/contract"), ("post", "/ui"), ("post", "/"), ("put", "/ui"), ("delete", "/ui"),
])
def test_nothing_can_be_started_or_changed(demo_client, method: str, path: str) -> None:
    client, _ = demo_client
    assert getattr(client, method)(path).status_code in (404, 405)


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/scans", "/contracts", "/scans/1", "/contracts/1"])
def test_the_api_and_its_docs_are_not_exposed(demo_client, path: str) -> None:
    client, _ = demo_client
    assert client.get(path).status_code == 404


def test_the_landing_page_says_the_cards_are_recorded_and_carries_security_headers(demo_client) -> None:
    client, _ = demo_client
    response = client.get("/")
    assert response.status_code == 200 and "RECORDED" in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert client.get("/health").json() == {"status": "ok", "mode": "recorded-demo"}


def test_the_ui_pages_list_and_show_every_recorded_card(demo_client) -> None:
    client, stored = demo_client
    assert stored == {"extension": len(build_demo_db.EXTENSIONS), "contract": len(build_demo_db.CONTRACTS)}
    listing = client.get("/ui")
    assert listing.status_code == 200 and "content-security-policy" in listing.headers
    for name in build_demo_db.EXTENSIONS:
        assert f"demo-fixture.{name}" in listing.text or name in listing.text
    for file_name in build_demo_db.CONTRACTS:
        assert file_name in listing.text
    assert client.get("/ui/extension/1").status_code == 200
    assert client.get("/ui/contract/1").status_code == 200
    assert client.get("/ui/extension/999").status_code == 404


def test_the_demo_fixtures_trigger_the_shapes_they_are_made_for(demo_client) -> None:
    _, stored = demo_client
    from gulyabani import api, store

    conn = api._open_store(api.load_settings())
    try:
        cards = {}
        for row_id in range(1, stored["extension"] + 1):
            exists, card = store.load_card_by_id(conn, row_id)
            assert exists and card is not None
            cards[card.extension_id] = card
    finally:
        conn.close()
    technical = {name: {f.technical for f in card.findings} for name, card in cards.items()}
    assert not any(f.severity in ("high", "medium") for f in cards["demo-fixture.tidy-notes"].findings)
    assert "wallet secret with outbound address" in technical["demo-fixture.stealth-sync"]
    assert any("AI injection" in t for t in technical["demo-fixture.review-me"])
    assert any("disguised file" in t for t in technical["demo-fixture.icon-pack"])


def test_the_builder_refuses_to_extend_an_existing_file(tmp_path) -> None:
    target = tmp_path / "demo.db"
    target.write_bytes(b"")
    assert build_demo_db.main(["build_demo_db.py", str(target)]) == 2
