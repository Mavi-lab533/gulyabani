"""Web UI spec, Requirement 8 (tasks 2.1 to 2.4): read-only data routes and migration 006.

Code path: gulyabani/api.py (`GET /scans`, `GET /scans/{id}`, `GET /contracts/{id}`),
gulyabani/store.py (`list_scan_rows`, `load_card_by_id`, `load_contract_card_by_id`),
gulyabani/db/migrations/006_xray_cards_id.py.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from gulyabani import api, store
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.db import run_migrations
from gulyabani.models import GulyabaniError
from tests.web_ui.helpers import client_for, connect, contract_card, extension_card, save_extension


def _dump(conn: sqlite3.Connection) -> list[str]:
    return list(conn.iterdump())


# --- migration 006 ---------------------------------------------------------------------------------------------


def test_migration_006_gives_xray_cards_an_integer_id(tmp_path: Path) -> None:
    conn = connect(tmp_path)
    columns = [row[1] for row in conn.execute("PRAGMA table_info(xray_cards)")]
    assert columns == ["id", "version_id", "card_json", "rendered_at"]


def test_migration_006_keeps_rows_saved_before_it(tmp_path: Path) -> None:
    from gulyabani.db import MIGRATIONS_DIR, open_db

    only_005 = tmp_path / "mig"
    only_005.mkdir()
    for file in MIGRATIONS_DIR.glob("00[1-5]_*.py"):
        (only_005 / file.name).write_text(file.read_text(encoding="utf-8"), encoding="utf-8")
    conn = open_db(tmp_path / "old.db")
    assert run_migrations(conn, only_005) == 5
    save_extension(conn, extension_card(extension_id="a.one", version="1.0.0"))
    save_extension(conn, extension_card(extension_id="b.two", version="2.0.0"))
    assert run_migrations(conn) == 6
    rows = store.list_scan_rows(conn)
    assert [(r.extension_id, r.version) for r in rows] == [("b.two", "2.0.0"), ("a.one", "1.0.0")]
    assert store.load_card(conn, "a.one@1.0.0") is not None


def test_saving_a_card_again_replaces_it_and_moves_it_to_the_top(tmp_path: Path) -> None:
    conn = connect(tmp_path)
    save_extension(conn, extension_card(extension_id="a.one"))
    save_extension(conn, extension_card(extension_id="b.two"))
    save_extension(conn, extension_card(extension_id="a.one", verdict="malicious"))
    rows = store.list_scan_rows(conn)
    assert [(r.extension_id, r.verdict) for r in rows] == [("a.one", "malicious"), ("b.two", "suspicious")]


# --- GET /scans --------------------------------------------------------------------------------------------------


def test_scans_empty_history_is_200_with_an_empty_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    response = client_for(monkeypatch, tmp_path).get("/scans")
    assert response.status_code == 200
    assert response.json() == {"limit": 200, "scans": []}


def test_scans_are_newest_first_without_card_bodies(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    save_extension(conn, extension_card(extension_id="a.one", version="1.0.0", verdict="unscanned"))
    save_extension(conn, extension_card(extension_id="b.two", version="2.0.0"))
    conn.close()
    body = client.get("/scans").json()
    assert [(s["extension_id"], s["version"], s["verdict"]) for s in body["scans"]] == [
        ("b.two", "2.0.0", "suspicious"), ("a.one", "1.0.0", "unscanned"),
    ]
    assert set(body["scans"][0]) == {"id", "extension_id", "version", "verdict", "scanned_at"}
    assert body["scans"][0]["id"] > body["scans"][1]["id"]


def test_scans_are_cut_at_200(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    for i in range(205):
        save_extension(conn, extension_card(extension_id=f"n.e{i}"))
    conn.close()
    body = client.get("/scans").json()
    assert len(body["scans"]) == 200
    assert body["scans"][0]["extension_id"] == "n.e204"
    assert body["scans"][-1]["extension_id"] == "n.e5"


def test_scans_database_error_is_500_with_a_plain_message(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)

    def broken(*args: object, **kwargs: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "list_scan_rows", broken)
    response = client.get("/scans")
    assert response.status_code == 500
    assert response.json() == {"error": "The scan history could not be loaded."}


def test_scans_open_failure_is_500(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)

    def broken(settings: object) -> None:
        raise GulyabaniError("cannot open")

    monkeypatch.setattr(api, "_open_store", broken)
    assert client.get("/scans").status_code == 500


# --- GET /scans/{id} and GET /contracts/{id} ---------------------------------------------------------------------


def test_known_extension_id_returns_the_stored_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    card = extension_card(verdict="unscanned")
    save_extension(conn, card)
    row_id = store.list_scan_rows(conn)[0].id
    conn.close()
    response = client.get(f"/scans/{row_id}")
    assert response.status_code == 200
    assert response.json() == json.loads(card.to_output_json())
    assert response.json()["verdict"]["verdict"] == "could_not_be_checked"


def test_known_contract_id_returns_the_stored_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    card = contract_card(GateVerdict.FINDINGS)
    row_id = store.save_contract_card(conn, card, None)
    conn.close()
    response = client.get(f"/contracts/{row_id}")
    assert response.status_code == 200
    assert response.json() == json.loads(card.to_output_json())


@pytest.mark.parametrize(
    ("route", "message"),
    [("/scans/999", "There is no stored extension scan with this id."),
     ("/contracts/999", "There is no stored contract scan with this id.")],
)
def test_unknown_id_is_404_with_a_plain_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, route: str, message: str
) -> None:
    response = client_for(monkeypatch, tmp_path).get(route)
    assert response.status_code == 404
    assert response.json() == {"error": message}


def test_unreadable_stored_card_is_500_not_a_partial_card(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    save_extension(conn, extension_card())
    conn.execute("UPDATE xray_cards SET card_json = 'not json'")
    row_id = store.list_scan_rows(conn)[0].id
    assert store.list_scan_rows(conn)[0].verdict == "unreadable"
    conn.close()
    response = client.get(f"/scans/{row_id}")
    assert response.status_code == 500
    assert response.json() == {"error": "The stored card could not be read."}


def test_non_integer_id_is_422(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert client_for(monkeypatch, tmp_path).get("/scans/abc").status_code == 422


def test_data_routes_write_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    conn = connect(tmp_path)
    save_extension(conn, extension_card())
    contract_id = store.save_contract_card(conn, contract_card(GateVerdict.NO_FINDINGS), None)
    scan_id = store.list_scan_rows(conn)[0].id
    before = _dump(conn)
    for route in ("/scans", f"/scans/{scan_id}", f"/contracts/{contract_id}", "/scans/999", "/contracts/999"):
        client.get(route)
    assert _dump(conn) == before
    conn.close()


@pytest.mark.parametrize("route", ["/scans", "/scans/1", "/contracts/1"])
@pytest.mark.parametrize("method", ["post", "put", "delete", "patch"])
def test_data_routes_refuse_other_methods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, route: str, method: str
) -> None:
    response = getattr(client_for(monkeypatch, tmp_path), method)(route)
    assert response.status_code == 405
