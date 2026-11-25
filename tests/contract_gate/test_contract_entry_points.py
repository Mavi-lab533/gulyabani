"""Contract entry points (task 25a.2) and the extension -> contract bridge option (task 25a.5).

`POST /scan/contract`, `GET /contracts`, `gulyabani scan-contract` (file or folder, --json, --no-ai,
--fail-on) and `gulyabani scan --contract-source`. Offline: no network, no real AI. Each test has its own
temporary database (tests/contract_gate/conftest.py).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from gulyabani import api, cli
from gulyabani.config import Settings
from gulyabani.contract_pipeline import list_history

FIXTURES = Path(__file__).parent / "fixtures"
WEAK = FIXTURES / "arbitrary_call_weak.sol"
QUIET = FIXTURES / "arbitrary_call_safe.sol"
runner = CliRunner()


@pytest.fixture(autouse=True)
def env_only_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings from the environment only (the conftest points DATABASE_PATH at a temporary file)."""
    monkeypatch.setattr(cli, "load_settings", lambda: Settings(_env_file=None))
    monkeypatch.setattr(api, "load_settings", lambda: Settings(_env_file=None))


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("A contract scan tried to build an HTTP client.")

    monkeypatch.setattr("gulyabani.ingester.SafeHttp.__init__", refuse)


# ---- POST /scan/contract ------------------------------------------------------------------------------


def test_json_body_returns_the_card_and_stores_it(no_network):
    client = TestClient(api.app)
    response = client.post("/scan/contract", json={"source": WEAK.read_text(encoding="utf-8"), "name": "weak.sol", "no_ai": True})
    assert response.status_code == 200
    card = response.json()
    assert (card["gate"], card["subject_kind"], card["contract_verdict"]) == ("contract", "contract", "findings")
    assert card["ai_court_note"] == "AI court skipped: no_ai was requested, so the flagged lines were not reviewed by the AI court."
    assert all(f["file_path"] == "weak.sol" and f["quote"] for f in card["findings"])
    assert [r["source_name"] for r in list_history(Settings(_env_file=None))] == ["weak.sol"]


def test_text_plain_body_with_query_options(no_network):
    client = TestClient(api.app)
    response = client.post("/scan/contract?name=quiet.sol&no_ai=true", content=QUIET.read_text(encoding="utf-8"),
                           headers={"content-type": "text/plain; charset=utf-8"})
    assert response.status_code == 200
    assert response.json()["display_name"] == "quiet.sol"


def test_without_a_model_the_card_says_the_court_was_skipped(no_network):
    response = TestClient(api.app).post("/scan/contract", json={"source": WEAK.read_text(encoding="utf-8")})
    assert response.status_code == 200
    assert response.json()["ai_court_note"].startswith("AI court skipped: no AI model is configured")


@pytest.mark.parametrize("headers,body,status,words", [
    ({"content-type": "application/xml"}, b"<x/>", 415, "application/json"),
    ({"content-type": "text/plain"}, b"\xff\xfe contract", 422, "not UTF-8"),
    ({"content-type": "text/plain"}, b"contract A {}\x00", 422, "NUL"),
    ({"content-type": "application/json"}, b'{"source": "x", "extra": 1}', 422, "extra"),
    ({"content-type": "application/json"}, b'{"source": "x", "name": "a\\nb"}', 422, "name"),
    ({"content-type": "text/plain"}, b"x" * 2_000_001, 413, "larger than"),
])
def test_bad_requests_are_refused_and_never_scanned(headers, body, status, words):
    response = TestClient(api.app).post("/scan/contract", content=body, headers=headers)
    assert response.status_code == status
    assert words in response.json()["error"]
    assert list_history(Settings(_env_file=None)) == []


def test_get_contracts_lists_the_history_newest_first(no_network):
    client = TestClient(api.app)
    for name in ("one.sol", "two.sol"):
        client.post("/scan/contract", json={"source": QUIET.read_text(encoding="utf-8"), "name": name, "no_ai": True})
    rows = client.get("/contracts").json()["contracts"]
    assert [(r["source_name"], r["gate"]) for r in rows] == [("two.sol", "contract"), ("one.sol", "contract")]
    assert len(client.get("/contracts?limit=1").json()["contracts"]) == 1
    assert client.get("/contracts?limit=0").status_code == 422


# ---- gulyabani scan-contract ----------------------------------------------------------------------------------


def contract_cli(*args: str):
    return runner.invoke(cli.app, ["scan-contract", *args])


def test_a_folder_gives_one_card_per_file_and_json_is_a_list(tmp_path, no_network):
    folder = tmp_path / "src"
    (folder / "nested").mkdir(parents=True)
    shutil.copy(WEAK, folder / "a.sol")
    shutil.copy(QUIET, folder / "nested" / "b.sol")
    (folder / "notes.txt").write_text("not solidity", encoding="utf-8")
    text = contract_cli(str(folder), "--no-ai")
    assert text.exit_code == 0 and text.output.count("Name: ") == 2
    listed = json.loads(contract_cli(str(folder), "--json", "--no-ai").output)
    assert [Path(c["display_name"]).name for c in listed] == ["a.sol", "b.sol"]
    assert len(list_history(Settings(_env_file=None))) == 4


def test_a_folder_without_sol_files_is_a_plain_error(tmp_path):
    result = contract_cli(str(tmp_path))
    assert result.exit_code == 1 and "No .sol files were found" in result.output


def test_one_file_with_json_is_still_one_object():
    raw = json.loads(contract_cli(str(WEAK), "--json", "--no-ai").output)
    assert raw["gate"] == "contract"


def test_no_ai_note_is_on_the_text_card():
    result = contract_cli(str(WEAK), "--no-ai")
    assert "AI court skipped: --no-ai was used, so the flagged lines were not reviewed by the AI court." in result.output


@pytest.mark.parametrize("target,fail_on,code", [
    (WEAK, "findings", 1),
    (QUIET, "findings", 0),
    (QUIET, "could_not_be_checked", 0),
    (WEAK, "findings,could_not_be_checked", 1),
])
def test_fail_on_uses_the_contract_verdict(target, fail_on, code):
    assert contract_cli(str(target), "--no-ai", "--fail-on", fail_on).exit_code == code


def test_fail_on_could_not_be_checked_for_an_empty_file(tmp_path):
    empty = tmp_path / "empty.sol"
    empty.write_text("", encoding="utf-8")
    assert contract_cli(str(empty), "--fail-on", "could_not_be_checked").exit_code == 1


def test_a_wrong_fail_on_value_is_exit_code_two():
    result = contract_cli(str(WEAK), "--fail-on", "malicious")
    assert result.exit_code == 2
    assert "Use a comma-separated list of: findings, could_not_be_checked" in result.output


# ---- gulyabani scan --contract-source ----------------------------------------------------------------------------


def test_contract_source_is_scanned_offline_and_attached_to_the_extension_card(monkeypatch):
    from tests.test_cli import Stub

    stub = Stub()
    monkeypatch.setattr(cli, "run_scan", stub)
    text = runner.invoke(cli.app, ["scan", "acme.tool", "--no-ai", "--contract-source", str(WEAK)])
    assert text.exit_code == 0
    assert "Attached contract (Contract Gate, the source you supplied):" in text.output
    assert "  Verdict: Findings by these rules" in text.output
    raw = json.loads(runner.invoke(cli.app, ["scan", "acme.tool", "--no-ai", "--output", "json",
                                             "--contract-source", str(WEAK)]).output)
    assert raw["gate"] == "extension" and raw["attached_contract"]["gate"] == "contract"
    assert raw["attached_contract"]["contract_verdict"] == "findings"


def _scan_with_contract(monkeypatch, tmp_path, extension_kind, contract, fail_on):
    from tests.test_cli import Stub, make_card

    monkeypatch.setattr(cli, "run_scan", Stub(make_card(extension_kind)))
    if contract == "empty":
        source = tmp_path / "empty.sol"
        source.write_text("", encoding="utf-8")
    else:
        source = contract
    return runner.invoke(cli.app, ["scan", "acme.tool", "--no-ai", "--contract-source", str(source),
                                   "--fail-on", fail_on])


@pytest.mark.parametrize("extension_kind,contract,fail_on,code", [
    ("clean", WEAK, "suspicious", 1),  # contract findings count as suspicious, extension does not match
    ("suspicious", QUIET, "suspicious", 1),  # reverse: extension matches, contract does not
    ("clean", QUIET, "suspicious", 0),  # neither matches
    ("clean", WEAK, "malicious", 0),  # a contract result never counts as malicious
    ("clean", WEAK, "could_not_be_checked", 0),  # findings are not could_not_be_checked
    ("clean", "empty", "could_not_be_checked", 1),  # contract could_not_be_checked maps to itself
    ("clean", "empty", "suspicious", 0),  # and not to suspicious
    ("clean", QUIET, "malicious,suspicious,could_not_be_checked", 0),  # no findings by these rules never fails
])
def test_fail_on_also_reads_the_attached_contract_card(monkeypatch, tmp_path, extension_kind, contract, fail_on, code):
    result = _scan_with_contract(monkeypatch, tmp_path, extension_kind, contract, fail_on)
    assert result.exit_code == code, result.output


def test_a_missing_contract_source_fails_before_the_extension_is_scanned(monkeypatch, tmp_path):
    from tests.test_cli import Stub

    stub = Stub()
    monkeypatch.setattr(cli, "run_scan", stub)
    result = runner.invoke(cli.app, ["scan", "acme.tool", "--contract-source", str(tmp_path / "nope.sol")])
    assert result.exit_code == 1 and "--contract-source" in result.output
    assert stub.calls == []
