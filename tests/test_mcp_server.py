"""Tests for the local MCP server (task 23.5). No network, no real AI, synthetic archives only."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from gulyabani import mcp_server
from gulyabani.config import Settings
from gulyabani.db import open_db, run_migrations
from gulyabani.malicious_list import MALICIOUS_LIST_URL, store_list
from gulyabani.mcp_server import handle_line, handle_message, serve
from tests.conftest import make_vsix

MANIFEST = {"name": "tool", "publisher": "acme", "version": "1.0.0", "main": "./main.js", "displayName": "Tool"}


def settings_for(tmp_path: Path) -> Settings:
    return Settings(_env_file=None, database_path=str(tmp_path / "user.db"))


def factory(tmp_path: Path):  # type: ignore[no-untyped-def]
    return lambda: settings_for(tmp_path)


def call(tmp_path: Path, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    reply = handle_message(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}},
        factory(tmp_path),
    )
    assert reply is not None and reply["id"] == 7 and "result" in reply, reply
    return reply["result"]


def payload(result: dict[str, Any]) -> dict[str, Any]:
    (item,) = result["content"]
    assert item["type"] == "text"
    return json.loads(item["text"])


def write_archive(tmp_path: Path, files: dict[str, str | bytes], name: str = "tool.vsix") -> Path:
    path = tmp_path / name
    path.write_bytes(make_vsix({"extension/package.json": json.dumps(MANIFEST), **files}))
    return path


# --- protocol ---------------------------------------------------------------------------------------------------


def test_initialize_answers_with_a_supported_client_version() -> None:
    reply = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    assert reply is not None
    assert reply["result"]["protocolVersion"] == "2025-03-26"
    assert reply["result"]["serverInfo"]["name"] == "gulyabani"
    assert "tools" in reply["result"]["capabilities"]


def test_initialize_falls_back_for_an_unknown_version() -> None:
    reply = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})
    assert reply is not None and reply["result"]["protocolVersion"] == "2024-11-05"


def test_the_initialized_notification_gets_no_reply() -> None:
    assert handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert handle_line('{"jsonrpc": "2.0", "method": "notifications/initialized"}') is None


def test_ping() -> None:
    assert handle_message({"jsonrpc": "2.0", "id": "p", "method": "ping"}) == {"jsonrpc": "2.0", "id": "p", "result": {}}


def test_tools_list_names_the_four_tools_with_schemas() -> None:
    reply = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert reply is not None
    tools = reply["result"]["tools"]
    assert [t["name"] for t in tools] == ["scan_archive", "scan_contract", "list_malicious_entries", "explain_verdict"]
    assert all(t["inputSchema"]["type"] == "object" and t["description"] for t in tools)


def test_an_unknown_method_is_a_json_rpc_error() -> None:
    reply = handle_message({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
    assert reply is not None and reply["error"]["code"] == -32601 and reply["id"] == 3


def test_an_unknown_tool_is_an_invalid_params_error(tmp_path: Path) -> None:
    reply = handle_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rm_rf", "arguments": {}}},
        factory(tmp_path),
    )
    assert reply is not None and reply["error"]["code"] == -32602


@pytest.mark.parametrize("line", ["{not json", "[1, 2", '"just a string"', "{}", '{"jsonrpc": "1.0", "id": 1, "method": "ping"}'])
def test_a_malformed_line_gives_an_error_reply_and_does_not_crash(line: str) -> None:
    reply = json.loads(handle_line(line) or "")
    assert reply["jsonrpc"] == "2.0" and reply["error"]["code"] in (-32700, -32600)


def test_a_blank_line_is_ignored() -> None:
    assert handle_line("   \n") is None


# --- tools ------------------------------------------------------------------------------------------------------


def test_a_missing_file_is_could_not_be_checked(tmp_path: Path) -> None:
    card = payload(call(tmp_path, "scan_archive", {"path": str(tmp_path / "nope.vsix")}))
    assert card["verdict"]["verdict"] == "could_not_be_checked"
    assert "does not exist" in card["plain_summary"]


@pytest.mark.parametrize(
    ("content", "reason"),
    [(b"PK\x03\x04 not a real zip", "could not be read"), (make_vsix({"extension/a.js": "x"}), "could not be read")],
)
def test_an_unreadable_archive_is_could_not_be_checked(tmp_path: Path, content: bytes, reason: str) -> None:
    path = tmp_path / "bad.vsix"
    path.write_bytes(content)
    card = payload(call(tmp_path, "scan_archive", {"path": str(path)}))
    assert card["verdict"]["verdict"] == "could_not_be_checked" and reason in card["plain_summary"]


def test_a_file_that_is_not_an_archive_is_refused_as_could_not_be_checked(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("hello", encoding="utf-8")
    card = payload(call(tmp_path, "scan_archive", {"path": str(path)}))
    assert card["verdict"]["verdict"] == "could_not_be_checked"


def test_a_harmless_archive_scanned_offline_is_never_clean(tmp_path: Path) -> None:
    path = write_archive(tmp_path, {"extension/main.js": "console.log('hello');\n"})
    card = payload(call(tmp_path, "scan_archive", {"path": str(path)}))
    # Offline, the Evil Twin and malicious-list checks cannot run, so "clean" is impossible.
    assert card["verdict"]["verdict"] == "could_not_be_checked"
    assert card["extension_id"] == "acme.tool" and card["version"] == "1.0.0"
    assert card["skipped_checks"]


def test_a_risky_archive_scanned_offline_shows_its_evidence(tmp_path: Path) -> None:
    path = write_archive(tmp_path, {"extension/main.js": 'const cp = require("child_process");\ncp.exec("curl " + userInput);\n'})
    card = payload(call(tmp_path, "scan_archive", {"path": str(path)}))
    assert card["verdict"]["verdict"] == "suspicious"
    assert any(f["file_path"] == "extension/main.js" and f["quote"] for f in card["findings"])


def test_the_scan_does_not_write_to_the_users_database(tmp_path: Path) -> None:
    path = write_archive(tmp_path, {"extension/main.js": "console.log(1);\n"})
    call(tmp_path, "scan_archive", {"path": str(path)})
    assert not (tmp_path / "user.db").exists()


def test_a_saved_list_match_makes_the_offline_scan_malicious(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "user.db")
    try:
        run_migrations(conn)
        store_list(conn, ["acme.tool"], datetime.now(UTC))
    finally:
        conn.close()
    path = write_archive(tmp_path, {"extension/main.js": "console.log(1);\n"})
    card = payload(call(tmp_path, "scan_archive", {"path": str(path)}))
    assert card["verdict"]["verdict"] == "malicious" and card["verdict"]["confidence"] == 1.0


def test_scan_archive_without_a_path_is_a_tool_error(tmp_path: Path) -> None:
    result = call(tmp_path, "scan_archive", {})
    assert result["isError"] is True and "path" in payload(result)["error"]


def test_list_malicious_entries_without_a_saved_copy(tmp_path: Path) -> None:
    data = payload(call(tmp_path, "list_malicious_entries"))
    assert data["entries"] == [] and data["source"] == MALICIOUS_LIST_URL and "Nothing was fetched" in data["note"]


def test_list_malicious_entries_reads_the_saved_copy(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "user.db")
    try:
        run_migrations(conn)
        store_list(conn, ["evil.two", "evil.one"], datetime(2024, 1, 1, tzinfo=UTC))
    finally:
        conn.close()
    data = payload(call(tmp_path, "list_malicious_entries"))
    assert data["entries"] == [
        {"id": "evil.one", "source": MALICIOUS_LIST_URL}, {"id": "evil.two", "source": MALICIOUS_LIST_URL},
    ]
    assert data["fetched_at"].startswith("2024-01-01")


@pytest.mark.parametrize("verdict", ["malicious", "suspicious", "clean", "could_not_be_checked"])
def test_explain_verdict_knows_every_value(tmp_path: Path, verdict: str) -> None:
    data = payload(call(tmp_path, "explain_verdict", {"verdict": verdict}))
    assert data["verdict"] == verdict and data["explanation"]


def test_clean_is_explained_as_not_a_guarantee(tmp_path: Path) -> None:
    assert "not a safety guarantee" in payload(call(tmp_path, "explain_verdict", {"verdict": "clean"}))["explanation"]


def test_unscanned_is_explained_as_could_not_be_checked(tmp_path: Path) -> None:
    assert payload(call(tmp_path, "explain_verdict", {"verdict": "unscanned"}))["verdict"] == "could_not_be_checked"


def test_an_unknown_verdict_is_a_tool_error(tmp_path: Path) -> None:
    result = call(tmp_path, "explain_verdict", {"verdict": "safe"})
    assert result["isError"] is True


def test_the_server_uses_no_network_client() -> None:
    http = mcp_server.OfflineHttp()
    with pytest.raises(mcp_server.IngestError):
        http.get("https://open-vsx.org/api")


# --- stdout cleanliness -----------------------------------------------------------------------------------------


def test_serve_writes_only_protocol_lines_to_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    archive = write_archive(tmp_path, {"extension/main.js": "console.log(1);\n"})
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "{broken",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "scan_archive", "arguments": {"path": str(archive)}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
    ]
    out = io.StringIO()
    serve(io.StringIO("\n".join(lines) + "\n"), out, factory(tmp_path))
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [1, None, 2, 3, 4]  # no reply to the notification
    assert all(r["jsonrpc"] == "2.0" for r in replies)
    assert capsys.readouterr().out == ""  # nothing leaked onto the real stdout


def test_a_tool_that_prints_does_not_pollute_stdout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def noisy(verdict: str) -> dict[str, Any]:
        print("debug output that must not reach the client")
        return {"verdict": verdict, "explanation": "x"}

    monkeypatch.setattr(mcp_server, "explain_verdict", noisy)
    out = io.StringIO()
    line = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                       "params": {"name": "explain_verdict", "arguments": {"verdict": "clean"}}})
    serve(io.StringIO(line + "\n"), out, factory(tmp_path))
    (reply,) = [json.loads(x) for x in out.getvalue().splitlines()]
    assert reply["id"] == 9 and "debug output" not in out.getvalue()
