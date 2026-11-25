"""Task 24.8: the MCP tools say when a check was skipped instead of leaving it out.

Code path: gulyabani/mcp_server.py (scan_archive with `previous_path`, list_malicious_entries,
explain_verdict). No network, no AI, synthetic archives only.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gulyabani.db import open_db, run_migrations
from gulyabani.malicious_list import store_list
from gulyabani.mcp_server import VERSION_DIFF_SKIPPED, TOOLS, handle_message
from tests.conftest import make_vsix
from tests.test_mcp_server import call, factory, payload


def write(tmp_path: Path, name: str, version: str, main_js: str) -> Path:
    manifest = {"name": "tool", "publisher": "acme", "version": version, "main": "./main.js", "displayName": "Tool"}
    path = tmp_path / name
    path.write_bytes(make_vsix({"extension/package.json": json.dumps(manifest), "extension/main.js": main_js}))
    return path


def scan(tmp_path: Path, **arguments: Any) -> dict[str, Any]:
    return payload(call(tmp_path, "scan_archive", arguments))


def test_without_an_earlier_version_the_diff_is_reported_as_skipped(tmp_path: Path) -> None:
    card = scan(tmp_path, path=str(write(tmp_path, "new.vsix", "1.1.0", "console.log(1);\n")))
    assert card["version_diff"] == {"status": "skipped", "note": VERSION_DIFF_SKIPPED}
    assert VERSION_DIFF_SKIPPED == "version diff skipped: no earlier version available"
    assert VERSION_DIFF_SKIPPED in card["skipped_checks"]
    assert card["verdict"]["verdict"] != "clean"


def test_an_unreadable_archive_also_reports_the_skipped_diff(tmp_path: Path) -> None:
    card = scan(tmp_path, path=str(tmp_path / "missing.vsix"))
    assert card["version_diff"]["status"] == "skipped"


def test_an_earlier_version_is_compared_when_given(tmp_path: Path) -> None:
    old = write(tmp_path, "old.vsix", "1.0.0", "console.log(1);\n")
    new = write(tmp_path, "new.vsix", "1.1.0", 'const cp = require("child_process");\ncp.exec(userInput);\n')
    card = scan(tmp_path, path=str(new), previous_path=str(old))
    assert card["version_diff"] == {"status": "compared", "note": "compared with version 1.0.0"}
    assert VERSION_DIFF_SKIPPED not in card["skipped_checks"]
    assert any(f["technical"] == "possession" for f in card["findings"])


def test_an_earlier_version_that_cannot_be_read_is_reported_as_skipped_with_the_reason(tmp_path: Path) -> None:
    new = write(tmp_path, "new.vsix", "1.1.0", "console.log(1);\n")
    card = scan(tmp_path, path=str(new), previous_path=str(tmp_path / "nope.vsix"))
    assert card["version_diff"]["status"] == "skipped"
    assert card["version_diff"]["note"].startswith(VERSION_DIFF_SKIPPED + " (")
    assert card["version_diff"]["note"] in card["skipped_checks"]


def test_an_earlier_archive_of_another_extension_is_not_compared(tmp_path: Path) -> None:
    other = tmp_path / "other.vsix"
    manifest = {"name": "else", "publisher": "acme", "version": "1.0.0", "main": "./main.js"}
    other.write_bytes(make_vsix({"extension/package.json": json.dumps(manifest), "extension/main.js": "x\n"}))
    new = write(tmp_path, "new.vsix", "1.1.0", "console.log(1);\n")
    card = scan(tmp_path, path=str(new), previous_path=str(other))
    assert card["version_diff"]["status"] == "skipped" and "different extension" in card["version_diff"]["note"]


def test_the_scan_tool_schema_offers_the_earlier_version(tmp_path: Path) -> None:
    (tool,) = [t for t in TOOLS if t["name"] == "scan_archive"]
    assert "previous_path" in tool["inputSchema"]["properties"]
    assert tool["inputSchema"]["required"] == ["path"]


def test_an_out_of_date_saved_list_is_reported_as_out_of_date(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "user.db")
    try:
        run_migrations(conn)
        store_list(conn, ["evil.one"], datetime.now(UTC) - timedelta(days=3))
    finally:
        conn.close()
    data = payload(call(tmp_path, "list_malicious_entries"))
    assert data["stale"] is True and "out of date" in data["note"]


def test_a_fresh_saved_list_is_not_called_out_of_date(tmp_path: Path) -> None:
    conn = open_db(tmp_path / "user.db")
    try:
        run_migrations(conn)
        store_list(conn, ["evil.one"], datetime.now(UTC))
    finally:
        conn.close()
    assert payload(call(tmp_path, "list_malicious_entries"))["stale"] is False


def test_a_database_that_cannot_be_read_is_not_reported_as_no_copy(tmp_path: Path) -> None:
    (tmp_path / "user.db").write_bytes(b"this is not a database")
    data = payload(call(tmp_path, "list_malicious_entries"))
    assert data["entries"] == [] and "could not be read" in data["note"]


def test_explain_verdict_refuses_an_unknown_value_instead_of_guessing(tmp_path: Path) -> None:
    reply = handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "explain_verdict", "arguments": {"verdict": "safe"}}},
        factory(tmp_path),
    )
    assert reply is not None and reply["result"]["isError"] is True
