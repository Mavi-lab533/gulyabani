"""Group 31: the `scan_contract` MCP tool. Synthetic fixtures only; no network, no AI.

Claim: the tool reads one local .sol file as text and returns the Contract Gate card, built by
`gulyabani.contract_pipeline.build_contract_card`. A bad path is `could_not_be_checked` with a reason,
never a result that looks clean. Code path: gulyabani/mcp_server.py (scan_contract).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from gulyabani.config import Settings
from gulyabani.mcp_server import TOOLS, handle_message

FIXTURES = Path(__file__).parent / "contract_gate" / "fixtures"


def call(tmp_path: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    reply = handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan_contract", "arguments": arguments}},
        lambda: Settings(_env_file=None, database_path=str(tmp_path / "user.db")),
    )
    assert reply is not None and "result" in reply, reply
    result = reply["result"]
    (item,) = result["content"]
    return {"is_error": result["isError"], "data": json.loads(item["text"])}


def assert_not_checked(data: dict[str, Any], reason_part: str) -> None:
    assert data["contract_verdict"] == "could_not_be_checked"
    assert data["findings"] == []
    assert reason_part in json.dumps(data)


def test_a_vulnerable_fixture_returns_findings_with_verbatim_evidence(tmp_path: Path) -> None:
    path = FIXTURES / "access_control_weak.sol"
    data = call(tmp_path, {"path": str(path)})["data"]
    assert data["contract_verdict"] == "findings"
    assert data["findings"]
    lines = path.read_text(encoding="utf-8").splitlines()
    for finding in data["findings"]:
        assert finding["quote"] and finding["start_line"] >= 1
        assert finding["quote"].split("\n")[0].strip() in lines[finding["start_line"] - 1]


def test_the_ai_court_never_runs(tmp_path: Path) -> None:
    data = call(tmp_path, {"path": str(FIXTURES / "access_control_weak.sol")})["data"]
    assert data["gate"] == "contract"
    assert not data.get("ai_unavailable")


def test_the_result_is_never_called_clean(tmp_path: Path) -> None:
    path = tmp_path / "empty.sol"
    path.write_text("contract A {}\n", encoding="utf-8")
    for target in (path, tmp_path / "missing.sol", FIXTURES / "access_control_weak.sol"):
        data = call(tmp_path, {"path": str(target)})["data"]
        assert data["contract_verdict"] in ("findings", "could_not_be_checked", "no_findings_by_these_rules")
        assert "clean" not in str(data["contract_verdict"]).lower()
        assert "safe" not in str(data["contract_verdict"]).lower()


def test_a_missing_file_is_could_not_be_checked(tmp_path: Path) -> None:
    assert_not_checked(call(tmp_path, {"path": str(tmp_path / "nope.sol")})["data"], "does not exist")


def test_a_directory_is_could_not_be_checked(tmp_path: Path) -> None:
    assert_not_checked(call(tmp_path, {"path": str(tmp_path)})["data"], "not a file")


def test_a_non_sol_file_is_could_not_be_checked(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("contract A {}", encoding="utf-8")
    assert_not_checked(call(tmp_path, {"path": str(path)})["data"], "not a .sol file")


def test_an_oversized_file_is_could_not_be_checked(tmp_path: Path) -> None:
    path = tmp_path / "big.sol"
    path.write_bytes(b"// x\n" * 600_000)  # 3 MB, over the 2 MB Contract Gate limit
    settings = Settings(_env_file=None, database_path=str(tmp_path / "u.db"), max_archive_size_mb=1)
    from gulyabani.mcp_server import scan_contract

    assert_not_checked(scan_contract(str(path), settings), "too large")


def test_a_missing_path_argument_is_a_tool_error(tmp_path: Path) -> None:
    result = call(tmp_path, {})
    assert result["is_error"] is True and "path" in result["data"]["error"]


def test_the_tool_is_described_as_a_pattern_scanner() -> None:
    (tool,) = [t for t in TOOLS if t["name"] == "scan_contract"]
    assert "source pattern scanner" in tool["description"]
    assert "not protocol security" in tool["description"]
