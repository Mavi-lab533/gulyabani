"""Tests for the Contract Gate -> X-Ray Card adapter and `gulyabani scan-contract`.

Solidity files are only read as text. No network, no compiler, no code is run.
"""

from __future__ import annotations

import json
import os

import pytest
from typer.testing import CliRunner

from gulyabani import cli
from gulyabani.contract_card import contract_card
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.models import XRayCard

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
runner = CliRunner()


def fixture_path(name: str) -> str:
    return os.path.join(FIXTURES, name)


def read_fixture(name: str) -> str:
    with open(fixture_path(name), encoding="utf-8") as handle:
        return handle.read()


def card_of(name: str) -> XRayCard:
    return contract_card(read_fixture(name), name)


# ---- one test per verdict ---------------------------------------------------------------------


def test_findings_verdict_maps_every_field():
    card = card_of("reentrancy_weak.sol")
    assert card.subject_kind == "contract"
    assert card.contract_verdict == GateVerdict.FINDINGS
    assert card.extension_id == "" and card.version == ""
    (finding,) = [f for f in card.findings if f.technical == "reentrancy"]
    assert finding.severity in ("high", "medium", "low")
    assert finding.confidence in ("likely", "uncertain")
    assert finding.start_line == finding.line_numbers[0]
    assert finding.file_path == "reentrancy_weak.sol"
    text = card.to_text()
    assert "Verdict: Findings by these rules" in text
    assert "Version:" not in text and "Extension:" not in text and "Malicious list" not in text
    assert f"line {finding.start_line}:" in text


def test_no_findings_verdict_is_never_called_clean():
    card = card_of("tx_origin_safe.sol")  # the source itself contains the word "Clean"
    assert card.contract_verdict == GateVerdict.NO_FINDINGS
    assert card.findings == []
    text = card.to_text()
    assert "Verdict: No findings by these rules" in text
    assert "only these rule types were checked" in text.lower()
    assert "source pattern scanner, not protocol security" in text
    assert "clean" not in text.lower()
    assert "clean" not in card.to_json().lower()
    assert card.verdict.verdict != "clean"


def test_could_not_be_checked_verdict_shows_the_reason():
    card = contract_card("   \n", "empty.sol")
    assert card.contract_verdict == GateVerdict.COULD_NOT_BE_CHECKED
    text = card.to_text()
    assert "Verdict: Could not be checked" in text
    assert "file is empty" in text
    assert "clean" not in text.lower()
    assert card.findings == []


def test_unparseable_source_could_not_be_checked():
    card = contract_card("contract A { function f( {", "broken.sol")
    assert card.contract_verdict == GateVerdict.COULD_NOT_BE_CHECKED
    assert "unbalanced brackets" in card.to_text()


# ---- evidence ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["reentrancy_weak.sol", "access_control_weak.sol", "unchecked_call_weak.sol", "tx_origin_weak.sol", "delegatecall_weak.sol"],
)
def test_quoted_evidence_lines_are_verbatim(name):
    source_lines = read_fixture(name).splitlines()
    card = card_of(name)
    assert card.findings
    for finding in card.findings:
        quoted = finding.quote.split("\n")
        assert len(quoted) == len(finding.line_numbers) > 0
        for number, text in zip(finding.line_numbers, quoted):
            assert text == source_lines[number - 1]
            assert text in card.to_text().replace("\r", "")


def test_confidence_and_severity_come_from_the_gate():
    card = card_of("access_control_uncertain.sol")
    assert {f.confidence for f in card.findings} == {"uncertain"}
    assert {f.severity for f in card.findings} == {"low", "medium"}


# ---- model ------------------------------------------------------------------------------------


def test_contract_card_json_round_trip():
    card = card_of("reentrancy_weak.sol")
    again = XRayCard.from_json(card.to_json())
    assert again == card


def test_extension_json_has_no_contract_keys():
    from tests.test_cli import make_card

    raw = json.loads(make_card().to_json())
    assert "subject_kind" not in raw and "contract_verdict" not in raw and "coverage_notes" not in raw
    assert all("confidence" not in f and "line_numbers" not in f for f in raw["findings"])
    assert XRayCard.from_json(json.dumps(raw)).subject_kind == "extension"


# ---- command line -----------------------------------------------------------------------------


def run_cli(*args: str):
    return runner.invoke(cli.app, ["scan-contract", *args])


def test_cli_text_with_findings_exits_zero():
    result = run_cli(fixture_path("reentrancy_weak.sol"))
    assert result.exit_code == 0
    assert "Verdict: Findings by these rules" in result.output


def test_cli_json_flag_prints_one_json_card():
    result = run_cli(fixture_path("tx_origin_safe.sol"), "--json")
    assert result.exit_code == 0
    raw = json.loads(result.output)
    assert raw["subject_kind"] == "contract"
    assert raw["contract_verdict"] == GateVerdict.NO_FINDINGS
    assert "clean" not in result.output.lower().replace("tx_origin_safe.sol", "")


def test_cli_output_json_also_works():
    result = run_cli(fixture_path("reentrancy_weak.sol"), "--output", "json")
    assert result.exit_code == 0
    assert json.loads(result.output)["findings"]


def test_cli_could_not_be_checked_file_exits_zero(tmp_path):
    empty = tmp_path / "empty.sol"
    empty.write_text("", encoding="utf-8")
    result = run_cli(str(empty))
    assert result.exit_code == 0
    assert "Verdict: Could not be checked" in result.output


def test_cli_undecodable_file_is_could_not_be_checked(tmp_path):
    binary = tmp_path / "bad.sol"
    binary.write_bytes(b"\xff\xfe\x00contract")
    result = run_cli(str(binary))
    assert result.exit_code == 0
    assert "Could not be checked" in result.output
    assert "cannot read file" in result.output


def test_cli_missing_file_is_a_plain_error(tmp_path):
    result = run_cli(str(tmp_path / "nope.sol"))
    assert result.exit_code == 1
    assert "Error:" in result.output and "Traceback" not in result.output
    assert "Usage: gulyabani scan-contract" in result.output


def test_cli_missing_argument_is_a_plain_error():
    result = run_cli()
    assert result.exit_code == 1
    assert "Error: The file path is missing." in result.output


def test_cli_bad_output_choice_is_a_plain_error():
    result = run_cli(fixture_path("reentrancy_weak.sol"), "--output", "xml")
    assert result.exit_code == 1
    assert "--output must be 'text' or 'json'" in result.output
