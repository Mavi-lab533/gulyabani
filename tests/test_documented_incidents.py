"""Group 25b, Part B: docs/documented-incidents.md stays truthful and well formed.

Claim: the page starts with the fixed paragraph and has exactly the five rows, and every row has an
https link, a non-empty date, a related rule that is `none` or a registered rule/signal id, and a
test id that exists (or `no`). Code path: docs only; reads the registries and test files as text.
"""

from __future__ import annotations

import re
from pathlib import Path

from gulyabani.contract_gate.rules import RULES
from gulyabani.xray_card import PHRASES

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "documented-incidents.md"
HEADER = ["Incident", "Date as reported", "Class", "Sources", "Related rule",
          "Tested on a synthetic fixture", "Known limit"]
OPENING = (
    "These are public reports linked below. Gulyabani did not analyze the original code of these incidents. "
    "The 'Tested on a synthetic fixture' column refers only to Gulyabani's own minimal fixtures of the same class. "
    "It does not mean Gulyabani would have caught the real incident."
)
INCIDENTS = ["Socket Gateway", "LI.FI", "Seneca", "GlassWorm", "Bybit"]
LINK = re.compile(r"https://[^\s;|<>)]+")


def table_rows() -> list[list[str]]:
    rows = []
    for line in PAGE.read_text(encoding="utf-8").splitlines():
        if line.startswith("|"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


def data_rows() -> list[list[str]]:
    rows = table_rows()
    assert rows[0] == HEADER
    assert all(set(cell) <= set("- ") for cell in rows[1]), "the second row is the separator"
    return rows[2:]


def registered_ids() -> set[str]:
    return {rule.RULE_ID for rule in RULES} | set(PHRASES)


def test_the_page_starts_with_the_fixed_paragraph():
    lines = [line for line in PAGE.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines[0] == "# Documented incidents"
    assert lines[1] == OPENING


def test_the_table_has_exactly_the_five_incidents_in_order():
    rows = data_rows()
    assert len(rows) == 5
    for row, name in zip(rows, INCIDENTS):
        assert row[0].startswith(name)
    assert all(len(row) == len(HEADER) for row in rows)


def test_socket_lists_the_second_date_and_glassworm_notes_the_dispute():
    rows = {row[0].split(" ")[0]: row for row in data_rows()}
    assert "12 January" in rows["Socket"][1]
    assert "disputes" in rows["GlassWorm"][2]


def test_every_row_has_links_a_date_a_registered_rule_and_an_existing_test():
    ids = registered_ids()
    for row in data_rows():
        incident, date, _cls, sources, rule, test_id, limit = row
        assert LINK.findall(sources), incident
        assert date, incident
        assert limit, incident
        rule_id = rule.strip("`")
        assert rule_id == "none" or rule_id in ids, (incident, rule_id)
        test_ref = test_id.strip("`")
        if test_ref == "no":
            continue
        path, _, name = test_ref.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        assert re.search(rf"^def {re.escape(name)}\(", source, re.MULTILINE), (incident, test_ref)


def test_the_contract_rows_point_to_the_specific_rule_test_not_to_a_generic_one():
    rows = {row[0].split(" ")[0]: row for row in data_rows()}
    specific = ("tests/contract_gate/test_rule_arbitrary_external_call.py::"
                "test_vulnerable_fixture_is_high_and_likely_with_the_call_line_quoted")
    for name in ("Socket", "LI.FI", "Seneca"):
        assert rows[name][4].strip("`") == "arbitrary_external_call"
        assert rows[name][5].strip("`") == specific, name


def test_the_glassworm_row_names_the_extension_signal_its_test_and_the_contract_gate_gap():
    row = {r[0].split(" ")[0]: r for r in data_rows()}["GlassWorm"]
    assert row[4].strip("`") == "invisible_unicode"
    assert row[5].strip("`") == "tests/test_static_rules.py::test_invisible_characters_are_flagged"
    assert "The Contract Gate has no such rule" in row[6]
    assert "invisible_unicode" not in {rule.RULE_ID for rule in RULES}, "the gap is real: no contract rule"


def test_a_row_without_a_related_rule_does_not_claim_a_test():
    for row in data_rows():
        if row[4].strip("`") == "none":
            assert row[5].strip("`") == "no", row[0]


def test_the_page_has_no_amounts_addresses_or_hashes():
    text = LINK.sub("", PAGE.read_text(encoding="utf-8"))  # link addresses are not part of the check
    assert not re.search(r"0x[0-9a-fA-F]{8,}", text)
    assert not re.search(r"\$\s?\d|\bUSD\b|\bmillion\b|\bETH\b", text)


def test_the_page_is_linked_from_two_gates_one_court():
    assert "documented-incidents.md" in (ROOT / "docs" / "two-gates-one-court.md").read_text(encoding="utf-8")
