"""Web UI spec, Requirement 7 (tasks 8.1 and 8.2): structure a keyboard and a screen reader can use.

Code path: gulyabani/web_ui/render.py, gulyabani/web_ui/static/ui.css, scripts/check_contrast.py.
The manual keyboard and 360 px passes (task 8.3) are not automated here.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.store import ContractCardRow, ScanRow
from gulyabani.web_ui import STATIC_DIR, render
from tests.web_ui.helpers import Parsed, contract_card, extension_card

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_contrast.py"
FOCUSABLE = {"a", "button", "input", "summary", "select", "textarea"}


def contrast_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("check_contrast", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _list_page() -> str:
    return render.render_list(render.list_rows(
        [ScanRow(1, "a.one", "1.0.0", "malicious", "2025-01-01T00:00:00+00:00")],
        [ContractCardRow(2, "Vault.sol", None, GateVerdict.FINDINGS, 1, "2025-01-01T01:00:00+00:00")]))


def _pages() -> list[str]:
    return [_list_page(), render.render_card(extension_card()), render.render_card(contract_card(GateVerdict.FINDINGS)),
            render.render_list([]), render.render_not_found()]


@pytest.mark.parametrize("index", range(5))
def test_one_h1_and_the_skip_link_comes_first(index: int) -> None:
    markup = _pages()[index]
    parsed = Parsed(markup)
    assert [t for t, _ in parsed.tags].count("h1") == 1
    focusable = [(t, a) for t, a in parsed.tags if t in FOCUSABLE]
    assert focusable[0] == ("a", {"href": "#main", "class": "skip"})
    assert focusable[1] == ("a", {"href": "/ui"})
    assert ("main", {"id": "main", "tabindex": "-1"}) in parsed.tags
    assert ("html", {"lang": "en"}) in parsed.tags


@pytest.mark.parametrize("index", range(5))
def test_no_positive_tabindex_changes_the_focus_order(index: int) -> None:
    for _, attrs in Parsed(_pages()[index]).tags:
        assert attrs.get("tabindex") in (None, "-1")


def test_list_is_a_table_with_column_headers_and_links_in_row_order() -> None:
    parsed = Parsed(_list_page())
    headers = [a for t, a in parsed.tags if t == "th"]
    assert headers == [{"scope": "col"}] * 4
    assert parsed.text_inside("th") == ["Gate", "Name", "Verdict", "Scanned"]
    assert parsed.text_inside("caption") == ["Stored scans, newest first"]
    links = [a["href"] for t, a in parsed.tags if t == "a"]
    assert links == ["#main", "/ui", "/ui/contract/2", "/ui/extension/1"]


@pytest.mark.parametrize("index", range(3))
def test_every_icon_has_a_title_and_a_written_label(index: int) -> None:
    markup = _pages()[index]
    parsed = Parsed(markup)
    icons = [a for t, a in parsed.tags if t == "svg"]
    assert icons and all(a.get("role") == "img" for a in icons)
    titles = [d for d, stack in parsed.texts if stack[-1] == "title" and any(s.startswith("svg") for s in stack)]
    assert len(titles) == len(icons)
    assert len(parsed.text_inside("span.label")) == len(icons)  # the verdict is never only a color or a shape


def test_sections_have_h2_headings_and_are_labelled() -> None:
    parsed = Parsed(render.render_card(contract_card(GateVerdict.FINDINGS)))
    sections = [a for t, a in parsed.tags if t == "section"]
    h2_ids = [a["id"] for t, a in parsed.tags if t == "h2"]
    assert [s["aria-labelledby"] for s in sections] == h2_ids
    assert len(set(h2_ids)) == len(h2_ids)
    assert parsed.text_inside("h2")[:3] == ["Verdict", "What to do", "Findings"]


def test_ids_stay_unique_with_an_attached_contract() -> None:
    card = extension_card()
    card.attached_contract = contract_card(GateVerdict.FINDINGS)
    ids = [a["id"] for _, a in Parsed(render.render_card(card)).tags if "id" in a]
    assert len(ids) == len(set(ids))


def test_evidence_uses_details_and_summary() -> None:
    parsed = Parsed(render.render_card(extension_card()))
    assert ("details", {"open": "open"}) in parsed.tags
    assert "Evidence" in parsed.text_inside("summary")


def test_extra_detail_is_collapsed_behind_details() -> None:
    card = extension_card()
    card.debate_summary = "The Hunter argued one thing."
    parsed = Parsed(render.render_card(card))
    assert ("details", {"class": "more"}) in parsed.tags
    assert "The Hunter argued one thing." in parsed.text_inside("details.more")


def test_css_has_focus_ring_reduced_motion_and_narrow_layout() -> None:
    css = (STATIC_DIR / "ui.css").read_text(encoding="utf-8")
    assert ":focus-visible { outline: 2px solid var(--accent);" in css
    assert "@media (prefers-reduced-motion: reduce)" in css
    assert "@media (max-width: 480px)" in css
    assert "max-width: 880px;" in css


def test_contrast_formula_known_values() -> None:
    module = contrast_module()
    assert module.ratio("#000000", "#FFFFFF") == pytest.approx(21.0)
    assert module.ratio("#777777", "#777777") == pytest.approx(1.0)


def test_text_and_background_tokens_reach_4_5_to_1() -> None:
    module = contrast_module()
    results = module.check((STATIC_DIR / "ui.css").read_text(encoding="utf-8"))
    assert len(results) == len(module.PAIRS)
    assert [(fg, bg) for fg, bg, value in results if value < module.MINIMUM] == []
    assert module.main() == 0
