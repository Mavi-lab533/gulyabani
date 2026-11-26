"""Web UI spec, Requirements 5.2, 5.3, 6 and 9.1 to 9.3 (tasks 6.4, 7.1, 7.2 and 10.2, static part).

Markup and script text fed through a card (quote, file name, display name, reason and more) must come out as
text, never as an element or attribute. Served pages and files hold no inline script, no handler, no
`innerHTML` family and no address of another origin.

Code path: gulyabani/web_ui/render.py, gulyabani/web_ui/__init__.py, gulyabani/web_ui/static/.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from gulyabani import store
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.models import ChainReference, UnreadFile
from gulyabani.store import ContractCardRow, ScanRow
from gulyabani.web_ui import STATIC_DIR, render
from tests.web_ui.helpers import Parsed, client_for, connect, contract_card, extension_card, save_extension

PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=1>',
    "javascript:alert(1)",
    "</pre><a href=//evil.invalid>x</a>",
    "&lt;script&gt;",
]
INVISIBLE = "\u200b\u202e\u2066"
ALLOWED_TAGS = {"html", "head", "meta", "title", "link", "script", "body", "a", "header", "span", "nav", "main",
                "h1", "h2", "h3", "p", "section", "ul", "ol", "li", "details", "summary", "pre", "code", "dl", "dt",
                "dd", "svg", "circle", "path", "polygon", "table", "caption", "thead", "tbody", "tr", "th", "td",
                "time"}


def hostile_extension(payload: str):  # type: ignore[no-untyped-def]
    card = extension_card(
        display_name=payload + INVISIBLE, extension_id="evil.ext", quote=payload + INVISIBLE,
        file_path="extension/" + payload, reason=payload, summary=payload, ai_court_note="AI court skipped: " + payload,
        skipped=[payload], unread=[UnreadFile("extension/" + payload, "binary", False)], unproven=[payload],
        notes=[payload],
    )
    card.what_to_do = payload
    card.debate_summary = payload + "\n" + payload
    card.chain_references = [ChainReference("wallet_keyword", "extension/" + payload, 2, payload, "mnemonic")]
    card.findings[0].phrase = payload
    card.findings[0].technical = payload
    card.attached_contract = hostile_contract(payload)
    return card


def hostile_contract(payload: str):  # type: ignore[no-untyped-def]
    card = contract_card(GateVerdict.FINDINGS, name=payload, quote=payload)
    card.skipped_checks.append(payload)
    card.coverage_notes.append(payload)
    card.notes.append(payload)
    card.ai_court_note = "AI court skipped: " + payload
    return card


def assert_inert(markup: str, payload: str) -> None:
    parsed = Parsed(markup)
    for tag, attrs in parsed.tags:
        assert tag in ALLOWED_TAGS, tag
        for name, value in attrs.items():
            assert not name.startswith("on"), name
            assert name != "style"
            assert "alert" not in (value or "") and "evil" not in (value or "") and "javascript" not in (value or "")
    scripts = [attrs for tag, attrs in parsed.tags if tag == "script"]
    assert scripts == [{"src": "/ui/static/ui.js", "defer": "defer"}]
    assert "<script>alert" not in markup and "<img" not in markup and "<svg onload" not in markup
    assert payload in parsed.all_text()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_extension_card_shows_markup_as_text(payload: str) -> None:
    markup = render.render_card(hostile_extension(payload))
    assert_inert(markup, payload)
    assert markup.count(render.text(payload)) >= 10  # name, quote, path, reason, summary, notes, ... all escaped


@pytest.mark.parametrize("payload", PAYLOADS)
def test_contract_card_shows_markup_as_text(payload: str) -> None:
    markup = render.render_card(hostile_contract(payload))
    assert_inert(markup, payload)
    quote_lines = Parsed(markup).text_inside("span.code")
    assert payload in quote_lines


@pytest.mark.parametrize("payload", PAYLOADS)
def test_list_page_shows_markup_as_text(payload: str) -> None:
    rows = render.list_rows([ScanRow(1, payload, payload, payload, "2025-01-01T00:00:00+00:00")],
                            [ContractCardRow(2, payload, None, payload, 0, payload)])
    markup = render.render_list(rows)
    assert_inert(markup, payload)
    hrefs = [a["href"] for t, a in Parsed(markup).tags if t == "a"]
    assert hrefs[:2] == ["#main", "/ui"]  # the payload in the time field decides the row order, so compare as a set
    assert sorted(hrefs[2:]) == ["/ui/contract/2", "/ui/extension/1"]


def test_injection_through_the_whole_app(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = client_for(monkeypatch, tmp_path)
    payload = PAYLOADS[1]
    conn = connect(tmp_path)
    save_extension(conn, hostile_extension(payload))
    contract_id = store.save_contract_card(conn, hostile_contract(payload), None)
    scan_id = store.list_scan_rows(conn)[0].id
    conn.close()
    for route in ("/ui", f"/ui/extension/{scan_id}", f"/ui/contract/{contract_id}"):
        response = client.get(route)
        assert response.status_code == 200
        assert_inert(response.text, payload)


def test_invisible_characters_show_as_code_points() -> None:
    markup = render.render_card(hostile_extension("x"))
    for char in INVISIBLE:
        assert char not in markup
    text = Parsed(markup).all_text()
    assert "x<U+200B><U+202E><U+2066>" in text
    quote = Parsed(markup).text_inside("span.code")
    assert "x<U+200B><U+202E><U+2066>" in quote


# --- static checks of every served page and file -----------------------------------------------------------------

EXTERNAL = re.compile(r"(?i)\b(?:https?|wss?|ftp|data):|//[a-z0-9.-]+\.[a-z]{2,}|@import|url\(")
JS_BANNED = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(",
             "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "import(", "setTimeout(\"", "setInterval(\"")


def _served_pages(client, tmp_path: Path) -> list[str]:  # type: ignore[no-untyped-def]
    conn = connect(tmp_path)
    save_extension(conn, extension_card(quote="const x = 1;"))
    contract_id = store.save_contract_card(conn, contract_card(GateVerdict.NO_FINDINGS), None)
    scan_id = store.list_scan_rows(conn)[0].id
    conn.close()
    routes = ["/ui", f"/ui/extension/{scan_id}", f"/ui/contract/{contract_id}", "/ui/extension/999"]
    return [client.get(route).text for route in routes]


def test_served_pages_have_no_inline_script_handler_style_or_external_address(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = client_for(monkeypatch, tmp_path)
    for markup in _served_pages(client, tmp_path):
        parsed = Parsed(markup)
        for tag, attrs in parsed.tags:
            assert tag != "style" and tag != "iframe" and tag != "form"
            assert not any(name.startswith("on") or name == "style" for name in attrs)
            for name in ("href", "src", "action", "xlink:href"):
                value = attrs.get(name)
                if value is not None:
                    assert value.startswith(("/", "#")) and not value.startswith("//"), value
        assert re.findall(r"<script[^>]*>([^<]*)</script>", markup) == [""]
        assert EXTERNAL.findall(markup) == []


def test_static_files_load_nothing_from_another_origin() -> None:
    css = (STATIC_DIR / "ui.css").read_text(encoding="utf-8")
    js = (STATIC_DIR / "ui.js").read_text(encoding="utf-8")
    assert EXTERNAL.findall(css) == []
    assert EXTERNAL.findall(js) == []
    assert "@font-face" not in css


def test_script_builds_no_html_and_makes_no_request() -> None:
    js = (STATIC_DIR / "ui.js").read_text(encoding="utf-8")
    for banned in JS_BANNED:
        assert banned not in js, banned
    assert "textContent" in js


def test_only_the_two_static_files_exist() -> None:
    assert sorted(p.name for p in STATIC_DIR.iterdir()) == ["ui.css", "ui.js"]
