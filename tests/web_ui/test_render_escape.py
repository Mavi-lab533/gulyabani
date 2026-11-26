"""Web UI spec, Requirement 6 (tasks 3.1 to 3.3): one escape point, and HTML is built only through it.

Code path: gulyabani/web_ui/render.py (`text`, `el`, `frag`, `_attr`, `page`, class `Html`).
"""

from __future__ import annotations

import ast
import html
import re
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.quotes import show_invisible
from gulyabani.web_ui import render
from gulyabani.web_ui.render import Html, el, frag, text

RENDER_PY = Path(render.__file__)
ENTITY = re.compile(r"&(amp|lt|gt|quot|#x27);")


# Feature: web-ui, Property 1: for any text, text() leaves no raw <, >, quote or bare & and no invisible character,
# and unescaping gives back exactly the card's <U+XXXX> form of the input.
@settings(max_examples=100, deadline=None)
@given(st.text())
def test_text_output_is_inert_and_reversible(value: str) -> None:
    out = text(value)
    assert isinstance(out, Html)
    assert not set(out) & set("<>\"'")
    assert ENTITY.sub("", out).count("&") == 0
    assert all(c == "\t" or c.isprintable() for c in out)
    assert html.unescape(out) == show_invisible(value)


def test_text_of_none_is_empty_and_numbers_are_text() -> None:
    assert text(None) == ""
    assert text(12) == "12"


@pytest.mark.parametrize(
    ("raw", "shown"),
    [("a\u200bb", "a&lt;U+200B&gt;b"), ("x\u202ey", "x&lt;U+202E&gt;y"), ("1\n2", "1&lt;U+000A&gt;2"),
     ("<b>&", "&lt;b&gt;&amp;")],
)
def test_text_known_values(raw: str, shown: str) -> None:
    assert text(raw) == shown


def test_plain_string_children_are_escaped_and_html_children_are_kept() -> None:
    assert el("p", "<b>x</b>") == "<p>&lt;b&gt;x&lt;/b&gt;</p>"
    assert el("p", el("b", "x")) == "<p><b>x</b></p>"


def test_joining_html_with_a_plain_string_loses_the_html_mark() -> None:
    joined = Html("<b>") + "<i>"
    assert not isinstance(joined, Html)
    assert el("p", joined) == "<p>&lt;b&gt;&lt;i&gt;</p>"
    assert frag(joined) == "&lt;b&gt;&lt;i&gt;"


@pytest.mark.parametrize(
    "attrs",
    [{"onclick": "x"}, {"onload": "x"}, {"style": "color:red"}, {"href": "javascript:alert(1)"},
     {"href": "https://example.invalid/"}, {"src": "//example.invalid/x.js"}, {"title": 'a"b'},
     {"class_": "a<b"}, {"title": "a&b"}],
)
def test_unsafe_attributes_are_refused(attrs: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        el("a", "x", **attrs)


def test_script_and_style_cannot_hold_content() -> None:
    with pytest.raises(ValueError):
        el("script", "alert(1)")
    with pytest.raises(ValueError):
        el("style", "body{}")


def test_detail_links_are_built_from_an_integer_only() -> None:
    assert render.detail_href("extension", 12) == "/ui/extension/12"
    assert render.detail_href("contract", 3) == "/ui/contract/3"
    with pytest.raises(ValueError):
        render.detail_href("extension", "1/../../x")  # type: ignore[arg-type]


# --- structural check of render.py (task 3.3) ------------------------------------------------------------------

ALLOWED_HTML_MAKERS = {"text", "_attr", "el", "frag", "page"}


def _functions_calling(tree: ast.AST, name: str) -> set[str]:
    found = set()
    for func in ast.walk(tree):
        if isinstance(func, ast.FunctionDef):
            for node in ast.walk(func):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name:
                    found.add(func.name)
    return found


def test_only_the_builder_functions_mark_a_string_as_html() -> None:
    tree = ast.parse(RENDER_PY.read_text(encoding="utf-8"))
    assert _functions_calling(tree, "Html") == ALLOWED_HTML_MAKERS
    module_level = [
        node for node in tree.body
        if not isinstance(node, (ast.FunctionDef, ast.ClassDef))
        and any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "Html" for n in ast.walk(node))
    ]
    assert module_level == []


def test_the_builder_functions_wrap_only_escaped_or_checked_values() -> None:
    """In each Html(...) call, every interpolated value is one of the names the builder checked."""
    allowed_names = {"name", "value", "tag", "opening"}
    allowed_calls = {"text", "_attr", "frag", "el", "join", "escape", "show_invisible", "str", "items"}
    tree = ast.parse(RENDER_PY.read_text(encoding="utf-8"))
    for func in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in ALLOWED_HTML_MAKERS):
        for call in (n for n in ast.walk(func) if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "Html"):
            for node in ast.walk(call.args[0]) if call.args else []:
                if isinstance(node, ast.FormattedValue):
                    inner = node.value
                    ok = (isinstance(inner, ast.Name) and inner.id in allowed_names) or (
                        isinstance(inner, ast.Call)
                        and (getattr(inner.func, "id", None) or getattr(inner.func, "attr", None)) in allowed_calls
                    )
                    assert ok, f"{func.name}: {ast.unparse(inner)}"


def test_render_py_has_no_other_way_to_build_markup() -> None:
    source = RENDER_PY.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names}
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"Markup", "Template", "markupsafe", "jinja2", "string"}
    assert not {m for m in modules if m and m.split(".")[0] in ("markupsafe", "jinja2", "string")}
    for banned in ("unescape(", ".format_map(", ".format("):
        assert banned not in source
    assert not re.search(r"""['"]\s*%\s*\(""", source)  # no "%" formatting
