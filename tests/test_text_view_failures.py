"""Failure-case tests for dense-file reading, through read_archive and the view (task 3.15)."""

from __future__ import annotations

import pytest

from gulyabani.archive_reader import MANIFEST_PATH, read_archive, unread_reason
from gulyabani.text_view import restore
from tests.conftest import make_vsix

PATH = "extension/dist/min.js"


def view_of(text: str):
    contents = read_archive(make_vsix({MANIFEST_PATH: "{}", PATH: text}))
    view = contents.view(PATH)
    assert view is not None
    assert restore(view) == text  # (f) every case restores exactly
    return view


def test_invalid_utf8_js_stays_bytes_without_view() -> None:
    raw = b"var a=1;" * 200 + b"\xff\xfe"
    contents = read_archive(make_vsix({MANIFEST_PATH: "{}", PATH: raw}))
    entry = contents.entries[PATH]
    assert entry.content == raw
    assert contents.view(PATH) is None
    assert unread_reason(PATH, entry) == "undecodable"


def test_very_long_line_is_lossless() -> None:
    text = ("var a=1;if(x){y()}" * 6000)[:100_000]
    view = view_of(text)
    assert view.virtual
    assert sum(len(v.text) for v in view.lines) == 100_000


@pytest.mark.parametrize(
    "template",
    ["`closed;{x}`;", "`with ${expr};`;", "`unclosed;{"],
)
def test_template_literals_never_lose_a_character(template: str) -> None:
    text = "a=1;" * 300 + template + "b=2;" * 10
    view = view_of(text)
    assert "".join(v.text for v in view.lines) == text


def test_deeply_nested_braces_split_at_every_brace() -> None:
    text = "{" * 200 + "}" * 200
    view = view_of(text)
    assert view.virtual
    assert len(view.lines) == 400
    assert all(len(v.text) == 1 for v in view.lines)


@pytest.mark.parametrize("regex", ["/[/;{]+/g", "/a\\/;{b/", "/x[;]{2}\\//i"])
def test_regex_literals_are_never_split_inside(regex: str) -> None:
    text = "a=1;" * 300 + f"r={regex};" + "b=2;"
    view = view_of(text)
    assert any(f"r={regex};" in v.text for v in view.lines)
