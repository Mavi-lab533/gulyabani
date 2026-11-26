"""Group 28b: exact XML/SVG namespace identifiers are not an external-URL signal.

Code path: `gulyabani/filter/static_rules.py` `url_hits` (used by `_scan_lines` for
`external_url`). Only the five exact strings in `NAMESPACE_IDENTIFIERS` are skipped;
every near-miss is still reported. Synthetic strings only.
"""
from __future__ import annotations

import json

import pytest

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.filter.static_rules import NAMESPACE_IDENTIFIERS, scan_archive, url_hits
from gulyabani.models import Signal
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
JS = "extension/dist/main.js"
NAMESPACES = [
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/2000/xmlns/",
    "http://www.w3.org/XML/1998/namespace",
]
NO_HOSTS: frozenset[str] = frozenset()


def external_urls(code: str) -> list[Signal]:
    contents = {MANIFEST_PATH: json.dumps({"name": "x"}), JS: code}
    archive = read_archive(make_vsix(contents), max_text_file_bytes=SETTINGS.max_text_file_bytes)
    return [s for s in scan_archive(archive, SETTINGS) if s.signal_type == "external_url"]


def test_the_exception_list_is_exactly_the_five_namespaces() -> None:
    assert NAMESPACE_IDENTIFIERS == frozenset(NAMESPACES)


@pytest.mark.parametrize("namespace", NAMESPACES)
@pytest.mark.parametrize("quote", ['"', "'", "`"])
def test_an_exact_namespace_in_a_string_is_not_an_external_url(namespace: str, quote: str) -> None:
    assert url_hits(f"var ns = {quote}{namespace}{quote};", NO_HOSTS) == []
    assert external_urls(f"var ns = {quote}{namespace}{quote};") == []


def test_an_inline_svg_template_with_xmlns_is_not_an_external_url() -> None:
    code = 'const icon = `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><path d="M0 0h16"/></svg>`;'
    assert external_urls(code) == []


def test_an_inline_svg_template_with_xlink_is_not_an_external_url() -> None:
    code = (
        'const s = `<svg xmlns="http://www.w3.org/2000/svg" '
        'xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="#a"/></svg>`;'
    )
    assert external_urls(code) == []


@pytest.mark.parametrize(
    "url",
    [
        "https://www.w3.org/2000/svg",  # https variant
        "https://www.w3.org/1999/xhtml",
        "http://www.w3.org/2000/svg/extra",  # extra path
        "http://www.w3.org/2000/svg?x=1",  # query
        "http://www.w3.org/2000/svg#frag",  # fragment
        "http://www.w3.org/2000/xmlns",  # missing trailing slash
        "http://www.w3.org/2000/xmlns/x",
        "http://www.w3.org/1998/Math/MathML",  # other w3.org path
        "http://www.w3.org/",
        "http://www.w3.org",
        "HTTP://www.w3.org/2000/svg",  # case-sensitive
        "http://WWW.W3.ORG/2000/svg",
        "http://www.w3.org/2000/SVG",
        "http://w3.org/2000/svg",  # other host
        "http://www.w3.org.evil.invalid/2000/svg",
        "http://evil.invalid/2000/svg",
        "http://user@www.w3.org/2000/svg",
        "http://www.w3.org:80/2000/svg",
        "ws://www.w3.org/2000/svg",
    ],
)
def test_a_near_miss_is_still_an_external_url(url: str) -> None:
    assert len(url_hits(f'x = "{url}";', NO_HOSTS)) == 1
    (signal,) = external_urls(f'x = "{url}";')
    assert signal.severity == "low"


def test_a_line_with_a_namespace_and_a_real_url_still_reports_the_real_url() -> None:
    line = 'el.setAttribute("xmlns", "http://www.w3.org/2000/svg"); fetch("http://evil.example.invalid/x");'
    hits = url_hits(line, NO_HOSTS)
    assert [h.extra["host"] for h in hits] == ["evil.example.invalid"]
    (signal,) = external_urls(line)
    assert signal.extra["host"] == "evil.example.invalid"
    assert signal.extra["matches_on_line"] == 1


def test_a_real_url_before_a_namespace_on_the_same_line_is_reported() -> None:
    line = 'fetch("http://evil.example.invalid/x"); const s = `<svg xmlns="http://www.w3.org/2000/svg"></svg>`;'
    (signal,) = external_urls(line)
    assert signal.extra["host"] == "evil.example.invalid"
    assert signal.extra["matches_on_line"] == 1
