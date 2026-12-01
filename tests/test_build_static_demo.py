"""The static export of the demo (scripts/build_static_demo.py): same pages, prefixed links, no write to the original."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import build_demo_db  # noqa: E402
import build_static_demo  # noqa: E402


REPO_URL = "https://github.com/Mavi-lab533/gulyabani"


@pytest.fixture()
def demo_db(tmp_path):
    database = tmp_path / "demo.db"
    build_demo_db.build(database)
    return database


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_every_recorded_card_becomes_a_page(demo_db, tmp_path) -> None:
    out = tmp_path / "site"
    saved = build_static_demo.build(demo_db, out, "/gulyabani")
    cards = len(build_demo_db.EXTENSIONS) + len(build_demo_db.CONTRACTS)
    assert len(saved) == 1 + 1 + cards + 2
    assert "RECORDED" in _read(out / "index.html")
    assert (out / "ui" / "index.html").is_file()
    assert (out / "ui" / "extension" / "1" / "index.html").is_file()
    assert (out / "ui" / "contract" / "1" / "index.html").is_file()
    assert (out / "ui" / "static" / "ui.css").is_file() and (out / "ui" / "static" / "ui.js").is_file()
    assert (out / ".nojekyll").is_file()


def test_every_absolute_link_gets_the_prefix(demo_db, tmp_path) -> None:
    out = tmp_path / "site"
    build_static_demo.build(demo_db, out, "/gulyabani")
    for page in out.rglob("index.html"):
        html = _read(page)
        urls = re.findall(r'(?:href|src)="([^"#][^"]*)"', html)
        assert urls, page
        for url in urls:
            assert url.startswith("/gulyabani/") or url.startswith("#") or url == REPO_URL, (page, url)
    landing = _read(out / "index.html")
    assert 'href="/gulyabani/ui"' in landing
    assert f'href="{REPO_URL}"' in landing


def test_the_policy_is_written_into_each_page_and_nothing_else_can_run(demo_db, tmp_path) -> None:
    out = tmp_path / "site"
    build_static_demo.build(demo_db, out, "")
    landing = _read(out / "index.html")
    card = _read(out / "ui" / "extension" / "1" / "index.html")
    assert 'http-equiv="Content-Security-Policy"' in landing and "default-src 'none'" in landing
    assert "script-src 'self'" in card and "frame-ancestors" not in card
    for page in out.rglob("index.html"):
        scripts = re.findall(r"<script[^>]*>", _read(page))
        assert all('src="/ui/static/ui.js"' in s for s in scripts), page


def test_the_original_database_is_not_changed(demo_db, tmp_path) -> None:
    before = hashlib.sha256(demo_db.read_bytes()).hexdigest()
    build_static_demo.build(demo_db, tmp_path / "site", "/x")
    assert hashlib.sha256(demo_db.read_bytes()).hexdigest() == before


def test_an_existing_output_folder_is_refused(demo_db, tmp_path) -> None:
    (tmp_path / "site").mkdir()
    assert build_static_demo.main([str(demo_db), str(tmp_path / "site")]) == 1
