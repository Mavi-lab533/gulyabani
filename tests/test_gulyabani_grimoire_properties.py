"""Property tests for the GulyabaniGrimoire (tasks 12.11, 12.27, 12.28). No network, no AI."""

from __future__ import annotations

import hashlib
import re

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.constants import HEADER_MAX_CHARS
from gulyabani.court.gulyabani_grimoire import build_grimoire
from gulyabani.court.render import render_grimoire
from gulyabani.court.windows import TRUNCATION_MARKER
from gulyabani.filter import ai_patterns, static_rules
from gulyabani.models import ArchiveContents, GulyabaniGrimoire, Excerpt, Signal
from gulyabani.text_view import physical_lines
from tests.strategies import (
    st_hostile_vsix_bytes,
    st_settings,
    st_signals_for_paths,
    st_vsix_bytes,
)

DEFAULT = Settings(_env_file=None)
DENSE_LABEL = re.compile(r"^\[dense file\] physical line (\d+), columns (\d+)-(\d+)$")


def digests(archive: ArchiveContents) -> dict[str, str]:
    """SHA-256 of the original archive bytes and of every entry."""
    result = {"<raw>": hashlib.sha256(archive.raw_bytes).hexdigest()}
    for path, entry in archive.entries.items():
        data = entry.content.encode("utf-8") if isinstance(entry.content, str) else entry.content
        result[path] = hashlib.sha256(data).hexdigest()
    return result


def real_signals(archive: ArchiveContents) -> list[Signal]:
    return static_rules.scan_archive(archive, DEFAULT) + ai_patterns.scan_archive(archive)


# Feature: core-detection-pipeline, Property 4: Excerpt size invariants. The total excerpt
# text is at most 8,000 characters and every excerpt is at most 800 characters.
@settings(max_examples=100, deadline=None)
@given(raw=st_vsix_bytes(), data=st.data())
def test_excerpt_size_invariants(raw: bytes, data: st.DataObject) -> None:
    archive = read_archive(raw)
    signals = data.draw(st_signals_for_paths(sorted(archive.entries)))
    bundle = build_grimoire(archive, signals, DEFAULT)
    assert sum(len(e.text) for e in bundle.excerpts) <= 8000
    assert all(len(e.text) <= 800 for e in bundle.excerpts)
    assert [e.number for e in bundle.excerpts] == list(range(1, len(bundle.excerpts) + 1))


def check_whole_lines(archive: ArchiveContents, excerpt: Excerpt) -> None:
    """Every line of an unclipped code or sensitive excerpt equals the view line."""
    view = archive.view(excerpt.file_path)
    assert view is not None
    expected = [view.lines[n - 1].text for n in range(excerpt.start_line, excerpt.end_line + 1)]
    text = excerpt.text
    cut = text.endswith(TRUNCATION_MARKER)
    if cut:
        text = text[: -len(TRUNCATION_MARKER)]
    shown = text.split("\n")
    if cut:
        assert shown[-1] == expected[len(shown) - 1][: len(shown[-1])]
        shown = shown[:-1]
    assert shown == expected[: len(shown)]


def check_dense_position(archive: ArchiveContents, excerpt: Excerpt) -> None:
    """The text at physical line P and column A of the original text is what the excerpt shows."""
    text = excerpt.text
    if text.endswith(TRUNCATION_MARKER):
        text = text[: -len(TRUNCATION_MARKER)]
    lines = text.split("\n")
    skip = 1 if excerpt.kind == "diff" else 0
    match = DENSE_LABEL.match(lines[skip])
    assert match is not None
    line, first, last = (int(g) for g in match.groups())
    assert (excerpt.physical_line, excerpt.col_start, excerpt.col_end) == (line, first, last)
    content = archive.entries[excerpt.file_path].content
    original = physical_lines(content)[line - 1][0]  # type: ignore[arg-type]
    assert first <= last <= len(original) or not original
    cores = []
    for shown in lines[skip + 1 :]:
        core = shown[1:] if shown.startswith("…") else shown
        cores.append(core[:-1] if core.endswith("…") else core)
    assert any(original[first - 1 :].startswith(core) for core in cores)


# Feature: core-detection-pipeline, Property 24: Evidence provenance integrity. The SHA-256 of
# every entry and of raw_bytes is unchanged by view building and bundle building; every
# non-metadata excerpt names an existing entry; every unclipped excerpt line equals the view
# line; for dense excerpts the text at physical_line, col_start to col_end of the original
# decoded text is what the excerpt shows.
@settings(max_examples=100, deadline=None)
@given(raw=st_hostile_vsix_bytes())
def test_evidence_provenance_integrity(raw: bytes) -> None:
    archive = read_archive(raw)
    before = digests(archive)
    signals = real_signals(archive)
    bundle = build_grimoire(archive, signals, DEFAULT)
    assert digests(archive) == before
    for excerpt in bundle.excerpts:
        if excerpt.file_path == "<metadata>":
            continue
        assert excerpt.file_path in archive.entries
        if excerpt.kind in ("code", "sensitive") and not excerpt.dense:
            check_whole_lines(archive, excerpt)
        if excerpt.dense and excerpt.kind in ("code", "sensitive", "diff", "manifest"):
            check_dense_position(archive, excerpt)


# Feature: core-detection-pipeline, Property 27: Evidence budget integrity. The rendered bundle
# never exceeds evidence_bundle_max_chars, total_chars equals its length, the header is at most
# 1,200 characters, and an excerpt built with a small budget has the same text as the same
# excerpt (file, kind, line range) built with a very large budget.
@settings(max_examples=100, deadline=None)
@given(raw=st_hostile_vsix_bytes(), small=st_settings())
def test_evidence_budget_integrity(raw: bytes, small: Settings) -> None:
    archive = read_archive(raw)
    signals = real_signals(archive)
    bundle = build_grimoire(archive, signals, small)
    rendered = render_grimoire(bundle)
    assert len(rendered) <= small.evidence_bundle_max_chars
    assert bundle.total_chars == len(rendered)
    assert len(bundle.header) <= HEADER_MAX_CHARS
    large = build_grimoire(archive, signals, small.model_copy(update={"evidence_bundle_max_chars": 10**7}))
    same = {(e.file_path, e.kind, e.start_line, e.end_line): e.text for e in large.excerpts}
    for excerpt in bundle.excerpts:
        key = (excerpt.file_path, excerpt.kind, excerpt.start_line, excerpt.end_line)
        if key in same:
            assert same[key] == excerpt.text


def test_the_dense_checks_are_not_vacuous() -> None:
    """Dense JS and dense Python give dense excerpts that pass the position check."""
    from tests.conftest import make_vsix

    minified = "".join(f"var v{i}=1;" for i in range(200)) + 'require("child_process").exec("x");' + "var z=2;"
    long_python = "x = 1; " * 300 + "exec(y); " + "z = 1; " * 100
    raw = make_vsix(
        {
            "extension/package.json": '{"name": "demo", "main": "./a.js"}',
            "extension/a.js": minified,
            "extension/b.py": long_python,
        }
    )
    archive = read_archive(raw)
    bundle = build_grimoire(archive, real_signals(archive), DEFAULT)
    dense = [e for e in bundle.excerpts if e.dense]
    assert {e.file_path for e in dense} == {"extension/a.js", "extension/b.py"}
    for excerpt in dense:
        check_dense_position(archive, excerpt)
    python = next(e for e in dense if e.file_path == "extension/b.py")
    assert python.col_start == long_python.index("exec(y)") + 1


def test_the_property_helpers_agree_on_a_known_bundle() -> None:
    """A fixed example, so a broken helper cannot hide behind random inputs."""
    from tests.conftest import make_vsix

    raw = make_vsix(
        {
            "extension/package.json": '{"name": "demo", "main": "./a.js"}',
            "extension/a.js": "let a = 1;\n" * 5 + "fetch(u);\n" + "let b = 2;\n" * 5,
        }
    )
    archive = read_archive(raw)
    bundle = build_grimoire(archive, real_signals(archive), DEFAULT)
    assert isinstance(bundle, GulyabaniGrimoire) and bundle.excerpts
    for excerpt in bundle.excerpts:
        if excerpt.kind in ("code", "sensitive"):
            check_whole_lines(archive, excerpt)
