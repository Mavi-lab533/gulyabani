"""Property test for the Stage 1 coordinator (task 11.2). No network, no AI."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.db import open_db, run_migrations
from gulyabani.filter import FilterRunner
from gulyabani.models import Signal
from tests.strategies import st_vsix_bytes
from tests.test_identity import make_meta, make_result

SETTINGS = Settings(_env_file=None)


def _summary(signals: list[Signal]) -> list[tuple[str, str, str | None, str]]:
    return [(s.signal_type, s.severity, s.file_path, s.evidence_text) for s in signals]


# Feature: core-detection-pipeline, Property 6: Stage 1 filter determinism. Two runs on the
# same ArchiveContents, prior, and config return signals with identical types, severities,
# file paths, and evidence texts.
@settings(max_examples=100, deadline=None)
@given(target_raw=st_vsix_bytes(), prior_raw=st.one_of(st.none(), st_vsix_bytes()))
def test_filter_runner_is_deterministic(target_raw: bytes, prior_raw: bytes | None) -> None:
    target = read_archive(target_raw)
    prior = read_archive(prior_raw) if prior_raw is not None else None
    result = make_result(make_meta("1.0.0"), make_meta("0.9.0") if prior else None)
    with tempfile.TemporaryDirectory() as folder:
        conn = open_db(Path(folder) / "p6.db")
        try:
            run_migrations(conn)
            runner = FilterRunner(SETTINGS, conn)
            first = _summary(runner(target, prior, result))
            second = _summary(runner(target, prior, result))
        finally:
            conn.close()
    assert first == second
