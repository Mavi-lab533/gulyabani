"""Smoke tests for the project skeleton."""

import importlib
import io
import zipfile

import pytest

from tests.conftest import make_vsix

MODULES = [
    "gulyabani",
    "gulyabani.cli",
    "gulyabani.pipeline",
    "gulyabani.ingester",
    "gulyabani.archive_reader",
    "gulyabani.text_view",
    "gulyabani.version_diff",
    "gulyabani.sensitive_lines",
    "gulyabani.patterns",
    "gulyabani.constants",
    "gulyabani.ai_adapter",
    "gulyabani.xray_card",
    "gulyabani.malicious_list",
    "gulyabani.config",
    "gulyabani.models",
    "gulyabani.filter",
    "gulyabani.filter.identity",
    "gulyabani.filter.fingerprint",
    "gulyabani.filter.static_rules",
    "gulyabani.filter.ai_patterns",
    "gulyabani.filter.campaign_memory",
    "gulyabani.court",
    "gulyabani.court.gulyabani_grimoire",
    "gulyabani.court.render",
    "gulyabani.court.hunter",
    "gulyabani.court.devils_advocate",
    "gulyabani.court.judge",
    "gulyabani.db",
    "gulyabani.db.schema",
    "gulyabani.db.migrations",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name: str) -> None:
    assert importlib.import_module(name) is not None


def test_make_vsix_builds_readable_archive() -> None:
    raw = make_vsix(
        {
            "extension/package.json": '{"name": "demo"}',
            "extension/icon.png": b"\x89PNG\r\n",
        }
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        assert sorted(archive.namelist()) == [
            "extension/icon.png",
            "extension/package.json",
        ]
        assert archive.read("extension/package.json") == b'{"name": "demo"}'
        assert archive.read("extension/icon.png") == b"\x89PNG\r\n"


def test_cli_app_exists() -> None:
    from gulyabani.cli import app

    assert app is not None
