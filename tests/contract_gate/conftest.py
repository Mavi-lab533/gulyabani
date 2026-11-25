"""Contract Gate tests: every contract scan stores its card, so each test gets its own temporary database.

The AI settings are blanked, so a test can never reach a real model even if a local .env file sets one.
Tests that need the AI court pass a fake adapter explicitly.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_contract_settings(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "contracts.db"))
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.setenv(name, "")
