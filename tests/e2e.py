"""Setup and inspection helpers for the end-to-end tests. Fakes only: no network, no real AI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gulyabani import store
from gulyabani.config import Settings
from gulyabani.db import open_db, run_migrations
from gulyabani.filter import campaign_memory
from gulyabani.models import GulyabaniGrimoire, Signal, XRayCard
from gulyabani.pipeline import PipelineDeps, run_scan
from tests.helpers.fake_openvsx import FakeOpenVsx, recorded_marketplace
from tests.pipeline_helpers import forbidden_adapter, llm_settings, scan_settings
from tests.scenarios import SCENARIOS, extension_id


@dataclass
class Run:
    """One scenario, its fake world and the settings to scan it with."""

    name: str
    ext_id: str
    version: str
    target: bytes
    server: FakeOpenVsx
    settings: Settings
    adapter: Any = None
    metadata: dict[str, Any] | None = None
    prior: bytes | None = None

    def republish(self, target: bytes) -> None:
        """Publish different archive bytes under the same version (a different SHA-256)."""
        assert self.metadata is not None
        self.server.publish(self.metadata, target, self.prior)
        self.target = target

    @property
    def vid(self) -> str:
        return f"{self.ext_id}@{self.version}"

    def deps(self) -> PipelineDeps:
        factory = (lambda settings: self.adapter) if self.adapter is not None else forbidden_adapter
        return PipelineDeps(http_factory=self.server.http_factory(), adapter_factory=factory)

    def scan(self, *, no_ai: bool = True, version: str | None = None, settings: Settings | None = None) -> XRayCard:
        return run_scan(self.ext_id, version, no_ai, settings or self.settings, deps=self.deps())

    def open(self):  # type: ignore[no-untyped-def]
        return open_db(self.settings.database_path)

    def stored(self) -> tuple[list[Signal], GulyabaniGrimoire | None]:
        conn = self.open()
        try:
            return store.load_signals(conn, self.vid), store.load_grimoire(conn, self.vid)
        finally:
            conn.close()

    def seed_campaign(self, entries: tuple[tuple[str, str, str], ...] | None = None) -> None:
        add_campaign_entries(self.settings, entries if entries is not None else SCENARIOS[self.name].campaign_seed)


def add_campaign_entries(settings: Settings, entries: tuple[tuple[str, str, str], ...]) -> None:
    conn = open_db(settings.database_path)
    try:
        run_migrations(conn)
        for entry_type, value, campaign in entries:
            assert campaign_memory.add(conn, entry_type, value, campaign) in ("added", "duplicate")
    finally:
        conn.close()


def prepare(
    tmp_path: Path, name: str, *, adapter: Any = None, seed: bool = True, server: FakeOpenVsx | None = None, **overrides: Any
) -> Run:
    """Build the scenario `name`, publish it on a fake server and return a ready-to-scan Run.

    With an `adapter` the settings carry made-up LLM variables so that Stage 2 may run.
    """
    info = SCENARIOS[name]
    metadata, target, prior = info.builder()
    fake = server or FakeOpenVsx()
    ext_id = fake.publish(metadata, target, prior)
    if info.marketplace_twin:
        fake.marketplace[ext_id] = recorded_marketplace()
    make_settings = llm_settings if adapter is not None else scan_settings
    settings = make_settings(tmp_path, **{**info.settings, **overrides})
    run = Run(name, extension_id(metadata), metadata["version"], target, fake, settings, adapter, metadata, prior)
    if seed and info.campaign_seed:
        run.seed_campaign()
    return run
