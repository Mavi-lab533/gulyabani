"""Synthetic cards and a temporary database for the web UI tests. Harmless data only, no network."""

from __future__ import annotations

import sqlite3
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gulyabani import api, store
from gulyabani.config import Settings
from gulyabani.contract_card import card_from_result
from gulyabani.contract_gate import Finding as GateFinding
from gulyabani.contract_gate import ScanResult, Verdict as GateVerdict
from gulyabani.db import open_db, run_migrations
from gulyabani.models import Coverage, Finding, UnreadFile, Verdict, XRayCard


def settings_for(tmp_path: Path) -> Settings:
    return Settings(_env_file=None, database_path=str(tmp_path / "ui.db"))


def client_for(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    settings = settings_for(tmp_path)
    monkeypatch.setattr(api, "load_settings", lambda: settings)
    return TestClient(api.app)


def connect(tmp_path: Path) -> sqlite3.Connection:
    conn = open_db(settings_for(tmp_path).database_path)
    run_migrations(conn)
    return conn


def extension_card(
    *,
    verdict: str = "suspicious",
    display_name: str = "Demo Extension",
    extension_id: str = "demo.ext",
    version: str = "1.0.0",
    quote: str = "fetch('http://localhost:8080/beacon')",
    file_path: str = "extension/main.js",
    reason: str = "contacts a local test address",
    summary: str = "This extension looks suspicious.",
    ai_court_note: str | None = None,
    skipped: list[str] | None = None,
    unread: list[UnreadFile] | None = None,
    unproven: list[str] | None = None,
    notes: list[str] | None = None,
) -> XRayCard:
    coverage = Coverage(
        code_bytes_total=100, sensitive_lines_total=2, sensitive_lines_shown=1, signals_dropped=[],
        unread_files=list(unread or []),
    )
    return XRayCard(
        extension_id=extension_id,
        display_name=display_name,
        version=version,
        verdict=Verdict(verdict=verdict, confidence=0.0, reasons=[reason], citations=[], stage="stage1",  # type: ignore[arg-type]
                        coverage=coverage),
        plain_summary=summary,
        what_to_do="Proceed with caution and review the flagged lines before you install this extension.",
        debate_summary=None,
        findings=[Finding(file_path=file_path, start_line=3, end_line=3, quote=quote, severity="medium",
                          phrase="contacts an outside web address", technical="external URL")],
        unproven_claims=list(unproven or []),
        skipped_checks=list(skipped or []),
        notes=list(notes or []),
        ai_court_note=ai_court_note,
        evidence_strength="medium",
    )


def contract_card(kind: str, *, name: str = "Vault.sol", quote: str = "    owner.call{value: amount}(\"\");",
                  reason: str = "the file is empty") -> XRayCard:
    findings = []
    if kind == GateVerdict.FINDINGS:
        findings = [GateFinding(rule_id="unchecked_call", title="Unchecked low-level call", explanation="test",
                                severity="medium", confidence="likely", file=name, line=7,
                                evidence=((7, quote),))]
    result = ScanResult(
        file=name, verdict=kind, findings=findings, rules_run=["unchecked_call", "tx_origin_auth"], rules_failed=[],
        reason=reason if kind == GateVerdict.COULD_NOT_BE_CHECKED else None,
    )
    return card_from_result(result, name, "\n" * 6 + quote + "\n")


VOID_TAGS = frozenset({"meta", "link", "input", "br"})


class Parsed(HTMLParser):
    """Every start tag with its attributes, and every text node with the tags (and classes) around it."""

    def __init__(self, markup: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.texts: list[tuple[str, tuple[str, ...]]] = []
        self._stack: list[str] = []
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        found = dict(attrs)
        self.tags.append((tag, found))
        if tag not in VOID_TAGS:
            classes = (found.get("class") or "").split()
            self._stack.append(".".join([tag, *classes]))

    def handle_endtag(self, tag: str) -> None:
        while self._stack:
            if self._stack.pop().split(".")[0] == tag:
                break

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.texts.append((data, tuple(self._stack)))

    def all_text(self) -> str:
        return "".join(data for data, _ in self.texts)

    def text_inside(self, marker: str) -> list[str]:
        """Text nodes that sit inside an element whose tag.class path contains `marker`."""
        return [data for data, stack in self.texts if any(marker in item for item in stack)]

    def text_outside(self, marker: str) -> str:
        return " ".join(data for data, stack in self.texts if not any(marker in item for item in stack))


def save_extension(conn: sqlite3.Connection, card: XRayCard) -> None:
    vid = store.version_id(*card.extension_id.split(".", 1), card.version)
    store.save_card(conn, vid, card)
