"""Migration 005: store Contract Gate cards (task 25a.2).

Extension cards are keyed by `namespace.name@semver`; a contract has no such key, so contract cards get
their own table with one row per scan (history). `source_sha256` is the SHA-256 of the source text that
was scanned; it is NULL when the file could not be read.
"""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE contract_cards (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            source_name      TEXT NOT NULL,
            source_sha256    TEXT,
            contract_verdict TEXT NOT NULL,
            finding_count    INTEGER NOT NULL,
            card_json        TEXT NOT NULL,
            scanned_at       TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX contract_cards_scanned_idx ON contract_cards(scanned_at)")


def downgrade(conn: sqlite3.Connection) -> None:
    conn.execute("DROP INDEX IF EXISTS contract_cards_scanned_idx")
    conn.execute("DROP TABLE IF EXISTS contract_cards")
