"""Migration 006: give `xray_cards` an integer id (web UI, task 2.3).

`xray_cards` was keyed only by `version_id` (text). The web UI links to a stored card by an integer id,
and `GET /scans` lists newest first, so the table is rebuilt with `id INTEGER PRIMARY KEY AUTOINCREMENT`.
`version_id` stays unique, so saving a card again still replaces the earlier row (and gives it a new,
higher id). Existing rows are copied in the order of `rendered_at`.
"""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE xray_cards_new (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            version_id  TEXT NOT NULL UNIQUE REFERENCES extension_versions(id),
            card_json   TEXT NOT NULL,
            rendered_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "INSERT INTO xray_cards_new (version_id, card_json, rendered_at) "
        "SELECT version_id, card_json, rendered_at FROM xray_cards ORDER BY rendered_at, rowid"
    )
    conn.execute("DROP TABLE xray_cards")
    conn.execute("ALTER TABLE xray_cards_new RENAME TO xray_cards")
    conn.execute("CREATE INDEX xray_cards_rendered_idx ON xray_cards(rendered_at)")


def downgrade(conn: sqlite3.Connection) -> None:
    conn.execute("DROP INDEX IF EXISTS xray_cards_rendered_idx")
    conn.execute(
        """CREATE TABLE xray_cards_old (
            version_id  TEXT PRIMARY KEY REFERENCES extension_versions(id),
            card_json   TEXT NOT NULL,
            rendered_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "INSERT INTO xray_cards_old (version_id, card_json, rendered_at) "
        "SELECT version_id, card_json, rendered_at FROM xray_cards ORDER BY id"
    )
    conn.execute("DROP TABLE xray_cards")
    conn.execute("ALTER TABLE xray_cards_old RENAME TO xray_cards")
