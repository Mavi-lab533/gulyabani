"""Migration 002: store the coverage object with each verdict (Req 21.5).

The column is nullable: NULL for verdicts without coverage (such as
"unscanned") and for rows written before this migration.
"""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE verdicts ADD COLUMN coverage_json TEXT")


def downgrade(conn: sqlite3.Connection) -> None:
    # DROP COLUMN needs SQLite 3.35 or newer, which Python 3.12 builds ship.
    conn.execute("ALTER TABLE verdicts DROP COLUMN coverage_json")
