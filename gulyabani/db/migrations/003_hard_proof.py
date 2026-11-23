"""Migration 003: store whether a verdict was based on hard proof (audit A5).

Hard proof is a campaign link or an Open VSX malicious-list match. The cache used to guess it
from "malicious with confidence 1.0", but a strong Stage 2 verdict can also reach 1.0.

The column is nullable: 1 for hard proof, 0 for none, NULL for rows written before this
migration. NULL means "unknown"; the cache treats it as "no hard proof" so new hard proof always
causes a fresh scan.
"""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE verdicts ADD COLUMN hard_proof INTEGER")


def downgrade(conn: sqlite3.Connection) -> None:
    # DROP COLUMN needs SQLite 3.35 or newer, which Python 3.12 builds ship.
    conn.execute("ALTER TABLE verdicts DROP COLUMN hard_proof")
