"""Migration 001: create every table of the initial schema."""

import sqlite3

from gulyabani.db.schema import INITIAL_TABLE_NAMES, INITIAL_TABLES


def upgrade(conn: sqlite3.Connection) -> None:
    for statement in INITIAL_TABLES:
        conn.execute(statement)


def downgrade(conn: sqlite3.Connection) -> None:
    for name in INITIAL_TABLE_NAMES:
        conn.execute(f"DROP TABLE IF EXISTS {name}")
