"""Migration 004: store what a fingerprint was computed from (audit A12).

A stored fingerprint was reused for its version id alone. Now it is reused only when the archive
SHA-256 and the `min_blob_decoded_bytes` setting are the same as when it was computed. Both
columns are nullable: NULL for rows written before this migration, which are then computed again.
"""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE fingerprints ADD COLUMN archive_sha256 TEXT")
    conn.execute("ALTER TABLE fingerprints ADD COLUMN min_blob_decoded_bytes INTEGER")


def downgrade(conn: sqlite3.Connection) -> None:
    # DROP COLUMN needs SQLite 3.35 or newer, which Python 3.12 builds ship.
    conn.execute("ALTER TABLE fingerprints DROP COLUMN min_blob_decoded_bytes")
    conn.execute("ALTER TABLE fingerprints DROP COLUMN archive_sha256")
