"""Table definitions for the initial schema (migration 001).

Each statement is run separately with `conn.execute` so the migration stays
inside the runner's transaction (`executescript` would commit early).
"""

INITIAL_TABLES: list[str] = [
    """CREATE TABLE extensions (
        id                 TEXT PRIMARY KEY,
        display_name       TEXT,
        description        TEXT,
        namespace_verified INTEGER NOT NULL DEFAULT 0,
        fetched_at         TEXT NOT NULL
    )""",
    """CREATE TABLE extension_versions (
        id                   TEXT PRIMARY KEY,
        extension_id         TEXT NOT NULL REFERENCES extensions(id),
        semver               TEXT NOT NULL,
        published_at         TEXT,
        publisher            TEXT,
        vsix_url             TEXT,
        vsix_sha256          TEXT,
        vsix_size_bytes      INTEGER,
        unscanned_too_large  INTEGER NOT NULL DEFAULT 0,
        fetched_at           TEXT NOT NULL
    )""",
    """CREATE TABLE fingerprints (
        version_id       TEXT PRIMARY KEY REFERENCES extension_versions(id),
        fingerprint_json TEXT NOT NULL,
        computed_at      TEXT NOT NULL
    )""",
    """CREATE TABLE signals (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        version_id    TEXT NOT NULL REFERENCES extension_versions(id),
        signal_type   TEXT NOT NULL,
        severity      TEXT NOT NULL,
        file_path     TEXT,
        line_number   INTEGER,
        evidence_text TEXT,
        extra_json    TEXT,
        recorded_at   TEXT NOT NULL
    )""",
    "CREATE INDEX signals_version_idx ON signals(version_id)",
    """CREATE TABLE evidence_bundles (
        version_id   TEXT PRIMARY KEY REFERENCES extension_versions(id),
        bundle_json  TEXT NOT NULL,
        computed_at  TEXT NOT NULL
    )""",
    """CREATE TABLE verdicts (
        version_id           TEXT PRIMARY KEY REFERENCES extension_versions(id),
        verdict              TEXT NOT NULL,
        confidence           REAL NOT NULL,
        reasons_json         TEXT NOT NULL,
        citations_json       TEXT NOT NULL,
        stage                TEXT NOT NULL,
        ruleset_version      TEXT NOT NULL DEFAULT '1',
        malicious_threshold  REAL NOT NULL DEFAULT 3.0,
        suspicious_threshold REAL NOT NULL DEFAULT 1.0,
        rendered_at          TEXT NOT NULL
    )""",
    """CREATE TABLE xray_cards (
        version_id  TEXT PRIMARY KEY REFERENCES extension_versions(id),
        card_json   TEXT NOT NULL,
        rendered_at TEXT NOT NULL
    )""",
    """CREATE TABLE campaign_memory (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_type    TEXT NOT NULL,
        value         TEXT NOT NULL UNIQUE,
        campaign_name TEXT NOT NULL,
        added_at      TEXT NOT NULL
    )""",
    "CREATE INDEX campaign_memory_value_idx ON campaign_memory(value)",
    """CREATE TABLE malicious_list_cache (
        id                 INTEGER PRIMARY KEY CHECK (id = 1),
        extension_ids_json TEXT NOT NULL,
        fetched_at         TEXT NOT NULL
    )""",
    """CREATE TABLE popular_extensions_cache (
        id             TEXT PRIMARY KEY,
        display_name   TEXT,
        description    TEXT,
        download_count INTEGER,
        fetched_at     TEXT NOT NULL
    )""",
    # The runner may already have created this table; keep IF NOT EXISTS.
    "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)",
]

# Drop order: children before parents.
INITIAL_TABLE_NAMES: list[str] = [
    "xray_cards",
    "verdicts",
    "evidence_bundles",
    "signals",
    "fingerprints",
    "extension_versions",
    "extensions",
    "campaign_memory",
    "malicious_list_cache",
    "popular_extensions_cache",
    "schema_version",
]
