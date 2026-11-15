"""Tests for the SQLite helper, the migration runner and migration 001."""

import importlib
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani import db
from gulyabani.db import (
    DatabaseError,
    MigrationError,
    current_version,
    open_db,
    run_migrations,
)
from gulyabani.db.schema import INITIAL_TABLE_NAMES

initial = importlib.import_module("gulyabani.db.migrations.001_initial")


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "test.db")
    yield connection
    connection.close()


def table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {r[0] for r in rows if not r[0].startswith("sqlite_")}


# --- open_db (task 1.6) ---------------------------------------------------


def test_open_db_creates_parent_and_uses_wal(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "g.db"
    connection = open_db(path)
    try:
        assert path.exists()
        mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode == "wal"
    finally:
        connection.close()


def test_open_db_continues_when_wal_unsupported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_connect = sqlite3.connect

    class NoWalConnection(sqlite3.Connection):
        def execute(self, sql: str, *args: object) -> sqlite3.Cursor:
            if sql.upper().startswith("PRAGMA JOURNAL_MODE=WAL"):
                return super().execute("SELECT 'delete'")
            return super().execute(sql, *args)

    def fake_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
        return real_connect(*args, factory=NoWalConnection, **kwargs)

    monkeypatch.setattr(db.sqlite3, "connect", fake_connect)
    connection = open_db(tmp_path / "nowal.db")
    try:
        assert connection.execute("SELECT 1").fetchone()[0] == 1
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        connection.close()


def test_open_db_parent_is_a_file_gives_plain_error(tmp_path: Path) -> None:
    blocker = tmp_path / "not_a_folder"
    blocker.write_text("x")
    with pytest.raises(DatabaseError) as info:
        open_db(blocker / "g.db")
    message = str(info.value)
    assert "Could not open or create the database file" in message
    assert "Traceback" not in message
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__ is True


def test_open_db_path_is_a_directory_gives_plain_error(tmp_path: Path) -> None:
    with pytest.raises(DatabaseError):
        open_db(tmp_path)


# --- migration runner (task 1.7) -----------------------------------------

GOOD_TEMPLATE = '''
def upgrade(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS applied (n INTEGER)")
    conn.execute("INSERT INTO applied (n) VALUES ({n})")

def downgrade(conn):
    pass
'''

BROKEN = '''
def upgrade(conn):
    conn.execute("CREATE TABLE half_done (x INTEGER)")
    conn.execute("INSERT INTO applied (n) VALUES (99)")
    raise RuntimeError("boom")

def downgrade(conn):
    pass
'''


def write_migration(directory: Path, name: str, body: str) -> None:
    (directory / name).write_text(body, encoding="utf-8")


def applied(conn: sqlite3.Connection) -> list[int]:
    return [r[0] for r in conn.execute("SELECT n FROM applied ORDER BY rowid")]


def test_runner_applies_in_order(tmp_path: Path, conn: sqlite3.Connection) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    # Written out of order on purpose; also a file that must be ignored.
    write_migration(migrations, "003_third.py", GOOD_TEMPLATE.format(n=3))
    write_migration(migrations, "001_first.py", GOOD_TEMPLATE.format(n=1))
    write_migration(migrations, "002_second.py", GOOD_TEMPLATE.format(n=2))
    write_migration(migrations, "__init__.py", "")
    write_migration(migrations, "notes.py", "raise RuntimeError('not a migration')")
    assert run_migrations(conn, migrations) == 3
    assert applied(conn) == [1, 2, 3]
    assert current_version(conn) == 3


def test_runner_skips_already_applied(tmp_path: Path, conn: sqlite3.Connection) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    write_migration(migrations, "001_first.py", GOOD_TEMPLATE.format(n=1))
    assert run_migrations(conn, migrations) == 1
    write_migration(migrations, "002_second.py", GOOD_TEMPLATE.format(n=2))
    assert run_migrations(conn, migrations) == 2
    assert run_migrations(conn, migrations) == 2
    assert applied(conn) == [1, 2]


def test_runner_rolls_back_and_names_failure(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    write_migration(migrations, "001_first.py", GOOD_TEMPLATE.format(n=1))
    write_migration(migrations, "002_broken.py", BROKEN)
    write_migration(migrations, "003_third.py", GOOD_TEMPLATE.format(n=3))
    with pytest.raises(MigrationError) as info:
        run_migrations(conn, migrations)
    assert "002_broken.py" in str(info.value)
    assert current_version(conn) == 1
    assert applied(conn) == [1]
    assert "half_done" not in table_names(conn)


def test_runner_rejects_duplicate_numbers(tmp_path: Path, conn: sqlite3.Connection) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    write_migration(migrations, "001_a.py", GOOD_TEMPLATE.format(n=1))
    write_migration(migrations, "001_b.py", GOOD_TEMPLATE.format(n=1))
    with pytest.raises(MigrationError):
        run_migrations(conn, migrations)


# --- migration 001 (task 1.8) --------------------------------------------


def test_fresh_database_reaches_latest_version(conn: sqlite3.Connection) -> None:
    latest = max(n for n, _ in db.discover_migrations())
    assert run_migrations(conn) == latest
    assert current_version(conn) == latest


def test_every_table_exists(conn: sqlite3.Connection) -> None:
    run_migrations(conn)
    assert set(INITIAL_TABLE_NAMES) <= table_names(conn)
    indexes = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")
    }
    assert {"signals_version_idx", "campaign_memory_value_idx"} <= indexes


def test_campaign_memory_value_is_unique(conn: sqlite3.Connection) -> None:
    run_migrations(conn)
    insert = (
        "INSERT INTO campaign_memory (entry_type, value, campaign_name, added_at) "
        "VALUES ('endpoint', 'bad.example.invalid', 'demo', '2026-01-01T00:00:00Z')"
    )
    conn.execute(insert)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(insert)


def test_malicious_list_cache_is_singleton(conn: sqlite3.Connection) -> None:
    run_migrations(conn)
    sql = "INSERT INTO malicious_list_cache (id, extension_ids_json, fetched_at) VALUES (?, '[]', 'now')"
    conn.execute(sql, (1,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql, (2,))


# --- migration 002 (task 1.15) --------------------------------------------

coverage_migration = importlib.import_module("gulyabani.db.migrations.002_coverage")
REAL_MIGRATIONS = db.MIGRATIONS_DIR


def verdict_columns(conn: sqlite3.Connection) -> list[str]:
    return [r[1] for r in conn.execute("PRAGMA table_info(verdicts)")]


def only_001(tmp_path: Path) -> Path:
    """A migrations folder holding just the real 001, to build a version-1 database."""
    folder = tmp_path / "v1"
    folder.mkdir()
    source = (REAL_MIGRATIONS / "001_initial.py").read_text(encoding="utf-8")
    write_migration(folder, "001_initial.py", source)
    return folder


def insert_verdict(conn: sqlite3.Connection, version_id: str) -> None:
    conn.execute(
        "INSERT INTO verdicts (version_id, verdict, confidence, reasons_json, "
        "citations_json, stage, rendered_at) VALUES (?, 'clean', 0.9, '[]', '[]', "
        "'stage1', '2026-01-01T00:00:00Z')",
        (version_id,),
    )


def test_fresh_database_reaches_version_2(conn: sqlite3.Connection) -> None:
    assert run_migrations(conn) >= 2
    assert "coverage_json" in verdict_columns(conn)


def test_version_1_database_upgrades_without_losing_rows(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    assert run_migrations(conn, only_001(tmp_path)) == 1
    insert_verdict(conn, "demo.ext@1.0.0")
    insert_verdict(conn, "demo.ext@1.0.1")
    assert run_migrations(conn) >= 2
    rows = conn.execute(
        "SELECT version_id, verdict, coverage_json FROM verdicts ORDER BY version_id"
    ).fetchall()
    assert rows == [("demo.ext@1.0.0", "clean", None), ("demo.ext@1.0.1", "clean", None)]


def test_coverage_downgrade_removes_column(conn: sqlite3.Connection) -> None:
    run_migrations(conn)
    insert_verdict(conn, "demo.ext@1.0.0")
    coverage_migration.downgrade(conn)
    assert "coverage_json" not in verdict_columns(conn)
    assert conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 1


def test_failing_coverage_migration_is_rolled_back_and_named(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    folder = only_001(tmp_path)
    write_migration(
        folder,
        "002_coverage.py",
        "def upgrade(conn):\n"
        "    conn.execute('ALTER TABLE verdicts ADD COLUMN coverage_json TEXT')\n"
        "    raise RuntimeError('simulated failure')\n"
        "def downgrade(conn):\n"
        "    pass\n",
    )
    with pytest.raises(MigrationError) as info:
        run_migrations(conn, folder)
    assert "002_coverage.py" in str(info.value)
    assert current_version(conn) == 1
    assert "coverage_json" not in verdict_columns(conn)


def test_downgrade_removes_tables(conn: sqlite3.Connection) -> None:
    run_migrations(conn)
    initial.downgrade(conn)
    assert table_names(conn).isdisjoint(INITIAL_TABLE_NAMES)
