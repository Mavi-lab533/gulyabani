"""SQLite connection helper and migration runner."""

from __future__ import annotations

import importlib.util
import logging
import re
import sqlite3
from pathlib import Path
from types import ModuleType

from gulyabani.models import GulyabaniError

log = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
_MIGRATION_NAME = re.compile(r"^(\d{3})_[a-z0-9_]+\.py$")


class DatabaseError(GulyabaniError):
    """The database file could not be opened or created."""


class MigrationError(GulyabaniError):
    """A schema migration failed and was rolled back."""


def open_db(path: str | Path) -> sqlite3.Connection:
    """Open (or create) the SQLite database at `path`.

    Tries WAL journal mode. If the filesystem does not support it, SQLite keeps
    its default mode and we continue without error.

    The connection is in autocommit mode; callers use explicit transactions.
    """
    db_path = Path(path).expanduser()
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, isolation_level=None)
        mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    except (OSError, sqlite3.Error) as exc:
        raise DatabaseError(
            f"Could not open or create the database file at {db_path}: {exc}. "
            "Check that the folder exists and that you can write to it, "
            "or set DATABASE_PATH to another location."
        ) from None
    if str(mode).lower() != "wal":
        log.info("WAL journal mode not available (got %r); using the default mode.", mode)
    return conn


def current_version(conn: sqlite3.Connection) -> int:
    """Return the stored schema version, or 0 for a new database."""
    conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)")
    row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def discover_migrations(directory: Path = MIGRATIONS_DIR) -> list[tuple[int, Path]]:
    """List `NNN_description.py` files in `directory`, sorted by number."""
    found: list[tuple[int, Path]] = []
    for file in directory.iterdir():
        match = _MIGRATION_NAME.match(file.name)
        if match:
            found.append((int(match.group(1)), file))
    numbers = [n for n, _ in found]
    if len(numbers) != len(set(numbers)):
        raise MigrationError(f"Two migration files in {directory} share the same number.")
    return sorted(found)


def _load_module(file: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"_gulyabani_migration_{file.stem}", file)
    if spec is None or spec.loader is None:
        raise MigrationError(f"Migration {file.name} could not be loaded.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _apply(conn: sqlite3.Connection, number: int, file: Path) -> None:
    """Apply one migration inside its own transaction."""
    conn.execute("BEGIN")
    try:
        _load_module(file).upgrade(conn)
        conn.execute("DELETE FROM schema_version")
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (number,))
        conn.execute("COMMIT")
    except Exception as exc:
        conn.execute("ROLLBACK")
        raise MigrationError(
            f"Migration {file.name} failed and was rolled back: {exc}"
        ) from None


def run_migrations(conn: sqlite3.Connection, directory: Path = MIGRATIONS_DIR) -> int:
    """Apply every migration above the stored version, in order. Return the new version."""
    version = current_version(conn)
    for number, file in discover_migrations(directory):
        if number > version:
            _apply(conn, number, file)
            version = number
    return version
