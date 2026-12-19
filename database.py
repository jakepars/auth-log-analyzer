import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from werkzeug.security import generate_password_hash


PROJECT_FOLDER = Path(__file__).parent
DATABASE_PATH = PROJECT_FOLDER / "instance" / "auth_analyzer.db"


# These credentials are intentionally public and exist only for the
# local training simulator. They must never be used for real accounts.
DEMO_USERS = (
    ("alex", "BlueSky!27", "user"),
    ("sam", "RiverStone!42", "user"),
    ("jordan", "MapleLeaf!84", "user"),
    ("taylor", "SilverMoon!19", "user"),
    ("morgan", "CedarTrail!63", "user"),
    ("soc_admin", "AdminLab!2026", "admin"),
)


def utc_now() -> str:
    """Return the current UTC time in a consistent text format."""

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def open_database() -> Iterator[sqlite3.Connection]:
    """Open the database and safely commit or roll back changes."""

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    """Create the database tables and fake training accounts."""

    with open_database() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                                                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                                                 password_hash TEXT NOT NULL,
                                                 role TEXT NOT NULL
                                                 CHECK (role IN ('user', 'admin')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
                );

            CREATE TABLE IF NOT EXISTS login_attempts (
                                                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                          attempted_at TEXT NOT NULL,
                                                          username TEXT NOT NULL,
                                                          source_ip TEXT NOT NULL,
                                                          result TEXT NOT NULL
                                                          CHECK (result IN ('SUCCESS', 'FAIL', 'BLOCKED')),
                reason TEXT
                );

            CREATE TABLE IF NOT EXISTS alerts (
                                                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                  created_at TEXT NOT NULL,
                                                  alert_type TEXT NOT NULL,
                                                  severity TEXT NOT NULL
                                                  CHECK (
                                                  severity IN (
                                                  'LOW',
                                                  'MEDIUM',
                                                  'HIGH',
                                                  'CRITICAL'
            )
                ),
                source_ip TEXT NOT NULL,
                username TEXT,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN'
                CHECK (status IN ('OPEN', 'RESOLVED')),
                block_expires_at TEXT
                );

            CREATE TABLE IF NOT EXISTS blocks (
                                                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                                                  source_ip TEXT NOT NULL UNIQUE,
                                                  reason TEXT NOT NULL,
                                                  blocked_at TEXT NOT NULL,
                                                  expires_at TEXT NOT NULL,
                                                  active INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS login_attempt_ip_time
                ON login_attempts (source_ip, attempted_at);

            CREATE INDEX IF NOT EXISTS login_attempt_user_time
                ON login_attempts (username, attempted_at);

            CREATE INDEX IF NOT EXISTS alert_status_time
                ON alerts (status, created_at);

            CREATE INDEX IF NOT EXISTS block_active_expiration
                ON blocks (active, expires_at);
            """
        )

        seed_demo_users(connection)


def seed_demo_users(connection: sqlite3.Connection) -> None:
    """Add the fake accounts if they do not already exist."""

    created_at = utc_now()

    for username, password, role in DEMO_USERS:
        connection.execute(
            """
            INSERT INTO users (
                username,
                password_hash,
                role,
                created_at
            )
            VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO NOTHING
            """,
            (
                username,
                generate_password_hash(password),
                role,
                created_at,
            ),
        )


def find_user(username: str) -> dict | None:
    """Find an active user by username."""

    with open_database() as connection:
        row = connection.execute(
            """
            SELECT
                id,
                username,
                password_hash,
                role,
                is_active,
                created_at
            FROM users
            WHERE username = ?
              AND is_active = 1
            """,
            (username,),
        ).fetchone()

    if row is None:
        return None

    return dict(row)