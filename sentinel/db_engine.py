"""Fail-closed SQLCipher database connection engine."""
from __future__ import annotations

import argparse
import base64
import os
import secrets
from pathlib import Path

import sqlcipher3


class DatabaseEncryptionError(RuntimeError):
    """Database encryption configuration or authentication failed."""


def _prepare_database_path(db_path: Path) -> None:
    """Create missing parent directories and database file restrictively.

    Existing directories and database files are deliberately never chmod'ed.
    """
    missing = []
    parent = db_path.parent

    while not parent.exists():
        missing.append(parent)
        parent = parent.parent

    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if not directory.is_dir():
                raise

    # O_EXCL ensures an existing file is never modified or truncated.
    try:
        fd = os.open(
            db_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
    except FileExistsError:
        return
    else:
        os.close(fd)


def generate_database_key() -> str:
    """Generate a random 256-bit database key encoded as base64."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def load_database_key() -> bytes:
    """Load and validate the dedicated SQLCipher key."""
    raw = os.getenv("SYRAVON_DB_KEY", "").strip()

    if not raw:
        raise DatabaseEncryptionError(
            "SYRAVON_DB_KEY is not configured; refusing unencrypted database access"
        )

    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise DatabaseEncryptionError(
            "SYRAVON_DB_KEY must be valid base64"
        ) from exc

    if len(key) != 32:
        raise DatabaseEncryptionError(
            "SYRAVON_DB_KEY must decode to exactly 32 bytes"
        )

    return key


def connect_database(
    path: str | Path,
    *,
    timeout: float = 10,
    readonly: bool = False,
):
    """Open an authenticated SQLCipher database; never fall back to SQLite."""
    db_path = Path(path).resolve()

    if readonly and not db_path.is_file():
        raise FileNotFoundError(db_path)

    # Reject a standard plaintext SQLite database before SQLCipher opens it.
    # Empty/new files are allowed for first-time SQLCipher database creation.
    if db_path.is_file() and db_path.stat().st_size >= 16:
        with db_path.open("rb") as handle:
            header = handle.read(16)
        if header == b"SQLite format 3\x00":
            raise DatabaseEncryptionError(
                "Plaintext SQLite database detected; refusing SQLCipher access"
            )

    key = load_database_key()

    if not readonly:
        _prepare_database_path(db_path)

    conn = None

    try:
        if readonly:
            uri = f"{db_path.as_uri()}?mode=ro"
            conn = sqlcipher3.connect(
                uri, uri=True, timeout=timeout
            )
        else:
            conn = sqlcipher3.connect(db_path, timeout=timeout)

        # Use a hex literal so the key is not interpreted as SQL text.
        conn.execute(f"PRAGMA key = \"x'{key.hex()}'\"")

        # Force authentication immediately. A wrong key must fail here.
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()

        conn.row_factory = sqlcipher3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")

        return conn

    except Exception as exc:
        if conn is not None:
            conn.close()
        raise DatabaseEncryptionError(
            "SQLCipher database authentication/open failed; "
            "check the database key and database format"
        ) from exc


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Syravon Sentinel SQLCipher database key utility"
    )
    parser.add_argument("--generate-key", action="store_true")
    args = parser.parse_args()

    if args.generate_key:
        print(generate_database_key())
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
