"""Authenticated AES-GCM backups of SQLCipher-encrypted Sentinel databases."""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv

from . import db_engine

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

MAGIC = b"SYRAVON-BACKUP-V1\x00"
MAX_BACKUP_BYTES = 512 * 1024 * 1024
AAD = b"syravon-sentinel-backup:v1"


def _fsync_directory(directory: Path) -> None:
    """Persist directory entry changes where directory fsync is supported."""
    if os.name == "nt":
        # Python does not provide portable directory fsync support on Windows.
        # Backup/restore file contents are fsynced before publication.
        return

    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY

    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class BackupError(RuntimeError):
    pass


def _key() -> bytes:
    raw = os.getenv("SYRAVON_BACKUP_KEY", "").strip()
    if not raw:
        raise BackupError("SYRAVON_BACKUP_KEY is not configured")
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise BackupError("SYRAVON_BACKUP_KEY must be base64") from exc
    if len(key) != 32:
        raise BackupError("SYRAVON_BACKUP_KEY must decode to 32 bytes")
    return key


def generate_backup_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _validate_database(path: Path) -> None:
    """Authenticate and validate a SQLCipher database."""
    conn = db_engine.connect_database(path)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise BackupError("SQLCipher database integrity check failed")

        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise BackupError("SQLCipher database failed foreign-key integrity check")
    finally:
        conn.close()


def create_encrypted_backup(
    db_path: str | Path,
    output_path: str | Path,
) -> Path:
    source = Path(db_path).resolve()
    destination = Path(output_path).resolve()

    if not source.exists():
        raise BackupError("Database file does not exist")
    if source == destination:
        raise BackupError("Backup destination must differ from the source database")
    if destination.exists():
        raise FileExistsError("Refusing to overwrite an existing encrypted backup")

    backup_key = _key()
    destination.parent.mkdir(parents=True, exist_ok=True)

    fd, snapshot_name = tempfile.mkstemp(
        prefix="syravon-encrypted-db-",
        suffix=".sqlcipher",
    )
    os.close(fd)
    snapshot = Path(snapshot_name)

    try:
        # Both connections use the independent SYRAVON_DB_KEY.
        src = db_engine.connect_database(source)
        try:
            dst = db_engine.connect_database(snapshot)
            try:
                src.backup(dst)

                integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    raise BackupError("SQLCipher snapshot integrity check failed")

                if dst.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise BackupError("SQLCipher snapshot failed foreign-key check")
            finally:
                dst.close()
        finally:
            src.close()

        if snapshot.stat().st_size > MAX_BACKUP_BYTES:
            raise BackupError("Database snapshot exceeds the 512 MiB backup limit")

        # Snapshot bytes are already SQLCipher-encrypted.
        encrypted_db = snapshot.read_bytes()
        nonce = secrets.token_bytes(12)
        encrypted_backup = (
            MAGIC + nonce + AESGCM(backup_key).encrypt(nonce, encrypted_db, AAD)
        )

        fd, temp_name = tempfile.mkstemp(
            prefix=destination.name + ".",
            suffix=".tmp",
            dir=destination.parent,
        )
        temp_destination = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encrypted_backup)
                handle.flush()
                os.fsync(handle.fileno())
            if destination.exists():
                raise FileExistsError(
                    "Refusing to overwrite an existing encrypted backup"
                )
            # Atomic creation fails if destination already exists.
            os.link(temp_destination, destination)
            temp_destination.unlink()
            _fsync_directory(destination.parent)
        finally:
            temp_destination.unlink(missing_ok=True)

        return destination
    finally:
        snapshot.unlink(missing_ok=True)


def restore_encrypted_backup(
    backup_path: str | Path,
    destination_path: str | Path,
) -> Path:
    source = Path(backup_path).resolve()
    destination = Path(destination_path).resolve()

    if not source.is_file():
        raise BackupError("Encrypted backup file does not exist")
    if destination.exists():
        raise BackupError(
            "Refusing to overwrite an existing database; choose a new path"
        )

    max_file_size = MAX_BACKUP_BYTES + len(MAGIC) + 28
    if source.stat().st_size > max_file_size:
        raise BackupError("Encrypted backup exceeds the 512 MiB backup limit")

    blob = source.read_bytes()
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
        raise BackupError("Backup format is invalid or truncated")

    backup_key = _key()
    offset = len(MAGIC)
    nonce = blob[offset:offset + 12]
    ciphertext = blob[offset + 12:]

    try:
        encrypted_db = AESGCM(backup_key).decrypt(nonce, ciphertext, AAD)
    except Exception as exc:
        raise BackupError(
            "Backup authentication failed; wrong key or damaged file"
        ) from exc

    if len(encrypted_db) > MAX_BACKUP_BYTES:
        raise BackupError("Restored database exceeds the 512 MiB backup limit")

    destination.parent.mkdir(parents=True, exist_ok=True)

    fd, temp_name = tempfile.mkstemp(
        prefix=destination.name + ".",
        suffix=".restore-tmp",
        dir=destination.parent,
    )
    temp = Path(temp_name)

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted_db)
            handle.flush()
            os.fsync(handle.fileno())

        # This authenticates the SQLCipher key and validates database contents.
        _validate_database(temp)

        if destination.exists():
            raise BackupError(
                "Refusing to overwrite an existing database; choose a new path"
            )

        # Atomic creation fails if destination already exists.
        os.link(temp, destination)
        temp.unlink()
        _fsync_directory(destination.parent)
    finally:
        temp.unlink(missing_ok=True)

    return destination


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Syravon Sentinel SQLCipher encrypted backup utility"
    )
    parser.add_argument("--generate-key", action="store_true")
    parser.add_argument("--create", nargs=2, metavar=("DATABASE", "BACKUP"))
    parser.add_argument("--restore", nargs=2, metavar=("BACKUP", "NEW_DATABASE"))
    args = parser.parse_args()

    if args.generate_key:
        print(generate_backup_key())
    elif args.create:
        print(create_encrypted_backup(*args.create))
    elif args.restore:
        print(restore_encrypted_backup(*args.restore))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
