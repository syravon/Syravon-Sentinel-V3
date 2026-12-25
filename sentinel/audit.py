"""Versioned, hash-chained audit log with HMAC-SHA256 for new records.

Legacy records (without a version field) retain their original SHA-256
verification. New records use HMAC-SHA256 and require a separate 32-byte
base64 key supplied through SYRAVON_AUDIT_HMAC_KEY.

Inter-process locking uses fcntl on POSIX and msvcrt on Windows.
This is tamper-evident logging, not tamper-proof storage.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os

if os.name == "nt":
    import msvcrt
else:
    import fcntl
import secrets
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)

AUDIT_PATH = PROJECT_ROOT / "sentinel_audit.jsonl"
_LOCK = Lock()
_GENESIS = "0" * 64
_VERSION = 2
_ALGORITHM = "HMAC-SHA256"


def _acquire_file_lock(lock_fd: int) -> None:
    if os.name == "nt":
        if os.fstat(lock_fd).st_size < 1:
            os.write(lock_fd, bytes(1))
        os.lseek(lock_fd, 0, os.SEEK_SET)
        msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)
    else:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)


def _release_file_lock(lock_fd: int) -> None:
    if os.name == "nt":
        os.lseek(lock_fd, 0, os.SEEK_SET)
        msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)


def _set_private_permissions(fd: int) -> None:
    if os.name != "nt":
        os.fchmod(fd, 0o600)



class AuditConfigurationError(RuntimeError):
    """Raised when audit signing configuration is missing or invalid."""


def _load_hmac_key() -> bytes:
    raw = os.getenv("SYRAVON_AUDIT_HMAC_KEY", "").strip()
    if not raw:
        raise AuditConfigurationError(
            "SYRAVON_AUDIT_HMAC_KEY is not configured; refusing to append"
        )
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise AuditConfigurationError(
            "SYRAVON_AUDIT_HMAC_KEY must be valid base64"
        ) from exc
    if len(key) != 32:
        raise AuditConfigurationError(
            "SYRAVON_AUDIT_HMAC_KEY must decode to exactly 32 bytes"
        )
    return key


def generate_key() -> str:
    """Generate a random 256-bit audit HMAC key encoded as base64."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _canonical(record: dict) -> bytes:
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _read_records(path: Path) -> list[dict]:
    records = []
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError("Audit record must be a JSON object")
            records.append(record)
    return records


def _verify_records(records: list[dict], key: bytes | None) -> bool:
    previous = _GENESIS
    seen_v2 = False

    for original in records:
        record = dict(original)
        try:
            digest = record.pop("hash")
            claimed_previous = record.pop("previous_hash")

            if not isinstance(digest, str) or len(digest) != 64:
                return False
            if not isinstance(claimed_previous, str):
                return False
            if not hmac.compare_digest(claimed_previous, previous):
                return False

            version = record.get("version")

            if version is None:
                # Legacy SHA-256 records must precede all v2 records.
                if seen_v2:
                    return False
                expected = hashlib.sha256(
                    previous.encode("ascii") + _canonical(record)
                ).hexdigest()

            elif version == _VERSION:
                seen_v2 = True
                if record.get("algorithm") != _ALGORITHM or key is None:
                    return False
                expected = hmac.new(
                    key,
                    previous.encode("ascii") + _canonical(record),
                    hashlib.sha256,
                ).hexdigest()
            else:
                return False

            if not hmac.compare_digest(digest, expected):
                return False

            previous = digest

        except (KeyError, TypeError, ValueError, UnicodeError):
            return False

    return True


def verify_audit_log(path: Path | str | None = None) -> bool:
    target = Path(path) if path is not None else AUDIT_PATH
    try:
        records = _read_records(target)
        # A key is required only if the file contains v2 records.
        has_v2 = any(record.get("version") == _VERSION for record in records)
        key = _load_hmac_key() if has_v2 else None
        return _verify_records(records, key)
    except (OSError, json.JSONDecodeError, AuditConfigurationError, ValueError):
        return False


def _last_hash(path: Path) -> str:
    records = _read_records(path)
    if not records:
        return _GENESIS
    digest = records[-1].get("hash")
    if not isinstance(digest, str):
        raise RuntimeError("Audit log is malformed; refusing to append")
    return digest


def record_event(event: str, details: dict | None = None) -> str:
    if not isinstance(event, str) or not event or len(event) > 80:
        raise ValueError("Invalid audit event")
    if details is not None and not isinstance(details, dict):
        raise ValueError("Audit details must be a dictionary")

    key = _load_hmac_key()
    payload = {
        "version": _VERSION,
        "algorithm": _ALGORITHM,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "details": details or {},
    }

    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    lock_path = AUDIT_PATH.with_name(AUDIT_PATH.name + ".lock")

    with _LOCK:
        lock_fd = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR,
            0o600,
        )
        try:
            _set_private_permissions(lock_fd)
            _acquire_file_lock(lock_fd)

            if not verify_audit_log(AUDIT_PATH):
                raise RuntimeError(
                    "Audit log integrity check failed; refusing to append"
                )

            previous = _last_hash(AUDIT_PATH)
            digest = hmac.new(
                key,
                previous.encode("ascii") + _canonical(payload),
                hashlib.sha256,
            ).hexdigest()

            record = {
                **payload,
                "previous_hash": previous,
                "hash": digest,
            }

            fd = os.open(
                AUDIT_PATH,
                os.O_CREAT | os.O_APPEND | os.O_WRONLY,
                0o600,
            )
            try:
                _set_private_permissions(fd)
                data = (
                    json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
                ).encode("utf-8")
                with os.fdopen(fd, "ab", closefd=False) as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                os.close(fd)

            return digest
        finally:
            _release_file_lock(lock_fd)
            os.close(lock_fd)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify the local Sentinel audit hash chain"
    )
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--path", default=str(AUDIT_PATH))
    args = parser.parse_args()

    if args.verify:
        ok = verify_audit_log(args.path)
        print("Audit log valid" if ok else "AUDIT LOG INTEGRITY FAILURE")
        raise SystemExit(0 if ok else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
