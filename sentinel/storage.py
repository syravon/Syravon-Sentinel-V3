"""SQLite persistence helpers with bounded inputs and explicit connection cleanup."""
from __future__ import annotations

import json
from . import db_engine
import sqlcipher3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .crypto import (
    DecryptionError, EncryptionConfigurationError, encrypt_text, decrypt_text,
    is_encrypted, load_keyring, rotate_text,
)

DB_PATH = Path(__file__).resolve().parent.parent / "sentinel.db"
MIN_LIST_LIMIT = 1
MAX_LIST_LIMIT = 100
_ALLOWED_STATUSES = {"Unverified", "Reviewed", "Resolved", "False Positive"}


class StorageDataError(RuntimeError):
    """Persisted database content is malformed or cannot be decoded safely."""


@contextmanager
def get_connection() -> Iterator[sqlcipher3.Connection]:
    """Yield an authenticated SQLCipher connection and always close it."""
    conn = db_engine.connect_database(DB_PATH, timeout=10)
    try:
        conn.row_factory = sqlcipher3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        # sqlite's connection context manager commits/rolls back; it does not close.
        with conn:
            yield conn
    finally:
        conn.close()


def _validate_positive_id(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def init_db() -> None:
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                host TEXT,
                status_code INTEGER,
                created_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                evidence TEXT,
                recommendation TEXT,
                verification_status TEXT NOT NULL,
                confidence TEXT NOT NULL,
                source TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
        """)


def save_scan(report: dict, findings: list[dict]) -> int:
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    if not isinstance(report.get("target"), str) or not report["target"].strip():
        raise ValueError("report target must be a non-empty string")
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")

    try:
        report_json = json.dumps(report, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("report contains data that cannot be stored as JSON") from exc

    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO scans (target, host, status_code, created_at, report_json)
            VALUES (?, ?, ?, ?, ?)
        """, (
            encrypt_text(report.get("target")), encrypt_text(report.get("host")) if report.get("host") is not None else None, report.get("status_code"),
            created_at, encrypt_text(report_json),
        ))
        scan_id = cursor.lastrowid

        for finding in findings:
            if not isinstance(finding, dict):
                raise ValueError("each finding must be an object")
            try:
                storage_id = f"{scan_id}:{finding['id']}"
                values = (
                    storage_id, scan_id, encrypt_text(finding["title"]), encrypt_text(finding["severity"]),
                    encrypt_text(finding["evidence"]) if finding.get("evidence") is not None else None,
                    encrypt_text(finding["recommendation"]) if finding.get("recommendation") is not None else None,
                    encrypt_text(finding["verification_status"]), encrypt_text(finding["confidence"]),
                    encrypt_text(finding["source"]),
                )
            except KeyError as exc:
                raise ValueError(f"finding is missing required field: {exc.args[0]}") from exc

            conn.execute("""
                INSERT INTO findings (
                    id, scan_id, title, severity, evidence, recommendation,
                    verification_status, confidence, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, values)
        return int(scan_id)


def list_scans(limit: int = 50) -> list[dict]:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer between 1 and 100")
    if not MIN_LIST_LIMIT <= limit <= MAX_LIST_LIMIT:
        raise ValueError("limit must be between 1 and 100")

    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id, target, host, status_code, created_at
            FROM scans ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()
        results = [dict(row) for row in rows]
        for item in results:
            item["target"] = decrypt_text(item["target"])
            if item["host"] is not None:
                item["host"] = decrypt_text(item["host"])
        return results


def get_scan(scan_id: int) -> dict | None:
    _validate_positive_id(scan_id, "scan_id")
    with get_connection() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            return None

        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
        result = dict(scan)
        raw_report = decrypt_text(result.pop("report_json"))
        result["target"] = decrypt_text(result["target"])
        if result["host"] is not None:
            result["host"] = decrypt_text(result["host"])
        try:
            report = json.loads(raw_report)
        except (json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
            raise StorageDataError("Stored scan report is malformed; database recovery may be required") from exc
        if not isinstance(report, dict):
            raise StorageDataError("Stored scan report has an invalid structure")
        result["report"] = report
        decoded_findings = [dict(row) for row in findings]
        for finding in decoded_findings:
            for field in ("title", "severity", "evidence", "recommendation", "verification_status", "confidence", "source"):
                if finding[field] is not None:
                    finding[field] = decrypt_text(finding[field])
        result["findings"] = decoded_findings
        return result


def update_finding_status(finding_id: str, status: str) -> bool:
    if not isinstance(finding_id, str) or not finding_id.strip() or len(finding_id) > 256:
        raise ValueError("finding_id must be a non-empty string of at most 256 characters")
    if not isinstance(status, str) or status not in _ALLOWED_STATUSES:
        return False

    with get_connection() as conn:
        cursor = conn.execute("""
            UPDATE findings SET verification_status = ? WHERE id = ?
        """, (encrypt_text(status), finding_id))
        return cursor.rowcount > 0


def migrate_existing_data_to_encrypted() -> dict[str, int]:
    """Encrypt legacy plaintext fields in-place in one atomic transaction.

    Run only after backing up the database and configuring a durable keyring.
    Existing encrypted values are skipped, making this safe to re-run.
    """
    keyring = load_keyring()
    if keyring is None:
        raise EncryptionConfigurationError("Configure the data keyring before migrating the database")
    counts = {"scans": 0, "findings": 0}
    with get_connection() as conn:
        scan_rows = conn.execute("SELECT id, target, host, report_json FROM scans").fetchall()
        for row in scan_rows:
            values = []
            for field in ("target", "host", "report_json"):
                value = row[field]
                values.append(value if value is None or is_encrypted(value) else encrypt_text(value, keyring=keyring))
            if values[0] != row["target"] or values[1] != row["host"] or values[2] != row["report_json"]:
                conn.execute("UPDATE scans SET target=?, host=?, report_json=? WHERE id=?", (*values, row["id"]))
                counts["scans"] += 1

        fields = ("title", "severity", "evidence", "recommendation", "verification_status", "confidence", "source")
        finding_rows = conn.execute("SELECT id, " + ", ".join(fields) + " FROM findings").fetchall()
        for row in finding_rows:
            values = [row[field] if row[field] is None or is_encrypted(row[field]) else encrypt_text(row[field], keyring=keyring) for field in fields]
            if any(values[i] != row[field] for i, field in enumerate(fields)):
                assignments = ", ".join(f"{field}=?" for field in fields)
                conn.execute(f"UPDATE findings SET {assignments} WHERE id=?", (*values, row["id"]))
                counts["findings"] += 1
    return counts


def rotate_database_keys() -> dict[str, int]:
    """Re-encrypt all encrypted fields with the active key in the configured keyring."""
    keyring = load_keyring()
    if keyring is None:
        raise EncryptionConfigurationError("Configure the data keyring before key rotation")
    counts = {"scans": 0, "findings": 0}
    with get_connection() as conn:
        scan_rows = conn.execute("SELECT id, target, host, report_json FROM scans").fetchall()
        for row in scan_rows:
            vals = [rotate_text(row[f], keyring=keyring) if row[f] is not None else None for f in ("target", "host", "report_json")]
            if vals != [row["target"], row["host"], row["report_json"]]:
                conn.execute("UPDATE scans SET target=?, host=?, report_json=? WHERE id=?", (*vals, row["id"]))
                counts["scans"] += 1
        fields = ("title", "severity", "evidence", "recommendation", "verification_status", "confidence", "source")
        rows = conn.execute("SELECT id, " + ", ".join(fields) + " FROM findings").fetchall()
        for row in rows:
            vals = [rotate_text(row[f], keyring=keyring) if row[f] is not None else None for f in fields]
            if vals != [row[f] for f in fields]:
                assignments = ", ".join(f"{f}=?" for f in fields)
                conn.execute(f"UPDATE findings SET {assignments} WHERE id=?", (*vals, row["id"]))
                counts["findings"] += 1
    return counts
