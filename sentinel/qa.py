from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sentinel import backup, storage, db_engine
from sentinel.crypto import is_encrypted
from sentinel.audit import verify_audit_log

ROOT = Path(__file__).resolve().parent.parent
RESULTS = []

def record(name, status, detail=""):
    RESULTS.append({
        "test": name,
        "status": status,
        "detail": str(detail)
    })
    print(f"[{status}] {name}" + (f" - {detail}" if detail else ""))

def check(name, fn):
    try:
        detail = fn()
        record(name, "PASS", detail or "")
    except Exception as exc:
        record(name, "FAIL", f"{type(exc).__name__}: {exc}")

def run_command(name, args):
    result = subprocess.run(
        args, cwd=ROOT, capture_output=True, text=True
    )
    if result.returncode == 0:
        output = (result.stdout or "").strip().splitlines()
        detail = output[-1] if output else "Completed"
        record(name, "PASS", detail)
    else:
        detail = (result.stdout + "\n" + result.stderr).strip()
        record(name, "FAIL", detail[-2500:])

def database_integrity():
    path = ROOT / "sentinel.db"
    if not path.exists():
        raise FileNotFoundError("sentinel.db not found")
    conn = db_engine.connect_database(path, readonly=True)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if integrity != "ok" or violations:
            raise RuntimeError(
                f"integrity={integrity}; foreign_key_violations={len(violations)}"
            )
        return f"integrity={integrity}; foreign_key_violations=0"
    finally:
        conn.close()

def backup_security_suite():
    old_db_path = storage.DB_PATH
    old_backup_key = os.environ.get("SYRAVON_BACKUP_KEY")
    old_db_key = os.environ.get("SYRAVON_DB_KEY")
    old_data_keys = os.environ.get("SYRAVON_DATA_KEYS")
    old_active_key_id = os.environ.get("SYRAVON_ACTIVE_KEY_ID")

    try:
        with tempfile.TemporaryDirectory(prefix="syravon_qa_") as temp:
            folder = Path(temp)
            source = folder / "source.db"
            encrypted = folder / "backup.enc"
            restored = folder / "restored.db"

            valid_backup_key = backup.generate_backup_key()
            valid_db_key = base64.b64encode(os.urandom(32)).decode("ascii")
            valid_data_key = base64.b64encode(os.urandom(32)).decode("ascii")
            os.environ["SYRAVON_BACKUP_KEY"] = valid_backup_key
            os.environ["SYRAVON_DB_KEY"] = valid_db_key
            os.environ["SYRAVON_DATA_KEYS"] = json.dumps(
                {"qa-key": valid_data_key}
            )
            os.environ["SYRAVON_ACTIVE_KEY_ID"] = "qa-key"
            storage.DB_PATH = source
            storage.init_db()

            scan_id = storage.save_scan(
                {
                    "target": "https://qa-test.example",
                    "host": "qa-test.example",
                    "status_code": 200
                },
                [{
                    "id": "qa-finding-1",
                    "title": "QA Encryption Test",
                    "severity": "Low",
                    "evidence": "QA dummy evidence",
                    "recommendation": "QA dummy remediation",
                    "verification_status": "Unverified",
                    "confidence": "Low",
                    "source": "qa-runner"
                }]
            )

            conn = db_engine.connect_database(source)
            try:
                scan = conn.execute(
                    "SELECT target, host, report_json FROM scans WHERE id=?",
                    (scan_id,)
                ).fetchone()
                finding = conn.execute(
                    "SELECT title, severity, evidence, recommendation "
                    "FROM findings WHERE scan_id=?",
                    (scan_id,)
                ).fetchone()
                if not scan or not finding:
                    raise RuntimeError("QA records missing")
                if not all(is_encrypted(v) for v in list(scan) + list(finding)):
                    raise RuntimeError("One or more sensitive fields are not encrypted")
            finally:
                conn.close()

            record("Temporary database field encryption", "PASS")

            backup.create_encrypted_backup(source, encrypted)

            backup_sha256_before = hashlib.sha256(
                encrypted.read_bytes()
            ).hexdigest()

            if len(backup_sha256_before) != 64:
                raise RuntimeError("Encrypted backup SHA256 generation failed")

            backup.restore_encrypted_backup(encrypted, restored)

            backup_sha256_after = hashlib.sha256(
                encrypted.read_bytes()
            ).hexdigest()

            if backup_sha256_before != backup_sha256_after:
                raise RuntimeError("Encrypted backup changed during restore")

            storage.DB_PATH = restored
            data = storage.get_scan(scan_id)
            if not data or data["target"] != "https://qa-test.example":
                raise RuntimeError("Restored scan data mismatch")
            if data["findings"][0]["title"] != "QA Encryption Test":
                raise RuntimeError("Restored finding data mismatch")

            record("Encrypted backup SHA256 stability", "PASS")
            record("Encrypted backup and restore round trip", "PASS")

            wrong_key_path = folder / "wrong-key.db"
            os.environ["SYRAVON_BACKUP_KEY"] = backup.generate_backup_key()
            try:
                backup.restore_encrypted_backup(encrypted, wrong_key_path)
                raise RuntimeError("Wrong key was accepted")
            except backup.BackupError as exc:
                if "authentication failed" not in str(exc).lower():
                    raise
            if wrong_key_path.exists():
                raise RuntimeError("Wrong-key restore created a database")
            record("Wrong backup key rejection", "PASS")

            os.environ["SYRAVON_BACKUP_KEY"] = valid_backup_key
            tampered = folder / "tampered.enc"
            blob = bytearray(encrypted.read_bytes())
            blob[-1] ^= 1
            tampered.write_bytes(blob)
            tampered_dest = folder / "tampered.db"
            try:
                backup.restore_encrypted_backup(tampered, tampered_dest)
                raise RuntimeError("Tampered backup was accepted")
            except backup.BackupError as exc:
                if "authentication failed" not in str(exc).lower():
                    raise
            if tampered_dest.exists():
                raise RuntimeError("Tampered restore created a database")
            record("Tampered backup rejection", "PASS")

            truncated = folder / "truncated.enc"
            truncated.write_bytes(encrypted.read_bytes()[:10])
            truncated_dest = folder / "truncated.db"
            try:
                backup.restore_encrypted_backup(truncated, truncated_dest)
                raise RuntimeError("Truncated backup was accepted")
            except backup.BackupError as exc:
                if "invalid or truncated" not in str(exc).lower():
                    raise
            if truncated_dest.exists():
                raise RuntimeError("Truncated restore created a database")
            record("Truncated backup rejection", "PASS")

            existing = folder / "existing.db"
            existing.write_bytes(b"DO-NOT-OVERWRITE")
            before = existing.read_bytes()
            try:
                backup.restore_encrypted_backup(encrypted, existing)
                raise RuntimeError("Existing destination was overwritten")
            except backup.BackupError as exc:
                if "overwrite" not in str(exc).lower():
                    raise
            if existing.read_bytes() != before:
                raise RuntimeError("Existing destination content changed")
            record("Existing destination overwrite protection", "PASS")

    finally:
        storage.DB_PATH = old_db_path
        if old_backup_key is None:
            os.environ.pop("SYRAVON_BACKUP_KEY", None)
        else:
            os.environ["SYRAVON_BACKUP_KEY"] = old_backup_key
        if old_db_key is None:
            os.environ.pop("SYRAVON_DB_KEY", None)
        else:
            os.environ["SYRAVON_DB_KEY"] = old_db_key

        if old_data_keys is None:
            os.environ.pop("SYRAVON_DATA_KEYS", None)
        else:
            os.environ["SYRAVON_DATA_KEYS"] = old_data_keys

        if old_active_key_id is None:
            os.environ.pop("SYRAVON_ACTIVE_KEY_ID", None)
        else:
            os.environ["SYRAVON_ACTIVE_KEY_ID"] = old_active_key_id

def main():

    print("\n===== SYRAVON SENTINEL V3.0 CONSOLIDATED QA =====\n")


    run_command(
        "Complete pytest suite",
        [sys.executable, "-m", "pytest", "-q"]
    )

    run_command(
        "Python dependency consistency",
        [sys.executable, "-m", "pip", "check"]
    )

    check("Production database integrity", database_integrity)

    check(
        "Audit log verification",
        lambda: (
            "Audit log valid"
            if verify_audit_log(ROOT / "sentinel_audit.jsonl")
            else (_ for _ in ()).throw(RuntimeError("Audit log invalid"))
        )
    )

    check("Backup and negative security suite", backup_security_suite)



    passed = sum(x["status"] == "PASS" for x in RESULTS)
    failed = sum(x["status"] == "FAIL" for x in RESULTS)
    skipped = sum(x["status"] == "SKIP" for x in RESULTS)

    report = {
        "project": "Syravon Sentinel",
        "version": "3.0.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version,
        "summary": {
            "passed": passed,
            "failed": failed,
            "skipped": skipped
        },
        "results": RESULTS
    }

    report_path = ROOT / "qa_report.json"
    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("\n===== QA SUMMARY =====")
    print(f"Passed : {passed}")
    print(f"Failed : {failed}")
    print(f"Skipped: {skipped}")
    print(f"Report : {report_path}")

    if failed:
        print("\nQA RESULT: FAIL - Review failed checks.")
        return 1

    print("\nQA RESULT: PASS - All executed checks passed.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
