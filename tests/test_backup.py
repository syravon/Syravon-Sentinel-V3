import base64
import json

import pytest
import sqlcipher3

from sentinel import backup, db_engine


@pytest.fixture(autouse=True)
def encryption_keys(monkeypatch):
    db_key = base64.b64encode(b"t" * 32).decode("ascii")
    monkeypatch.setenv("SYRAVON_DB_KEY", db_key)
    monkeypatch.setenv("SYRAVON_BACKUP_KEY", backup.generate_backup_key())


def create_encrypted_db(path):
    conn = db_engine.connect_database(path)
    try:
        conn.execute("CREATE TABLE sample (value TEXT)")
        conn.execute("INSERT INTO sample VALUES ('secret-data')")
        conn.commit()
    finally:
        conn.close()


def test_encrypted_backup_round_trip(tmp_path):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    encrypted = tmp_path / "snapshot.backup.enc"
    backup.create_encrypted_backup(db, encrypted)

    blob = encrypted.read_bytes()
    assert b"secret-data" not in blob
    assert not blob.startswith(b"SQLite format 3")

    restored = tmp_path / "restored.db"
    backup.restore_encrypted_backup(encrypted, restored)

    conn = db_engine.connect_database(restored)
    try:
        assert conn.execute(
            "SELECT value FROM sample"
        ).fetchone()[0] == "secret-data"
    finally:
        conn.close()


def test_backup_rejects_wrong_key(tmp_path, monkeypatch):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    encrypted = tmp_path / "snapshot.enc"
    backup.create_encrypted_backup(db, encrypted)

    monkeypatch.setenv(
        "SYRAVON_BACKUP_KEY",
        backup.generate_backup_key(),
    )

    with pytest.raises(backup.BackupError, match="authentication failed"):
        backup.restore_encrypted_backup(
            encrypted, tmp_path / "restored.db"
        )


def test_backup_rejects_tampering(tmp_path):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    encrypted = tmp_path / "snapshot.enc"
    backup.create_encrypted_backup(db, encrypted)

    blob = bytearray(encrypted.read_bytes())
    blob[-1] ^= 1
    encrypted.write_bytes(blob)

    with pytest.raises(backup.BackupError, match="authentication failed"):
        backup.restore_encrypted_backup(
            encrypted, tmp_path / "restored.db"
        )


def test_restore_rejects_wrong_database_key(tmp_path, monkeypatch):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    encrypted = tmp_path / "snapshot.enc"
    backup.create_encrypted_backup(db, encrypted)

    monkeypatch.setenv(
        "SYRAVON_DB_KEY",
        base64.b64encode(b"x" * 32).decode("ascii"),
    )

    restored = tmp_path / "restored.db"

    with pytest.raises(db_engine.DatabaseEncryptionError):
        backup.restore_encrypted_backup(encrypted, restored)

    assert not restored.exists()


def test_backup_will_not_overwrite_destination(tmp_path):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    encrypted = tmp_path / "snapshot.enc"
    backup.create_encrypted_backup(db, encrypted)

    destination = tmp_path / "existing.db"
    destination.write_text("keep")

    with pytest.raises(backup.BackupError, match="Refusing to overwrite"):
        backup.restore_encrypted_backup(encrypted, destination)

    assert destination.read_text() == "keep"


def test_backup_refuses_source_overwrite(tmp_path):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    with pytest.raises(backup.BackupError, match="must differ"):
        backup.create_encrypted_backup(db, db)


def test_backup_will_not_overwrite_existing_backup(tmp_path):
    db = tmp_path / "source.db"
    create_encrypted_db(db)

    destination = tmp_path / "backup.enc"
    destination.write_bytes(b"keep")

    with pytest.raises(FileExistsError):
        backup.create_encrypted_backup(db, destination)

    assert destination.read_bytes() == b"keep"


def test_populated_sentinel_database_restore_round_trip(tmp_path, monkeypatch):
    from sentinel import storage
    from sentinel.crypto import generate_key

    monkeypatch.setenv(
        "SYRAVON_DATA_KEYS",
        json.dumps({"qa1": generate_key()}),
    )
    monkeypatch.setenv("SYRAVON_ACTIVE_KEY_ID", "qa1")

    original_db_path = storage.DB_PATH
    source = tmp_path / "sentinel-populated.db"
    encrypted_backup = tmp_path / "sentinel-populated.enc"
    restored = tmp_path / "sentinel-restored.db"

    try:
        storage.DB_PATH = source
        storage.init_db()

        scan_id = storage.save_scan(
            {
                "target": "https://restore-qa.example",
                "host": "restore-qa.example",
                "status_code": 200,
            },
            [
                {
                    "id": "restore-finding",
                    "title": "Restore QA Finding",
                    "severity": "Low",
                    "evidence": "Synthetic evidence",
                    "recommendation": "Synthetic remediation",
                    "verification_status": "Unverified",
                    "confidence": "Low",
                    "source": "qa",
                }
            ],
        )

        backup.create_encrypted_backup(source, encrypted_backup)
        backup.restore_encrypted_backup(encrypted_backup, restored)

        storage.DB_PATH = restored
        result = storage.get_scan(scan_id)

        assert result["target"] == "https://restore-qa.example"
        assert result["findings"][0]["title"] == "Restore QA Finding"
        assert result["findings"][0]["evidence"] == "Synthetic evidence"

    finally:
        storage.DB_PATH = original_db_path
