import base64
import sqlcipher3 as sqlite3

import pytest

from sentinel import storage, db_engine


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "SYRAVON_DB_KEY",
        base64.b64encode(b't' * 32).decode('ascii'),
    )
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "test-sentinel.db")
    storage.init_db()
    return storage.DB_PATH


def sample_finding():
    return {
        "id": "finding-1",
        "title": "Missing CSP",
        "severity": "Low",
        "evidence": "Header absent",
        "recommendation": "Set a CSP",
        "verification_status": "Unverified",
        "confidence": "Low",
        "source": "header-check",
    }


def test_connection_is_closed_after_context_exit(db, monkeypatch):
    original_connect = db_engine.connect_database
    created = []

    class TrackingConnection:
        def __init__(self, connection):
            self.connection = connection
            self.was_closed = False

        def close(self):
            self.was_closed = True
            self.connection.close()

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self.connection.__exit__(exc_type, exc_value, traceback)

        def __getattr__(self, name):
            return getattr(self.connection, name)

    def tracking_connect(*args, **kwargs):
        conn = TrackingConnection(original_connect(*args, **kwargs))
        created.append(conn)
        return conn

    monkeypatch.setattr(db_engine, "connect_database", tracking_connect)

    with storage.get_connection() as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1

    assert created[0].was_closed is True


def test_foreign_keys_enabled_and_orphan_findings_rejected(db):
    with storage.get_connection() as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("""INSERT INTO findings
                (id, scan_id, title, severity, verification_status, confidence, source)
                VALUES ('orphan', 999, 'x', 'Low', 'Unverified', 'Low', 'test')""")


def test_save_get_and_update_scan(db):
    scan_id = storage.save_scan(
        {"target": "https://example.test", "host": "example.test", "status_code": 200},
        [sample_finding()],
    )
    result = storage.get_scan(scan_id)
    assert result["report"]["target"] == "https://example.test"
    assert result["findings"][0]["id"] == f"{scan_id}:finding-1"
    assert storage.update_finding_status(f"{scan_id}:finding-1", "Reviewed") is True
    assert storage.get_scan(scan_id)["findings"][0]["verification_status"] == "Reviewed"


def test_save_scan_is_atomic_when_finding_is_invalid(db):
    with pytest.raises(ValueError):
        storage.save_scan({"target": "https://example.test"}, [{"id": "missing-fields"}])
    assert storage.list_scans() == []


@pytest.mark.parametrize("limit", [0, -1, 101, True, 1.5, "10", None])
def test_list_scans_rejects_invalid_limits(db, limit):
    with pytest.raises(ValueError):
        storage.list_scans(limit)


def test_list_scans_accepts_bounds(db):
    assert storage.list_scans(1) == []
    assert storage.list_scans(100) == []


@pytest.mark.parametrize("scan_id", [0, -1, True, "1", None])
def test_get_scan_rejects_invalid_ids(db, scan_id):
    with pytest.raises(ValueError):
        storage.get_scan(scan_id)


def test_get_scan_handles_malformed_json_safely(db):
    scan_id = storage.save_scan({"target": "https://example.test"}, [])
    with storage.get_connection() as conn:
        conn.execute("UPDATE scans SET report_json = ? WHERE id = ?", ("{broken", scan_id))
    with pytest.raises(storage.StorageDataError, match="Stored scan report is malformed"):
        storage.get_scan(scan_id)


def test_update_finding_status_rejects_bad_identifier(db):
    with pytest.raises(ValueError):
        storage.update_finding_status(" " , "Reviewed")
    assert storage.update_finding_status("nonexistent", "Invalid") is False
    assert storage.update_finding_status("nonexistent", []) is False


def test_storage_encrypts_and_decrypts_sensitive_fields(db, monkeypatch):
    import base64, json
    key = base64.b64encode(b'k' * 32).decode()
    monkeypatch.setenv('SYRAVON_DATA_KEYS', json.dumps({'test-key': key}))
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', 'test-key')
    scan_id = storage.save_scan(
        {'target': 'https://example.test/?token=secret', 'host': 'example.test', 'status_code': 200},
        [sample_finding()],
    )
    with storage.get_connection() as conn:
        raw = conn.execute('SELECT target, report_json FROM scans WHERE id=?', (scan_id,)).fetchone()
        raw_finding = conn.execute('SELECT title, evidence FROM findings WHERE scan_id=?', (scan_id,)).fetchone()
    assert raw['target'].startswith('syravon:v1:test-key:')
    assert 'secret' not in raw['report_json']
    assert raw_finding['title'].startswith('syravon:v1:test-key:')
    result = storage.get_scan(scan_id)
    assert result['report']['target'] == 'https://example.test/?token=secret'
    assert result['findings'][0]['evidence'] == 'Header absent'
    assert storage.list_scans()[0]['target'] == 'https://example.test/?token=secret'


def test_legacy_database_migration_is_atomic_and_readable(db, monkeypatch):
    import base64, json
    monkeypatch.delenv('SYRAVON_DATA_KEYS', raising=False)
    monkeypatch.delenv('SYRAVON_ACTIVE_KEY_ID', raising=False)
    scan_id = storage.save_scan(
        {'target': 'https://legacy.test', 'host': 'legacy.test'}, [sample_finding()]
    )
    key = base64.b64encode(b'm' * 32).decode()
    monkeypatch.setenv('SYRAVON_DATA_KEYS', json.dumps({'migration-key': key}))
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', 'migration-key')
    counts = storage.migrate_existing_data_to_encrypted()
    assert counts == {'scans': 1, 'findings': 1}
    with storage.get_connection() as conn:
        raw = conn.execute('SELECT target FROM scans WHERE id=?', (scan_id,)).fetchone()[0]
    assert raw.startswith('syravon:v1:migration-key:')
    assert storage.get_scan(scan_id)['report']['target'] == 'https://legacy.test'
    assert storage.migrate_existing_data_to_encrypted() == {'scans': 0, 'findings': 0}


def test_migration_requires_keyring(db, monkeypatch):
    monkeypatch.delenv('SYRAVON_DATA_KEYS', raising=False)
    monkeypatch.delenv('SYRAVON_ACTIVE_KEY_ID', raising=False)
    with pytest.raises(Exception, match='Configure the data keyring'):
        storage.migrate_existing_data_to_encrypted()


def test_database_key_rotation_reencrypts_with_new_active_key(db, monkeypatch):
    import base64, json
    old_key = base64.b64encode(b'o' * 32).decode()
    monkeypatch.setenv('SYRAVON_DATA_KEYS', json.dumps({'old-key': old_key}))
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', 'old-key')
    scan_id = storage.save_scan({'target': 'https://rotate.test'}, [sample_finding()])
    new_key = base64.b64encode(b'n' * 32).decode()
    monkeypatch.setenv('SYRAVON_DATA_KEYS', json.dumps({'old-key': old_key, 'new-key': new_key}))
    monkeypatch.setenv('SYRAVON_ACTIVE_KEY_ID', 'new-key')
    assert storage.rotate_database_keys() == {'scans': 1, 'findings': 1}
    with storage.get_connection() as conn:
        target = conn.execute('SELECT target FROM scans WHERE id=?', (scan_id,)).fetchone()[0]
    assert target.startswith('syravon:v1:new-key:')
    assert storage.get_scan(scan_id)['report']['target'] == 'https://rotate.test'
