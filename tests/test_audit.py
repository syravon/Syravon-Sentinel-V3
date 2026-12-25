import base64
import hashlib
import json
import secrets

import pytest

import sentinel.audit as audit
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
import os
from pathlib import Path

def make_key():
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def make_legacy_record(payload, previous):
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    digest = hashlib.sha256(
        previous.encode("ascii") + canonical
    ).hexdigest()

    return {
        **payload,
        "previous_hash": previous,
        "hash": digest,
    }


def configure_audit(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_PATH", path)
    key = make_key()
    monkeypatch.setenv("SYRAVON_AUDIT_HMAC_KEY", key)
    return path, key


def test_hmac_audit_records_verify(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    audit.record_event("scan.created", {"scan_id": 1})
    audit.record_event("report.exported", {"scan_id": 1})

    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(records) == 2
    assert all(record["version"] == 2 for record in records)
    assert all(record["algorithm"] == "HMAC-SHA256" for record in records)
    assert audit.verify_audit_log(path)


def test_hmac_audit_detects_tampering(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    audit.record_event("scan.created", {"scan_id": 1})

    record = json.loads(path.read_text())
    record["event"] = "modified"
    path.write_text(json.dumps(record) + "\n")

    assert not audit.verify_audit_log(path)


def test_hmac_audit_rejects_wrong_key(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    audit.record_event("scan.created", {"scan_id": 1})

    monkeypatch.setenv("SYRAVON_AUDIT_HMAC_KEY", make_key())
    assert not audit.verify_audit_log(path)


def test_hmac_audit_rejects_missing_key(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    audit.record_event("scan.created", {"scan_id": 1})

    monkeypatch.delenv("SYRAVON_AUDIT_HMAC_KEY")
    assert not audit.verify_audit_log(path)


def test_new_event_requires_hmac_key(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "AUDIT_PATH", path)
    monkeypatch.delenv("SYRAVON_AUDIT_HMAC_KEY", raising=False)

    with pytest.raises(audit.AuditConfigurationError):
        audit.record_event("scan.created", {"scan_id": 1})

    assert not path.exists()


def test_legacy_sha256_log_remains_valid(tmp_path, monkeypatch):
    path = tmp_path / "legacy.jsonl"
    monkeypatch.delenv("SYRAVON_AUDIT_HMAC_KEY", raising=False)

    first_payload = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event": "scan.created",
        "details": {"scan_id": 1},
    }
    first = make_legacy_record(first_payload, "0" * 64)

    second_payload = {
        "timestamp": "2026-01-01T00:01:00+00:00",
        "event": "report.exported",
        "details": {"scan_id": 1},
    }
    second = make_legacy_record(second_payload, first["hash"])

    path.write_text(
        json.dumps(first) + "\n" + json.dumps(second) + "\n"
    )

    assert audit.verify_audit_log(path)


def test_legacy_tampering_is_detected(tmp_path, monkeypatch):
    path = tmp_path / "legacy.jsonl"
    monkeypatch.delenv("SYRAVON_AUDIT_HMAC_KEY", raising=False)

    payload = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event": "scan.created",
        "details": {"scan_id": 1},
    }
    record = make_legacy_record(payload, "0" * 64)
    record["event"] = "modified"

    path.write_text(json.dumps(record) + "\n")

    assert not audit.verify_audit_log(path)


def test_legacy_and_hmac_records_can_share_chain(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    payload = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event": "legacy.event",
        "details": {},
    }
    legacy = make_legacy_record(payload, "0" * 64)
    path.write_text(json.dumps(legacy) + "\n")

    assert audit.verify_audit_log(path)

    audit.record_event("scan.created", {"scan_id": 2})

    assert audit.verify_audit_log(path)


def test_legacy_record_after_hmac_record_is_rejected(tmp_path, monkeypatch):
    path, _ = configure_audit(tmp_path, monkeypatch)

    audit.record_event("scan.created", {"scan_id": 1})

    records = [json.loads(line) for line in path.read_text().splitlines()]
    legacy_payload = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event": "legacy.event",
        "details": {},
    }
    legacy = make_legacy_record(legacy_payload, records[-1]["hash"])

    with path.open("a") as stream:
        stream.write(json.dumps(legacy) + "\n")

    assert not audit.verify_audit_log(path)


def test_invalid_event_is_rejected(tmp_path, monkeypatch):
    configure_audit(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        audit.record_event("", {})

    with pytest.raises(ValueError):
        audit.record_event("invalid.details", "not-a-dict")
def _concurrent_audit_writer(args):
    path, key, worker_id, event_count = args

    import sentinel.audit as audit

    os.environ["SYRAVON_AUDIT_HMAC_KEY"] = key
    audit.AUDIT_PATH = Path(path)

    for index in range(event_count):
        audit.record_event(
            "concurrency.test",
            {
                "worker_id": worker_id,
                "event_index": index,
            },
        )

    return event_count


def test_audit_concurrent_process_writes(tmp_path, monkeypatch):
    path, key = configure_audit(tmp_path, monkeypatch)

    worker_count = 4
    events_per_worker = 20
    expected_total = worker_count * events_per_worker

    jobs = [
        (str(path), key, worker_id, events_per_worker)
        for worker_id in range(worker_count)
    ]

    context = multiprocessing.get_context("spawn")

    with ProcessPoolExecutor(
        max_workers=worker_count,
        mp_context=context,
    ) as executor:
        results = list(executor.map(_concurrent_audit_writer, jobs))

    records = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert sum(results) == expected_total
    assert len(records) == expected_total
    assert audit.verify_audit_log(path)

    event_ids = {
        (record["details"]["worker_id"], record["details"]["event_index"])
        for record in records
    }

    assert len(event_ids) == expected_total
    assert all(record["event"] == "concurrency.test" for record in records)
