
from unittest.mock import Mock

from sentinel import api


def test_scan_request_accepts_url_only():
    request = api.ScanRequest(url="https://example.com")

    assert request.url == "https://example.com"
    assert not hasattr(request, "allow_hosts")


def test_run_assessment_uses_server_side_scan(monkeypatch, tmp_path):
    import base64
    import secrets
    from sentinel import audit

    # Isolate audit output from the production audit log.
    monkeypatch.setattr(
        audit,
        "AUDIT_PATH",
        tmp_path / "api-test-audit.jsonl",
    )

    # Use a temporary test-only HMAC key.
    test_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    monkeypatch.setenv("SYRAVON_AUDIT_HMAC_KEY", test_key)

    url = "https://example.com"

    report = {
        "target": url,
        "findings": [{"title": "Missing CSP"}],
    }

    scan_mock = Mock(return_value=report)
    normalize_mock = Mock(return_value=[{"title": "Missing CSP"}])
    save_mock = Mock(return_value=17)

    monkeypatch.setattr(api, "scan", scan_mock)
    monkeypatch.setattr(api, "normalize_findings", normalize_mock)
    monkeypatch.setattr(api, "save_scan", save_mock)

    result = api.run_assessment(url)

    scan_mock.assert_called_once_with(url)
    normalize_mock.assert_called_once()
    save_mock.assert_called_once()

    assert result["scan_id"] == 17
    assert result["version"] == "3.0.0"
    assert (tmp_path / "api-test-audit.jsonl").exists()
