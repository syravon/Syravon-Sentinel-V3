import base64
import json
import secrets
import pytest

from sentinel import storage


@pytest.fixture(autouse=True)
def isolated_encrypted_api_database(tmp_path, monkeypatch):
    """Give each API security test its own encrypted temporary database."""
    db_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    data_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    monkeypatch.setenv("SYRAVON_DB_KEY", db_key)
    monkeypatch.setenv(
        "SYRAVON_DATA_KEYS",
        json.dumps({"test-key": data_key}),
    )
    monkeypatch.setenv("SYRAVON_ACTIVE_KEY_ID", "test-key")

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "api-security-test.db",
    )


from fastapi.testclient import TestClient
from sentinel import api


def test_protected_api_requires_bearer_token(monkeypatch):
    monkeypatch.setenv("SYRAVON_API_TOKEN", "T" * 48)
    with TestClient(api.app) as client:
        response = client.get("/history")
        assert response.status_code == 401
        ok = client.get("/history", headers={"Authorization": "Bearer " + "T" * 48})
        assert ok.status_code == 200


def test_api_fails_closed_without_auth_configuration(monkeypatch):
    monkeypatch.delenv("SYRAVON_API_TOKEN", raising=False)
    with TestClient(api.app) as client:
        response = client.get("/history", headers={"Authorization": "Bearer " + "T" * 48})
        assert response.status_code == 503


def test_security_headers_and_health(monkeypatch):
    with TestClient(api.app) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["cache-control"] == "no-store"


def test_scan_request_rejects_credentials_and_extra_fields():
    from pydantic import ValidationError
    import pytest
    with pytest.raises(ValidationError):
        api.ScanRequest(url="https://user:pass@example.com")
    with pytest.raises(ValidationError):
        api.ScanRequest(url="https://example.com", unexpected="field")


def test_rate_limit_returns_429_with_security_headers(monkeypatch):
    monkeypatch.setattr(api, "_RATE_LIMIT", 1)
    api._rate_events.clear()
    with TestClient(api.app) as client:
        first = client.get("/favicon.ico")
        second = client.get("/favicon.ico")
        assert first.status_code == 404
        assert second.status_code == 429
        assert second.headers["x-content-type-options"] == "nosniff"
        assert second.headers["retry-after"] == "60"

def test_scan_and_ai_summary_share_scan_rate_limit(monkeypatch):
    monkeypatch.setattr(api, "_SCAN_RATE_LIMIT", 1)
    monkeypatch.setattr(api, "_RATE_LIMIT", 10)

    monkeypatch.setenv("SYRAVON_OPERATOR_TOKEN", "O" * 48)

    monkeypatch.setattr(
        api,
        "run_assessment",
        lambda url: {"target": url, "findings": []},
    )
    monkeypatch.setattr(
        api,
        "summarize",
        lambda report: {"summary": "test"},
    )

    api._rate_events.clear()

    headers = {
        "Authorization": "Bearer " + "O" * 48
    }

    with TestClient(api.app) as client:
        first = client.post(
            "/scan",
            headers=headers,
            json={"url": "https://example.com"},
        )

        second = client.post(
            "/ai-summary",
            headers=headers,
            json={"url": "https://example.com"},
        )

        assert first.status_code == 200
        assert second.status_code == 429
        assert second.headers["retry-after"] == "60"

    api._rate_events.clear()

def test_viewer_token_is_read_only(monkeypatch):
    monkeypatch.setattr(api, "run_assessment", lambda url: {"target": url, "findings": []})
    monkeypatch.setenv("SYRAVON_OPERATOR_TOKEN", "O" * 48)
    monkeypatch.setenv("SYRAVON_VIEWER_TOKEN", "V" * 48)
    with TestClient(api.app) as client:
        viewer = {"Authorization": "Bearer " + "V" * 48}
        operator = {"Authorization": "Bearer " + "O" * 48}
        assert client.get("/history", headers=viewer).status_code == 200
        assert client.post("/scan", headers=viewer, json={"url": "https://example.com"}).status_code == 403
        assert client.post("/scan", headers=operator, json={"url": "https://example.com"}).status_code == 200


def test_dashboard_csp_uses_nonce_and_no_unsafe_inline(monkeypatch):
    monkeypatch.setenv("SYRAVON_API_TOKEN", "T" * 48)
    with TestClient(api.app) as client:
        response = client.get("/")
        csp = response.headers["content-security-policy"]
        assert "unsafe-inline" not in csp
        assert "nonce-" in csp
        nonce = csp.split("nonce-", 1)[1].split("'", 1)[0]
        assert f'nonce="{nonce}"' in response.text
        assert "onclick=" not in response.text
        assert "onchange=" not in response.text


def test_chunked_body_limit_rejects_without_content_length():
    import asyncio
    from sentinel.api import RequestBodyLimitMiddleware

    async def scenario():
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = RequestBodyLimitMiddleware(app, max_bytes=8)
        chunks = [b"12345", b"67890"]
        async def receive():
            if chunks:
                chunk = chunks.pop(0)
                return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        sent = []
        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/scan", "headers": []}
        await middleware(scope, receive, send)
        assert sent[0]["status"] == 413

    asyncio.run(scenario())


def test_exported_report_csp_uses_nonce(monkeypatch):
    monkeypatch.setenv("SYRAVON_VIEWER_TOKEN", "V" * 48)
    monkeypatch.setattr(api, "get_scan", lambda scan_id: {
        "target": "https://example.com",
        "status_code": 200,
        "created_at": "2026-12-16T12:00:00+00:00",
        "client_name": "",
        "findings": [],
    })
    monkeypatch.setattr(api, "record_event", lambda *args, **kwargs: None)
    api._rate_events.clear()

    with TestClient(api.app) as client:
        response = client.get(
            "/report/1",
            headers={"Authorization": "Bearer " + "V" * 48},
        )

        assert response.status_code == 200
        csp = response.headers["content-security-policy"]
        assert "unsafe-inline" not in csp
        nonce = csp.split("nonce-", 1)[1].split("'", 1)[0]
        assert f'<style nonce="{nonce}">' in response.text
