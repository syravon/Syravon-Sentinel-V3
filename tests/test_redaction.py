from urllib.parse import parse_qs, urlsplit

from sentinel.redaction import redact_url, safe_response_headers


def test_redact_sensitive_query_parameters_and_fragment():
    result = redact_url(
        "https://example.test/path?view=full&access_token=abc123&api_key=xyz&x=1#frag"
    )
    assert "view=full" in result
    assert "x=1" in result
    query = parse_qs(urlsplit(result).query)
    assert query["access_token"] == ["[REDACTED]"]
    assert query["api_key"] == ["[REDACTED]"]
    assert "abc123" not in result
    assert "xyz" not in result
    assert "frag" not in result


def test_redact_url_removes_userinfo():
    assert redact_url("https://user:pass@example.test/a") == "https://example.test/a"


def test_safe_response_headers_excludes_cookies_and_auth():
    headers = {
        "Content-Type": "text/html",
        "Set-Cookie": "session=secret",
        "Authorization": "Bearer secret",
        "Strict-Transport-Security": "max-age=31536000",
    }
    result = safe_response_headers(headers)
    assert result == {
        "Content-Type": "text/html",
        "Strict-Transport-Security": "max-age=31536000",
    }
