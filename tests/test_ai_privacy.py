import json
import pytest
from sentinel import ai


def test_ai_report_redacts_sensitive_url_and_headers():
    safe = ai._safe_report({
        "target": "https://example.com/?access_token=secret&view=public",
        "response_headers": {"Set-Cookie": "sid=secret", "Content-Type": "text/html"},
        "findings": [],
    })
    assert "secret" not in safe["target"]
    assert "Set-Cookie" not in safe["response_headers"]
    assert safe["response_headers"]["Content-Type"] == "text/html"


def test_ai_summary_rejects_oversized_report(monkeypatch):
    monkeypatch.setattr(ai, "MAX_PROMPT_CHARS", 10)
    with pytest.raises(ValueError, match="too large"):
        ai.summarize({"findings": [{"evidence": "x" * 100}]})
