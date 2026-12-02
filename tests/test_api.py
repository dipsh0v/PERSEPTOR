"""Smoke tests for the HTTP API (no model provider calls)."""


def test_health_reports_the_corpus(client):
    body = client.get("/api/health").get_json()
    assert body["status"] == "ok"
    assert body["sigma_rules_loaded"] > 3000
    assert body["debug"] is False


def test_models_lists_the_providers(client):
    body = client.get("/api/models").get_json()
    providers = {p["provider"]: p for p in body["providers"]}
    assert set(providers) == {"openai", "anthropic", "google", "ollama"}
    assert all(providers[p]["models"] for p in ("openai", "anthropic", "google"))
    assert providers["ollama"]["needs_key"] is False


def test_reports_list_is_json(client):
    res = client.get("/api/reports")
    assert res.status_code == 200
    assert isinstance(res.get_json()["reports"], list)


def test_sigma_match_for_unknown_report_is_404(client):
    assert client.get("/api/reports/does-not-exist/sigma-match").status_code == 404


def test_removed_endpoint_is_gone(client):
    assert client.post("/api/analyze", json={"url": "https://example.com"}).status_code in (404, 405)


def test_stream_rejects_a_private_url(client):
    res = client.post("/api/analyze/stream", json={"url": "http://127.0.0.1/admin", "api_key": "sk-test-0000000000000000"})
    assert res.status_code == 400


def test_stream_requires_an_api_key(client, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    res = client.post("/api/analyze/stream", json={"url": "https://example.com/report"})
    assert res.status_code == 400


def _engine_for(app, body, headers=None):
    from routes.common import engine_from

    with app.test_request_context(json=body, headers=headers or {}):
        return engine_from(body)


def test_engine_defaults_and_budget(client):
    e = _engine_for(client.application, {"provider": "anthropic", "api_key": "sk-ant-test-000000000000"})
    assert e.provider == "anthropic" and e.model == "claude-opus-5-5"
    assert e.ledger.budget_usd == 5.0


def test_ollama_needs_no_key(client):
    e = _engine_for(client.application, {"provider": "ollama", "model": "qwen2.5:3b"})
    assert e.provider == "ollama" and e.model == "qwen2.5:3b" and e.api_key == ""


def test_server_key_is_used_when_none_is_sent(client, monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "AIza-server-key-000000000")
    e = _engine_for(client.application, {"provider": "google"})
    assert e.api_key == "AIza-server-key-000000000"


def test_unknown_provider_is_rejected(client):
    import pytest

    with pytest.raises(ValueError):
        _engine_for(client.application, {"provider": "nope", "api_key": "sk-test-0000000000000000"})


def test_ollama_session_without_a_key(client):
    res = client.post("/api/session", json={"provider": "ollama", "model": "qwen2.5:3b"})
    assert res.status_code == 200 and res.get_json()["provider"] == "ollama"


def test_rule_lab_with_a_test_model(client, monkeypatch):
    from pydantic_ai.models.test import TestModel

    from modules.llm.schemas import RuleLabDraft
    from routes import common

    draft = RuleLabDraft(
        rule_yaml=(
            "```yaml\n"
            "title: Test Rule\n"
            "description: A rule used by the tests only, nothing more\n"
            "logsource:\n  category: process_creation\n  product: windows\n"
            "detection:\n  selection:\n    Image|endswith: 'mshta.exe'\n  condition: selection\n"
            "level: high\n"
            "```"
        ),
        explanation="x", test_cases=[], mitre_techniques=[], recommendations=[], references=[],
    )
    real = common.engine_from

    def with_test_model(data):
        e = real(data)
        e.override = TestModel(custom_output_args=draft.model_dump())
        return e

    monkeypatch.setattr("routes.lab.engine_from", with_test_model)
    res = client.post("/api/generate_rule", json={"prompt": "Detect mshta.exe launching remote HTA files",
                                                  "provider": "ollama", "model": "test"})
    body = res.get_json()
    assert res.status_code == 200, body
    assert body["rule"]["title"] == "Test Rule" and body["rule"]["author"] == "PERSEPTOR"
    assert body["usage"]["calls"] == 1
