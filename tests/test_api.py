"""Smoke tests for the HTTP API (no model provider calls)."""


def test_health_reports_the_corpus(client):
    body = client.get("/api/health").get_json()
    assert body["status"] == "ok"
    assert body["sigma_rules_loaded"] > 3000
    assert body["debug"] is False


def test_models_lists_the_three_providers(client):
    body = client.get("/api/models").get_json()
    assert {p["provider"] for p in body["providers"]} == {"openai", "anthropic", "google"}
    assert all(p["models"] for p in body["providers"])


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


def test_stream_requires_an_api_key(client):
    res = client.post("/api/analyze/stream", json={"url": "https://example.com/report"})
    assert res.status_code == 400
