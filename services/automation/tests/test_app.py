import hashlib
import hmac
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient

import app as automation

client = TestClient(automation.app)
TOKEN = "test-service-token"


@pytest.fixture(autouse=True)
def service_token(monkeypatch):
    monkeypatch.setenv("SERVICE_TOKEN", TOKEN)


@pytest.fixture
def public_dns(monkeypatch):
    async def resolve(_host):
        return ["93.184.216.34"]
    monkeypatch.setattr(automation, "_resolve_host", resolve)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["service"] == "automation"


def test_execute_rejects_invalid_service_token():
    response = client.post("/execute", headers={"x-service-token": "wrong"},
        json={"execution_id": "e1", "integration_id": "i1", "kind": "generic"})
    assert response.status_code == 401


def test_generic_execution_returns_normalized_summary():
    response = client.post("/execute", headers={"x-service-token": TOKEN},
        json={"execution_id": "e1", "integration_id": "i1", "kind": "generic", "payload": {"customer": "42"}})
    assert response.status_code == 200
    assert response.json()["payload_keys"] == ["customer"]


def test_webhook_forward_sends_signed_idempotent_request(monkeypatch, public_dns):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    calls = {}

    class FakeResponse:
        status_code = 202
        text = "accepted"
        def raise_for_status(self):
            return None

    class FakeClient:
        def __init__(self, **kwargs):
            calls["client_options"] = kwargs
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return None
        async def post(self, url, content, headers):
            calls.update(url=url, content=content, headers=headers)
            return FakeResponse()

    monkeypatch.setattr(automation.httpx, "AsyncClient", FakeClient)
    payload = {"order": 123, "status": "paid"}
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-123", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": payload,
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 200
    assert calls["url"] == "https://hooks.example.com/events"
    assert calls["headers"]["idempotency-key"] == "execution-123"
    expected = hmac.new(b"a-very-long-test-signing-secret",
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(), hashlib.sha256).hexdigest()
    assert calls["headers"]["x-platform-signature"] == f"sha256={expected}"
    assert calls["client_options"]["follow_redirects"] is False
    assert calls["client_options"]["trust_env"] is False


@pytest.mark.parametrize("target", [
    "http://hooks.example.com/events",
    "https://not-allowed.example/events",
    "https://127.0.0.1/private",
    "https://user:pass@hooks.example.com/events",
])
def test_webhook_forward_blocks_unsafe_targets(monkeypatch, target):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-123", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": target, "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_webhook_forward_blocks_private_and_link_local_dns_results(monkeypatch, address):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    async def resolve(_host):
        return [address]
    monkeypatch.setattr(automation, "_resolve_host", resolve)
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-ssrf", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400


def test_webhook_forward_rejects_mixed_public_and_private_dns(monkeypatch):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "hooks.example.com")
    async def resolve(_host):
        return ["93.184.216.34", "10.0.0.5"]
    monkeypatch.setattr(automation, "_resolve_host", resolve)
    response = client.post("/execute", headers={"x-service-token": TOKEN}, json={
        "execution_id": "execution-mixed-dns", "integration_id": "integration-456",
        "kind": "webhook_forward", "payload": {},
        "config": {"targetUrl": "https://hooks.example.com/events", "signingSecret": "a-very-long-test-signing-secret"},
    })
    assert response.status_code == 400
