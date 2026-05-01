import pytest
from unittest.mock import AsyncMock, patch, PropertyMock
from fastapi.testclient import TestClient

from src.cache import CacheManager
from src.main import app
from src.classifier import ClassificationResult

API_KEY = "test-key"


@pytest.fixture(autouse=True)
def patch_settings(monkeypatch):
    monkeypatch.setattr("src.main.settings.api_key", API_KEY)


@pytest.fixture()
def client():
    with patch("src.main._cache.connect", new=AsyncMock()), \
         patch("src.main._cache.get", new=AsyncMock(return_value=None)), \
         patch("src.main._cache.set", new=AsyncMock()), \
         patch("src.main._cache.close", new=AsyncMock()), \
         patch.object(CacheManager, "is_available", new_callable=PropertyMock, return_value=False), \
         patch("src.main._blocklist.refresh", new=AsyncMock()), \
         patch("src.main._blocklist.start_reload_loop", new=AsyncMock()):
        with TestClient(app) as c:
            yield c


def _classify(client, email, key=API_KEY):
    return client.post("/v1/classify", json={"email": email}, headers={"X-Api-Key": key})


def test_classify_disposable(client):
    with patch("src.main.classify_domain", new=AsyncMock(
        return_value=ClassificationResult(disposable=True, score=1.0, reason="blocklist")
    )):
        resp = _classify(client, "user@mailinator.com")
    assert resp.status_code == 200
    body = resp.json()
    assert body["disposable"] is True
    assert body["score"] == 1.0
    assert body["domain"] == "mailinator.com"


def test_classify_clean(client):
    with patch("src.main.classify_domain", new=AsyncMock(
        return_value=ClassificationResult(disposable=False, score=0.0, reason="clean")
    )):
        resp = _classify(client, "alice@gmail.com")
    assert resp.status_code == 200
    assert resp.json()["disposable"] is False


def test_classify_missing_api_key(client):
    resp = client.post("/v1/classify", json={"email": "x@y.com"})
    assert resp.status_code == 401


def test_classify_wrong_api_key(client):
    resp = _classify(client, "x@y.com", key="wrong")
    assert resp.status_code == 403


def test_classify_invalid_email(client):
    resp = _classify(client, "notanemail")
    assert resp.status_code == 400


def test_classify_degraded(client):
    with patch("src.main.classify_domain", new=AsyncMock(
        return_value=ClassificationResult(disposable=False, score=0.0, reason="clean", degraded=True)
    )):
        resp = _classify(client, "user@example.com")
    assert resp.status_code == 200
    assert resp.json()["degraded"] is True


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "blocklist_size" in body
    assert "cache_available" in body
