"""Broker discovery routes — focused on the OpenAI app domain-verification challenge."""

import types

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.broker.oauth_as import discovery


def _client(monkeypatch, token):
    monkeypatch.setattr(
        discovery,
        "get_broker_settings",
        lambda: types.SimpleNamespace(
            openai_apps_challenge=token,
            broker_base_url="https://gateway.example",
        ),
    )
    app = FastAPI()
    app.include_router(discovery.router)
    return TestClient(app)


def test_challenge_served_verbatim_when_configured(monkeypatch):
    client = _client(monkeypatch, "openai-verify-abc123")
    r = client.get("/.well-known/openai-apps-challenge")
    assert r.status_code == 200
    assert r.text == "openai-verify-abc123"
    assert r.headers["content-type"].startswith("text/plain")


def test_challenge_404_when_not_configured(monkeypatch):
    client = _client(monkeypatch, "")
    r = client.get("/.well-known/openai-apps-challenge")
    assert r.status_code == 404


def test_challenge_strips_whitespace(monkeypatch):
    client = _client(monkeypatch, "  tok-with-space  ")
    r = client.get("/.well-known/openai-apps-challenge")
    assert r.status_code == 200
    assert r.text == "tok-with-space"
