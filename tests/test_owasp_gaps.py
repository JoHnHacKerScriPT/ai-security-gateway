"""Regression tests for the OWASP re-check gaps: A09 (failed logins weren't
logged) and A02 (APP_ENV silently defaulted to development)."""
from __future__ import annotations

import argparse
import asyncio
import time

import jwt
import pytest
from pydantic import ValidationError

from app.core import security
from app.core.config import Settings, get_settings
from app.core.security import create_access_token
from app.observability.metrics import AUTH_FAILURES_TOTAL

SECRET = "test-secret-0123456789abcdefghij"


@pytest.fixture
def security_events(monkeypatch):
    events: list[tuple[str, dict]] = []
    record = lambda event, **fields: events.append((event, fields))  # noqa: E731
    monkeypatch.setattr(security, "log_security_event", record)
    import app.main

    monkeypatch.setattr(app.main, "log_security_event", record)
    return events


def _auth_failures(events):
    return [fields for event, fields in events if event == "auth_failed"]


# -------------------------------------------------- A09: failed logins logged


@pytest.mark.parametrize(
    ("headers", "reason", "claimed"),
    [
        ({"X-API-Key": "testkey:wrong-secret"}, "wrong_api_key_secret", "testkey"),
        ({"X-API-Key": "nosuchkey:whatever"}, "unknown_api_key_id", "nosuchkey"),
        ({}, "missing_credentials", None),
        ({"Authorization": "Bearer not-a-jwt"}, "invalid_token", None),
    ],
)
def test_failed_login_is_logged_once_with_reason(client, security_events, headers, reason, claimed):
    before = AUTH_FAILURES_TOTAL.labels(reason=reason)._value.get()
    assert client.get("/v1/whoami", headers=headers).status_code == 401

    failures = _auth_failures(security_events)
    assert len(failures) == 1  # the rate limiter authenticates too, but must not log a duplicate
    assert failures[0]["reason"] == reason
    assert failures[0]["claimed_identity"] == claimed
    assert failures[0]["client_ip"] == "testclient"
    assert failures[0]["path"] == "/v1/whoami"
    assert AUTH_FAILURES_TOTAL.labels(reason=reason)._value.get() == before + 1


def test_logged_failure_never_contains_the_secret_or_token(client, security_events):
    forged = jwt.encode({"sub": "alice"}, "x" * 64, algorithm="HS256")
    client.get("/v1/whoami", headers={"X-API-Key": "testkey:guessed-secret-value"})
    client.get("/v1/whoami", headers={"Authorization": f"Bearer {forged}"})
    logged = repr(security_events)
    assert "guessed-secret-value" not in logged
    assert forged not in logged


def test_forged_and_expired_tokens_log_the_targeted_account(client, security_events):
    forged = jwt.encode({"sub": "alice"}, "x" * 64, algorithm="HS256")
    client.get("/v1/whoami", headers={"Authorization": f"Bearer {forged}"})
    expired = create_access_token(subject="bob", expire_minutes=-1)
    client.get("/v1/whoami", headers={"Authorization": f"Bearer {expired}"})

    failures = _auth_failures(security_events)
    assert [(f["reason"], f["claimed_identity"]) for f in failures] == [
        ("bad_signature", "alice"),
        ("expired_token", "bob"),
    ]


def test_replayed_revoked_token_is_logged_as_revoked(client, security_events):
    token = create_access_token(subject="alice")
    client.post("/v1/auth/revoke", headers={"Authorization": f"Bearer {token}"})
    client.get("/v1/whoami", headers={"Authorization": f"Bearer {token}"})
    failures = _auth_failures(security_events)
    assert failures[-1]["reason"] == "revoked_token"
    assert failures[-1]["claimed_identity"] == "alice"


def test_claimed_identity_is_truncated(client, security_events):
    client.get("/v1/whoami", headers={"X-API-Key": "k" * 500 + ":x"})
    assert len(_auth_failures(security_events)[0]["claimed_identity"]) == 64


def test_bad_metrics_token_is_logged(client, security_events, monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", "metrics-token-0123456789abcdefghij")
    get_settings.cache_clear()
    try:
        assert client.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401
    finally:
        get_settings.cache_clear()
    assert _auth_failures(security_events)[0]["reason"] == "bad_metrics_token"


def test_successful_login_is_not_logged_as_failure(client, security_events):
    assert client.get("/v1/whoami", headers={"X-API-Key": f"testkey:{SECRET}"}).status_code == 200
    assert _auth_failures(security_events) == []


def test_operator_cli_revocation_is_audit_logged(app_and_redis, monkeypatch):
    from scripts import revoke_token

    events: list[tuple[str, dict]] = []
    monkeypatch.setattr(revoke_token, "log_security_event", lambda event, **f: events.append((event, f)))
    monkeypatch.setattr(revoke_token, "configure_logging", lambda: None)

    async def keep_fake_redis_open():  # the script closes Redis after each run
        return None

    monkeypatch.setattr(revoke_token, "close_redis", keep_fake_redis_open)

    token = create_access_token(subject="carol")
    for args in (
        argparse.Namespace(subject="alice", unrevoke=None, token=None),
        argparse.Namespace(subject=None, unrevoke="alice", token=None),
        argparse.Namespace(subject=None, unrevoke=None, token=token),
    ):
        assert asyncio.run(revoke_token._run(args)) == 0

    assert [(e, f["principal"], f["scope"], f["actor"]) for e, f in events] == [
        ("token_revoked", "alice", "all_tokens", "operator_cli"),
        ("token_revocation_lifted", "alice", "all_tokens", "operator_cli"),
        ("token_revoked", "carol", "single_token", "operator_cli"),
    ]
    assert all(f["operator"] for _, f in events)


# ------------------------------------------------- A02: no insecure default


def test_app_env_is_required(monkeypatch):
    monkeypatch.delenv("APP_ENV", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


@pytest.mark.parametrize("value", ["prod", "Production ", "staging", ""])
def test_app_env_must_be_a_known_value(value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env=value)


def test_production_forbids_fake_redis():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production", use_fake_redis=True)
    assert Settings(_env_file=None, app_env="development", use_fake_redis=True).use_fake_redis


def test_dockerfile_defaults_to_production():
    from pathlib import Path

    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "APP_ENV=production" in dockerfile


def test_token_issue_time_is_recorded(client):
    # sanity: tokens minted now still authenticate after the logging changes
    token = create_access_token(subject="dave")
    assert jwt.decode(token, options={"verify_signature": False})["iat"] <= int(time.time())
    assert client.get("/v1/whoami", headers={"Authorization": f"Bearer {token}"}).status_code == 200
