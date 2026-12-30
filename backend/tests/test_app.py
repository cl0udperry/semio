"""Exercise the web interface and key lifecycle on a disposable database."""

import json
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from app.main import app
from app.models.database_models import APIKey, AuditLog, User
from app.services.auth_service import AuthService
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import dashboard, database


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    for name in ("DEMO_API_KEY", "ANTHROPIC_API_KEY", "SEMIO_CHAT_URL"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(app) as session:
        yield session
    engine.dispose()


def test_dashboard_sample_and_upload(client, monkeypatch):
    home = client.get("/")
    assert home.status_code == 200 and "Load Sample Data" in home.text
    preview = client.post("/dashboard/sample")
    assert "Findings (3)" in preview.text and "Suggested changes (0)" in preview.text
    assert preview.headers["cache-control"] == "no-store"
    report = dashboard.create_sample_data()
    report["results"][0]["extra"]["message"] = "use <example> here"

    def local_review(url, *, json, headers, **kwargs):
        return client.post("/api/review-public", json=json, headers=headers)

    monkeypatch.setattr(dashboard.requests, "post", local_review)
    review = client.post("/dashboard/review", files={"report": ("report.json", json.dumps(report))})
    assert review.status_code == 200
    assert "use &lt;example&gt; here" in review.text
    assert "Suggested changes (0)" in review.text
    assert "Suggestions unavailable (3)" in review.text


def test_standalone_dashboard():
    with TestClient(dashboard.create_dashboard()) as ui:
        assert ui.get("/").status_code == 200
        assert "Sample preview" in ui.post("/sample").text
        result = ui.post("/review", files={"report": ("empty.json", "[]")})
        assert "Review unavailable" in result.text


def bearer(key):
    return {"Authorization": f"Bearer {key}"}


def test_issue_and_rotate_account_key(client):
    account = {"email": "local@example.test", "password": secrets.token_urlsafe(20)}
    registered = client.post("/auth/register", json=account).json()
    first = registered["api_key"]
    with database.SessionLocal() as db:
        assert db.get(User, registered["id"]).api_key_hash == AuthService.hash_api_key(first)
    login = client.post("/auth/login", json=account).json()
    assert login["token_type"] == "bearer"
    session = bearer(login["access_token"])
    assert client.get("/auth/me", headers=session).json()["api_key"] is None
    assert client.get("/auth/api-key-info", headers=bearer(first)).is_success
    for route in ("/api/review-cli", "/api/review-agentic-cli"):
        result = client.post(route, headers=bearer(first), json=dashboard.create_sample_data())
        assert result.status_code == 200 and len(result.json()["findings"]) == 3
    second = client.post("/auth/regenerate-api-key", headers=session).json()["api_key"]
    assert client.get("/auth/api-key-info", headers=bearer(first)).status_code == 401
    assert client.get("/auth/api-key-info", headers=bearer(second)).is_success
    with database.SessionLocal() as db:
        assert db.get(User, registered["id"]).api_key_hash == AuthService.hash_api_key(second)
        for event in db.scalars(select(AuditLog)):
            assert first[:8] not in event.event_data and second[:8] not in event.event_data


def test_existing_managed_key(client):
    key = secrets.token_urlsafe(32)
    with database.SessionLocal() as db:
        db.add(User(id="local", email="local@example.test", hashed_password="unused"))
        db.flush()
        db.add(APIKey(user_id="local", key_hash=AuthService.hash_api_key(key),
                      expires_at=datetime.now(timezone.utc) + timedelta(days=1)))
        db.commit()
    assert client.get("/auth/api-key-info", headers=bearer(key)).json()["user_id"] == "local"


def test_api_keys_are_not_query_parameters(client):
    spec = client.get("/openapi.json").json()
    for route in spec["paths"].values():
        for operation in route.values():
            assert not any(
                p["name"] == "api_key" and p["in"] == "query" for p in operation.get("parameters", [])
            )
