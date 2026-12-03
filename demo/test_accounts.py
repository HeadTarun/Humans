import asyncio
import json
from datetime import datetime, timezone
from secrets import token_urlsafe

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.auth import _rate_limits
from app.api.v1 import users
from app.core.config import settings
from app.core.security import hash_password
from app.main import app
from app.models import Base, UserModel
from app.repositories import auth_accounts, db


@pytest.mark.asyncio
async def test_public_accounts_survive_startup_and_keep_workspaces_private(tmp_path, monkeypatch):
    path = tmp_path / "accounts.json"
    monkeypatch.setattr(settings, "AUTH_ACCOUNTS_FILE", str(path))
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", "")
    monkeypatch.setattr(settings, "SECRET_KEY", "")
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.delenv("ADMIN_BOOTSTRAP_TOKEN", raising=False)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    sessions = sessionmaker(bind=engine)
    for module in (auth_accounts, db, users):
        monkeypatch.setattr(module, "SessionLocal", sessions)

    Base.metadata.create_all(engine)
    password = token_urlsafe(16)
    with sessions.begin() as session:
        session.add(UserModel(
            id="old-user", email="legacy@example.com", hashed_password=hash_password(password),
            role="analyst", tenant_id="legacy-team", is_active=True, created_at=datetime.now(timezone.utc),
        ))
    auth_accounts.initialize_accounts()
    auth_accounts.initialize_signing_key()
    key = settings.JWT_SECRET_KEY
    assert len(key) >= 32

    _rate_limits.clear()
    base = "/api/v1/users"
    new = {"email": "New.User@EXAMPLE.com", "password": password, "role": "admin", "tenant_id": "legacy-team"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        invalid = await client.post(base + "/signup", json={**new, "email": "not-an-address"})
        assert invalid.status_code == 422
        assert password not in invalid.text
        short = await client.post(base + "/signup", json={**new, "password": "bad"})
        assert short.status_code == 422 and '"input"' not in short.text
        assert (await client.post(base + "/register", json=new)).status_code == 401

        first, second = await asyncio.gather(
            client.post(base + "/signup", json=new),
            client.post(base + "/signup", json={**new, "email": new["email"].lower()}),
        )
        assert sorted((first.status_code, second.status_code)) == [201, 409]
        account = next(result.json() for result in (first, second) if result.status_code == 201)
        assert account["role"] == "analyst" and account["tenant_id"].startswith("personal-")
        assert account["email"] == new["email"].lower()

        stored = json.loads(path.read_text())["accounts"]
        assert password not in path.read_text()
        assert stored[account["email"]]["hashed_password"].startswith("$2")
        assert stored["legacy@example.com"]["id"] == "old-user"

        assert (await client.post(base + "/login", json={**new, "password": "incorrect"})).status_code == 401
        login = await client.post(base + "/login", json=new)
        assert login.status_code == 200
        token = login.json()["access_token"]

        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        auth_accounts.initialize_accounts()
        monkeypatch.setattr(settings, "JWT_SECRET_KEY", "")
        auth_accounts.initialize_signing_key()
        assert settings.JWT_SECRET_KEY == key
        profile = await client.get(base + "/me", headers={"Authorization": "Bearer " + token})
        assert profile.json()["id"] == account["id"]
        legacy = await client.post(base + "/login", json={"email": "legacy@example.com", "password": password})
        assert legacy.json()["user_id"] == "old-user"
    engine.dispose()
    _rate_limits.clear()
