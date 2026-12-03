"""
tests/conftest.py

Shared pytest fixtures for the ASHIELDER backend test suite.

Key fixtures:
  - init_test_database: session-scoped, creates all SQLAlchemy tables in the
    in-memory SQLite test database ONCE per test session. This is the single
    source of DB initialization for tests (mirrors lifespan() init in production).
  - reset_rate_limiter: autouse, clears the in-memory rate limit tracking dict
    before each test so rate limits from previous tests don't bleed through.
"""

import os

import pytest

# Tests run against isolated SQLite unless the caller opts into PostgreSQL.
os.environ.setdefault("DEMO_MODE", "false")



@pytest.fixture(scope="session", autouse=True)
def init_test_database():
    """
    Create all ORM tables in the in-memory SQLite engine once per test session.

    In production, this happens in lifespan() at app startup.
    In tests, db.py detects _is_test_runtime and creates a shared in-memory
    SQLite engine with StaticPool. This fixture calls init_db() once so all
    tables (cases, evidence, indicators, audit_records, reports) exist before
    any test handler tries to query them.

    Without this, handlers like get_investigation() would hit
    'no such table: cases' OperationalError.
    """
    from app.repositories.db import init_db
    init_db()
    yield


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """
    Reset the in-memory rate limit dict before each test.

    Why: all TestClient requests come from the same IP (127.0.0.1 in tests).
    Without this reset, after RATE_LIMIT (10) requests the limiter fires 429
    for all subsequent tests regardless of auth state — breaking isolation.

    This does NOT disable rate limiting; it just prevents cross-test state
    pollution from an in-memory structure that is per-process in production
    (and would naturally reset on restart).
    """
    from app.api.auth import _rate_limits
    _rate_limits.clear()
    yield
    _rate_limits.clear()
