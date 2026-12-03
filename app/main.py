"""FastAPI lifecycle, health probes and structured error handling."""

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager, suppress

import httpx

from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from sqlalchemy import text
from app.api.uploads import RequestSizeLimit
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.router import api_router
from app.core.config import settings
from app.middleware.request_id import RequestIDMiddleware

logger = logging.getLogger(__name__)


class RedactGmailCallback(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and len(record.args) == 5:
            address, method, path, protocol, status = record.args
            if isinstance(path, str) and path.startswith("/api/v1/integrations/gmail/oauth/callback?"):
                record.args = (address, method, path.split("?", 1)[0], protocol, status)
        return True


# ---------------------------------------------------------------------------
# Application lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    from app.core.config import log_optional_provider_diagnostics, validate_runtime_configuration
    from app.repositories.auth_accounts import initialize_accounts, initialize_signing_key
    from app.repositories.db import init_db

    validate_runtime_configuration()
    log_optional_provider_diagnostics()
    if settings.APP_ENV == "production":
        await run_in_threadpool(check_migration_revision)
    else:
        await run_in_threadpool(init_db)
        await run_in_threadpool(initialize_accounts)
        await run_in_threadpool(initialize_signing_key)

    # 3. Eagerly load ML models so the first request is not slow.
    try:
        from app.services.ml.m2_intent_classifier import M2IntentClassifier
        from app.services.ml.m4_lighturlnet_inference import M4LightUrlNetInference

        logger.info("Initializing ML models...")
        m2 = M2IntentClassifier()
        if m2.is_available():
            logger.info("M2IntentClassifier runtime loaded successfully. Warming up...")
            m2.process({"module": "M1", "status": "success", "normalized_text": "warmup text", "language": "en"})
            logger.info("M2IntentClassifier warm-up complete.")
        else:
            logger.warning("M2IntentClassifier runtime unavailable.")

        m4 = M4LightUrlNetInference()
        if m4.is_available():
            logger.info("M4LightUrlNetInference runtime loaded successfully. Warming up...")
            m4.predict_risk("http://example.com/warmup")
            logger.info("M4LightUrlNetInference warm-up complete.")
        else:
            logger.warning("M4 URL classifier unavailable. Investigations continue with the other evidence checks.")
    except Exception as exc:
        logger.error(f"ML model initialization failed: {exc}", exc_info=True)

    from app.integrations.gmail_client import GmailClient
    from app.services.gmail_service import GmailService, configured, enabled

    app.state.gmail = None
    if not configured():
        if enabled():
            logger.warning("Gmail integration settings are incomplete. The Gmail worker is disabled.")
        yield
        return

    access_logger = logging.getLogger("uvicorn.access")
    access_filter = RedactGmailCallback()
    access_logger.addFilter(access_filter)
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            app.state.gmail = GmailService(GmailClient(client))
            worker = asyncio.create_task(app.state.gmail.run())
            try:
                yield
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker
    finally:
        access_logger.removeFilter(access_filter)


def check_migration_revision() -> None:
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from alembic.runtime.migration import MigrationContext
    from pathlib import Path
    from app.repositories.db import engine

    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    config.set_main_option("script_location", str(Path(__file__).resolve().parent / "alembic"))
    expected = set(ScriptDirectory.from_config(config).get_heads())
    with engine.connect() as connection:
        applied = set(MigrationContext.configure(connection).get_current_heads())
    if expected != applied:
        raise RuntimeError("Database schema is out of date. Run alembic upgrade head.")


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

app = FastAPI(
    title="ASHIELDER — Email Threat Investigation API",
    version="1.0.0",
    description=(
        "Adaptive, evidence-grounded email threat investigation. "
        "Protected endpoints require a bearer token or a configured service API key."
    ),
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Middleware stack
# ---------------------------------------------------------------------------

# 1. Request ID — outermost so every request/error has an ID
app.add_middleware(RequestSizeLimit)

# 2. CORS — origins come from environment; never hardcoded to "*"
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "X-Request-ID", "Authorization"],
)

app.add_middleware(RequestIDMiddleware)


# ---------------------------------------------------------------------------
# Global exception handler
# ---------------------------------------------------------------------------

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError) -> JSONResponse:
    details = [{key: item[key] for key in ("loc", "msg", "type")} for item in error.errors()]
    return JSONResponse({"detail": details}, status_code=422)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    Catch-all for unhandled exceptions.

    Returns a structured JSON error — never exposes:
      - stack traces
      - SQL error messages
      - database credentials
      - internal file paths
      - provider API keys
    """
    request_id = getattr(request.state, "request_id", uuid.uuid4().hex)
    logger.error(
        "UNHANDLED_EXCEPTION request_id=%s method=%s path=%s type=%s",
        request_id,
        request.method,
        request.url.path,
        type(exc).__name__,
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "An internal server error occurred. Check server logs for details.",
                "request_id": request_id,
            }
        },
        headers={"X-Request-ID": request_id},
    )

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

app.include_router(api_router, prefix="/api")


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok"}

@app.get("/healthz", tags=["Health"])
def liveness_probe():
    """Liveness probe for Kubernetes/Docker."""
    return {"status": "ok"}

@app.get("/readyz", tags=["Health"])
def readiness_probe():
    from app.repositories.db import SessionLocal
    from app.services.ml.m2_intent_classifier import M2IntentClassifier
    from app.services.ml.m4_lighturlnet_inference import M4LightUrlNetInference

    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
    except Exception:
        logger.exception("Readiness database check failed")
        return JSONResponse({"status": "unavailable"}, status_code=503)

    models = {
        "M2IntentClassifier": M2IntentClassifier.is_available(),
        "M4LightUrlNetInference": M4LightUrlNetInference.is_available(),
    }
    available = all(models.values())
    if settings.REQUIRE_ML_MODELS and not available:
        return JSONResponse({"status": "unavailable", "models": models}, status_code=503)
    return {"status": "ready" if available else "degraded", "models": models}
