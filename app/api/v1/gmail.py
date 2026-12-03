"""Routes for per-account Gmail connections."""

import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select, update

from app.api.auth import check_rate_limit
from app.api.jwt_auth import get_current_user
from app.core.config import settings
from app.models.gmail import GmailConnection, GmailGroqConsent, GmailMessage
from app.models.user_model import UserModel
from app.repositories.db import SessionLocal
from app.services.gmail_service import CALLBACK_PATH, CONSENT_SECONDS, INBOX_LIMIT, GmailService, connection_for, enabled
from app.services.gmail_verdict import groq_available

BROWSER_COOKIE = "ashielder_gmail_consent"


def private_response(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(dependencies=[Depends(private_response)])


def service(request: Request) -> GmailService:
    if not enabled():
        raise HTTPException(404, "Gmail integration is disabled")
    gmail = getattr(request.app.state, "gmail", None)
    if gmail is None:
        raise HTTPException(503, "Gmail integration is not configured")
    return gmail


def get_message(db, user: UserModel, message_id: str) -> GmailMessage:
    connection = connection_for(db, user)
    row = db.get(GmailMessage, (connection.id, message_id)) if connection else None
    if row is None:
        raise HTTPException(404, "Gmail message not found")
    return row


def serialize(row: GmailMessage) -> dict:
    return {
        "id": row.id,
        "sender": row.sender,
        "subject": row.subject,
        "received_ms": row.received_ms,
        "scan_status": row.scan_status,
        "result": row.result,
        "case_id": row.case_id,
    }


@router.get("/connection")
def connection(user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> dict:
    with SessionLocal() as db:
        row = connection_for(db, user)
        available = groq_available()
        if row is None:
            return {"status": "disconnected", "email": None, "last_sync_ms": None, "groq_available": available, "groq_enabled": False}
        return {
            "status": row.status, "email": row.email, "last_sync_ms": row.last_sync_ms if row.history_id else None,
            "groq_available": available, "groq_enabled": db.get(GmailGroqConsent, row.id) is not None,
        }


class GroqPreference(BaseModel):
    enabled: bool


@router.post("/connection/ai-verdicts")
async def set_ai_verdicts(body: GroqPreference, user: UserModel = Depends(get_current_user), gmail: GmailService = Depends(service)) -> dict:
    async with gmail.lock_for(user.id):
        with SessionLocal() as db:
            row = connection_for(db, user)
            if row is None:
                raise HTTPException(409, "Connect Gmail before changing AI verdict settings")
            consent = db.get(GmailGroqConsent, row.id)
            if body.enabled and not groq_available():
                raise HTTPException(503, "Groq is not configured")
            if body.enabled and consent is None:
                db.add(GmailGroqConsent(connection_id=row.id))
            if not body.enabled and consent is not None:
                db.delete(consent)
            db.commit()
    return {"enabled": body.enabled}


@router.post("/connect")
async def connect(
    request: Request, response: Response,
    user: UserModel = Depends(get_current_user), gmail: GmailService = Depends(service),
) -> dict:
    check_rate_limit(request, scope="gmail-connect", principal=user.id)
    browser_key = secrets.token_urlsafe(32)
    url = gmail.begin(user, browser_key)
    response.set_cookie(
        BROWSER_COOKIE, browser_key, max_age=CONSENT_SECONDS, path=CALLBACK_PATH,
        httponly=True, secure=settings.GMAIL_REDIRECT_URI.startswith("https://"), samesite="lax",
    )
    return {"authorization_url": url}


@router.get("/oauth/callback")
async def oauth_callback(request: Request, state: str = "", code: str = ""):
    gmail = service(request)
    ok = await gmail.connect(state, code, request.cookies.get(BROWSER_COOKIE, ""))
    dest = settings.GMAIL_FRONTEND_URL.rstrip("/") + "/investigation/gmail"
    return RedirectResponse(dest if ok else dest + "/connect-error", status_code=303, headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    })


@router.delete("/connection")
async def disconnect(user: UserModel = Depends(get_current_user), gmail: GmailService = Depends(service)) -> dict:
    return {"revoked": await gmail.disconnect(user)}


@router.get("/messages")
def messages(user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> list[dict]:
    with SessionLocal() as db:
        row = connection_for(db, user)
        if row is None:
            return []
        return [serialize(message) for message in db.scalars(select(GmailMessage).where(
            GmailMessage.connection_id == row.id, GmailMessage.in_inbox.is_(True),
        ).order_by(GmailMessage.received_ms.desc(), GmailMessage.id.desc()).limit(INBOX_LIMIT))]


@router.get("/messages/{message_id}")
def message(message_id: str, user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> dict:
    with SessionLocal() as db:
        return serialize(get_message(db, user, message_id))


@router.post("/messages/{message_id}/investigate")
async def investigate(message_id: str, request: Request, user: UserModel = Depends(get_current_user), gmail: GmailService = Depends(service)) -> dict:
    if not user.can_create():
        raise HTTPException(403, "Case creation is unavailable for this account")
    check_rate_limit(request, scope="gmail-investigate", principal=user.id)
    return {"case_id": await gmail.investigate(user, message_id)}


@router.get("/alerts")
def alerts(user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> list[dict]:
    with SessionLocal() as db:
        conn = connection_for(db, user)
        if conn is None:
            return []
        rows = db.scalars(select(GmailMessage).where(
            GmailMessage.connection_id == conn.id, GmailMessage.alert_ms.is_not(None),
        ).order_by(GmailMessage.alert_ms.desc(), GmailMessage.id.desc()).limit(50))
        return [{
            "message_id": row.id,
            "subject": row.subject,
            "verdict": row.result["verdict"],
            "findings": row.result["findings"],
            "created_ms": row.alert_ms,
            "unread": not row.alert_read,
        } for row in rows]


@router.post("/alerts/read")
def read_all(user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> dict:
    with SessionLocal() as db:
        conn = connection_for(db, user)
        if conn:
            db.execute(update(GmailMessage).where(
                GmailMessage.connection_id == conn.id, GmailMessage.alert_ms.is_not(None),
            ).values(alert_read=True))
            db.commit()
    return {"ok": True}


@router.post("/alerts/{message_id}/read")
def read_alert(message_id: str, user: UserModel = Depends(get_current_user), _gmail: GmailService = Depends(service)) -> dict:
    with SessionLocal() as db:
        row = get_message(db, user, message_id)
        if row.alert_ms is None:
            raise HTTPException(404, "Gmail alert not found")
        row.alert_read = True
        db.commit()
    return {"ok": True}
