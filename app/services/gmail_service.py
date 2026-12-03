"""Single-worker synchronization of account-owned Gmail mailboxes."""

import asyncio
import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.integrations.gmail_client import SCOPE, GmailClient, authorization_url
from app.models.gmail import GmailConnection, GmailGroqConsent, GmailMessage
from app.models.user_model import UserModel
from app.repositories.db import SessionLocal
from app.repositories.historical_repository import HistoricalRepository
from app.services.gmail_analysis import MAX_BYTES, analyze_gmail, investigate_gmail

logger = logging.getLogger(__name__)
POLL_SECONDS = 30
INBOX_LIMIT = 50
CALLBACK_PATH = "/api/v1/integrations/gmail/oauth/callback"
CONSENT_SECONDS = 600
EXCLUDED_ARRIVAL_LABELS = {"DRAFT", "SENT", "TRASH"}


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def owns(connection: GmailConnection, user: UserModel) -> bool:
    return connection.user_id == user.id and connection.tenant_id == user.tenant_id


def enabled() -> bool:
    return settings.GMAIL_ENABLED and not settings.DEMO_MODE


def configured() -> bool:
    if not enabled() or not all((
        settings.GMAIL_CLIENT_ID, settings.GMAIL_CLIENT_SECRET, settings.GMAIL_REDIRECT_URI,
        settings.GMAIL_TOKEN_KEY, settings.JWT_SECRET_KEY or settings.SECRET_KEY,
    )):
        return False
    try:
        Fernet(settings.GMAIL_TOKEN_KEY)
        frontend = urlsplit(settings.GMAIL_FRONTEND_URL)
        callback = urlsplit(settings.GMAIL_REDIRECT_URI)
        return all(
            url.hostname and (
                url.scheme == "https"
                or (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1"})
            )
            and not (url.username or url.password or url.query or url.fragment)
            for url in (frontend, callback)
        ) and callback.path == CALLBACK_PATH and frontend.path in {"", "/"}
    except (ValueError, TypeError):
        return False


def connection_for(db: Session, user: UserModel) -> GmailConnection | None:
    return db.scalar(select(GmailConnection).where(
        GmailConnection.user_id == user.id,
        GmailConnection.tenant_id == user.tenant_id,
    ))


@dataclass(frozen=True)
class ConsentAttempt:
    user_id: str
    tenant_id: str
    verifier: str
    browser_key: str
    expires_at: float


@dataclass
class MailboxRuntime:
    next_sync: float = 0.0
    retry_at: float = 0.0
    access: tuple[str, float] | None = None


class GmailService:
    def __init__(self, client: GmailClient):
        self.client = client
        self.locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        self.wake = asyncio.Event()
        self.mailboxes: dict[int, MailboxRuntime] = {}
        self.pending: dict[str, ConsentAttempt] = {}
        self.cipher = Fernet(settings.GMAIL_TOKEN_KEY)

    def lock_for(self, user_id: str) -> asyncio.Lock:
        lock = self.locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self.locks[user_id] = lock
        return lock

    def begin(self, user: UserModel, browser_key: str) -> str:
        now = time.monotonic()
        self.pending = {
            key: attempt for key, attempt in self.pending.items()
            if attempt.expires_at > now and attempt.user_id != user.id
        }
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        self.pending[state] = ConsentAttempt(user.id, user.tenant_id, verifier, browser_key, now + CONSENT_SECONDS)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        return authorization_url(state, challenge)

    async def connect(self, state: str, code: str, browser_key: str) -> bool:
        pending = self.pending.get(state)
        if (
            pending is None or pending.expires_at <= time.monotonic()
            or not secrets.compare_digest(pending.browser_key.encode(), browser_key.encode())
        ):
            return False
        self.pending.pop(state)
        if not code:
            return False
        async with self.lock_for(pending.user_id):
            try:
                token = await self.client.token(
                    grant_type="authorization_code", code=code,
                    redirect_uri=settings.GMAIL_REDIRECT_URI, code_verifier=pending.verifier,
                )
                refresh_token = token.get("refresh_token")
                if not refresh_token or set(token.get("scope", "").split()) != {SCOPE}:
                    return False
                access = self.token_cache_entry(token)
                profile = await self.client.get("/profile", access[0])
                email = profile["emailAddress"].strip().casefold()
                if not email or len(email) > 320:
                    return False
                with SessionLocal() as db:
                    user = db.get(UserModel, pending.user_id)
                    if not user or not user.is_active or user.tenant_id != pending.tenant_id:
                        return False
                    linked = db.scalar(select(GmailConnection).where(func.lower(GmailConnection.email) == email))
                    if linked is not None and not owns(linked, user):
                        return False
                    connection = connection_for(db, user)
                    if connection is not None and connection.email.casefold() != email:
                        # Disconnect first so history, scans and consent cannot move to a different mailbox.
                        return False
                    if connection is None:
                        connection = GmailConnection(
                            user_id=user.id, tenant_id=user.tenant_id, email=email, last_sync_ms=now_ms(),
                        )
                        db.add(connection)
                    connection.refresh_token = self.cipher.encrypt(refresh_token.encode()).decode()
                    connection.status = "connected"
                    db.flush()
                    connection_id = connection.id
                    db.commit()
                self.mailboxes[connection_id] = MailboxRuntime(access=access)
                self.wake.set()
                return True
            except (httpx.HTTPError, IntegrityError, KeyError, TypeError, ValueError, AttributeError) as error:
                logger.warning("Gmail consent failed (%s)", type(error).__name__)
                return False

    async def disconnect(self, user: UserModel) -> bool:
        async with self.lock_for(user.id):
            self.pending = {key: attempt for key, attempt in self.pending.items() if attempt.user_id != user.id}
            with SessionLocal() as db:
                connection = connection_for(db, user)
                if connection is None:
                    return True
                connection_id, encrypted_token = connection.id, connection.refresh_token

            # Keep the mailbox reserved until revocation finishes so a new link cannot race it.
            try:
                revoked = await self.client.revoke(self.cipher.decrypt(encrypted_token.encode()).decode())
            except (InvalidToken, httpx.HTTPError, ValueError) as error:
                logger.warning("Gmail token revocation failed (%s)", type(error).__name__)
                revoked = False

            with SessionLocal() as db:
                connection = connection_for(db, user)
                if connection is None or connection.id != connection_id or connection.refresh_token != encrypted_token:
                    return revoked
                db.execute(delete(GmailMessage).where(GmailMessage.connection_id == connection_id))
                db.execute(delete(GmailGroqConsent).where(GmailGroqConsent.connection_id == connection_id))
                db.delete(connection)
                db.commit()
            self.mailboxes.pop(connection_id, None)
            self.wake.set()
            return revoked

    @staticmethod
    def token_cache_entry(token: dict) -> tuple[str, float]:
        return token["access_token"], time.monotonic() + max(1, int(token.get("expires_in", 3600)) - 30)

    async def access_token(self, connection_id: int, encrypted_token: str) -> str:
        runtime = self.mailboxes.setdefault(connection_id, MailboxRuntime())
        if runtime.access and runtime.access[1] > time.monotonic():
            return runtime.access[0]
        secret = self.cipher.decrypt(encrypted_token.encode()).decode()
        runtime.access = self.token_cache_entry(await self.client.token(grant_type="refresh_token", refresh_token=secret))
        return runtime.access[0]

    async def message_metadata(self, message_id: str, token: str) -> dict:
        try:
            return await self.client.message(message_id, token)
        except httpx.HTTPStatusError as error:
            if error.response.status_code == 404:
                return {"id": message_id, "labelIds": []}
            raise

    async def snapshot(self, token: str) -> tuple[str, dict[str, dict]]:
        cursor = (await self.client.get("/profile", token))["historyId"]
        inbox = await self.client.get("/messages", token, labelIds="INBOX", maxResults=str(INBOX_LIMIT))
        return cursor, {
            item["id"]: await self.message_metadata(item["id"], token)
            for item in inbox.get("messages", [])[:INBOX_LIMIT]
        }

    async def arrivals_since(self, token: str, since_ms: int, known: dict[str, dict]) -> set[str]:
        arrivals = set()
        params = {"q": f"after:{max(0, since_ms // 1000 - 1)} -in:sent -in:drafts -in:trash", "includeSpamTrash": "true"}
        while True:
            page = await self.client.get("/messages", token, **params)
            for item in page.get("messages", []):
                mid = item["id"]
                if mid not in known:
                    known[mid] = await self.message_metadata(mid, token)
                if int(known[mid].get("internalDate", 0)) >= since_ms:
                    arrivals.add(mid)
            if not page.get("nextPageToken"):
                return arrivals
            params["pageToken"] = page["nextPageToken"]

    async def changes(self, token: str, cursor: str) -> tuple[str, dict[str, dict], set[str]]:
        changed: dict[str, None] = {}
        arrivals: set[str] = set()
        page: dict[str, str] = {}
        while True:
            history = await self.client.get("/history", token, startHistoryId=cursor, **page)
            for entry in history.get("history", []):
                for event in ("messagesAdded", "messagesDeleted", "labelsAdded", "labelsRemoved"):
                    for change in entry.get(event, []):
                        if event.startswith("labels") and "INBOX" not in change.get("labelIds", []):
                            continue
                        message_id = change["message"]["id"]
                        changed[message_id] = None
                        if event == "messagesAdded":
                            arrivals.add(message_id)
            if not history.get("nextPageToken"):
                break
            page = {"pageToken": history["nextPageToken"]}
        return history["historyId"], {
            message_id: await self.message_metadata(message_id, token) for message_id in changed
        }, arrivals

    @staticmethod
    def save_mail(db: Session, connection_id: int, message_id: str, data: dict, enqueue: bool) -> None:
        row = db.get(GmailMessage, (connection_id, message_id))
        labels = set(data.get("labelIds", []))
        in_inbox = "INBOX" in labels
        enqueue = enqueue and "internalDate" in data and not labels.intersection(EXCLUDED_ARRIVAL_LABELS)
        if not in_inbox and not enqueue:
            if row:
                row.in_inbox = False
            return
        if row is None:
            row = GmailMessage(connection_id=connection_id, id=message_id, scan_status="unscanned")
            db.add(row)
        headers = {item["name"].lower(): item["value"] for item in data.get("payload", {}).get("headers", [])}
        row.subject = (headers.get("subject") or "(No subject)")[:512]
        row.sender = (headers.get("from") or "Sender unavailable")[:512]
        row.received_ms = int(data["internalDate"])
        row.in_inbox = in_inbox
        if enqueue and row.scan_status == "unscanned":
            row.scan_status = "queued"

    @staticmethod
    def active_connection(db: Session, connection_id: int) -> GmailConnection | None:
        connection = db.get(GmailConnection, connection_id)
        if connection is None or connection.status == "reconnect":
            return None
        user = db.get(UserModel, connection.user_id)
        if not user or not user.is_active or not owns(connection, user):
            return None
        return connection

    async def sync(self, connection_id: int) -> None:
        with SessionLocal() as db:
            connection = self.active_connection(db, connection_id)
            if connection is None:
                return
            cursor, last_sync = connection.history_id, connection.last_sync_ms
            encrypted = connection.refresh_token
        sync_started = now_ms()
        token = await self.access_token(connection_id, encrypted)
        rebuild = not cursor
        if cursor:
            try:
                checkpoint, messages, arrivals = await self.changes(token, cursor)
            except httpx.HTTPStatusError as error:
                if error.response.status_code != 404:
                    raise
                rebuild = True
        if rebuild:
            checkpoint, messages = await self.snapshot(token)
            arrivals = await self.arrivals_since(token, last_sync, messages) if last_sync is not None else set()
        with SessionLocal() as db:
            connection = db.get(GmailConnection, connection_id)
            if rebuild:
                db.execute(update(GmailMessage).where(GmailMessage.connection_id == connection_id).values(in_inbox=False))
            for message_id, data in messages.items():
                self.save_mail(db, connection_id, message_id, data, message_id in arrivals)
            connection.history_id = checkpoint
            connection.last_sync_ms = sync_started
            connection.status = "connected"
            db.commit()

    async def investigate(self, user: UserModel, message_id: str) -> str:
        async with self.lock_for(user.id):
            with SessionLocal() as db:
                connection = connection_for(db, user)
                row = db.get(GmailMessage, (connection.id, message_id)) if connection else None
                if row is None:
                    raise HTTPException(404, "Gmail message not found")
                if row.case_id:
                    return row.case_id
                if connection.status == "reconnect":
                    raise HTTPException(409, "Reconnect Gmail to investigate this message")
                connection_id, encrypted = connection.id, connection.refresh_token

            try:
                mail = await self.raw_message(connection_id, message_id, encrypted)
                stage, result = await investigate_gmail(
                    mail["raw"], int(mail.get("sizeEstimate", 0)), tenant_id=user.tenant_id, user_id=user.id,
                )
            except (ValueError, KeyError) as error:
                raise HTTPException(422, "This Gmail message could not be read or exceeds the 10 MB limit") from error
            except httpx.HTTPStatusError as error:
                if error.response.status_code == 404:
                    raise HTTPException(404, "This message is no longer available in Gmail") from error
                self.record_failure(connection_id, error)
                raise HTTPException(503, "Gmail could not provide the message. Check your connection and retry.") from error
            except (httpx.RequestError, InvalidToken) as error:
                self.record_failure(connection_id, error)
                raise HTTPException(503, "Gmail could not provide the message. Check your connection and retry.") from error

            def save_case() -> str:
                with SessionLocal() as db:
                    owner = db.get(UserModel, user.id)
                    connection = connection_for(db, user)
                    row = db.get(GmailMessage, (connection_id, message_id), with_for_update=True)
                    if connection is None or connection.id != connection_id or row is None:
                        raise HTTPException(404, "Gmail message not found")
                    if owner is None or not owner.is_active or not owner.can_create() or not owns(connection, owner):
                        raise HTTPException(403, "Case creation is unavailable for this account")
                    if row.case_id:
                        return row.case_id
                    row.case_id = result.investigation_id
                    HistoricalRepository(db).save_investigation(
                        result, stage.all_evidence, stage.audit_logger.records,
                        user_id=user.id, tenant_id=user.tenant_id, eml_sha256=stage.package.email_sha256,
                    )
                    return result.investigation_id

            return await run_in_threadpool(save_case)

    async def raw_message(self, connection_id: int, message_id: str, encrypted: str) -> dict:
        token = await self.access_token(connection_id, encrypted)
        meta = await self.client.message(message_id, token)
        if int(meta.get("sizeEstimate", 0)) > MAX_BYTES:
            raise ValueError("Message exceeds the scan limit")
        return await self.client.message(message_id, token, raw=True)

    async def scan_next(self, connection_id: int) -> bool:
        with SessionLocal() as db:
            connection = self.active_connection(db, connection_id)
            if connection is None:
                return False
            row = db.scalars(select(GmailMessage).where(
                GmailMessage.connection_id == connection_id, GmailMessage.scan_status == "queued",
            ).order_by(GmailMessage.received_ms.desc()).limit(1)).first()
            if row is None:
                return False
            message_id, encrypted = row.id, connection.refresh_token
            review_client = self.client.http if db.get(GmailGroqConsent, connection.id) else None
            row.scan_status = "scanning"
            db.commit()

        try:
            mail = await self.raw_message(connection_id, message_id, encrypted)
            result = await analyze_gmail(mail["raw"], int(mail.get("sizeEstimate", 0)), review_client=review_client)
        except httpx.HTTPStatusError as error:
            self.save_scan(connection_id, message_id, "unavailable" if error.response.status_code == 404 else "queued")
            if error.response.status_code != 404:
                raise
        except httpx.RequestError:
            self.save_scan(connection_id, message_id, "queued")
            raise
        except Exception as error:
            logger.warning("Gmail message could not be scanned (%s)", type(error).__name__)
            self.save_scan(connection_id, message_id, "unavailable")
        else:
            self.save_scan(connection_id, message_id, "scanned", result)
        return True

    @staticmethod
    def save_scan(connection_id: int, message_id: str, status: str, result: dict | None = None) -> None:
        with SessionLocal() as db:
            row = db.get(GmailMessage, (connection_id, message_id))
            if row is None:
                return
            row.scan_status = status
            if result is not None:
                row.result = result
                if result.get("alert") and row.alert_ms is None:
                    row.alert_ms = now_ms()
                    row.alert_read = False
            db.commit()

    def record_failure(self, connection_id: int, error: Exception) -> None:
        runtime = self.mailboxes.setdefault(connection_id, MailboxRuntime())
        runtime.access = None
        delay = POLL_SECONDS
        status = "reconnect" if isinstance(error, InvalidToken) else "sync_error"
        if isinstance(error, httpx.HTTPStatusError):
            if error.response.request.url.path == "/token" and error.response.status_code == 400:
                status = "reconnect"
            try:
                delay = max(delay, float(error.response.headers.get("Retry-After", "0")))
            except ValueError:
                pass
        runtime.retry_at = time.monotonic() + delay
        with SessionLocal() as db:
            connection = db.get(GmailConnection, connection_id)
            if connection:
                connection.status = status
                db.commit()
        logger.warning("Gmail sync failed (%s)", type(error).__name__)

    async def run(self) -> None:
        with SessionLocal() as db:
            db.execute(update(GmailMessage).where(GmailMessage.scan_status == "scanning").values(scan_status="queued"))
            db.commit()
        while True:
            self.wake.clear()
            with SessionLocal() as db:
                connections = db.execute(
                    select(GmailConnection.id, GmailConnection.user_id)
                    .join(UserModel, UserModel.id == GmailConnection.user_id)
                    .where(
                        GmailConnection.tenant_id == UserModel.tenant_id,
                        GmailConnection.status != "reconnect",
                        UserModel.is_active.is_(True),
                    )
                    .order_by(GmailConnection.id)
                ).all()

            did_work = False
            next_check = time.monotonic() + POLL_SECONDS
            # ponytail: one polling worker per API process. Share work across a queue before using multiple replicas.
            for connection_id, user_id in connections:
                async with self.lock_for(user_id):
                    with SessionLocal() as db:
                        current = self.active_connection(db, connection_id)
                        if current is None or current.user_id != user_id:
                            continue
                    runtime = self.mailboxes.setdefault(connection_id, MailboxRuntime())
                    now = time.monotonic()
                    try:
                        if now >= runtime.retry_at:
                            if now >= runtime.next_sync:
                                await self.sync(connection_id)
                                runtime.next_sync = time.monotonic() + POLL_SECONDS
                            if await self.scan_next(connection_id):
                                did_work = True
                    except Exception as error:
                        self.record_failure(connection_id, error)
                    next_check = min(next_check, max(runtime.retry_at, runtime.next_sync))

            if did_work:
                continue
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=max(0.1, next_check - time.monotonic()))
            except TimeoutError:
                pass
