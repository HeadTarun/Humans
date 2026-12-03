"""Per-account Gmail state. Raw messages are never stored here."""

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class GmailConnection(Base):
    __tablename__ = "gmail_connections"
    __table_args__ = (
        Index("uq_gmail_connections_user", "user_id", unique=True),
        Index("uq_gmail_connections_email", "email", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    refresh_token: Mapped[str] = mapped_column(String, nullable=False)
    history_id: Mapped[str | None] = mapped_column(String(64))
    last_sync_ms: Mapped[int | None] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(24), nullable=False)


class GmailMessage(Base):
    __tablename__ = "gmail_messages"

    connection_id: Mapped[int] = mapped_column(ForeignKey("gmail_connections.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject: Mapped[str] = mapped_column(String(512), nullable=False)
    sender: Mapped[str] = mapped_column(String(512), nullable=False)
    received_ms: Mapped[int] = mapped_column(BigInteger, index=True)
    in_inbox: Mapped[bool] = mapped_column(Boolean, nullable=False)
    scan_status: Mapped[str] = mapped_column(String(24), nullable=False)
    result: Mapped[dict | None] = mapped_column(JSON)
    case_id: Mapped[str | None] = mapped_column(String(64))
    alert_ms: Mapped[int | None] = mapped_column(BigInteger)
    alert_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class GmailGroqConsent(Base):
    __tablename__ = "gmail_groq_consent"

    connection_id: Mapped[int] = mapped_column(ForeignKey("gmail_connections.id"), primary_key=True)
