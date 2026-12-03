"""Add private Gmail connection and inbox state."""

import sqlalchemy as sa
from alembic import op

revision = "c0a81b741219"
down_revision = "7f190f62234f"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "gmail_connections",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("refresh_token", sa.String(), nullable=False),
        sa.Column("history_id", sa.String(64)),
        sa.Column("last_sync_ms", sa.BigInteger()),
        sa.Column("status", sa.String(24), nullable=False),
    )
    op.create_table(
        "gmail_messages",
        sa.Column("connection_id", sa.Integer(), sa.ForeignKey("gmail_connections.id"), primary_key=True),
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("sender", sa.String(512), nullable=False),
        sa.Column("received_ms", sa.BigInteger(), nullable=False),
        sa.Column("in_inbox", sa.Boolean(), nullable=False),
        sa.Column("scan_status", sa.String(24), nullable=False),
        sa.Column("result", sa.JSON()),
        sa.Column("alert_ms", sa.BigInteger()),
        sa.Column("alert_read", sa.Boolean(), nullable=False),
    )
    op.create_index("ix_gmail_messages_received_ms", "gmail_messages", ["received_ms"])


def downgrade():
    op.drop_table("gmail_messages")
    op.drop_table("gmail_connections")
