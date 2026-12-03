"""Allow one unique Gmail mailbox per ASHielder account."""

from alembic import op

revision = "d7b31431d62a"
down_revision = "42e1a8e41ac7"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("UPDATE gmail_connections SET email = lower(email)")
    op.create_index("uq_gmail_connections_user", "gmail_connections", ["user_id"], unique=True)
    op.create_index("uq_gmail_connections_email", "gmail_connections", ["email"], unique=True)
    if op.get_context().dialect.name == "postgresql":
        # The pilot inserted its first ID explicitly, leaving the sequence behind.
        op.execute("""
            SELECT setval(
                pg_get_serial_sequence('gmail_connections', 'id'),
                COALESCE(MAX(id), 1),
                COUNT(*) > 0
            ) FROM gmail_connections
        """)


def downgrade():
    op.drop_index("uq_gmail_connections_email", table_name="gmail_connections")
    op.drop_index("uq_gmail_connections_user", table_name="gmail_connections")
