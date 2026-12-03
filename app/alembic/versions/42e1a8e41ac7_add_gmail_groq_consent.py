"""Store Gmail owner consent for sending standardized indicators to Groq."""

from alembic import op
import sqlalchemy as sa

revision = "42e1a8e41ac7"
down_revision = "c0a81b741219"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "gmail_groq_consent",
        sa.Column("connection_id", sa.Integer(), sa.ForeignKey("gmail_connections.id"), primary_key=True),
    )


def downgrade():
    op.drop_table("gmail_groq_consent")
