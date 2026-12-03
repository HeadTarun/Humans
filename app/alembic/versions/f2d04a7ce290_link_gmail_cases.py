"""Link manually investigated Gmail messages to their saved cases."""

import sqlalchemy as sa
from alembic import op

revision = "f2d04a7ce290"
down_revision = "d7b31431d62a"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("gmail_messages", sa.Column("case_id", sa.String(64), nullable=True))


def downgrade():
    op.drop_column("gmail_messages", "case_id")
