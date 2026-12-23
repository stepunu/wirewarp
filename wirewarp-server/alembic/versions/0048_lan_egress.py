"""Persist LAN egress exceptions and last verified routing state."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0048_lan_egress"
down_revision = "0047_node_rfc2136_endpoint"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("gateway_lan_clients", sa.Column("egress_exceptions", JSONB()))
    op.add_column("gateway_lan_clients", sa.Column("egress_applied", sa.Boolean()))


def downgrade():
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM gateway_lan_clients WHERE jsonb_typeof(egress_exceptions) = 'array' "
        "AND egress_exceptions <> '[]'::jsonb LIMIT 1"
    )).first():
        raise RuntimeError("Clear LAN egress exceptions before downgrading.")
    op.drop_column("gateway_lan_clients", "egress_applied")
    op.drop_column("gateway_lan_clients", "egress_exceptions")
