"""a source can require its backends to be certificate-subject pinned

Revision ID: a7e3d9f41b62
Revises: b5c81f2e7a04

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'a7e3d9f41b62'
down_revision = 'b5c81f2e7a04'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # An empty host_subject means the backend TLS handshake checks the CA
    # chain and nothing else, because the proxy maps it to "unpinned"
    # rather than to a refusal. A deployment which wants "no subject, no
    # connection" had no way to say so, so this records the requirement
    # per source and AuthorizeConnection refuses a console whose final
    # subject is empty.
    #
    # False, not NULL, on every existing row: the default is what the
    # deployment is already doing, so an upgrade changes no behaviour
    # until an operator sets the flag in sources.yaml.
    op.add_column(
        'sources',
        sa.Column('require_host_subject', sa.Boolean(), nullable=False,
                  server_default=sa.false()))


def downgrade() -> None:
    # The requirement goes with the column, and a daemon from before this
    # revision relays an unpinned backend as it always did. A deployment
    # which had set the flag loses the refusal, which is why the column is
    # not the only record of it: sources.yaml still carries the operator's
    # intent and the next pass rewrites the column on upgrade.
    op.drop_column('sources', 'require_host_subject')
