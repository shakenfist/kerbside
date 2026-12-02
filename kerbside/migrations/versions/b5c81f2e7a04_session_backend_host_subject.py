"""a session's minted certificate subject lives on its token row

Revision ID: b5c81f2e7a04
Revises: dabe2f66e369

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b5c81f2e7a04'
down_revision = 'dabe2f66e369'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A source which mints can report the certificate subject of the host it
    # minted on, which is the one the backend leg must be pinned against
    # rather than whatever the console row recorded at discovery: a Proxmox
    # VM which has live-migrated since mints on its new node. Every channel
    # of a session reuses what its first channel minted, so the subject is
    # held on the token row with the ticket, and written and cleared with
    # it. NULL means the mint reported none and the console row's subject
    # stands, which is every existing row.
    #
    # 1024 characters, matching consoles.host_subject in the initial schema.
    op.add_column(
        'consoletokens',
        sa.Column('backend_host_subject', sa.String(1024), nullable=True))


def downgrade() -> None:
    # The subject goes with the column. The tickets stay: a daemon from
    # before this revision pins against the console row, which is what it
    # did before the subject was ever minted.
    op.drop_column('consoletokens', 'backend_host_subject')
