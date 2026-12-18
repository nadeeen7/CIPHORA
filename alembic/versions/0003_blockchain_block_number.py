"""blockchain_block_number

Revision ID: 0003_blockchain_block_number
Revises: 0002_chain_of_custody
Create Date: 2026-10-30 16:30:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0003_blockchain_block_number'
down_revision: Union[str, None] = '0002_chain_of_custody'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column('report', sa.Column('blockchain_block_number', sa.Integer(), nullable=True))

def downgrade() -> None:
    op.drop_column('report', 'blockchain_block_number')

