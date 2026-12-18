"""forensic_examinations

Revision ID: 0007_forensic_examinations
Revises: 0006_custody_handshakes
Create Date: 2026-11-02 15:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0007_forensic_examinations'
down_revision: Union[str, None] = '0006_custody_handshakes'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if not insp.has_table('forensic_examinations'):
        op.create_table(
            'forensic_examinations',
            sa.Column('examination_id', sa.String(length=64), nullable=False),
            sa.Column('report_id', sa.Integer(), nullable=False),
            sa.Column('examiner_id', sa.Integer(), nullable=True),
            sa.Column('agency_name', sa.String(length=100), nullable=False),
            sa.Column('purpose', sa.String(length=255), nullable=False),
            sa.Column('methodology', sa.String(length=255), nullable=False),
            sa.Column('tool_name', sa.String(length=100), nullable=False),
            sa.Column('tool_version', sa.String(length=50), nullable=False),
            sa.Column('operating_system', sa.String(length=100), nullable=False),
            sa.Column('configuration_params', sa.Text(), nullable=False, server_default='{}'),
            sa.Column('input_sha256', sa.String(length=64), nullable=False),
            sa.Column('output_artifacts', sa.Text(), nullable=True, server_default='[]'),
            sa.Column('findings', sa.Text(), nullable=True),
            sa.Column('examiner_notes', sa.Text(), nullable=True),
            sa.Column('status', sa.String(length=30), nullable=False, server_default='IN_PROGRESS'),
            sa.Column('started_at', sa.DateTime(), server_default=sa.func.now(), nullable=False),
            sa.Column('completed_at', sa.DateTime(), nullable=True),
            sa.Column('parent_examination_id', sa.String(length=64), nullable=True),
            sa.Column('reproducibility_status', sa.String(length=40), nullable=True),
            sa.Column('reproducibility_notes', sa.Text(), nullable=True),
            sa.Column('signing_key_id', sa.String(length=50), nullable=True),
            sa.Column('signature_hex', sa.String(length=128), nullable=True),
            sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['examiner_id'], ['login.login_id'], ondelete='SET NULL'),
            sa.ForeignKeyConstraint(['parent_examination_id'], ['forensic_examinations.examination_id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('examination_id')
        )

    existing_indexes = insp.get_indexes('forensic_examinations')
    existing_names = {ix['name'] for ix in existing_indexes if ix.get('name')}
    existing_cols = {tuple(ix.get('column_names') or ()) for ix in existing_indexes}

    # Check both index name and column list so pre-created DB index 'ix_forensic_examinations_parent_examination_id'
    # satisfies 'ix_forensic_examinations_parent' without creating a duplicate index.
    index_specs = [
        ('ix_forensic_examinations_report_id', ['report_id'], False),
        ('ix_forensic_examinations_examiner_id', ['examiner_id'], False),
        ('ix_forensic_examinations_status', ['status'], False),
        ('ix_forensic_examinations_parent', ['parent_examination_id'], False),
        ('ix_forensic_examinations_started_at', ['started_at'], False),
        ('ix_forensic_examinations_report_status', ['report_id', 'status'], False),
    ]
    for ix_name, cols, unique in index_specs:
        if ix_name not in existing_names and tuple(cols) not in existing_cols:
            op.create_index(ix_name, 'forensic_examinations', cols, unique=unique)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table('forensic_examinations'):
        return

    existing_names = {ix['name'] for ix in insp.get_indexes('forensic_examinations') if ix.get('name')}
    for ix_name in (
        'ix_forensic_examinations_report_status',
        'ix_forensic_examinations_started_at',
        'ix_forensic_examinations_parent',
        'ix_forensic_examinations_parent_examination_id',
        'ix_forensic_examinations_status',
        'ix_forensic_examinations_examiner_id',
        'ix_forensic_examinations_report_id',
    ):
        if ix_name in existing_names:
            op.drop_index(ix_name, table_name='forensic_examinations')
    op.drop_table('forensic_examinations')

