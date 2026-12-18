"""dossier_lifecycle_versioning

Revision ID: 0011_dossier_versioning
Revises: 0010_custody_recovery_requests
Create Date: 2026-12-17 12:35:00.000000

Adds explicit dossier lifecycle & version lineage fields to `forensic_dossiers`
(version, parent_dossier_id, root_dossier_id, correction_reason, issued_at,
updated_at, exhibit_signature) along with partial unique indexes to prevent
duplicate concurrent issuance or duplicate drafts for the same case exhibit scope.
Preserves all existing historical rows (including status='ACTIVE') untouched.
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = '0011_dossier_versioning'
down_revision: Union[str, None] = '0010_custody_recovery_requests'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table('forensic_dossiers'):
        return

    cols = {c['name'] for c in insp.get_columns('forensic_dossiers')}
    fks = {fk.get('name') for fk in insp.get_foreign_keys('forensic_dossiers') if fk.get('name')}
    indexes = {ix.get('name') for ix in insp.get_indexes('forensic_dossiers') if ix.get('name')}

    with op.batch_alter_table('forensic_dossiers') as batch_op:
        if 'version' not in cols:
            batch_op.add_column(sa.Column('version', sa.Integer(), server_default='1', nullable=False))
        if 'parent_dossier_id' not in cols:
            batch_op.add_column(sa.Column('parent_dossier_id', sa.Integer(), nullable=True))
        if 'root_dossier_id' not in cols:
            batch_op.add_column(sa.Column('root_dossier_id', sa.Integer(), nullable=True))
        if 'correction_reason' not in cols:
            batch_op.add_column(sa.Column('correction_reason', sa.Text(), nullable=True))
        if 'issued_at' not in cols:
            batch_op.add_column(sa.Column('issued_at', sa.DateTime(), nullable=True))
        if 'updated_at' not in cols:
            batch_op.add_column(sa.Column('updated_at', sa.DateTime(), nullable=True))
        if 'exhibit_signature' not in cols:
            batch_op.add_column(sa.Column('exhibit_signature', sa.String(length=128), nullable=True))

        if 'fk_forensic_dossiers_parent_dossier_id' not in fks:
            batch_op.create_foreign_key(
                'fk_forensic_dossiers_parent_dossier_id',
                'forensic_dossiers',
                ['parent_dossier_id'],
                ['dossier_id'],
                ondelete='SET NULL',
            )
        if 'fk_forensic_dossiers_root_dossier_id' not in fks:
            batch_op.create_foreign_key(
                'fk_forensic_dossiers_root_dossier_id',
                'forensic_dossiers',
                ['root_dossier_id'],
                ['dossier_id'],
                ondelete='SET NULL',
            )

    # Backfill issued_at for previously issued records without altering status or manifest data
    bind.execute(sa.text(
        "UPDATE forensic_dossiers "
        "SET issued_at = generated_at "
        "WHERE issued_at IS NULL AND status IN ('ACTIVE', 'ISSUED', 'REVOKED', 'SUPERSEDED', 'CORRECTION_REQUIRED')"
    ))

    if 'ix_forensic_dossiers_parent_dossier_id' not in indexes:
        op.create_index('ix_forensic_dossiers_parent_dossier_id', 'forensic_dossiers', ['parent_dossier_id'])
    if 'ix_forensic_dossiers_root_dossier_id' not in indexes:
        op.create_index('ix_forensic_dossiers_root_dossier_id', 'forensic_dossiers', ['root_dossier_id'])
    if 'ix_forensic_dossiers_exhibit_signature' not in indexes:
        op.create_index('ix_forensic_dossiers_exhibit_signature', 'forensic_dossiers', ['exhibit_signature'])

    if 'uq_forensic_dossiers_live_scope' not in indexes:
        op.create_index(
            'uq_forensic_dossiers_live_scope',
            'forensic_dossiers',
            ['crime_id', 'exhibit_signature'],
            unique=True,
            postgresql_where=sa.text(
                "status IN ('ACTIVE', 'ISSUED', 'CORRECTION_REQUIRED') AND exhibit_signature IS NOT NULL"
            ),
            sqlite_where=sa.text(
                "status IN ('ACTIVE', 'ISSUED', 'CORRECTION_REQUIRED') AND exhibit_signature IS NOT NULL"
            ),
        )
    if 'uq_forensic_dossiers_draft_scope' not in indexes:
        op.create_index(
            'uq_forensic_dossiers_draft_scope',
            'forensic_dossiers',
            ['crime_id', 'exhibit_signature'],
            unique=True,
            postgresql_where=sa.text(
                "status IN ('DRAFT', 'NEW_VERSION_DRAFT') AND exhibit_signature IS NOT NULL"
            ),
            sqlite_where=sa.text(
                "status IN ('DRAFT', 'NEW_VERSION_DRAFT') AND exhibit_signature IS NOT NULL"
            ),
        )
    if 'uq_forensic_dossiers_root_version' not in indexes:
        op.create_index(
            'uq_forensic_dossiers_root_version',
            'forensic_dossiers',
            ['root_dossier_id', 'version'],
            unique=True,
            postgresql_where=sa.text("root_dossier_id IS NOT NULL"),
            sqlite_where=sa.text("root_dossier_id IS NOT NULL"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table('forensic_dossiers'):
        return

    indexes = {ix.get('name') for ix in insp.get_indexes('forensic_dossiers') if ix.get('name')}
    for ix_name in (
        'uq_forensic_dossiers_root_version',
        'uq_forensic_dossiers_draft_scope',
        'uq_forensic_dossiers_live_scope',
        'ix_forensic_dossiers_exhibit_signature',
        'ix_forensic_dossiers_root_dossier_id',
        'ix_forensic_dossiers_parent_dossier_id',
    ):
        if ix_name in indexes:
            op.drop_index(ix_name, table_name='forensic_dossiers')

    cols = {c['name'] for c in insp.get_columns('forensic_dossiers')}
    fks = {fk.get('name') for fk in insp.get_foreign_keys('forensic_dossiers') if fk.get('name')}
    with op.batch_alter_table('forensic_dossiers') as batch_op:
        if 'fk_forensic_dossiers_root_dossier_id' in fks:
            batch_op.drop_constraint('fk_forensic_dossiers_root_dossier_id', type_='foreignkey')
        if 'fk_forensic_dossiers_parent_dossier_id' in fks:
            batch_op.drop_constraint('fk_forensic_dossiers_parent_dossier_id', type_='foreignkey')
        for col_name in (
            'exhibit_signature',
            'updated_at',
            'issued_at',
            'correction_reason',
            'root_dossier_id',
            'parent_dossier_id',
            'version',
        ):
            if col_name in cols:
                batch_op.drop_column(col_name)
