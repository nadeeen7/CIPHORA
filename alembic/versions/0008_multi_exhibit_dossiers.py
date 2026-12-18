"""multi_exhibit_dossiers

Revision ID: 0008_multi_exhibit_dossiers
Revises: 0007_forensic_examinations
Create Date: 2026-12-08 18:05:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0008_multi_exhibit_dossiers'
down_revision: Union[str, None] = '0007_forensic_examinations'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    # 1. Extend forensic_dossiers for multi-exhibit bundles & RFC 6962 Merkle roots
    dossier_cols = {c['name'] for c in insp.get_columns('forensic_dossiers')}

    with op.batch_alter_table('forensic_dossiers') as batch_op:
        batch_op.alter_column('report_id', existing_type=sa.Integer(), nullable=True)
        if 'dossier_scope' not in dossier_cols:
            batch_op.add_column(sa.Column('dossier_scope', sa.String(length=30), server_default='SINGLE_EXHIBIT', nullable=False))
        if 'exhibit_count' not in dossier_cols:
            batch_op.add_column(sa.Column('exhibit_count', sa.Integer(), server_default='1', nullable=False))
        if 'merkle_root' not in dossier_cols:
            batch_op.add_column(sa.Column('merkle_root', sa.String(length=64), nullable=True))
        if 'merkle_algorithm' not in dossier_cols:
            batch_op.add_column(sa.Column('merkle_algorithm', sa.String(length=20), server_default='rfc6962', nullable=True))

    dossier_indexes = {ix['name'] for ix in insp.get_indexes('forensic_dossiers') if ix.get('name')}
    if 'ix_forensic_dossiers_dossier_scope' not in dossier_indexes:
        op.create_index('ix_forensic_dossiers_dossier_scope', 'forensic_dossiers', ['dossier_scope'])
    if 'ix_forensic_dossiers_merkle_root' not in dossier_indexes:
        op.create_index('ix_forensic_dossiers_merkle_root', 'forensic_dossiers', ['merkle_root'])

    # 2. Normalized per-exhibit table with RFC 6962 inclusion proofs
    if not insp.has_table('forensic_dossier_exhibits'):
        op.create_table(
            'forensic_dossier_exhibits',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('dossier_id', sa.Integer(), nullable=False),
            sa.Column('report_id', sa.Integer(), nullable=False),
            sa.Column('exhibit_order', sa.Integer(), nullable=False),
            sa.Column('exhibit_code', sa.String(length=32), nullable=False),
            sa.Column('logical_filename', sa.String(length=255), nullable=False),
            sa.Column('baseline_sha256', sa.String(length=64), nullable=False),
            sa.Column('md5_hash', sa.String(length=32), nullable=True),
            sa.Column('leaf_index', sa.Integer(), nullable=False),
            sa.Column('leaf_sha256', sa.String(length=64), nullable=False),
            sa.Column('inclusion_proof_json', sa.Text(), nullable=False, server_default='[]'),
            sa.Column('custody_snapshot_json', sa.Text(), nullable=True),
            sa.Column('blockchain_status', sa.String(length=30), nullable=False, server_default='unanchored'),
            sa.Column('blockchain_tx_hash', sa.String(length=128), nullable=True),
            sa.Column('blockchain_block_number', sa.Integer(), nullable=True),
            sa.ForeignKeyConstraint(['dossier_id'], ['forensic_dossiers.dossier_id'], ondelete='CASCADE'),
            sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
            sa.PrimaryKeyConstraint('id'),
            sa.UniqueConstraint('dossier_id', 'report_id', name='uq_dossier_exhibit_report'),
            sa.UniqueConstraint('dossier_id', 'leaf_index', name='uq_dossier_exhibit_leaf_index')
        )
        op.create_index('ix_forensic_dossier_exhibits_dossier_id', 'forensic_dossier_exhibits', ['dossier_id'])
        op.create_index('ix_forensic_dossier_exhibits_report_id', 'forensic_dossier_exhibits', ['report_id'])
        op.create_index('ix_forensic_dossier_exhibits_baseline_sha256', 'forensic_dossier_exhibits', ['baseline_sha256'])

    # 3. Persistent RFC 6962 Merkle notarization batch table
    if not insp.has_table('merkle_notarization_batches'):
        op.create_table(
            'merkle_notarization_batches',
            sa.Column('batch_id', sa.String(length=80), nullable=False),
            sa.Column('created_at', sa.DateTime(), server_default=sa.func.now(), nullable=False),
            sa.Column('leaf_count', sa.Integer(), nullable=False),
            sa.Column('merkle_root', sa.String(length=64), nullable=False),
            sa.Column('algorithm', sa.String(length=20), server_default='rfc6962', nullable=False),
            sa.Column('manifest_hashes_json', sa.Text(), nullable=False),
            sa.Column('manifest_proofs_json', sa.Text(), nullable=False),
            sa.Column('blockchain_anchored', sa.Boolean(), server_default=sa.false(), nullable=False),
            sa.Column('blockchain_record_json', sa.Text(), nullable=True),
            sa.Column('notes', sa.Text(), nullable=True),
            sa.Column('created_by_id', sa.Integer(), nullable=True),
            sa.ForeignKeyConstraint(['created_by_id'], ['login.login_id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('batch_id')
        )
        op.create_index('ix_merkle_notarization_batches_created_at', 'merkle_notarization_batches', ['created_at'])
        op.create_index('ix_merkle_notarization_batches_merkle_root', 'merkle_notarization_batches', ['merkle_root'])
        op.create_index('ix_merkle_notarization_batches_created_by_id', 'merkle_notarization_batches', ['created_by_id'])


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if insp.has_table('merkle_notarization_batches'):
        for ix_name in (
            'ix_merkle_notarization_batches_created_by_id',
            'ix_merkle_notarization_batches_merkle_root',
            'ix_merkle_notarization_batches_created_at',
        ):
            op.drop_index(ix_name, table_name='merkle_notarization_batches', if_exists=True)
        op.drop_table('merkle_notarization_batches')

    if insp.has_table('forensic_dossier_exhibits'):
        for ix_name in (
            'ix_forensic_dossier_exhibits_baseline_sha256',
            'ix_forensic_dossier_exhibits_report_id',
            'ix_forensic_dossier_exhibits_dossier_id',
        ):
            op.drop_index(ix_name, table_name='forensic_dossier_exhibits', if_exists=True)
        op.drop_table('forensic_dossier_exhibits')

    if insp.has_table('forensic_dossiers'):
        dossier_indexes = {ix['name'] for ix in insp.get_indexes('forensic_dossiers') if ix.get('name')}
        if 'ix_forensic_dossiers_merkle_root' in dossier_indexes:
            op.drop_index('ix_forensic_dossiers_merkle_root', table_name='forensic_dossiers')
        if 'ix_forensic_dossiers_dossier_scope' in dossier_indexes:
            op.drop_index('ix_forensic_dossiers_dossier_scope', table_name='forensic_dossiers')

        dossier_cols = {c['name'] for c in insp.get_columns('forensic_dossiers')}
        with op.batch_alter_table('forensic_dossiers') as batch_op:
            if 'merkle_algorithm' in dossier_cols:
                batch_op.drop_column('merkle_algorithm')
            if 'merkle_root' in dossier_cols:
                batch_op.drop_column('merkle_root')
            if 'exhibit_count' in dossier_cols:
                batch_op.drop_column('exhibit_count')
            if 'dossier_scope' in dossier_cols:
                batch_op.drop_column('dossier_scope')
            batch_op.alter_column('report_id', existing_type=sa.Integer(), nullable=False)
