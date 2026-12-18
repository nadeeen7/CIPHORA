"""
CIPHORA Forensic Court Dossier Registry Model.
Every Trace Matters.

Stores certified, immutable issuance records and verification metadata
for forensic court dossiers.
"""

import hashlib
import json
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, Boolean, ForeignKey, Index, UniqueConstraint,
    event, func, inspect, text, update, false as sa_false
)
from sqlalchemy.orm import object_session, relationship
from app.database import Base
from app.tz import utc_now_naive, ensure_utc_iso

DOSSIER_STATUS_DRAFT = 'DRAFT'
DOSSIER_STATUS_NEW_VERSION_DRAFT = 'NEW_VERSION_DRAFT'
DOSSIER_STATUS_ISSUED = 'ISSUED'
DOSSIER_STATUS_ACTIVE = 'ACTIVE'  # Legacy issued status preserved for historical rows
DOSSIER_STATUS_CORRECTION_REQUIRED = 'CORRECTION_REQUIRED'
DOSSIER_STATUS_REVOKED = 'REVOKED'
DOSSIER_STATUS_SUPERSEDED = 'SUPERSEDED'

ISSUED_DOSSIER_STATUSES = frozenset({DOSSIER_STATUS_ACTIVE, DOSSIER_STATUS_ISSUED})
DRAFT_DOSSIER_STATUSES = frozenset({DOSSIER_STATUS_DRAFT, DOSSIER_STATUS_NEW_VERSION_DRAFT})

_V11_COLUMNS = (
    'version',
    'parent_dossier_id',
    'root_dossier_id',
    'correction_reason',
    'issued_at',
    'updated_at',
    'exhibit_signature',
)


def compute_exhibit_signature(dossier_scope: str, report_ids: list[int]) -> str:
    """Deterministic identifier for (dossier_scope, sorted report_ids) fitting VARCHAR(128)."""
    scope = (dossier_scope or 'SINGLE_EXHIBIT').strip().upper()
    ordered = ','.join(str(int(r)) for r in sorted({int(rid) for rid in (report_ids or [])}))
    raw = f"{scope}:{ordered}"
    if len(raw) <= 128:
        return raw
    return f"{scope}:{hashlib.sha256(raw.encode('utf-8')).hexdigest()}"


def has_dossier_0011_columns(bind) -> bool:
    """Returns True when the database has the 0011 lifecycle/versioning columns on forensic_dossiers."""
    if bind is None:
        return False
    try:
        cols = {c['name'] for c in inspect(bind).get_columns('forensic_dossiers')}
        return 'version' in cols and 'exhibit_signature' in cols
    except Exception:
        return False


def update_dossier_v11_columns(session, dossier_id: int, **values) -> None:
    """Updates 0011 columns safely when present in the active database schema."""
    if not values or session is None:
        return
    bind = session.get_bind() if hasattr(session, 'get_bind') else getattr(session, 'bind', None)
    if not has_dossier_0011_columns(bind):
        return
    clean = {k: v for k, v in values.items() if k in _V11_COLUMNS}
    if not clean:
        return
    session.execute(
        update(ForensicDossier.__table__)
        .where(ForensicDossier.__table__.c.dossier_id == dossier_id)
        .values(**clean)
    )


def fetch_dossier_v11_meta(session, dossier_ids: list[int]) -> dict[int, dict]:
    """Batch-fetches 0011 lifecycle/versioning columns when present in active schema."""
    if not dossier_ids or session is None:
        return {}
    bind = session.get_bind() if hasattr(session, 'get_bind') else getattr(session, 'bind', None)
    if not has_dossier_0011_columns(bind):
        return {}
    t = ForensicDossier.__table__
    rows = session.execute(
        t.select()
        .with_only_columns(
            t.c.dossier_id,
            t.c.version,
            t.c.parent_dossier_id,
            t.c.root_dossier_id,
            t.c.correction_reason,
            t.c.issued_at,
            t.c.updated_at,
            t.c.exhibit_signature,
        )
        .where(t.c.dossier_id.in_(list(set(dossier_ids))))
    ).mappings().all()
    return {int(r['dossier_id']): dict(r) for r in rows}


class ForensicDossier(Base):
    __tablename__ = 'forensic_dossiers'

    dossier_id = Column(Integer, primary_key=True, autoincrement=True)
    dossier_number = Column(String(100), unique=True, nullable=False, index=True)

    # Core Foreign Keys (Protected from cascading deletion; report_id nullable for CASE_BUNDLE multi-exhibit dossiers)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=True, index=True)
    crime_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='RESTRICT'), nullable=False, index=True)
    station_id = Column(Integer, ForeignKey('police_station.station_id', ondelete='SET NULL'), nullable=True, index=True)

    # Multi-Exhibit Scope & Merkle Tree Metadata
    dossier_scope = Column(String(30), default='SINGLE_EXHIBIT', server_default='SINGLE_EXHIBIT', nullable=False, index=True)
    exhibit_count = Column(Integer, default=1, server_default='1', nullable=False)
    merkle_root = Column(String(64), nullable=True, index=True)
    merkle_algorithm = Column(String(20), default='rfc6962', server_default='rfc6962', nullable=True)

    # Issuance Attribution
    generated_by_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    issuing_officer_name = Column(String(100), nullable=True)
    generated_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)

    # Cryptographic Manifest & Digest Data
    manifest_version = Column(String(20), default='1.0', nullable=False)
    manifest_payload = Column(Text, nullable=False)
    manifest_sha256 = Column(String(64), nullable=False, index=True)
    pdf_sha256 = Column(String(64), nullable=False, index=True)
    pdf_file_path = Column(String(255), nullable=True)

    # Digital Signature Metadata
    signing_algorithm = Column(String(30), default='Ed25519', nullable=False)
    signing_key_id = Column(String(50), nullable=False)
    public_key_fingerprint = Column(String(64), nullable=True)
    signature_hex = Column(String(128), nullable=True)

    # Lifecycle & Revocation
    status = Column(String(30), default='ACTIVE', nullable=False, index=True)  # ACTIVE, SUPERSEDED, REVOKED
    revoked_at = Column(DateTime, nullable=True)
    revoked_by_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    revocation_reason = Column(Text, nullable=True)
    superseded_by_id = Column(Integer, ForeignKey('forensic_dossiers.dossier_id', ondelete='SET NULL'), nullable=True)

    # 0011 Lifecycle & Versioning columns (excluded from static mapper so 0008 schemas stay compatible)
    version = Column(Integer, server_default='1', nullable=False)
    parent_dossier_id = Column(Integer, ForeignKey('forensic_dossiers.dossier_id', ondelete='SET NULL'), nullable=True, index=True)
    root_dossier_id = Column(Integer, ForeignKey('forensic_dossiers.dossier_id', ondelete='SET NULL'), nullable=True, index=True)
    correction_reason = Column(Text, nullable=True)
    issued_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=True)
    exhibit_signature = Column(String(128), nullable=True, index=True)

    __mapper_args__ = {'exclude_properties': list(_V11_COLUMNS)}

    def __init__(self, **kwargs):
        self._compat_v11 = {k: kwargs.pop(k) for k in _V11_COLUMNS if k in kwargs}
        super().__init__(**kwargs)

    # Relationships
    report = relationship("Report")
    crime = relationship("Crime")
    station = relationship("PoliceStation")
    generated_by = relationship("Login", foreign_keys=[generated_by_id])
    revoked_by = relationship("Login", foreign_keys=[revoked_by_id])
    superseded_by = relationship("ForensicDossier", remote_side=[dossier_id], foreign_keys=[superseded_by_id])
    exhibits = relationship(
        "ForensicDossierExhibit",
        back_populates="dossier",
        order_by="ForensicDossierExhibit.exhibit_order",
        cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index('ix_forensic_dossiers_station_status', 'station_id', 'status'),
        Index('ix_forensic_dossiers_crime_status', 'crime_id', 'status'),
        Index('ix_forensic_dossiers_report_status', 'report_id', 'status'),
        Index(
            'uq_forensic_dossiers_live_scope',
            'crime_id',
            'exhibit_signature',
            unique=True,
            postgresql_where=text(
                "status IN ('ACTIVE', 'ISSUED', 'CORRECTION_REQUIRED') AND exhibit_signature IS NOT NULL"
            ),
            sqlite_where=text(
                "status IN ('ACTIVE', 'ISSUED', 'CORRECTION_REQUIRED') AND exhibit_signature IS NOT NULL"
            ),
        ),
        Index(
            'uq_forensic_dossiers_draft_scope',
            'crime_id',
            'exhibit_signature',
            unique=True,
            postgresql_where=text(
                "status IN ('DRAFT', 'NEW_VERSION_DRAFT') AND exhibit_signature IS NOT NULL"
            ),
            sqlite_where=text(
                "status IN ('DRAFT', 'NEW_VERSION_DRAFT') AND exhibit_signature IS NOT NULL"
            ),
        ),
        Index(
            'uq_forensic_dossiers_root_version',
            'root_dossier_id',
            'version',
            unique=True,
            postgresql_where=text("root_dossier_id IS NOT NULL"),
            sqlite_where=text("root_dossier_id IS NOT NULL"),
        ),
    )

    def get_manifest_dict(self):
        """Returns the deserialized canonical manifest dictionary."""
        try:
            return json.loads(self.manifest_payload)
        except Exception:
            return {'raw': self.manifest_payload}

    def get_lifecycle_meta(self, v11_meta: dict | None = None, session=None) -> dict:
        """Resolves version/lineage/issued_at metadata across both 0011 and pre-0011 schemas."""
        eff_session = session or object_session(self)
        if v11_meta is None and eff_session is not None and self.dossier_id is not None:
            v11_meta = fetch_dossier_v11_meta(eff_session, [self.dossier_id]).get(self.dossier_id)
        compat = getattr(self, '_compat_v11', None) or {}
        manifest = self.get_manifest_dict()
        draft_meta = manifest.get('lifecycle_meta') if isinstance(manifest, dict) else None
        draft_meta = draft_meta if isinstance(draft_meta, dict) else {}
        lineage_meta = manifest.get('version_lineage') if isinstance(manifest, dict) else None
        lineage_meta = lineage_meta if isinstance(lineage_meta, dict) else {}

        version = (
            (v11_meta or {}).get('version')
            or compat.get('version')
            or draft_meta.get('version')
            or lineage_meta.get('version')
            or 1
        )
        parent_id = (
            (v11_meta or {}).get('parent_dossier_id')
            or compat.get('parent_dossier_id')
            or draft_meta.get('parent_dossier_id')
        )
        root_id = (
            (v11_meta or {}).get('root_dossier_id')
            or compat.get('root_dossier_id')
            or draft_meta.get('root_dossier_id')
        )
        correction_reason = (
            (v11_meta or {}).get('correction_reason')
            or compat.get('correction_reason')
            or draft_meta.get('correction_reason')
            or lineage_meta.get('correction_reason')
        )
        raw_issued_at = (v11_meta or {}).get('issued_at') or compat.get('issued_at')
        if raw_issued_at is None and self.status not in DRAFT_DOSSIER_STATUSES:
            raw_issued_at = self.generated_at
        raw_updated_at = (v11_meta or {}).get('updated_at') or compat.get('updated_at')
        exhibit_sig = (
            (v11_meta or {}).get('exhibit_signature')
            or compat.get('exhibit_signature')
            or draft_meta.get('exhibit_signature')
        )
        return {
            'version': int(version),
            'parent_dossier_id': parent_id,
            'root_dossier_id': root_id,
            'correction_reason': correction_reason,
            'issued_at': raw_issued_at if isinstance(raw_issued_at, str) else ensure_utc_iso(raw_issued_at),
            'updated_at': raw_updated_at if isinstance(raw_updated_at, str) else ensure_utc_iso(raw_updated_at),
            'exhibit_signature': exhibit_sig,
        }

    def to_dict(self, v11_meta: dict | None = None, session=None):
        """Clean dictionary representation without exposing sensitive internal paths."""
        exhibit_list = [ex.to_dict() for ex in (self.exhibits or [])]
        resolved_exhibit_count = self.exhibit_count if self.exhibit_count is not None else (len(exhibit_list) or 1)
        meta = self.get_lifecycle_meta(v11_meta=v11_meta, session=session)
        status_upper = (self.status or '').upper()
        is_draft = status_upper in DRAFT_DOSSIER_STATUSES
        is_issued = status_upper in ISSUED_DOSSIER_STATUSES
        manifest = self.get_manifest_dict()
        draft_notes = manifest.get('notes') if (is_draft and isinstance(manifest, dict)) else None
        return {
            'dossier_id': self.dossier_id,
            'dossier_number': self.dossier_number,
            'dossier_scope': self.dossier_scope or 'SINGLE_EXHIBIT',
            'exhibit_count': resolved_exhibit_count,
            'merkle_root': self.merkle_root,
            'merkle_algorithm': self.merkle_algorithm or 'rfc6962',
            'report_id': self.report_id,
            'crime_id': self.crime_id,
            'station_id': self.station_id,
            'station_name': self.station.station_name if self.station else None,
            'fir_no': self.crime.fir_no if self.crime else None,
            'crime_type': self.crime.crime_type if self.crime else None,
            'generated_by_id': self.generated_by_id,
            'issuing_officer_name': self.issuing_officer_name,
            'generated_at': ensure_utc_iso(self.generated_at),
            'issued_at': meta['issued_at'],
            'updated_at': meta['updated_at'],
            'version': meta['version'],
            'parent_dossier_id': meta['parent_dossier_id'],
            'root_dossier_id': meta['root_dossier_id'],
            'correction_reason': meta['correction_reason'],
            'exhibit_signature': meta['exhibit_signature'],
            'draft_notes': draft_notes,
            'manifest_version': self.manifest_version,
            'manifest_sha256': None if is_draft else self.manifest_sha256,
            'pdf_sha256': None if is_draft else self.pdf_sha256,
            'signing_algorithm': self.signing_algorithm,
            'signing_key_id': self.signing_key_id,
            'public_key_fingerprint': self.public_key_fingerprint,
            'has_signature': bool(self.signature_hex) and not is_draft,
            'status': self.status,
            'is_draft': is_draft,
            'is_issued': is_issued,
            'can_issue': is_draft,
            'revoked_at': ensure_utc_iso(self.revoked_at),
            'revoked_by_id': self.revoked_by_id,
            'revoked_by_name': self.revoked_by.user_name if self.revoked_by else None,
            'revocation_reason': self.revocation_reason,
            'superseded_by_id': self.superseded_by_id,
            'exhibits': exhibit_list
        }


@event.listens_for(ForensicDossier, 'after_insert')
def _sync_dossier_0011_columns(mapper, connection, target):
    compat = getattr(target, '_compat_v11', None) or {}
    if not compat:
        return
    try:
        cols = {c['name'] for c in inspect(connection).get_columns('forensic_dossiers')}
    except Exception:
        return
    updates = {k: v for k, v in compat.items() if k in cols}
    if updates:
        connection.execute(
            update(ForensicDossier.__table__)
            .where(ForensicDossier.__table__.c.dossier_id == target.dossier_id)
            .values(**updates)
        )


class ForensicDossierExhibit(Base):
    """Per-exhibit normalized record + RFC 6962 inclusion proof bound to a ForensicDossier."""
    __tablename__ = 'forensic_dossier_exhibits'

    id = Column(Integer, primary_key=True, autoincrement=True)
    dossier_id = Column(Integer, ForeignKey('forensic_dossiers.dossier_id', ondelete='CASCADE'), nullable=False, index=True)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=False, index=True)
    exhibit_order = Column(Integer, nullable=False)
    exhibit_code = Column(String(32), nullable=False)
    logical_filename = Column(String(255), nullable=False)
    baseline_sha256 = Column(String(64), nullable=False, index=True)
    md5_hash = Column(String(32), nullable=True)
    leaf_index = Column(Integer, nullable=False)
    leaf_sha256 = Column(String(64), nullable=False)
    inclusion_proof_json = Column(Text, nullable=False, default='[]')
    custody_snapshot_json = Column(Text, nullable=True)
    blockchain_status = Column(String(30), default='unanchored', server_default='unanchored', nullable=False)
    blockchain_tx_hash = Column(String(128), nullable=True)
    blockchain_block_number = Column(Integer, nullable=True)

    dossier = relationship("ForensicDossier", back_populates="exhibits")
    report = relationship("Report")

    __table_args__ = (
        UniqueConstraint('dossier_id', 'report_id', name='uq_dossier_exhibit_report'),
        UniqueConstraint('dossier_id', 'leaf_index', name='uq_dossier_exhibit_leaf_index'),
    )

    def get_inclusion_proof(self):
        try:
            return json.loads(self.inclusion_proof_json) if self.inclusion_proof_json else []
        except Exception:
            return []

    def get_custody_snapshot(self):
        try:
            return json.loads(self.custody_snapshot_json) if self.custody_snapshot_json else []
        except Exception:
            return []

    def to_dict(self):
        return {
            'id': self.id,
            'dossier_id': self.dossier_id,
            'report_id': self.report_id,
            'exhibit_order': self.exhibit_order,
            'exhibit_code': self.exhibit_code,
            'logical_filename': self.logical_filename,
            'baseline_sha256': self.baseline_sha256,
            'md5_hash': self.md5_hash,
            'leaf_index': self.leaf_index,
            'leaf_sha256': self.leaf_sha256,
            'inclusion_proof': self.get_inclusion_proof(),
            'custody_snapshot': self.get_custody_snapshot(),
            'blockchain_status': self.blockchain_status,
            'blockchain_tx_hash': self.blockchain_tx_hash,
            'blockchain_block_number': self.blockchain_block_number,
        }


class MerkleNotarizationBatch(Base):
    """Persistent PostgreSQL/SQLite storage for RFC 6962 Merkle notarization batches."""
    __tablename__ = 'merkle_notarization_batches'

    batch_id = Column(String(80), primary_key=True)
    created_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)
    leaf_count = Column(Integer, nullable=False)
    merkle_root = Column(String(64), nullable=False, index=True)
    algorithm = Column(String(20), default='rfc6962', server_default='rfc6962', nullable=False)
    manifest_hashes_json = Column(Text, nullable=False)
    manifest_proofs_json = Column(Text, nullable=False)
    blockchain_anchored = Column(Boolean, default=False, server_default=sa_false(), nullable=False)
    blockchain_record_json = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    created_by_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)

    created_by = relationship("Login", foreign_keys=[created_by_id])

    def to_dict(self):
        try:
            manifest_hashes = json.loads(self.manifest_hashes_json) if self.manifest_hashes_json else []
        except Exception:
            manifest_hashes = []
        try:
            manifest_proofs = json.loads(self.manifest_proofs_json) if self.manifest_proofs_json else {}
        except Exception:
            manifest_proofs = {}
        try:
            blockchain = json.loads(self.blockchain_record_json) if self.blockchain_record_json else {
                'anchored': bool(self.blockchain_anchored),
                'tx_hash': None,
                'block_number': None,
                'status': 'offline',
            }
        except Exception:
            blockchain = {'anchored': bool(self.blockchain_anchored), 'tx_hash': None, 'block_number': None, 'status': 'offline'}

        return {
            'batch_id': self.batch_id,
            'created_at': ensure_utc_iso(self.created_at),
            'leaf_count': self.leaf_count,
            'merkle_root': self.merkle_root,
            'algorithm': self.algorithm,
            'manifest_hashes': manifest_hashes,
            'manifest_proofs': manifest_proofs,
            'blockchain': blockchain,
            'notes': self.notes,
        }

