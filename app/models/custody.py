from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Index, func
from sqlalchemy.orm import relationship
from app.database import Base
from app.tz import utc_now_naive, ensure_utc_iso, serialize_custody_event_iso

class ChainOfCustody(Base):
    __tablename__ = 'chain_of_custody'

    custody_id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=False, index=True)
    crime_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='RESTRICT'), nullable=True, index=True)
    actor_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    action_type = Column(String(50), nullable=False, index=True)
    event_timestamp = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)

    source_custodian_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    destination_custodian_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    transfer_status = Column(String(30), default='COMPLETED', nullable=False)
    integrity_status = Column(String(30), default='VERIFIED', nullable=False)
    notes = Column(String(500), nullable=True)

    # Relationships
    report = relationship("Report", back_populates="custody_events")
    crime = relationship("Crime", back_populates="custody_events")
    actor = relationship("Login", foreign_keys=[actor_id])
    source_custodian = relationship("Login", foreign_keys=[source_custodian_id])
    destination_custodian = relationship("Login", foreign_keys=[destination_custodian_id])

    def to_dict(self):
        return {
            'custody_id': self.custody_id,
            'report_id': self.report_id,
            'crime_id': self.crime_id,
            'actor_id': self.actor_id,
            'actor_name': self.actor.user_name if self.actor else None,
            'actor_role': self.actor.type if self.actor else None,
            'action_type': self.action_type,
            'event_timestamp': serialize_custody_event_iso(
                self.event_timestamp,
                action_type=self.action_type,
                custody_id=self.custody_id
            ),
            'source_custodian_id': self.source_custodian_id,
            'source_custodian_name': self.source_custodian.user_name if self.source_custodian else None,
            'destination_custodian_id': self.destination_custodian_id,
            'destination_custodian_name': self.destination_custodian.user_name if self.destination_custodian else None,
            'transfer_status': self.transfer_status,
            'integrity_status': self.integrity_status,
            'notes': self.notes
        }


class CustodyTransfer(Base):
    __tablename__ = 'custody_transfers'

    transfer_id = Column(Integer, primary_key=True, autoincrement=True)
    transfer_code = Column(String(64), unique=True, nullable=False, index=True)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=False, index=True)
    source_custodian_id = Column(Integer, ForeignKey('login.login_id', ondelete='RESTRICT'), nullable=False, index=True)
    destination_custodian_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    destination_station_id = Column(Integer, nullable=True, index=True)
    destination_station_type = Column(String(30), nullable=True)  # 'police', 'lab', 'hospital'
    initiated_by_id = Column(Integer, ForeignKey('login.login_id', ondelete='RESTRICT'), nullable=False, index=True)
    token_hash = Column(String(64), nullable=False, index=True)
    nonce = Column(String(32), nullable=False)
    status = Column(String(30), nullable=False, default='PENDING', index=True)  # PENDING, COMPLETED, REJECTED, EXPIRED, CANCELLED
    expected_sha256 = Column(String(64), nullable=False)
    verified_sha256 = Column(String(64), nullable=True)
    initiated_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)
    rejection_reason = Column(String(500), nullable=True)
    notes = Column(String(500), nullable=True)

    # Relationships
    report = relationship("Report", foreign_keys=[report_id])
    source_custodian = relationship("Login", foreign_keys=[source_custodian_id])
    destination_custodian = relationship("Login", foreign_keys=[destination_custodian_id])
    initiated_by = relationship("Login", foreign_keys=[initiated_by_id])

    __table_args__ = (
        Index('ix_custody_transfers_report_status', 'report_id', 'status'),
    )

    def to_dict(self):
        evidence_name = None
        fir_no = None
        crime_type = None
        if self.report:
            evidence_name = self.report.file_name
            try:
                import json as _json
                from app.services.evidence_status import _extract_name_from_transfer_notes
                if self.report.custody_events:
                    for ev in self.report.custody_events:
                        if ev.action_type == 'COLLECTION' and ev.notes:
                            meta = _json.loads(ev.notes)
                            if isinstance(meta, dict) and meta.get('evidence_name'):
                                evidence_name = meta['evidence_name']
                                break
                if evidence_name == self.report.file_name:
                    extracted = _extract_name_from_transfer_notes(self.notes)
                    if extracted:
                        evidence_name = extracted
            except Exception:
                pass
            if self.report.crime:
                fir_no = self.report.crime.fir_no
                crime_type = self.report.crime.crime_type

        source_agency = None
        if self.source_custodian:
            if getattr(self.source_custodian, 'police_station', None):
                source_agency = self.source_custodian.police_station.station_name
            elif getattr(self.source_custodian, 'hospital', None):
                source_agency = self.source_custodian.hospital.name
            elif getattr(self.source_custodian, 'lab', None):
                source_agency = self.source_custodian.lab.name
            elif getattr(self.source_custodian, 'doctor', None):
                source_agency = f"Dr. {self.source_custodian.doctor.name}"
            else:
                source_agency = self.source_custodian.user_name

        dest_agency = None
        if self.destination_custodian:
            if getattr(self.destination_custodian, 'police_station', None):
                dest_agency = self.destination_custodian.police_station.station_name
            elif getattr(self.destination_custodian, 'hospital', None):
                dest_agency = self.destination_custodian.hospital.name
            elif getattr(self.destination_custodian, 'lab', None):
                dest_agency = self.destination_custodian.lab.name
            elif getattr(self.destination_custodian, 'doctor', None):
                dest_agency = f"Dr. {self.destination_custodian.doctor.name}"
            else:
                dest_agency = self.destination_custodian.user_name
        elif self.destination_station_type and self.destination_station_id:
            dest_agency = f"{self.destination_station_type.capitalize()} #{self.destination_station_id}"

        return {
            'transfer_id': self.transfer_id,
            'transfer_code': self.transfer_code,
            'report_id': self.report_id,
            'evidence_name': evidence_name,
            'fir_no': fir_no,
            'crime_type': crime_type,
            'source_custodian_id': self.source_custodian_id,
            'source_custodian_name': self.source_custodian.user_name if self.source_custodian else None,
            'source_agency_name': source_agency,
            'destination_custodian_id': self.destination_custodian_id,
            'destination_custodian_name': self.destination_custodian.user_name if self.destination_custodian else None,
            'destination_agency_name': dest_agency,
            'destination_station_id': self.destination_station_id,
            'destination_station_type': self.destination_station_type,
            'initiated_by_id': self.initiated_by_id,
            'initiated_by_name': self.initiated_by.user_name if self.initiated_by else None,
            'status': self.status,
            'expected_sha256': self.expected_sha256,
            'verified_sha256': self.verified_sha256,
            'initiated_at': ensure_utc_iso(self.initiated_at),
            'expires_at': ensure_utc_iso(self.expires_at),
            'completed_at': ensure_utc_iso(self.completed_at),
            'rejection_reason': self.rejection_reason,
            'notes': self.notes
        }


class CustodyRecoveryRequest(Base):
    __tablename__ = 'custody_recovery_requests'

    request_id = Column(Integer, primary_key=True, autoincrement=True)
    original_transfer_id = Column(Integer, ForeignKey('custody_transfers.transfer_id', ondelete='RESTRICT'), nullable=False, index=True)
    original_transfer_code = Column(String(64), nullable=False, index=True)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=False, index=True)
    fir_no = Column(String(64), nullable=True)
    evidence_name = Column(String(255), nullable=True)
    requesting_officer_id = Column(Integer, ForeignKey('login.login_id', ondelete='RESTRICT'), nullable=False, index=True)
    original_cancellation_reason = Column(String(500), nullable=True)
    recovery_reason = Column(String(1000), nullable=False)
    intended_destination_agency = Column(String(255), nullable=True)
    intended_destination_station_id = Column(Integer, nullable=True)
    intended_destination_station_type = Column(String(30), nullable=True)
    intended_recipient_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    notes = Column(String(1000), nullable=True)
    status = Column(String(30), nullable=False, default='PENDING_ADMIN_REVIEW', index=True)  # PENDING_ADMIN_REVIEW, APPROVED, REJECTED
    admin_notes = Column(String(1000), nullable=True)
    reviewed_by_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)
    reviewed_at = Column(DateTime, nullable=True)
    replacement_transfer_id = Column(Integer, ForeignKey('custody_transfers.transfer_id', ondelete='SET NULL'), nullable=True)
    replacement_transfer_code = Column(String(64), nullable=True)

    # Relationships
    original_transfer = relationship("CustodyTransfer", foreign_keys=[original_transfer_id])
    replacement_transfer = relationship("CustodyTransfer", foreign_keys=[replacement_transfer_id])
    report = relationship("Report", foreign_keys=[report_id])
    requesting_officer = relationship("Login", foreign_keys=[requesting_officer_id])
    intended_recipient = relationship("Login", foreign_keys=[intended_recipient_id])
    reviewed_by = relationship("Login", foreign_keys=[reviewed_by_id])

    def to_dict(self):
        fir = self.fir_no
        if not fir and self.report and getattr(self.report, 'crime', None):
            fir = self.report.crime.fir_no

        ev_name = self.evidence_name
        if not ev_name and self.report:
            ev_name = self.report.file_name

        req_officer = self.requesting_officer.user_name if self.requesting_officer else None
        reviewer = self.reviewed_by.user_name if self.reviewed_by else None
        recipient = self.intended_recipient.user_name if self.intended_recipient else None

        return {
            'request_id': self.request_id,
            'original_transfer_id': self.original_transfer_id,
            'original_transfer_code': self.original_transfer_code,
            'report_id': self.report_id,
            'fir_no': fir,
            'evidence_name': ev_name,
            'requesting_officer_id': self.requesting_officer_id,
            'requesting_officer_name': req_officer,
            'original_cancellation_reason': self.original_cancellation_reason,
            'recovery_reason': self.recovery_reason,
            'intended_destination_agency': self.intended_destination_agency,
            'intended_destination_station_id': self.intended_destination_station_id,
            'intended_destination_station_type': self.intended_destination_station_type,
            'intended_recipient_id': self.intended_recipient_id,
            'intended_recipient_name': recipient,
            'notes': self.notes,
            'status': self.status,
            'admin_notes': self.admin_notes,
            'reviewed_by_id': self.reviewed_by_id,
            'reviewed_by_name': reviewer,
            'created_at': ensure_utc_iso(self.created_at),
            'reviewed_at': ensure_utc_iso(self.reviewed_at),
            'replacement_transfer_id': self.replacement_transfer_id,
            'replacement_transfer_code': self.replacement_transfer_code
        }

