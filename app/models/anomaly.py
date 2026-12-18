import json
from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Float, Text, DateTime, ForeignKey, Index, func, text
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.tz import utc_now_naive, ensure_utc_iso

class Anomaly(Base):
    __tablename__ = 'anomalies'

    anomaly_id = Column(Integer, primary_key=True, autoincrement=True)
    anomaly_type = Column(String(50), nullable=False, index=True)   # BRUTE_FORCE, RAPID_DOWNLOAD, CUSTODY_HOPPING, TAMPER_BURST, OFF_HOURS_ACCESS, BLOCKCHAIN_ANOMALY
    severity = Column(String(20), nullable=False, index=True)       # LOW, MEDIUM, HIGH, CRITICAL
    risk_score = Column(Float, nullable=False, default=0.5)         # 0.00 to 1.00
    status = Column(String(30), nullable=False, default='OPEN', index=True) # OPEN, UNDER_REVIEW, RESOLVED, FALSE_POSITIVE
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    
    # Forensic Context (Structured Details)
    evidence_context = Column(Text, nullable=True)                  # JSON string: metrics, baseline, observed velocity
    fingerprint = Column(String(64), nullable=False, index=True)    # De-duplication fingerprint
    occurrence_count = Column(Integer, default=1, nullable=False)
    
    # Relationships & Foreign Keys
    actor_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='SET NULL'), nullable=True, index=True)
    crime_id = Column(Integer, ForeignKey('crime.crime_id', ondelete='SET NULL'), nullable=True, index=True)
    
    # Timestamps & Review Lifecycle
    detected_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)
    last_occurred_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False)

    reviewed_by = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    resolution_notes = Column(Text, nullable=True)

    # Relationships
    actor = relationship("Login", foreign_keys=[actor_id])
    reviewer = relationship("Login", foreign_keys=[reviewed_by])
    report = relationship("Report")
    crime = relationship("Crime")
    # Non-destructive relationship: Review history cannot be cascade-deleted
    reviews = relationship("AnomalyReview", back_populates="anomaly", order_by="desc(AnomalyReview.created_at)")

    __table_args__ = (
        Index('ix_anomalies_type_severity', 'anomaly_type', 'severity'),
        Index('ix_anomalies_status_detected', 'status', 'detected_at'),
        Index('uq_anomalies_active_fingerprint', 'fingerprint', unique=True, postgresql_where=text("status IN ('OPEN', 'UNDER_REVIEW')")),
    )

    def get_context_dict(self):
        if not self.evidence_context:
            return {}
        try:
            return json.loads(self.evidence_context)
        except Exception:
            return {'raw': self.evidence_context}

    def to_dict(self):
        return {
            'anomaly_id': self.anomaly_id,
            'anomaly_type': self.anomaly_type,
            'severity': self.severity,
            'risk_score': round(float(self.risk_score), 2),
            'status': self.status,
            'title': self.title,
            'description': self.description,
            'evidence_context': self.get_context_dict(),
            'fingerprint': self.fingerprint,
            'occurrence_count': self.occurrence_count,
            'actor_id': self.actor_id,
            'actor_name': self.actor.user_name if self.actor else None,
            'actor_role': self.actor.type if self.actor else None,
            'report_id': self.report_id,
            'report_filename': self.report.file_name if self.report else None,
            'crime_id': self.crime_id,
            'fir_no': self.crime.fir_no if self.crime else None,
            'crime_type': self.crime.crime_type if self.crime else None,
            'detected_at': ensure_utc_iso(self.detected_at),
            'last_occurred_at': ensure_utc_iso(self.last_occurred_at),
            'reviewed_by': self.reviewed_by,
            'reviewer_name': self.reviewer.user_name if self.reviewer else None,
            'reviewed_at': ensure_utc_iso(self.reviewed_at),
            'resolution_notes': self.resolution_notes
        }


class AnomalyReview(Base):
    __tablename__ = 'anomaly_reviews'

    review_id = Column(Integer, primary_key=True, autoincrement=True)
    # RESTRICT prevents deleting an anomaly that has registered reviews
    anomaly_id = Column(Integer, ForeignKey('anomalies.anomaly_id', ondelete='RESTRICT'), nullable=False, index=True)
    reviewer_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    # Preserves historical username even if user account is deleted
    reviewer_name = Column(String(50), nullable=True)
    previous_status = Column(String(30), nullable=False)
    new_status = Column(String(30), nullable=False)
    review_notes = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False)

    anomaly = relationship("Anomaly", back_populates="reviews")
    reviewer = relationship("Login", foreign_keys=[reviewer_id])

    def to_dict(self):
        return {
            'review_id': self.review_id,
            'anomaly_id': self.anomaly_id,
            'reviewer_id': self.reviewer_id,
            'reviewer_name': self.reviewer_name or (self.reviewer.user_name if self.reviewer else None),
            'previous_status': self.previous_status,
            'new_status': self.new_status,
            'review_notes': self.review_notes,
            'created_at': ensure_utc_iso(self.created_at)
        }
