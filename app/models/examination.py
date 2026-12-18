"""
CIPHORA Forensic Examination & Reproducibility Model — Phase 7 Feature One.
Every Trace Matters.

Stores structured records of digital forensic examinations, tools, configurations,
output artifacts, cryptographic attestations, and repeat examination reproducibility evaluations.
"""

import json
from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, ForeignKey, Index, func
)
from sqlalchemy.orm import relationship
from app.database import Base
from app.tz import utc_now_naive, ensure_utc_iso


class ForensicExamination(Base):
    __tablename__ = 'forensic_examinations'

    examination_id = Column(String(64), primary_key=True)  # EXAM-YYYYMMDD-<uuid8>
    report_id = Column(Integer, ForeignKey('report.report_id', ondelete='RESTRICT'), nullable=False, index=True)
    examiner_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True, index=True)
    agency_name = Column(String(100), nullable=False)
    purpose = Column(String(255), nullable=False)
    methodology = Column(String(255), nullable=False)

    # Tool and Execution Configuration
    tool_name = Column(String(100), nullable=False)
    tool_version = Column(String(50), nullable=False)
    operating_system = Column(String(100), nullable=False)
    configuration_params = Column(Text, nullable=False, default='{}')  # JSON string

    # Evidence Input Baseline Verification
    input_sha256 = Column(String(64), nullable=False)

    # Examination Results & Findings
    output_artifacts = Column(Text, nullable=True, default='[]')  # JSON array of {filename, sha256, filesize, description}
    findings = Column(Text, nullable=True)
    examiner_notes = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default='IN_PROGRESS', index=True)  # IN_PROGRESS, COMPLETED, FAILED, ABORTED

    # Timestamps
    started_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True)

    # Reproducibility Linkage
    parent_examination_id = Column(String(64), ForeignKey('forensic_examinations.examination_id', ondelete='SET NULL'), nullable=True, index=True)
    reproducibility_status = Column(String(40), nullable=True)  # DETERMINISTIC_REPRODUCIBLE, FUNCTIONALLY_REPRODUCIBLE, PARAMETER_DIVERGENT, ARTIFACT_DIVERGENT, NON_REPRODUCIBLE
    reproducibility_notes = Column(Text, nullable=True)

    # Cryptographic Attestation (Ed25519)
    signing_key_id = Column(String(50), nullable=True)
    signature_hex = Column(String(128), nullable=True)

    # Relationships
    report = relationship("Report")
    examiner = relationship("Login", foreign_keys=[examiner_id])
    parent_examination = relationship("ForensicExamination", remote_side=[examination_id], foreign_keys=[parent_examination_id])
    corrections = relationship("ExaminationCorrection", back_populates="examination", cascade="all, delete-orphan", order_by="ExaminationCorrection.created_at.desc()")

    __table_args__ = (
        Index('ix_forensic_examinations_report_status', 'report_id', 'status'),
    )

    def get_params_dict(self) -> dict:
        if not self.configuration_params:
            return {}
        try:
            return json.loads(self.configuration_params)
        except Exception:
            return {'raw': self.configuration_params}

    @property
    def category(self) -> str:
        """Category-aware discipline classification without altering database schema."""
        params = self.get_params_dict()
        if 'examination_category' in params and params['examination_category']:
            return params['examination_category']
        if 'category' in params and params['category']:
            return params['category']

        # Infer category based on tool name, methodology, and purpose
        tool = (self.tool_name or '').lower()
        method = (self.methodology or '').lower()
        purpose = (self.purpose or '').lower()
        combined = f"{tool} {method} {purpose}"

        if any(w in combined for w in ['dna', 'genemapper', 'str', 'swgdam', 'pcr', 'sequencer', 'genetic', 'serology', 'blood']):
            return 'Biological / DNA Forensics'
        if any(w in combined for w in ['fingerprint', 'afis', 'ace-v', 'latent', 'fuming', 'minutiae']):
            return 'Fingerprint Examination'
        if any(w in combined for w in ['trace', 'microscope', 'plm', 'sem-eds', 'swgmat', 'fiber', 'paint']):
            return 'Trace Evidence Examination'
        if any(w in combined for w in ['chemical', 'toxicology', 'gc-ms', 'uplc', 'swgtox', 'narcotic', 'poison']):
            return 'Chemical / Toxicological Examination'
        if any(w in combined for w in ['document', 'vsc', 'esda', 'swgdoc', 'handwriting', 'ink']):
            return 'Document Examination'
        if any(w in combined for w in ['ballistics', 'firearm', 'ibis', 'afte', 'rifling', 'bullet', 'cartridge']):
            return 'Ballistics Examination'
        if any(w in combined for w in ['physical', 'caliper', 'comparator', 'macro']):
            return 'Physical Evidence Examination'
        return 'Digital Forensics'

    def get_output_artifacts_list(self) -> list:
        if not self.output_artifacts:
            return []
        try:
            return json.loads(self.output_artifacts)
        except Exception:
            return []

    def get_correction_history(self) -> list:
        """Returns structured chronological correction history from relational records and JSON fallback."""
        records = []
        try:
            if self.corrections:
                for c in self.corrections:
                    records.append(c.to_dict())
                return records
        except Exception:
            pass

        # Fallback to in-record configuration_params metadata_corrections
        params = self.get_params_dict()
        fallback = params.get('metadata_corrections', [])
        flat_records = []
        for entry in fallback:
            for ch in entry.get('changes', []):
                flat_records.append({
                    'examination_id': self.examination_id,
                    'field_changed': ch.get('field'),
                    'previous_value': ch.get('old_value'),
                    'new_value': ch.get('new_value'),
                    'correction_reason': entry.get('reason'),
                    'user_id': entry.get('user_id'),
                    'user_role': entry.get('user_role'),
                    'created_at': entry.get('timestamp')
                })
        return flat_records

    def to_dict(self) -> dict:
        d = {
            'examination_id': self.examination_id,
            'report_id': self.report_id,
            'exhibit_id': f"EV-{self.report_id:04d}",
            'category': self.category,
            'evidence_file_name': self.report.file_name if self.report else None,
            'examiner_id': self.examiner_id,
            'examiner_name': self.examiner.user_name if self.examiner else None,
            'agency_name': self.agency_name,
            'purpose': self.purpose,
            'methodology': self.methodology,
            'tool_name': self.tool_name,
            'tool_version': self.tool_version,
            'operating_system': self.operating_system,
            'configuration_params': self.get_params_dict(),
            'input_sha256': self.input_sha256,
            'output_artifacts': self.get_output_artifacts_list(),
            'findings': self.findings,
            'examiner_notes': self.examiner_notes,
            'status': self.status,
            'started_at': ensure_utc_iso(self.started_at),
            'completed_at': ensure_utc_iso(self.completed_at),
            'parent_examination_id': self.parent_examination_id,
            'reproducibility_status': self.reproducibility_status,
            'reproducibility_notes': self.reproducibility_notes,
            'signing_key_id': self.signing_key_id,
            'signature_hex': self.signature_hex,
            'correction_history': self.get_correction_history()
        }
        if self.report:
            d['baseline_sha256'] = self.report.sha256_hash
            if self.report.crime:
                d['fir_no'] = self.report.crime.fir_no
                d['crime_type'] = self.report.crime.crime_type
                d['crime_id'] = self.report.crime.crime_id
            # Extract evidence name from collection notes if available
            try:
                if self.report.custody_events:
                    for ev in self.report.custody_events:
                        if ev.action_type == 'COLLECTION' and ev.notes:
                            import json as _json
                            meta = _json.loads(ev.notes)
                            d['evidence_name'] = meta.get('evidence_name') or self.report.file_name
                            d['evidence_type'] = meta.get('evidence_type') or 'physical'
                            d['condition'] = meta.get('condition')
                            break
            except Exception:
                pass
            if 'evidence_name' not in d:
                d['evidence_name'] = self.report.file_name
        return d


class ExaminationCorrection(Base):
    __tablename__ = 'examination_corrections'

    correction_id = Column(Integer, primary_key=True, autoincrement=True)
    examination_id = Column(String(64), ForeignKey('forensic_examinations.examination_id', ondelete='CASCADE'), nullable=False, index=True)
    field_changed = Column(String(64), nullable=False)
    previous_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    correction_reason = Column(Text, nullable=False)
    user_id = Column(Integer, ForeignKey('login.login_id', ondelete='SET NULL'), nullable=True)
    user_role = Column(String(50), nullable=False)
    created_at = Column(DateTime, default=utc_now_naive, server_default=func.now(), nullable=False, index=True)

    examination = relationship("ForensicExamination", back_populates="corrections")
    user = relationship("Login")

    def to_dict(self) -> dict:
        return {
            'correction_id': self.correction_id,
            'examination_id': self.examination_id,
            'field_changed': self.field_changed,
            'previous_value': self.previous_value,
            'new_value': self.new_value,
            'correction_reason': self.correction_reason,
            'user_id': self.user_id,
            'user_name': self.user.user_name if self.user else None,
            'user_role': self.user_role,
            'created_at': ensure_utc_iso(self.created_at)
        }

