"""
CIPHORA Evidence Continuity & Gap Detection Engine — Phase 7 Feature Two.
Every Trace Matters.

Provides:
1. Chronological custody timeline synthesis across ChainOfCustody, CustodyTransfer, and AuditLog.
2. 7-vector gap detection: missing acknowledgements, custody sequence jumps, timestamp inversions,
   unapproved transfers, missing signatures, anomalous transfer patterns, and incomplete records.
3. 5-tier explainable risk classification (Informational, Low, Medium, High, Critical).
4. Automated de-duplicated findings persistence using Alembic 0004-compatible Anomaly models.
5. Authorized human review and resolution lifecycle with non-tampering judicial disclaimer.
"""

import json
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy import or_

from app.tz import (
    utc_now_naive,
    normalize_custody_event_datetime,
    serialize_custody_event_iso,
    ensure_utc_iso
)
from app.database import db_session
from app.models import (
    Report, Crime, Login, PoliceStation, Lab,
    ChainOfCustody, CustodyTransfer, AuditLog,
    Anomaly, AnomalyReview
)

logger = logging.getLogger(__name__)

NON_TAMPERING_DISCLAIMER = (
    "NOTICE: An identified custody gap or sequence irregularity constitutes a procedural anomaly "
    "requiring administrative and forensic review. It is NOT legal or conclusive proof of evidence "
    "tampering, bad faith, or intentional custodial manipulation."
)


class ContinuityServiceError(Exception):
    """Base exception for continuity service errors."""
    pass


class ContinuityReportNotFoundError(ContinuityServiceError):
    """Raised when evidence report cannot be resolved."""
    pass


class ContinuityFindingNotFoundError(ContinuityServiceError):
    """Raised when a gap finding cannot be resolved."""
    pass


class EvidenceContinuityService:
    """
    Synthesizes multi-source evidence custody timelines, evaluates continuity invariants,
    detects procedural gaps, and manages human review triage.
    """

    @classmethod
    def build_evidence_timeline(cls, session, report_id: int) -> List[Dict[str, Any]]:
        """
        Synthesizes a unified, chronologically sorted timeline for an evidence item.
        Aggregates ChainOfCustody, CustodyTransfer, and AuditLog records.
        """
        report = session.query(Report).filter(Report.report_id == report_id).first()
        if not report:
            raise ContinuityReportNotFoundError(f"Evidence Report #{report_id} not found")

        timeline: List[Dict[str, Any]] = []

        # 1. Physical Chain of Custody events
        coc_events = session.query(ChainOfCustody).filter(
            ChainOfCustody.report_id == report_id
        ).order_by(ChainOfCustody.event_timestamp.asc()).all()

        for c in coc_events:
            ts = normalize_custody_event_datetime(
                c.event_timestamp,
                action_type=c.action_type,
                custody_id=c.custody_id
            )
            timeline.append({
                'source': 'CHAIN_OF_CUSTODY',
                'event_id': f"COC-{c.custody_id}",
                'raw_id': c.custody_id,
                'action_type': c.action_type,
                'timestamp': ts.isoformat().replace('+00:00', 'Z') if ts else None,
                'timestamp_dt': ts,
                'actor_id': c.actor_id,
                'actor_name': c.actor.user_name if c.actor else None,
                'actor_role': c.actor.type if c.actor else None,
                'source_custodian_id': c.source_custodian_id,
                'source_custodian_name': c.source_custodian.user_name if c.source_custodian else None,
                'destination_custodian_id': c.destination_custodian_id,
                'destination_custodian_name': c.destination_custodian.user_name if c.destination_custodian else None,
                'transfer_status': c.transfer_status,
                'integrity_status': c.integrity_status,
                'notes': c.notes
            })

        # 2. Custody Handshake events (Dual-authorization)
        try:
            nested = session.begin_nested()
            try:
                transfers = session.query(CustodyTransfer).filter(
                    CustodyTransfer.report_id == report_id
                ).order_by(CustodyTransfer.initiated_at.asc()).all()

                for t in transfers:
                    init_ts = t.initiated_at.replace(tzinfo=timezone.utc) if t.initiated_at and t.initiated_at.tzinfo is None else t.initiated_at
                    timeline.append({
                        'source': 'CUSTODY_HANDSHAKE',
                        'event_id': f"TRF-INIT-{t.transfer_id}",
                        'raw_id': t.transfer_id,
                        'action_type': 'HANDSHAKE_INITIATED',
                        'timestamp': init_ts.isoformat().replace('+00:00', 'Z') if init_ts else None,
                        'timestamp_dt': init_ts,
                        'actor_id': t.initiated_by_id,
                        'actor_name': t.source_custodian.user_name if t.source_custodian else None,
                        'actor_role': 'custodian',
                        'source_custodian_id': t.source_custodian_id,
                        'source_custodian_name': t.source_custodian.user_name if t.source_custodian else None,
                        'destination_custodian_id': t.destination_custodian_id,
                        'destination_custodian_name': t.destination_custodian.user_name if t.destination_custodian else None,
                        'transfer_status': t.status,
                        'integrity_status': 'PRE_VERIFIED',
                        'notes': f"Transfer Code: {t.transfer_code} (Status: {t.status})"
                    })

                    if t.completed_at:
                        comp_ts = t.completed_at.replace(tzinfo=timezone.utc) if t.completed_at and t.completed_at.tzinfo is None else t.completed_at
                        timeline.append({
                            'source': 'CUSTODY_HANDSHAKE',
                            'event_id': f"TRF-COMP-{t.transfer_id}",
                            'raw_id': t.transfer_id,
                            'action_type': f"HANDSHAKE_{t.status}",
                            'timestamp': comp_ts.isoformat().replace('+00:00', 'Z') if comp_ts else None,
                            'timestamp_dt': comp_ts,
                            'actor_id': t.destination_custodian_id,
                            'actor_name': t.destination_custodian.user_name if t.destination_custodian else None,
                            'actor_role': 'recipient',
                            'source_custodian_id': t.source_custodian_id,
                            'source_custodian_name': t.source_custodian.user_name if t.source_custodian else None,
                            'destination_custodian_id': t.destination_custodian_id,
                            'destination_custodian_name': t.destination_custodian.user_name if t.destination_custodian else None,
                            'transfer_status': t.status,
                            'integrity_status': 'POST_VERIFIED' if t.status == 'COMPLETED' else 'UNVERIFIED',
                            'notes': t.notes or t.rejection_reason or f"Handshake {t.status}"
                        })
                nested.commit()
            except Exception as e:
                nested.rollback()
                logger.debug(f"CustodyTransfer query skipped (e.g. unmigrated environment): {e}")
        except Exception:
            pass

        # 3. Relevant Audit Log events (matches Report #<id> and EV-<id:04d>)
        exhibit_tag = f"EV-{report_id:04d}"
        audit_events = session.query(AuditLog).filter(
            or_(
                AuditLog.action.like(f"%Report #{report_id}%"),
                AuditLog.action.like(f"%Exhibit #{report_id}%"),
                AuditLog.action.like(f"%{exhibit_tag}%"),
            )
        ).order_by(AuditLog.created_at.asc()).all()

        for a in audit_events:
            a_ts = a.created_at.replace(tzinfo=timezone.utc) if a.created_at and a.created_at.tzinfo is None else a.created_at
            act_lower = str(a.action or '').lower()
            if 'medical report forwarded' in act_lower:
                sem_action = 'MEDICAL_REPORT_FORWARDED'
            elif 'police report received' in act_lower:
                sem_action = 'MEDICAL_REPORT_RECEIVED'
            elif 'police report reviewed' in act_lower:
                sem_action = 'MEDICAL_REPORT_REVIEWED'
            elif 'hospital report received' in act_lower:
                sem_action = 'HOSPITAL_REPORT_RECEIVED'
            elif 'acknowledged' in act_lower:
                sem_action = 'HOSPITAL_ACKNOWLEDGED'
            elif 'returned' in act_lower or 'correction' in act_lower:
                sem_action = 'REPORT_CORRECTION'
            elif 'submitted medical report' in act_lower:
                sem_action = 'MEDICAL_REPORT_SUBMITTED'
            elif 'accepted assignment' in act_lower:
                sem_action = 'ASSIGNMENT_ACCEPTED'
            elif 'started medical examination' in act_lower:
                sem_action = 'EXAMINATION_STARTED'
            elif 'draft' in act_lower:
                sem_action = 'FINDINGS_DRAFT_SAVED'
            elif 'allocated' in act_lower:
                sem_action = 'DOCTOR_ALLOCATED'
            else:
                sem_action = 'AUDIT_ACCESS'

            timeline.append({
                'source': 'AUDIT_LOG',
                'event_id': f"AUDIT-{a.log_id}",
                'raw_id': a.log_id,
                'action_type': sem_action,
                'timestamp': a_ts.isoformat().replace('+00:00', 'Z') if a_ts else None,
                'timestamp_dt': a_ts,
                'actor_id': a.login_id,
                'actor_name': a.user.user_name if a.user else None,
                'actor_role': a.user.type if a.user else None,
                'source_custodian_id': None,
                'source_custodian_name': None,
                'destination_custodian_id': None,
                'destination_custodian_name': None,
                'transfer_status': 'LOGGED',
                'integrity_status': 'LOGGED',
                'notes': a.action
            })

        # 4. Forensic Examination events (Stage 7.2 integration)
        try:
            nested = session.begin_nested()
            try:
                from app.models.examination import ForensicExamination
                examinations = session.query(ForensicExamination).filter(
                    ForensicExamination.report_id == report_id
                ).order_by(ForensicExamination.started_at.asc()).all()

                for ex in examinations:
                    st_ts = ex.started_at.replace(tzinfo=timezone.utc) if ex.started_at and ex.started_at.tzinfo is None else ex.started_at
                    timeline.append({
                        'source': 'FORENSIC_EXAMINATION',
                        'event_id': f"EXAM-{ex.examination_id}",
                        'raw_id': ex.examination_id,
                        'action_type': 'EXAMINATION_STARTED',
                        'timestamp': st_ts.isoformat().replace('+00:00', 'Z') if st_ts else None,
                        'timestamp_dt': st_ts,
                        'actor_id': ex.examiner_id,
                        'actor_name': ex.examiner.user_name if ex.examiner else ex.agency_name,
                        'actor_role': 'examiner',
                        'source_custodian_id': None,
                        'source_custodian_name': None,
                        'destination_custodian_id': None,
                        'destination_custodian_name': None,
                        'transfer_status': ex.status,
                        'integrity_status': 'PRE_VERIFIED' if ex.input_sha256 else 'UNVERIFIED',
                        'notes': f"Tool: {ex.tool_name} v{ex.tool_version} ({ex.purpose})"
                    })
                    if ex.completed_at:
                        cp_ts = ex.completed_at.replace(tzinfo=timezone.utc) if ex.completed_at and ex.completed_at.tzinfo is None else ex.completed_at
                        timeline.append({
                            'source': 'FORENSIC_EXAMINATION',
                            'event_id': f"EXAM-COMP-{ex.examination_id}",
                            'raw_id': ex.examination_id,
                            'action_type': 'EXAMINATION_COMPLETED',
                            'timestamp': cp_ts.isoformat().replace('+00:00', 'Z') if cp_ts else None,
                            'timestamp_dt': cp_ts,
                            'actor_id': ex.examiner_id,
                            'actor_name': ex.examiner.user_name if ex.examiner else ex.agency_name,
                            'actor_role': 'examiner',
                            'source_custodian_id': None,
                            'source_custodian_name': None,
                            'destination_custodian_id': None,
                            'destination_custodian_name': None,
                            'transfer_status': ex.status,
                            'integrity_status': 'SIGNED' if ex.signature_hex else 'UNSIGNED',
                            'notes': f"Findings: {ex.findings or 'Completed'}"
                        })
                nested.commit()
            except Exception as e:
                nested.rollback()
                logger.debug(f"ForensicExamination query skipped: {e}")
        except Exception:
            pass

        # Sort timeline strictly by timestamp (None timestamps placed at beginning)
        timeline.sort(key=lambda x: x['timestamp_dt'] or datetime.min.replace(tzinfo=timezone.utc))

        # Remove internal datetime objects before returning
        for item in timeline:
            item.pop('timestamp_dt', None)

        return timeline

    @classmethod
    def scan_evidence_continuity(cls, session, report_id: int) -> Dict[str, Any]:
        """
        Executes the 7-vector continuity gap analysis against the synthesized evidence timeline.
        Records findings in the Anomaly registry and returns a comprehensive report.
        """
        report = session.query(Report).filter(Report.report_id == report_id).first()
        if not report:
            raise ContinuityReportNotFoundError(f"Evidence Report #{report_id} not found")

        raw_timeline = cls.build_evidence_timeline(session, report_id)
        findings: List[Dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        # -------------------------------------------------------------
        # Vector 1: MISSING_ACKNOWLEDGEMENT
        # Detects initiated handshakes or transfers with no confirmed recipient acceptance
        # and detects subsequent handling before a transfer is acknowledged.
        # -------------------------------------------------------------
        try:
            nested = session.begin_nested()
            try:
                pending_transfers = session.query(CustodyTransfer).filter(
                    CustodyTransfer.report_id == report_id,
                    CustodyTransfer.status == 'PENDING'
                ).all()

                for pt in pending_transfers:
                    exp_ts = pt.expires_at.replace(tzinfo=timezone.utc) if pt.expires_at.tzinfo is None else pt.expires_at
                    is_expired = now > exp_ts
                    sev = 'CRITICAL' if is_expired else 'HIGH'
                    findings.append({
                        'gap_type': 'MISSING_ACKNOWLEDGEMENT',
                        'title': f"Unacknowledged Custody Transfer: {pt.transfer_code}",
                        'severity': sev,
                        'risk_score': 0.90 if is_expired else 0.75,
                        'explanation': (
                            f"Custody transfer '{pt.transfer_code}' initiated on {pt.initiated_at.isoformat()} "
                            f"has not been cryptographically acknowledged by the intended recipient custodian. "
                            f"Expiration status: {'EXPIRED' if is_expired else 'PENDING'}."
                        ),
                        'supporting_records': [f"TRF-INIT-{pt.transfer_id}"],
                        'recommended_action': "Contact originating and receiving custodians to locate physical evidence and confirm custody."
                    })

                    # Detect premature subsequent handling by a recipient/actor before transfer is completed
                    init_dt = pt.initiated_at.replace(tzinfo=timezone.utc) if pt.initiated_at.tzinfo is None else pt.initiated_at
                    for ev in raw_timeline:
                        ev_ts = ev.get('timestamp')
                        if ev_ts and ev.get('event_id') != f"TRF-INIT-{pt.transfer_id}":
                            try:
                                ev_dt = datetime.fromisoformat(ev_ts.replace('Z', '+00:00'))
                                if ev_dt > init_dt:
                                    findings.append({
                                        'gap_type': 'MISSING_ACKNOWLEDGEMENT',
                                        'title': f"Subsequent Handling Before Transfer Acknowledgement at {ev.get('event_id')}",
                                        'severity': 'CRITICAL',
                                        'risk_score': 0.95,
                                        'explanation': (
                                            f"Evidence event {ev.get('event_id')} ({ev.get('action_type')}) was recorded at {ev_ts} "
                                            f"while custody transfer '{pt.transfer_code}' was still pending without confirmed acknowledgement."
                                        ),
                                        'supporting_records': [f"TRF-INIT-{pt.transfer_id}", ev.get('event_id')],
                                        'recommended_action': "Halt evidence handling immediately and confirm chain-of-custody transfer completion."
                                    })
                                    break
                            except Exception:
                                pass
                nested.commit()
            except Exception as e:
                nested.rollback()
                logger.debug(f"CustodyTransfer check skipped: {e}")
        except Exception:
            pass

        # -------------------------------------------------------------
        # Vector 2: CUSTODY_SEQUENCE_GAP
        # Detects jumps where source custodian does not match prior destination custodian.
        # -------------------------------------------------------------
        last_known_custodian_id = None
        last_known_event_id = None

        for item in raw_timeline:
            src = item.get('source_custodian_id')
            dst = item.get('destination_custodian_id')
            evt_id = item.get('event_id')

            if src is not None and last_known_custodian_id is not None:
                if src != last_known_custodian_id:
                    findings.append({
                        'gap_type': 'CUSTODY_SEQUENCE_GAP',
                        'title': f"Custody Sequence Discontinuity at {evt_id}",
                        'severity': 'HIGH',
                        'risk_score': 0.80,
                        'explanation': (
                            f"Event {evt_id} shows source custodian #{src} ({item.get('source_custodian_name')}), "
                            f"which does not match the previous recorded custodian #{last_known_custodian_id}. "
                            f"An intermediate custody transfer appears unrecorded."
                        ),
                        'supporting_records': [last_known_event_id, evt_id],
                        'recommended_action': "Conduct supervisory inquiry to obtain missing physical transfer receipt or log."
                    })
            if dst is not None:
                last_known_custodian_id = dst
                last_known_event_id = evt_id
            elif src is not None and last_known_custodian_id is None:
                last_known_custodian_id = src
                last_known_event_id = evt_id

        # -------------------------------------------------------------
        # Vector 3: TIMESTAMP_INCONSISTENCY
        # Detects chronological inversions (t_i+1 < t_i) or future-dated events.
        # -------------------------------------------------------------
        prev_ts = None
        prev_evt = None

        for item in raw_timeline:
            ts_str = item.get('timestamp')
            evt_id = item.get('event_id')
            if not ts_str:
                continue

            try:
                curr_ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
            except Exception:
                continue

            # Future timestamp check (> 60s ahead of server)
            if curr_ts > now + timedelta(seconds=60):
                findings.append({
                    'gap_type': 'TIMESTAMP_INCONSISTENCY',
                    'title': f"Future-Dated Event Timestamp at {evt_id}",
                    'severity': 'MEDIUM',
                    'risk_score': 0.60,
                    'explanation': f"Event {evt_id} has future timestamp {ts_str} exceeding server clock tolerance.",
                    'supporting_records': [evt_id],
                    'recommended_action': "Verify workstation NTP synchronization and local hardware RTC settings."
                })

            # Chronological inversion check
            if prev_ts and curr_ts < prev_ts:
                diff_sec = (prev_ts - curr_ts).total_seconds()
                sev = 'HIGH' if diff_sec > 60 else 'MEDIUM'
                findings.append({
                    'gap_type': 'TIMESTAMP_INCONSISTENCY',
                    'title': f"Chronological Inversion: {evt_id} before {prev_evt}",
                    'severity': sev,
                    'risk_score': 0.70 if sev == 'HIGH' else 0.50,
                    'explanation': (
                        f"Event {evt_id} recorded at {ts_str} occurs {int(diff_sec)}s prior to "
                        f"upstream event {prev_evt} recorded at {prev_ts.isoformat()}."
                    ),
                    'supporting_records': [prev_evt, evt_id],
                    'recommended_action': "Inspect system event logs and audit timestamps for manual clock manipulation."
                })

            prev_ts = curr_ts
            prev_evt = evt_id

        # Chronological inversion check across sequential physical chain of custody records
        coc_seq = session.query(ChainOfCustody).filter(
            ChainOfCustody.report_id == report_id
        ).order_by(ChainOfCustody.custody_id.asc()).all()
        for idx in range(len(coc_seq) - 1):
            c_curr = coc_seq[idx]
            c_next = coc_seq[idx + 1]
            if c_curr.event_timestamp and c_next.event_timestamp:
                curr_dt = normalize_custody_event_datetime(
                    c_curr.event_timestamp,
                    action_type=c_curr.action_type,
                    custody_id=c_curr.custody_id
                )
                next_dt = normalize_custody_event_datetime(
                    c_next.event_timestamp,
                    action_type=c_next.action_type,
                    custody_id=c_next.custody_id
                )
                if next_dt < curr_dt:
                    diff_sec = (curr_dt - next_dt).total_seconds()
                    sev = 'HIGH' if diff_sec > 60 else 'MEDIUM'
                    findings.append({
                        'gap_type': 'TIMESTAMP_INCONSISTENCY',
                        'title': f"Chronological Inversion: COC-{c_next.custody_id} before COC-{c_curr.custody_id}",
                        'severity': sev,
                        'risk_score': 0.75 if sev == 'HIGH' else 0.50,
                        'explanation': (
                            f"Downstream custody record COC-{c_next.custody_id} ({c_next.action_type}) recorded at {next_dt.isoformat()} "
                            f"occurs {int(diff_sec)}s prior to upstream record COC-{c_curr.custody_id} "
                            f"recorded at {curr_dt.isoformat()}."
                        ),
                        'supporting_records': [f"COC-{c_curr.custody_id}", f"COC-{c_next.custody_id}"],
                        'recommended_action': "Inspect system event logs and audit timestamps for manual clock manipulation or back-dating."
                    })

        # -------------------------------------------------------------
        # Vector 4: MISSING_TRANSFER_APPROVAL
        # Detects transfers conducted without authorized supervisor/officer role.
        # -------------------------------------------------------------
        for item in raw_timeline:
            if item.get('action_type') in ('TRANSFER', 'HANDSHAKE_INITIATED'):
                role = item.get('actor_role')
                if role not in ('police', 'admin', 'lab'):
                    findings.append({
                        'gap_type': 'MISSING_TRANSFER_APPROVAL',
                        'title': f"Unauthorized Transfer Role at {item.get('event_id')}",
                        'severity': 'MEDIUM',
                        'risk_score': 0.65,
                        'explanation': f"Transfer initiated by role '{role}', which lacks evidence dispatch authority.",
                        'supporting_records': [item.get('event_id')],
                        'recommended_action': "Require evidence dispatch counter-signature from station commanding officer."
                    })

        # -------------------------------------------------------------
        # Vector 5: MISSING_SIGNATURE
        # Detects unverified integrity statuses or lack of cryptographic proofs.
        # -------------------------------------------------------------
        for item in raw_timeline:
            if item.get('source') == 'CHAIN_OF_CUSTODY':
                if item.get('integrity_status') not in ('VERIFIED', 'COMPLETED'):
                    findings.append({
                        'gap_type': 'MISSING_SIGNATURE',
                        'title': f"Unsigned or Unverified Integrity Event at {item.get('event_id')}",
                        'severity': 'MEDIUM',
                        'risk_score': 0.55,
                        'explanation': f"Custody event {item.get('event_id')} has status '{item.get('integrity_status')}', lacking cryptographic confirmation.",
                        'supporting_records': [item.get('event_id')],
                        'recommended_action': "Re-hash physical evidence and produce cryptographically signed attestation."
                    })

        try:
            nested = session.begin_nested()
            try:
                from app.models.examination import ForensicExamination
                comp_exams = session.query(ForensicExamination).filter(
                    ForensicExamination.report_id == report_id,
                    ForensicExamination.status == 'COMPLETED',
                    ForensicExamination.signature_hex.is_(None)
                ).all()
                for ce in comp_exams:
                    findings.append({
                        'gap_type': 'MISSING_SIGNATURE',
                        'title': f"Unsigned Forensic Examination: {ce.examination_id}",
                        'severity': 'HIGH',
                        'risk_score': 0.70,
                        'explanation': f"Forensic examination {ce.examination_id} is marked COMPLETED but lacks an Ed25519 digital signature.",
                        'supporting_records': [f"EXAM-{ce.examination_id}"],
                        'recommended_action': "Re-sign examination with authorized agency key."
                    })
                nested.commit()
            except Exception as e:
                nested.rollback()
                logger.debug(f"ForensicExamination signature check skipped: {e}")
        except Exception:
            pass

        # -------------------------------------------------------------
        # Vector 6: UNEXPECTED_TRANSFER_PATTERN
        # Detects rapid hopping (>= 3 transfers in 60 min) or off-hours custody activity.
        # -------------------------------------------------------------
        transfers_in_window = []
        for item in raw_timeline:
            if 'TRANSFER' in item.get('action_type', '') or 'HANDSHAKE' in item.get('action_type', ''):
                ts_str = item.get('timestamp')
                if ts_str:
                    try:
                        dt = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                        transfers_in_window.append((dt, item.get('event_id')))

                        # Off-hours check (23:00 - 05:00 UTC)
                        if dt.hour >= 23 or dt.hour < 5:
                            findings.append({
                                'gap_type': 'UNEXPECTED_TRANSFER_PATTERN',
                                'title': f"Off-Hours Custody Transfer at {item.get('event_id')}",
                                'severity': 'LOW',
                                'risk_score': 0.35,
                                'explanation': f"Custody activity recorded during abnormal off-hours ({dt.strftime('%H:%M UTC')}).",
                                'supporting_records': [item.get('event_id')],
                                'recommended_action': "Confirm whether emergency call-out or off-shift analysis was formally logged."
                            })
                    except Exception:
                        pass

        # Rapid hopping evaluation (>= 3 transfers within 60 min window)
        for i in range(len(transfers_in_window)):
            start_t, start_id = transfers_in_window[i]
            window_evts = [start_id]
            for j in range(i + 1, len(transfers_in_window)):
                next_t, next_id = transfers_in_window[j]
                if (next_t - start_t).total_seconds() <= 3600:
                    window_evts.append(next_id)
            if len(window_evts) >= 3:
                findings.append({
                    'gap_type': 'UNEXPECTED_TRANSFER_PATTERN',
                    'title': f"Rapid Custody Hopping Detected ({len(window_evts)} transfers / 60m)",
                    'severity': 'MEDIUM',
                    'risk_score': 0.60,
                    'explanation': f"Evidence transferred {len(window_evts)} times within one hour, presenting heightened chain-of-custody risk.",
                    'supporting_records': window_evts,
                    'recommended_action': "Review transfer justifications and confirm physical handling logs."
                })
                break

        # -------------------------------------------------------------
        # Vector 7: INCOMPLETE_CUSTODY_RECORD
        # Detects missing metadata: actor_id, station, or blank notes.
        # -------------------------------------------------------------
        for item in raw_timeline:
            if item.get('source') == 'CHAIN_OF_CUSTODY':
                if item.get('actor_id') is None or not item.get('notes'):
                    findings.append({
                        'gap_type': 'INCOMPLETE_CUSTODY_RECORD',
                        'title': f"Incomplete Custodial Record at {item.get('event_id')}",
                        'severity': 'LOW',
                        'risk_score': 0.25,
                        'explanation': f"Event {item.get('event_id')} lacks assigned actor reference or mandatory descriptive notes.",
                        'supporting_records': [item.get('event_id')],
                        'recommended_action': "Update evidence record with custodian badge number and incident notes."
                    })

        # -------------------------------------------------------------
        # Persist and Deduplicate Findings in Anomaly Registry
        # -------------------------------------------------------------
        persisted_findings: List[Dict[str, Any]] = []

        for f in findings:
            raw_fingerprint = f"{f['gap_type']}:{report_id}:{':'.join(sorted(f['supporting_records']))}"
            fingerprint = hashlib.sha256(raw_fingerprint.encode('utf-8')).hexdigest()

            # Context structure
            context_data = {
                'finding_id': f"GAP-{report_id}-{f['gap_type'][:6]}-{fingerprint[:8]}",
                'gap_type': f['gap_type'],
                'supporting_records': f['supporting_records'],
                'recommended_action': f['recommended_action'],
                'disclaimer': NON_TAMPERING_DISCLAIMER
            }

            # Check existing active anomaly
            existing = session.query(Anomaly).filter(
                Anomaly.fingerprint == fingerprint,
                Anomaly.status.in_(['OPEN', 'UNDER_REVIEW'])
            ).first()

            if existing:
                existing.occurrence_count += 1
                existing.last_occurred_at = utc_now_naive()
                existing.evidence_context = json.dumps(context_data)
                session.commit()
                persisted_findings.append({**f, 'anomaly_id': existing.anomaly_id, 'status': existing.status, 'fingerprint': fingerprint})
            else:
                new_anomaly = Anomaly(
                    anomaly_type=f"CONTINUITY_{f['gap_type']}",
                    severity=f['severity'],
                    risk_score=f['risk_score'],
                    status='OPEN',
                    title=f['title'],
                    description=f['explanation'],
                    evidence_context=json.dumps(context_data),
                    fingerprint=fingerprint,
                    occurrence_count=1,
                    report_id=report_id,
                    crime_id=report.crime_id,
                    detected_at=utc_now_naive(),
                    last_occurred_at=utc_now_naive()
                )
                session.add(new_anomaly)
                session.commit()
                persisted_findings.append({**f, 'anomaly_id': new_anomaly.anomaly_id, 'status': 'OPEN', 'fingerprint': fingerprint})

        return {
            'report_id': report_id,
            'evidence_filename': report.file_name,
            'timeline_events_count': len(raw_timeline),
            'timeline': raw_timeline,
            'findings_count': len(persisted_findings),
            'findings': persisted_findings,
            'scanned_at': now.isoformat(),
            'disclaimer': NON_TAMPERING_DISCLAIMER
        }

    @classmethod
    def review_finding(
        cls,
        session,
        anomaly_id: int,
        reviewer_id: int,
        new_status: str,
        notes: str
    ) -> Dict[str, Any]:
        """
        Submits an authorized investigator review for a continuity finding.
        Updates status, records immutable AnomalyReview audit entry, and logs AuditLog.
        """
        valid_statuses = ('OPEN', 'UNDER_REVIEW', 'RESOLVED', 'FALSE_POSITIVE')
        status_norm = new_status.upper().strip()
        if status_norm not in valid_statuses:
            raise ContinuityServiceError(f"Invalid status '{new_status}'. Must be one of: {', '.join(valid_statuses)}")

        if not notes or len(notes.strip()) < 10:
            raise ContinuityServiceError("Reviewer notes are mandatory and must be at least 10 characters.")

        anomaly = session.query(Anomaly).filter(Anomaly.anomaly_id == anomaly_id).first()
        if not anomaly:
            raise ContinuityFindingNotFoundError(f"Continuity finding #{anomaly_id} not found")

        prev_status = anomaly.status
        reviewer = session.query(Login).filter(Login.login_id == reviewer_id).first()

        anomaly.status = status_norm
        anomaly.reviewed_by = reviewer_id
        anomaly.reviewed_at = utc_now_naive()
        anomaly.resolution_notes = notes.strip()

        # Immutable review history entry
        review_entry = AnomalyReview(
            anomaly_id=anomaly_id,
            reviewer_id=reviewer_id,
            reviewer_name=reviewer.user_name if reviewer else 'UNKNOWN',
            previous_status=prev_status,
            new_status=status_norm,
            review_notes=notes.strip(),
            created_at=utc_now_naive()
        )
        session.add(review_entry)

        # Audit Log
        audit = AuditLog(
            login_id=reviewer_id,
            action=f"CONTINUITY_GAP_REVIEWED: Anomaly #{anomaly_id} ({prev_status} -> {status_norm})",
            created_at=utc_now_naive()
        )
        session.add(audit)
        session.commit()

        logger.info(f"Continuity finding #{anomaly_id} transitioned: {prev_status} -> {status_norm} by User #{reviewer_id}")
        return {
            'anomaly_id': anomaly_id,
            'previous_status': prev_status,
            'new_status': status_norm,
            'reviewer_name': reviewer.user_name if reviewer else 'UNKNOWN',
            'notes': notes.strip(),
            'reviewed_at': anomaly.reviewed_at.isoformat()
        }
