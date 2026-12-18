"""
CIPHORA Doctor / Medical Forensic Workspace Service.
Every Trace Matters.

Provides database-backed workflow orchestration for Medical Examiners / Doctors:
- Strict profile & assigning hospital resolution (no cross-doctor fallback)
- Assignment lifecycle normalization (PENDING, ACCEPTED, IN_PROGRESS, COMPLETED, CANCELLED)
- Evidence review metadata, authorized Lab summary, and chronological Custody Timeline
- Structured medical-forensic examination drafts, explicit verification, and audit logging
- Report generation, Ed25519 KMS digital signing & verification, and Hospital report submission
- Conditional custody check & hospital-only evidence return resolution
"""

import json
import uuid
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.tz import utc_now_naive, ensure_utc_iso, serialize_custody_event_iso
from app.services.evidence_status import (
    resolve_evidence_metadata,
    resolve_custodian_info,
    resolve_pending_transfer,
)

logger = logging.getLogger(__name__)

WORKFLOW_KIND_DOCTOR = 'doctor_medical_examination'
INACTIVE_ALLOCATION_STATUSES = ('CANCELLED', 'DECLINED', 'REJECTED', 'REASSIGNED')
HOSPITAL_ASSIGNMENT_STATES = (
    'NOT_ASSIGNED',
    'ASSIGNED',
    'ACCEPTED',
    'IN_PROGRESS',
    'REPORT_SUBMITTED',
    'COMPLETED',
    'DECLINED',
    'CANCELLED',
)

EXAMINATION_TYPES = [
    'Clinical Injury Examination',
    'Medico-Legal Certificate (MLC)',
    'Biological / Serology Review',
    'Toxicology / Pathology Assessment',
    'Post-Mortem / Autopsy Review',
    'Digital Evidence Medical Correlation',
    'General Medical Forensic Evaluation',
]


def _iso_str(val: Any) -> Optional[str]:
    if val is None:
        return None
    if hasattr(val, 'isoformat'):
        return ensure_utc_iso(val)
    return str(val)


def get_doctor_context(db, login_id: int) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Strictly resolves the authenticated doctor's profile and affiliated assigning hospital.
    Never falls back to another doctor profile to prevent cross-doctor unauthorized access.
    """
    if not login_id:
        return None, None
    doctor = db.execute_query(
        """
        SELECT d.*, l.user_name AS login_username, l.status AS account_status
        FROM doctor d
        JOIN login l ON d.login_id = l.login_id
        WHERE d.login_id = %s
        """,
        (login_id,),
        fetchone=True,
    )
    if not doctor:
        return None, None

    hospital = None
    if doctor.get('hospital_id'):
        hospital = db.execute_query(
            """
            SELECT h.*, l.user_name AS hospital_username, l.status AS hospital_status
            FROM hospital h
            JOIN login l ON h.login_id = l.login_id
            WHERE h.hospital_id = %s
            """,
            (doctor['hospital_id'],),
            fetchone=True,
        )
    return doctor, hospital


def extract_doctor_exam_payload(exam_row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Safely extracts structured findings, verification, and report state from forensic_examinations."""
    if not exam_row:
        return {}
    raw_cfg = exam_row.get('configuration_params')
    cfg: Dict[str, Any] = {}
    if isinstance(raw_cfg, dict):
        cfg = raw_cfg
    elif isinstance(raw_cfg, str) and raw_cfg.strip():
        try:
            parsed = json.loads(raw_cfg)
            if isinstance(parsed, dict):
                cfg = parsed
        except Exception:
            cfg = {}

    findings_data = cfg.get('findings_data') or {}
    if not isinstance(findings_data, dict):
        findings_data = {}

    verification = cfg.get('verification') or {}
    if not isinstance(verification, dict):
        verification = {}

    report_doc = cfg.get('report_doc') or {}
    if not isinstance(report_doc, dict):
        report_doc = {}

    return {
        'workflow_kind': cfg.get('workflow_kind'),
        'allocated_report_id': cfg.get('allocated_report_id'),
        'examination_type': cfg.get('examination_type') or exam_row.get('purpose') or 'Clinical Injury Examination',
        'examination_instructions': cfg.get('examination_instructions') or '',
        'evidence_reviewed': bool(cfg.get('evidence_reviewed')),
        'evidence_review_confirmed_at': cfg.get('evidence_review_confirmed_at'),
        'findings_data': {
            'examination_findings': findings_data.get('examination_findings') or exam_row.get('findings') or '',
            'clinical_observations': findings_data.get('clinical_observations') or exam_row.get('examiner_notes') or '',
            'injury_observations': findings_data.get('injury_observations') or '',
            'test_results': findings_data.get('test_results') or '',
            'supporting_notes': findings_data.get('supporting_notes') or '',
            'examination_limitations': findings_data.get('examination_limitations') or '',
            'conclusions': findings_data.get('conclusions') or '',
        },
        'verification': {
            'status': verification.get('status') or 'NOT_VERIFIED',
            'verified_at': verification.get('verified_at'),
            'verified_by_login_id': verification.get('verified_by_login_id'),
            'verified_by_name': verification.get('verified_by_name'),
            'notes': verification.get('notes') or '',
        },
        'report_doc': {
            'report_ref': report_doc.get('report_ref') or '',
            'status': report_doc.get('status') or 'NONE',
            'version': int(report_doc.get('version') or 1),
            'title': report_doc.get('title') or '',
            'generated_at': report_doc.get('generated_at'),
            'finalized_at': report_doc.get('finalized_at'),
            'submitted_at': report_doc.get('submitted_at'),
            'submitted_to_hospital_id': report_doc.get('submitted_to_hospital_id'),
            'submitted_to_hospital_name': report_doc.get('submitted_to_hospital_name'),
            'submitted_to_login_id': report_doc.get('submitted_to_login_id'),
            'amendment': report_doc.get('amendment'),
            'signature': report_doc.get('signature') or {
                'is_signed': bool(exam_row.get('signature_hex')),
                'algorithm': 'Ed25519' if exam_row.get('signature_hex') else None,
                'key_id': exam_row.get('signing_key_id'),
                'signature_hex': exam_row.get('signature_hex'),
            },
            'hospital_review': report_doc.get('hospital_review') or {
                'status': 'NONE',
                'reviewed_at': None,
                'reviewed_by': None,
                'comments': '',
            },
            'police_forwarding': report_doc.get('police_forwarding') or {
                'status': 'NOT_FORWARDED',
                'forwarded_at': None,
                'forwarded_by_login_id': None,
                'forwarded_by_name': None,
                'hospital_id': None,
                'hospital_name': None,
                'station_id': None,
                'station_name': None,
                'recipient_login_id': None,
                'recipient_name': None,
                'remarks': '',
                'report_version': None,
                'report_ref': None,
            },
            'police_receipt': report_doc.get('police_receipt') or {
                'status': 'NOT_RECEIVED',
                'received_at': None,
                'received_by_login_id': None,
                'received_by_name': None,
                'receipt_notes': '',
                'reviewed_at': None,
                'reviewed_by_login_id': None,
                'reviewed_by_name': None,
                'review_notes': '',
            },
            'forwarding_history': report_doc.get('forwarding_history') if isinstance(report_doc.get('forwarding_history'), list) else [],
        },
        'raw_config': cfg,
    }


def normalize_assignment_status(
    raw_status: Optional[str],
    exam_row: Optional[Dict[str, Any]] = None,
    exam_payload: Optional[Dict[str, Any]] = None,
) -> str:
    """Normalizes DB status into canonical Doctor assignment states without breaking compatibility."""
    s = str(raw_status or 'PENDING').strip().upper()
    if s in INACTIVE_ALLOCATION_STATUSES:
        return 'CANCELLED'
    if exam_row:
        ex_st = str(exam_row.get('status') or '').upper()
        if ex_st == 'COMPLETED' or s in ('COMPLETED', 'VERIFIED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return 'COMPLETED'
        if ex_st in ('IN_PROGRESS', 'VERIFIED') or s in ('IN_PROGRESS', 'UNDER_EXAMINATION'):
            return 'IN_PROGRESS'
    if s in ('COMPLETED', 'VERIFIED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
        return 'COMPLETED'
    if s in ('IN_PROGRESS', 'UNDER_EXAMINATION'):
        return 'IN_PROGRESS'
    if s == 'ACCEPTED':
        return 'ACCEPTED'
    return 'PENDING'


def list_doctor_exam_lineage(
    db,
    doctor_login_id: int,
    allocated_report_id: int,
    report_id: int,
) -> Dict[str, Any]:
    """
    Returns ordered examination versions (newest first) and all persisted correction diffs
    for a single doctor examination order, preserving immutable original reports.
    """
    rows = db.execute_query(
        """
        SELECT * FROM forensic_examinations
        WHERE examiner_id = %s AND report_id = %s
        ORDER BY started_at DESC
        """,
        (doctor_login_id, report_id),
        fetchall=True,
    ) or []

    matched: List[Tuple[int, str, Dict[str, Any], Dict[str, Any]]] = []
    fallback: List[Tuple[int, str, Dict[str, Any], Dict[str, Any]]] = []
    for r in rows:
        payload = extract_doctor_exam_payload(r)
        if payload.get('workflow_kind') != WORKFLOW_KIND_DOCTOR:
            continue
        ver = int((payload.get('report_doc') or {}).get('version') or 1)
        st_key = str(r.get('started_at') or '')
        if payload.get('allocated_report_id') == allocated_report_id:
            matched.append((ver, st_key, r, payload))
        elif payload.get('allocated_report_id') is None:
            fallback.append((ver, st_key, r, payload))

    selected = matched if matched else fallback
    selected.sort(key=lambda item: (item[0], item[1]), reverse=True)

    exam_ids = [item[2]['examination_id'] for item in selected]
    version_history: List[Dict[str, Any]] = []
    for idx, (ver, _, exam_row, payload) in enumerate(selected):
        rdoc = payload.get('report_doc') or {}
        fdata = payload.get('findings_data') or {}
        sig = rdoc.get('signature') or {}
        version_history.append({
            'version': ver,
            'is_latest': idx == 0,
            'examination_id': exam_row.get('examination_id'),
            'parent_examination_id': exam_row.get('parent_examination_id'),
            'report_ref': rdoc.get('report_ref') or '',
            'report_status': rdoc.get('status') or 'NONE',
            'examination_type': payload.get('examination_type'),
            'findings_summary': fdata.get('examination_findings') or exam_row.get('findings') or '',
            'findings_data': fdata,
            'submitted_at': rdoc.get('submitted_at'),
            'finalized_at': rdoc.get('finalized_at'),
            'started_at': _iso_str(exam_row.get('started_at')),
            'completed_at': _iso_str(exam_row.get('completed_at')),
            'is_signed': bool(sig.get('is_signed')),
            'signature_key_id': sig.get('key_id'),
            'signature_fingerprint': sig.get('fingerprint'),
            'hospital_review': rdoc.get('hospital_review') or {'status': 'NONE'},
            'police_forwarding': rdoc.get('police_forwarding') or {'status': 'NOT_FORWARDED'},
            'police_receipt': rdoc.get('police_receipt') or {'status': 'NOT_RECEIVED'},
            'forwarding_history': rdoc.get('forwarding_history') if isinstance(rdoc.get('forwarding_history'), list) else [],
            'amendment': rdoc.get('amendment'),
        })

    corrections: List[Dict[str, Any]] = []
    if exam_ids:
        placeholders = ', '.join(['%s'] * len(exam_ids))
        corr_rows = db.execute_query(
            f"""
            SELECT ec.*, l.user_name
            FROM examination_corrections ec
            LEFT JOIN login l ON ec.user_id = l.login_id
            WHERE ec.examination_id IN ({placeholders})
            ORDER BY ec.created_at DESC, ec.correction_id DESC
            """,
            tuple(exam_ids),
            fetchall=True,
        ) or []
        for c in corr_rows:
            corrections.append({
                'correction_id': c.get('correction_id'),
                'examination_id': c.get('examination_id'),
                'field_changed': c.get('field_changed'),
                'previous_value': c.get('previous_value'),
                'new_value': c.get('new_value'),
                'correction_reason': c.get('correction_reason'),
                'user_id': c.get('user_id'),
                'user_name': c.get('user_name') or 'Authorized User',
                'user_role': c.get('user_role'),
                'created_at': _iso_str(c.get('created_at')),
            })

    return {
        'latest_exam': selected[0][2] if selected else None,
        'latest_payload': selected[0][3] if selected else {},
        'version_history': version_history,
        'correction_history': corrections,
    }


def find_doctor_exam_for_allocation(db, doctor_login_id: int, allocated_report_id: int, report_id: int) -> Optional[Dict[str, Any]]:
    """Finds the doctor's latest ForensicExamination record linked to an allocation."""
    return list_doctor_exam_lineage(db, doctor_login_id, allocated_report_id, report_id).get('latest_exam')


def resolve_allocation_instructions(db, report_id: int, allocated_report_id: int, doctor_login_id: int) -> Dict[str, Any]:
    """Extracts any instructions/type logged during Hospital allocation without inventing values."""
    coc_rows = db.execute_query(
        """
        SELECT custody_id, actor_id, event_timestamp, notes
        FROM chain_of_custody
        WHERE report_id = %s AND action_type IN ('ALLOCATION', 'ALLOCATION_ACCEPTED', 'ALLOCATION_DECLINED')
        ORDER BY custody_id DESC
        """,
        (report_id,),
        fetchall=True,
    ) or []
    instructions = ''
    exam_type = 'Clinical Injury Examination'
    decline_reason = ''
    for row in coc_rows:
        note = str(row.get('notes') or '')
        if note.startswith('{'):
            try:
                parsed = json.loads(note)
                if isinstance(parsed, dict):
                    if parsed.get('allocated_report_id') in (None, allocated_report_id):
                        instructions = instructions or parsed.get('instructions') or ''
                        exam_type = parsed.get('examination_type') or exam_type
                        decline_reason = decline_reason or parsed.get('decline_reason') or ''
            except Exception:
                pass
    return {
        'examination_type': exam_type,
        'examination_instructions': instructions,
        'decline_reason': decline_reason,
    }


def build_enriched_assignment(
    db,
    alloc_row: Dict[str, Any],
    doctor: Dict[str, Any],
    hospital: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Builds a complete, truthful assignment object scoped strictly to the owning doctor."""
    report_id = alloc_row['report_id']
    allocated_id = alloc_row['allocated_report_id']
    doctor_login_id = doctor['login_id']

    report_row = db.execute_query(
        """
        SELECT r.*, c.fir_no, c.crime_type, c.description AS crime_description,
               c.date_of_crime, c.venue_place, c.venue_city, c.venue_state,
               ps.station_name, l.name AS lab_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        LEFT JOIN police_station ps ON c.station_id = ps.station_id
        LEFT JOIN lab l ON r.lab_id = l.lab_id
        WHERE r.report_id = %s
        """,
        (report_id,),
        fetchone=True,
    ) or {}

    meta = resolve_evidence_metadata(
        report_id=report_id,
        file_name=report_row.get('file_name'),
        db=db,
        crime_venue_city=report_row.get('venue_city'),
    )

    custodian_info = resolve_custodian_info(report_row.get('current_custodian_id'), db)
    pending_trf = resolve_pending_transfer(report_id, report_row.get('crime_id'), db)
    doctor_has_custody = bool(report_row.get('current_custodian_id') == doctor_login_id)
    pending_transfer_to_doctor = bool(
        pending_trf and pending_trf.get('destination_custodian_id') == doctor_login_id
    )

    lineage = list_doctor_exam_lineage(db, doctor_login_id, allocated_id, report_id)
    exam_row = lineage.get('latest_exam')
    exam_payload = lineage.get('latest_payload') or {}
    alloc_meta = resolve_allocation_instructions(db, report_id, allocated_id, doctor_login_id)

    assignment_status = normalize_assignment_status(alloc_row.get('status'), exam_row, exam_payload)
    verification_status = (exam_payload.get('verification') or {}).get('status', 'NOT_VERIFIED')
    report_doc = exam_payload.get('report_doc') or {}
    report_status = report_doc.get('status') or 'NONE'
    if str(alloc_row.get('status') or '').lower() == 'verified' and report_status == 'NONE':
        report_status = 'FINALIZED'

    custody_label = 'In Doctor Custody' if doctor_has_custody else (
        'Pending Doctor Receipt' if pending_transfer_to_doctor else (
            f"Held by {custodian_info.get('facility_name') or 'Hospital'}"
        )
    )

    return {
        'allocated_report_id': allocated_id,
        'assignment_code': f"ASG-{allocated_id:04d}",
        'doctor_id': alloc_row['doctor_id'],
        'doctor_name': doctor.get('name'),
        'doctor_department': doctor.get('department'),
        'doctor_qualification': doctor.get('qualification'),
        'report_id': report_id,
        'exhibit_id': f"EV-{report_id:04d}",
        'evidence_name': meta.get('evidence_name'),
        'evidence_type': meta.get('evidence_type'),
        'category': meta.get('category'),
        'file_name': report_row.get('file_name'),
        'sha256_hash': report_row.get('sha256_hash'),
        'blockchain_tx_hash': report_row.get('blockchain_tx_hash'),
        'blockchain_status': report_row.get('blockchain_status'),
        'crime_id': report_row.get('crime_id'),
        'fir_no': report_row.get('fir_no'),
        'crime_type': report_row.get('crime_type'),
        'case_description': report_row.get('crime_description'),
        'date_of_crime': str(report_row.get('date_of_crime')) if report_row.get('date_of_crime') else None,
        'venue': ', '.join(
            [p for p in [report_row.get('venue_place'), report_row.get('venue_city'), report_row.get('venue_state')] if p]
        ) or None,
        'station_name': report_row.get('station_name'),
        'lab_name': report_row.get('lab_name'),
        'hospital_id': hospital.get('hospital_id') if hospital else doctor.get('hospital_id'),
        'hospital_name': hospital.get('name') if hospital else 'Assigning Hospital',
        'hospital_login_id': hospital.get('login_id') if hospital else None,
        'allocated_date': str(alloc_row.get('allocated_date')) if alloc_row.get('allocated_date') else None,
        'raw_status': alloc_row.get('status'),
        'assignment_status': assignment_status,
        'examination_type': exam_payload.get('examination_type') or alloc_meta.get('examination_type'),
        'examination_instructions': exam_payload.get('examination_instructions') or alloc_meta.get('examination_instructions'),
        'decline_reason': alloc_meta.get('decline_reason'),
        'examination_id': exam_row.get('examination_id') if exam_row else None,
        'examination_status': exam_row.get('status') if exam_row else ('NOT_STARTED'),
        'evidence_reviewed': bool(exam_payload.get('evidence_reviewed')),
        'evidence_review_confirmed_at': exam_payload.get('evidence_review_confirmed_at'),
        'verification_status': verification_status,
        'verified_at': (exam_payload.get('verification') or {}).get('verified_at'),
        'report_ref': report_doc.get('report_ref') or None,
        'report_status': report_status,
        'report_version': int(report_doc.get('version') or 1),
        'version_history': lineage.get('version_history') or [],
        'correction_history': lineage.get('correction_history') or [],
        'submitted_at': report_doc.get('submitted_at'),
        'hospital_review_status': (report_doc.get('hospital_review') or {}).get('status') or 'NONE',
        'hospital_review_comments': (report_doc.get('hospital_review') or {}).get('comments') or '',
        'is_signed': bool((report_doc.get('signature') or {}).get('is_signed')),
        'custody_status': custody_label,
        'current_custodian_id': report_row.get('current_custodian_id'),
        'current_custodian_name': custodian_info.get('user_name'),
        'current_custodian_role': custodian_info.get('role'),
        'current_custodian_facility': custodian_info.get('facility_name'),
        'doctor_has_custody': doctor_has_custody,
        'pending_transfer_to_doctor': pending_transfer_to_doctor,
        'pending_transfer_code': pending_trf.get('transfer_code') if pending_transfer_to_doctor and pending_trf else None,
        'evidence_metadata': {
            'condition': meta.get('condition'),
            'seal_information': meta.get('seal_information'),
            'storage_details': meta.get('storage_details'),
            'seizure_location': meta.get('seizure_location'),
            'collection_date': meta.get('collection_date'),
            'collection_time': meta.get('collection_time'),
            'collection_details': meta.get('collection_details'),
            'collected_by': meta.get('collected_by'),
            'description': meta.get('description'),
        },
        'findings_data': exam_payload.get('findings_data') or {},
        'report_doc': report_doc,
        'started_at': _iso_str(exam_row.get('started_at')) if exam_row else None,
        'completed_at': _iso_str(exam_row.get('completed_at')) if exam_row else None,
    }


def build_custody_timeline(db, report_id: int) -> List[Dict[str, Any]]:
    """Builds chronological, verified Chain of Custody timeline for a report without fabricating events."""
    events = db.execute_query(
        """
        SELECT coc.*,
               a.user_name AS actor_name, a.type AS actor_role,
               s.user_name AS src_name, s.type AS src_role,
               d.user_name AS dst_name, d.type AS dst_role
        FROM chain_of_custody coc
        LEFT JOIN login a ON coc.actor_id = a.login_id
        LEFT JOIN login s ON coc.source_custodian_id = s.login_id
        LEFT JOIN login d ON coc.destination_custodian_id = d.login_id
        WHERE coc.report_id = %s
        ORDER BY coc.custody_id ASC
        """,
        (report_id,),
        fetchall=True,
    ) or []

    report_row = db.execute_query(
        "SELECT sha256_hash, blockchain_tx_hash, blockchain_status FROM report WHERE report_id = %s",
        (report_id,),
        fetchone=True,
    ) or {}

    transfers = db.execute_query(
        "SELECT transfer_code, status, expected_sha256, verified_sha256 FROM custody_transfers WHERE report_id = %s",
        (report_id,),
        fetchall=True,
    ) or []

    timeline = []
    for ev in events:
        src_info = resolve_custodian_info(ev.get('source_custodian_id'), db) if ev.get('source_custodian_id') else None
        dst_info = resolve_custodian_info(ev.get('destination_custodian_id'), db) if ev.get('destination_custodian_id') else None

        raw_integrity = str(ev.get('integrity_status') or '').upper()
        if raw_integrity == 'VERIFIED' and report_row.get('sha256_hash'):
            sha_state = 'Verified'
        elif raw_integrity == 'COMPROMISED':
            sha_state = 'Failed'
        elif raw_integrity == 'PENDING':
            sha_state = 'Pending'
        else:
            sha_state = 'Not Available'

        raw_transfer = str(ev.get('transfer_status') or 'COMPLETED').upper()
        bc_tx = report_row.get('blockchain_tx_hash')
        bc_state = 'Verified' if bc_tx else ('Pending' if report_row.get('blockchain_status') == 'pending' else 'Not Available')

        raw_note = ev.get('notes') or ''
        display_note = raw_note
        if isinstance(raw_note, str) and raw_note.strip().startswith('{'):
            try:
                parsed = json.loads(raw_note)
                if isinstance(parsed, dict):
                    display_note = (
                        parsed.get('description')
                        or parsed.get('instructions')
                        or parsed.get('evidence_name')
                        or raw_note
                    )
            except Exception:
                pass

        timeline.append({
            'custody_id': ev.get('custody_id'),
            'action_type': ev.get('action_type'),
            'event_timestamp': serialize_custody_event_iso(
                ev.get('event_timestamp'),
                action_type=ev.get('action_type'),
                custody_id=ev.get('custody_id'),
            ),
            'actor_name': ev.get('actor_name') or 'System',
            'actor_role': ev.get('actor_role') or 'system',
            'sender': ev.get('src_name') or '—',
            'sender_org': src_info.get('facility_name') if src_info else '—',
            'receiver': ev.get('dst_name') or '—',
            'receiver_org': dst_info.get('facility_name') if dst_info else '—',
            'transfer_status': raw_transfer,
            'sha256_verification': sha_state,
            'digital_signature_status': 'Verified' if ev.get('action_type') in ('REPORT_SUBMITTED', 'VERIFIED') else 'Not Available',
            'blockchain_reference': bc_tx or None,
            'blockchain_verification': bc_state,
            'notes': display_note,
        })
    return timeline


def build_lab_context_summary(db, report_id: int) -> List[Dict[str, Any]]:
    """Returns read-only Laboratory examination findings (never doctor exams) for authorized review."""
    rows = db.execute_query(
        """
        SELECT fe.*, l.user_name AS examiner_username
        FROM forensic_examinations fe
        LEFT JOIN login l ON fe.examiner_id = l.login_id
        WHERE fe.report_id = %s
        ORDER BY fe.started_at DESC
        """,
        (report_id,),
        fetchall=True,
    ) or []

    lab_exams = []
    for r in rows:
        payload = extract_doctor_exam_payload(r)
        if payload.get('workflow_kind') == WORKFLOW_KIND_DOCTOR:
            continue
        artifacts = []
        try:
            artifacts = json.loads(r.get('output_artifacts') or '[]')
        except Exception:
            artifacts = []
        lab_exams.append({
            'examination_id': r.get('examination_id'),
            'agency_name': r.get('agency_name'),
            'examiner_name': r.get('examiner_username') or 'Lab Analyst',
            'purpose': r.get('purpose'),
            'methodology': r.get('methodology'),
            'tool_name': r.get('tool_name'),
            'tool_version': r.get('tool_version'),
            'status': r.get('status'),
            'input_sha256': r.get('input_sha256'),
            'findings': r.get('findings'),
            'examiner_notes': r.get('examiner_notes'),
            'output_artifacts': artifacts,
            'started_at': _iso_str(r.get('started_at')),
            'completed_at': _iso_str(r.get('completed_at')),
            'is_signed': bool(r.get('signature_hex')),
        })
    return lab_exams


def build_canonical_medical_report_payload(
    report_ref: str,
    assignment: Dict[str, Any],
    exam_row: Dict[str, Any],
    exam_payload: Dict[str, Any],
    doctor: Dict[str, Any],
    hospital: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], str, bytes, str]:
    """Constructs canonical medical report dict, JSON string, bytes, and SHA-256 digest for Ed25519 signing."""
    manifest = {
        'report_reference': report_ref,
        'document_type': 'CIPHORA_MEDICAL_FORENSIC_REPORT',
        'schema_version': '1.0',
        'examination_id': exam_row.get('examination_id'),
        'assignment_id': assignment.get('allocated_report_id'),
        'case_details': {
            'fir_no': assignment.get('fir_no'),
            'crime_type': assignment.get('crime_type'),
            'date_of_crime': assignment.get('date_of_crime'),
            'station_name': assignment.get('station_name'),
        },
        'evidence_details': {
            'report_id': assignment.get('report_id'),
            'exhibit_id': assignment.get('exhibit_id'),
            'evidence_name': assignment.get('evidence_name'),
            'evidence_type': assignment.get('evidence_type'),
            'sha256_hash': assignment.get('sha256_hash'),
        },
        'doctor_details': {
            'doctor_id': doctor.get('doctor_id'),
            'login_id': doctor.get('login_id'),
            'name': doctor.get('name'),
            'department': doctor.get('department'),
            'qualification': doctor.get('qualification'),
            'hospital_id': hospital.get('hospital_id') if hospital else doctor.get('hospital_id'),
            'hospital_name': hospital.get('name') if hospital else None,
        },
        'examination_type': exam_payload.get('examination_type'),
        'findings_data': exam_payload.get('findings_data') or {},
        'verification': {
            'status': (exam_payload.get('verification') or {}).get('status'),
            'verified_at': (exam_payload.get('verification') or {}).get('verified_at'),
        },
    }
    canonical_json = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    canonical_bytes = canonical_json.encode('utf-8')
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return manifest, canonical_json, canonical_bytes, digest


def generate_medical_report_ref() -> str:
    date_str = datetime.now(timezone.utc).strftime('%Y%m%d')
    return f"MEDRPT-{date_str}-{uuid.uuid4().hex[:6].upper()}"


def resolve_evidence_assignment_state(db, report_id: int) -> Dict[str, Any]:
    """
    Single source of truth for Hospital-side Medical Evidence -> Doctor assignment lifecycle.
    Resolves one of the 8 canonical states from allocated_report, forensic_examinations,
    and chain_of_custody without modifying historical records.
    """
    alloc_rows = db.execute_query(
        """
        SELECT ar.allocated_report_id, ar.doctor_id, ar.report_id, ar.allocated_date, ar.status,
               d.name AS doctor_name, d.department AS doctor_department,
               d.qualification AS doctor_qualification, d.login_id AS doctor_login_id,
               d.hospital_id AS doctor_hospital_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        WHERE ar.report_id = %s
        ORDER BY ar.allocated_report_id DESC
        """,
        (report_id,),
        fetchall=True,
    ) or []

    coc_rows = db.execute_query(
        """
        SELECT coc.custody_id, coc.action_type, coc.actor_id, coc.event_timestamp, coc.notes,
               l.user_name AS actor_name
        FROM chain_of_custody coc
        LEFT JOIN login l ON coc.actor_id = l.login_id
        WHERE coc.report_id = %s
          AND coc.action_type IN ('ALLOCATION', 'ALLOCATION_ACCEPTED', 'ALLOCATION_DECLINED', 'ALLOCATION_REASSIGNED')
        ORDER BY coc.custody_id ASC
        """,
        (report_id,),
        fetchall=True,
    ) or []

    declined_info: Dict[int, Dict[str, Any]] = {}
    reassign_events: List[Dict[str, Any]] = []
    alloc_meta_map: Dict[int, Dict[str, Any]] = {}

    for ev in coc_rows:
        action = str(ev.get('action_type') or '').upper()
        ts = serialize_custody_event_iso(ev.get('event_timestamp'), action_type=action, custody_id=ev.get('custody_id'))
        note_str = str(ev.get('notes') or '').strip()
        parsed: Dict[str, Any] = {}
        if note_str.startswith('{'):
            try:
                tmp = json.loads(note_str)
                if isinstance(tmp, dict):
                    parsed = tmp
            except Exception:
                parsed = {}

        aid = parsed.get('allocated_report_id')
        if action == 'ALLOCATION' and aid is not None:
            alloc_meta_map[int(aid)] = {
                'examination_type': parsed.get('examination_type') or 'Clinical Injury Examination',
                'instructions': parsed.get('instructions') or '',
                'allocated_at': ts,
            }
        elif action == 'ALLOCATION_DECLINED' and aid is not None:
            declined_info[int(aid)] = {
                'reason': parsed.get('decline_reason') or note_str,
                'declined_at': ts,
                'actor_name': ev.get('actor_name'),
            }
        elif action == 'ALLOCATION_REASSIGNED':
            reassign_events.append({
                'custody_id': ev.get('custody_id'),
                'previous_allocated_report_id': parsed.get('previous_allocated_report_id'),
                'new_allocated_report_id': parsed.get('new_allocated_report_id'),
                'previous_doctor_id': parsed.get('previous_doctor_id'),
                'previous_doctor_name': parsed.get('previous_doctor_name'),
                'new_doctor_id': parsed.get('new_doctor_id'),
                'new_doctor_name': parsed.get('new_doctor_name'),
                'reason': parsed.get('reason') or parsed.get('reassign_reason') or note_str,
                'reassigned_by': parsed.get('actor_name') or ev.get('actor_name'),
                'reassigned_by_login_id': ev.get('actor_id'),
                'reassigned_at': parsed.get('reassigned_at') or ts,
            })

    if not alloc_rows:
        return {
            'assignment_state': 'NOT_ASSIGNED',
            'can_allocate': True,
            'can_reassign': False,
            'has_active_allocation': False,
            'allocation': None,
            'assignment_history': [],
            'reassignment_history': reassign_events,
        }

    history: List[Dict[str, Any]] = []
    for ar in alloc_rows:
        aid = int(ar['allocated_report_id'])
        raw = str(ar.get('status') or 'PENDING').strip().upper()
        decl = declined_info.get(aid)
        meta_i = alloc_meta_map.get(aid) or {}
        if decl and raw == 'CANCELLED':
            hist_state = 'DECLINED'
        elif raw == 'REASSIGNED':
            hist_state = 'REASSIGNED'
        else:
            hist_state = raw
        history.append({
            'allocated_report_id': aid,
            'assignment_code': f"ASG-{aid:04d}",
            'doctor_id': ar.get('doctor_id'),
            'doctor_name': ar.get('doctor_name'),
            'doctor_department': ar.get('doctor_department'),
            'allocated_date': str(ar.get('allocated_date')) if ar.get('allocated_date') else None,
            'status': hist_state,
            'raw_status': ar.get('status'),
            'examination_type': meta_i.get('examination_type'),
            'instructions': meta_i.get('instructions'),
            'decline_reason': decl.get('reason') if decl else None,
            'declined_at': decl.get('declined_at') if decl else None,
        })

    latest = alloc_rows[0]
    latest_aid = int(latest['allocated_report_id'])
    raw = str(latest.get('status') or 'PENDING').strip().upper()
    decl_latest = declined_info.get(latest_aid)

    lineage: Dict[str, Any] = {}
    if latest.get('doctor_login_id'):
        lineage = list_doctor_exam_lineage(db, int(latest['doctor_login_id']), latest_aid, report_id)
    exam_row = lineage.get('latest_exam')
    ep = lineage.get('latest_payload') or {}
    rdoc = ep.get('report_doc') or {}
    report_status = str(rdoc.get('status') or 'NONE').upper()
    hrev_status = str((rdoc.get('hospital_review') or {}).get('status') or 'NONE').upper()
    exam_status = str((exam_row or {}).get('status') or '').upper()

    if raw in ('DECLINED', 'REJECTED') or (raw == 'CANCELLED' and decl_latest):
        assignment_state = 'DECLINED'
    elif raw in ('CANCELLED', 'REASSIGNED'):
        assignment_state = 'CANCELLED'
    elif hrev_status == 'ACKNOWLEDGED' or report_status == 'ACKNOWLEDGED' or raw == 'ACKNOWLEDGED':
        assignment_state = 'COMPLETED'
    elif report_status in ('SUBMITTED', 'CORRECTED_SUBMITTED') or (
        raw in ('SUBMITTED', 'REPORT_SUBMITTED', 'VERIFIED', 'CORRECTED_SUBMITTED')
        and hrev_status != 'RETURN_FOR_CORRECTION'
    ):
        assignment_state = 'REPORT_SUBMITTED'
    elif raw == 'COMPLETED':
        assignment_state = 'IN_PROGRESS' if report_status == 'FINALIZED' else 'COMPLETED'
    elif (
        raw in ('IN_PROGRESS', 'UNDER_EXAMINATION')
        or report_status in ('DRAFT', 'READY_FOR_REVIEW', 'RETURNED_FOR_CORRECTION', 'FINALIZED')
        or exam_status in ('IN_PROGRESS', 'COMPLETED')
    ):
        assignment_state = 'IN_PROGRESS'
    elif raw == 'ACCEPTED':
        assignment_state = 'ACCEPTED'
    else:
        assignment_state = 'ASSIGNED'

    can_allocate = assignment_state in ('NOT_ASSIGNED', 'CANCELLED')
    can_reassign = assignment_state in ('DECLINED', 'ASSIGNED', 'ACCEPTED')
    has_active_allocation = assignment_state in (
        'ASSIGNED', 'ACCEPTED', 'IN_PROGRESS', 'REPORT_SUBMITTED', 'COMPLETED'
    )

    latest_meta = alloc_meta_map.get(latest_aid) or {}
    allocation_payload = {
        'allocated_report_id': latest_aid,
        'assignment_code': f"ASG-{latest_aid:04d}",
        'doctor_id': latest.get('doctor_id'),
        'doctor_login_id': latest.get('doctor_login_id'),
        'doctor_name': latest.get('doctor_name'),
        'doctor_department': latest.get('doctor_department'),
        'doctor_qualification': latest.get('doctor_qualification'),
        'allocated_date': str(latest.get('allocated_date')) if latest.get('allocated_date') else None,
        'status': latest.get('status'),
        'raw_status': latest.get('status'),
        'assignment_state': assignment_state,
        'examination_type': ep.get('examination_type') or latest_meta.get('examination_type') or 'Clinical Injury Examination',
        'instructions': ep.get('examination_instructions') or latest_meta.get('instructions') or '',
        'examination_id': exam_row.get('examination_id') if exam_row else None,
        'examination_status': exam_row.get('status') if exam_row else None,
        'report_ref': rdoc.get('report_ref') or None,
        'report_status': rdoc.get('status') or 'NONE',
        'hospital_review_status': hrev_status,
        'decline_reason': decl_latest.get('reason') if decl_latest else None,
        'declined_at': decl_latest.get('declined_at') if decl_latest else None,
        'can_allocate': can_allocate,
        'can_reassign': can_reassign,
        'assignment_history': history,
        'reassignment_history': reassign_events,
    }

    return {
        'assignment_state': assignment_state,
        'can_allocate': can_allocate,
        'can_reassign': can_reassign,
        'has_active_allocation': has_active_allocation,
        'allocation': allocation_payload,
        'assignment_history': history,
        'reassignment_history': reassign_events,
    }
