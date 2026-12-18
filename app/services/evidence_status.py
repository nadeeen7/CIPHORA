"""
CIPHORA Authoritative Evidence Custody & Examination Status Service.

Provides a single source of truth across all dashboards (Police, Hospital, Laboratory,
Doctor, Admin, Examinations, Continuity, and Custody Handshakes) for:
1. Canonical and role-contextual Evidence Custody Status.
2. Separate Examination Lifecycle Status (never mutating custody ownership).
3. Authoritative metadata & exhibit name resolution (without altering historical records).
"""

import json
import re
import datetime
import logging
from typing import Any, Dict, Optional

from app.tz import utc_now_naive

logger = logging.getLogger(__name__)


def _extract_name_from_transfer_notes(notes: Optional[str]) -> Optional[str]:
    """Safely extract registered exhibit label from transfer manifest notes (e.g. EV-0069 (Synthetic USB Evidence Record))."""
    if not notes:
        return None
    m = re.search(r'EV-\d{4,}\s*\(([^()]{3,120})\)', notes)
    if m:
        return m.group(1).strip()
    return None


def resolve_evidence_metadata(
    report_id: int,
    file_name: Optional[str],
    db,
    crime_venue_city: Optional[str] = None,
    custodian_name_fallback: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Resolve evidence display metadata without mutating historical chain-of-custody records.
    Checks COLLECTION event first, then earliest chain_of_custody event, then
    custody_transfers/audit_logs fallback for evidence_name if COLLECTION JSON is absent.
    """
    coc = db.execute_query(
        """
        SELECT notes, event_timestamp, actor_id
        FROM chain_of_custody
        WHERE report_id = %s AND action_type = 'COLLECTION'
        ORDER BY custody_id ASC LIMIT 1
        """,
        (report_id,),
        fetchone=True,
    )

    if not coc:
        coc = db.execute_query(
            """
            SELECT notes, event_timestamp, actor_id
            FROM chain_of_custody
            WHERE report_id = %s
            ORDER BY custody_id ASC LIMIT 1
            """,
            (report_id,),
            fetchone=True,
        )

    meta: Dict[str, Any] = {}
    if coc and coc.get('notes'):
        try:
            parsed = json.loads(coc['notes'])
            if isinstance(parsed, dict):
                meta = parsed
            else:
                meta = {'description': str(coc['notes'])}
        except Exception:
            meta = {'description': str(coc['notes'])}

    evidence_name = meta.get('evidence_name')
    if not evidence_name:
        # Check custody_transfers manifest notes for canonical exhibit name
        trf_rows = db.execute_query(
            """
            SELECT notes FROM custody_transfers
            WHERE report_id = %s AND notes IS NOT NULL
            ORDER BY transfer_id ASC
            """,
            (report_id,),
            fetchall=True,
        ) or []
        for tr in trf_rows:
            extracted = _extract_name_from_transfer_notes(tr.get('notes'))
            if extracted:
                evidence_name = extracted
                break

    if not evidence_name:
        fname = file_name or f"Exhibit EV-{int(report_id):04d}"
        evidence_name = fname.split('_', 2)[-1] if '_' in fname else fname

    fname_lower = (file_name or '').lower()
    digital_exts = (
        '.bin', '.img', '.dd', '.e01', '.raw', '.vmdk',
        '.zip', '.tar', '.pcap', '.pdf', '.png', '.jpg',
        '.jpeg', '.txt', '.doc', '.docx',
    )
    detected_digital = (
        any(fname_lower.endswith(ext) for ext in digital_exts)
        and not fname_lower.startswith('manifest_')
    )
    evidence_type = meta.get('evidence_type') or ('digital' if detected_digital else 'physical')
    category = meta.get('category') or (
        'Digital Storage' if str(evidence_type).lower() == 'digital' else 'Physical Exhibit'
    )

    return {
        'evidence_name': evidence_name,
        'evidence_type': evidence_type,
        'category': category,
        'manufacturer': meta.get('manufacturer') or '',
        'model': meta.get('model') or '',
        'serial_no': meta.get('serial_no') or '',
        'imei': meta.get('imei') or '',
        'condition': meta.get('condition') or 'Sealed & Intact',
        'seal_information': meta.get('seal_information') or 'Standard Forensic Seal',
        'storage_details': meta.get('storage_details') or 'Secure Evidence Vault',
        'seizure_location': meta.get('seizure_location') or crime_venue_city or 'Scene of Incident',
        'officer_name': meta.get('officer_name') or meta.get('collected_by') or custodian_name_fallback or 'Station Officer',
        'collected_by': meta.get('collected_by') or meta.get('officer_name') or custodian_name_fallback or 'Station Officer',
        'seized_from': meta.get('seized_from') or '',
        'collection_method': meta.get('collection_method') or '',
        'witness_info': meta.get('witness_info') or '',
        'case_ref_no': meta.get('case_ref_no') or '',
        'collection_date': meta.get('collection_date') or '',
        'collection_time': meta.get('collection_time') or '',
        'collection_details': meta.get('collection_details') or '',
        'doctor_name': meta.get('doctor_name') or '',
        'description': meta.get('description') or '',
        'raw_meta': meta,
    }


def resolve_pending_transfer(report_id: int, crime_id: Optional[int], db) -> Optional[Dict[str, Any]]:
    """
    Checks for an active, non-expired PENDING custody transfer.
    Lazily expires overdue PENDING transfers without fabricating acknowledgments.
    """
    active_transfer = db.execute_query(
        """
        SELECT transfer_id, transfer_code, expires_at, status,
               initiated_by_id, source_custodian_id, destination_custodian_id,
               destination_station_id, destination_station_type
        FROM custody_transfers
        WHERE report_id = %s AND status = 'PENDING'
        ORDER BY transfer_id DESC LIMIT 1
        """,
        (report_id,),
        fetchone=True,
    )

    now = utc_now_naive()
    if active_transfer:
        expires_at = active_transfer.get('expires_at')
        if expires_at and isinstance(expires_at, str):
            try:
                expires_at = datetime.datetime.fromisoformat(expires_at)
            except Exception:
                expires_at = None
        now_cmp = (
            datetime.datetime.now(datetime.timezone.utc)
            if (expires_at and getattr(expires_at, 'tzinfo', None) is not None)
            else now
        )
        if expires_at and expires_at <= now_cmp:
            try:
                db.execute_query(
                    """
                    UPDATE custody_transfers
                    SET status = 'EXPIRED', rejection_reason = 'Transfer expired before acknowledgement'
                    WHERE transfer_id = %s
                    """,
                    (active_transfer['transfer_id'],),
                    commit=True,
                )
                db.execute_query(
                    """
                    INSERT INTO chain_of_custody (
                        report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                        action_type, transfer_status, integrity_status, notes, event_timestamp
                    ) VALUES (%s, %s, %s, %s, %s, 'TRANSFER_HANDSHAKE_EXPIRED', 'EXPIRED', 'VERIFIED', %s, %s)
                    """,
                    (
                        report_id,
                        crime_id,
                        active_transfer.get('initiated_by_id'),
                        active_transfer.get('source_custodian_id'),
                        active_transfer.get('destination_custodian_id'),
                        f"Transfer token for {active_transfer.get('transfer_code')} expired without acknowledgement",
                        now,
                    ),
                    commit=True,
                )
            except Exception as exp_err:
                logger.warning(f"Failed lazy expiration update for transfer {active_transfer.get('transfer_id')}: {exp_err}")
            return None
        return active_transfer

    # Legacy fallback ONLY when NO custody_transfers rows exist at all for this report
    ct_exists = db.execute_query(
        "SELECT COUNT(*) as c FROM custody_transfers WHERE report_id = %s",
        (report_id,),
        fetchone=True,
    )
    if not ct_exists or ct_exists.get('c', 0) == 0:
        latest_coc = db.execute_query(
            """
            SELECT action_type, transfer_status, destination_custodian_id
            FROM chain_of_custody
            WHERE report_id = %s AND action_type IN ('TRANSFER', 'TRANSFER_INITIATED')
            ORDER BY custody_id DESC LIMIT 1
            """,
            (report_id,),
            fetchone=True,
        )
        if latest_coc and latest_coc.get('transfer_status') == 'PENDING':
            return {
                'transfer_id': None,
                'transfer_code': None,
                'status': 'PENDING',
                'destination_custodian_id': latest_coc.get('destination_custodian_id'),
                'destination_station_type': None,
                'destination_station_id': None,
            }

    return None


def resolve_custodian_info(login_id: Optional[int], db) -> Dict[str, Any]:
    """Resolves user role and facility affiliation for a custodian login_id."""
    if not login_id:
        return {
            'login_id': None,
            'user_name': 'Unassigned',
            'role': 'unassigned',
            'facility_name': 'Unassigned',
            'station_id': None,
            'lab_id': None,
            'hospital_id': None,
        }

    row = db.execute_query(
        """
        SELECT l.login_id, l.user_name, l.type,
               ps.station_id, ps.station_name,
               lb.lab_id, lb.name AS lab_name,
               hp.hospital_id, hp.name AS hospital_name,
               doc.doctor_id, doc.name AS doctor_name, doc.hospital_id AS doc_hospital_id,
               dhp.name AS doc_hospital_name
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN hospital hp ON l.login_id = hp.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        LEFT JOIN hospital dhp ON doc.hospital_id = dhp.hospital_id
        WHERE l.login_id = %s
        """,
        (login_id,),
        fetchone=True,
    )
    if not row:
        return {
            'login_id': login_id,
            'user_name': f"User #{login_id}",
            'role': 'unknown',
            'facility_name': f"Custodian #{login_id}",
            'station_id': None,
            'lab_id': None,
            'hospital_id': None,
        }

    role = row.get('type') or 'unknown'
    if role == 'police':
        fac_name = row.get('station_name') or row.get('user_name') or 'Police Station'
    elif role == 'lab':
        fac_name = row.get('lab_name') or row.get('user_name') or 'Forensic Laboratory'
    elif role == 'hospital':
        fac_name = row.get('hospital_name') or row.get('user_name') or 'Hospital'
    elif role == 'doctor':
        fac_name = row.get('doc_hospital_name') or row.get('doctor_name') or row.get('user_name') or 'Medical Officer'
    else:
        fac_name = row.get('user_name') or f"Custodian #{login_id}"

    return {
        'login_id': row['login_id'],
        'user_name': row.get('user_name') or f"#{login_id}",
        'role': role,
        'facility_name': fac_name,
        'station_id': row.get('station_id'),
        'lab_id': row.get('lab_id'),
        'hospital_id': row.get('hospital_id') or row.get('doc_hospital_id'),
    }


def resolve_examination_status(report_id: int, db) -> Dict[str, Any]:
    """
    Resolves examination lifecycle state strictly separate from custody status.
    Completing an examination never implies or executes a custody transfer.
    """
    exams = []
    try:
        exams = db.execute_query(
            """
            SELECT examination_id, status, tool_name, tool_version, examiner_id,
                   started_at, completed_at, agency_name
            FROM forensic_examinations
            WHERE report_id = %s
            ORDER BY started_at DESC
            """,
            (report_id,),
            fetchall=True,
        ) or []
    except Exception:
        exams = []

    if exams:
        in_prog = next((e for e in exams if (e.get('status') or '').upper() == 'IN_PROGRESS'), None)
        latest = in_prog or exams[0]
        raw_status = (latest.get('status') or 'IN_PROGRESS').upper()
        status_label_map = {
            'IN_PROGRESS': 'In Progress',
            'COMPLETED': 'Completed',
            'FAILED': 'Failed',
            'CANCELLED': 'Cancelled',
        }
        completed_at = latest.get('completed_at')
        if completed_at and hasattr(completed_at, 'isoformat'):
            completed_at = completed_at.isoformat()
        return {
            'examination_status': status_label_map.get(raw_status, raw_status.title()),
            'examination_status_code': raw_status,
            'latest_examination_id': latest.get('examination_id'),
            'examination_tool': f"{latest.get('tool_name')} v{latest.get('tool_version')}" if latest.get('tool_name') else None,
            'examination_count': len(exams),
            'examination_completed_at': completed_at,
        }

    # Check hospital doctor allocation workflow if no lab forensic_examination exists
    try:
        alloc = db.execute_query(
            """
            SELECT allocated_report_id, status
            FROM allocated_report
            WHERE report_id = %s
            ORDER BY allocated_report_id DESC LIMIT 1
            """,
            (report_id,),
            fetchone=True,
        )
        if alloc:
            st = (alloc.get('status') or '').lower()
            if st == 'verified':
                return {
                    'examination_status': 'Completed',
                    'examination_status_code': 'COMPLETED',
                    'latest_examination_id': f"ALLOC-{alloc['allocated_report_id']}",
                    'examination_tool': 'Clinical Medical Review',
                    'examination_count': 1,
                    'examination_completed_at': None,
                }
            elif st == 'pending':
                return {
                    'examination_status': 'In Progress',
                    'examination_status_code': 'IN_PROGRESS',
                    'latest_examination_id': f"ALLOC-{alloc['allocated_report_id']}",
                    'examination_tool': 'Clinical Medical Review',
                    'examination_count': 1,
                    'examination_completed_at': None,
                }
    except Exception:
        pass

    return {
        'examination_status': 'Not Started',
        'examination_status_code': 'NOT_STARTED',
        'latest_examination_id': None,
        'examination_tool': None,
        'examination_count': 0,
        'examination_completed_at': None,
    }


def resolve_custody_state(
    report: Dict[str, Any],
    db,
    viewer_role: Optional[str] = None,
    viewer_login_id: Optional[int] = None,
    viewer_facility_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Single authoritative custody state evaluator across all dashboards.
    Never writes fake acknowledgments or rewrites historical custody records.
    """
    report_id = int(report['report_id'])
    crime_id = report.get('crime_id')
    report_status = (report.get('status') or 'collected').lower()

    active_transfer = resolve_pending_transfer(report_id, crime_id, db)

    last_accepted = db.execute_query(
        """
        SELECT transfer_id, transfer_code, source_custodian_id, destination_custodian_id,
               destination_station_type, destination_station_id, completed_at
        FROM custody_transfers
        WHERE report_id = %s AND status IN ('ACCEPTED', 'COMPLETED')
        ORDER BY transfer_id DESC LIMIT 1
        """,
        (report_id,),
        fetchone=True,
    )

    any_accepted_row = db.execute_query(
        "SELECT COUNT(*) as c FROM custody_transfers WHERE report_id = %s AND status IN ('ACCEPTED', 'COMPLETED')",
        (report_id,),
        fetchone=True,
    )
    has_any_accepted_transfer = bool(any_accepted_row and any_accepted_row.get('c', 0) > 0)

    # Resolve effective custodian id (report.current_custodian_id is authoritative, fallback only when None)
    effective_custodian_id = report.get('current_custodian_id')
    if not effective_custodian_id and last_accepted and last_accepted.get('destination_custodian_id'):
        effective_custodian_id = last_accepted['destination_custodian_id']
    if not effective_custodian_id:
        col_event = db.execute_query(
            """
            SELECT destination_custodian_id, actor_id
            FROM chain_of_custody
            WHERE report_id = %s AND action_type = 'COLLECTION'
            ORDER BY custody_id ASC LIMIT 1
            """,
            (report_id,),
            fetchone=True,
        )
        if col_event:
            effective_custodian_id = col_event.get('destination_custodian_id') or col_event.get('actor_id')

    custodian_info = resolve_custodian_info(effective_custodian_id, db)
    custodian_role = custodian_info['role']
    custodian_facility = custodian_info['facility_name']

    # Determine whether the viewing facility has previously accepted this exhibit
    ever_accepted_by_viewer = False
    if viewer_role in ('lab', 'hospital', 'police') and (viewer_login_id or viewer_facility_id):
        viewer_accept = db.execute_query(
            """
            SELECT transfer_id FROM custody_transfers
            WHERE report_id = %s
              AND status IN ('ACCEPTED', 'COMPLETED')
              AND (
                  destination_custodian_id = %s
                  OR (destination_station_type = %s AND destination_station_id = %s)
              )
            ORDER BY transfer_id DESC LIMIT 1
            """,
            (report_id, viewer_login_id or -1, viewer_role, viewer_facility_id or -1),
            fetchone=True,
        )
        ever_accepted_by_viewer = bool(viewer_accept)

    is_viewer_custodian = False
    if viewer_login_id and effective_custodian_id == viewer_login_id:
        is_viewer_custodian = True
    elif viewer_facility_id:
        if viewer_role == 'lab' and custodian_role == 'lab' and custodian_info.get('lab_id') == viewer_facility_id:
            is_viewer_custodian = True
        elif viewer_role == 'hospital' and custodian_role in ('hospital', 'doctor') and custodian_info.get('hospital_id') == viewer_facility_id:
            is_viewer_custodian = True
        elif viewer_role == 'police' and custodian_role == 'police' and custodian_info.get('station_id') == viewer_facility_id:
            is_viewer_custodian = True

    # Canonical platform-wide status (identical regardless of viewer)
    is_pending = bool(active_transfer)
    active_transfer_code = active_transfer.get('transfer_code') if active_transfer else None
    transfer_code = last_accepted.get('transfer_code') if last_accepted else None

    if is_pending:
        canonical_status = 'Transfer Pending'
        canonical_code = 'TRANSFER_PENDING'
    elif report_status == 'archived':
        canonical_status = 'Archived'
        canonical_code = 'ARCHIVED'
    elif custodian_role == 'lab':
        canonical_status = 'In Laboratory Custody'
        canonical_code = 'IN_LABORATORY_CUSTODY'
    elif custodian_role in ('hospital', 'doctor'):
        canonical_status = 'In Hospital Custody'
        canonical_code = 'IN_HOSPITAL_CUSTODY'
    elif custodian_role == 'police':
        if has_any_accepted_transfer:
            canonical_status = 'Returned to Police'
            canonical_code = 'RETURNED_TO_POLICE'
        else:
            canonical_status = 'Registered'
            canonical_code = 'REGISTERED'
    else:
        canonical_status = 'Registered'
        canonical_code = 'REGISTERED'

    # Role-contextual custody_status (backward-compatible with existing tests & dashboard workflows)
    if is_pending:
        custody_status = 'Pending Transfer'
    elif report_status == 'archived':
        custody_status = 'Archived'
    elif viewer_role == 'lab':
        if is_viewer_custodian:
            custody_status = 'In Laboratory Custody'
        elif custodian_role == 'police' and (ever_accepted_by_viewer or has_any_accepted_transfer):
            custody_status = 'Returned to Police'
        elif ever_accepted_by_viewer or (custodian_role in ('hospital', 'doctor', 'lab') and has_any_accepted_transfer):
            custody_status = 'Transferred to Another Custodian'
        else:
            custody_status = 'Assigned to Laboratory'
    elif viewer_role == 'police':
        if is_viewer_custodian:
            custody_status = 'In Station Custody'
        elif custodian_role == 'police':
            custody_status = f"In Station Custody ({custodian_facility})"
        else:
            custody_status = f"In Custody ({custodian_facility})"
    elif viewer_role in ('hospital', 'doctor'):
        if is_viewer_custodian:
            custody_status = 'In Hospital Custody'
        elif custodian_role == 'police' and ever_accepted_by_viewer:
            custody_status = 'Returned to Police'
        else:
            custody_status = 'Transferred to Another Custodian'
    else:
        custody_status = canonical_status

    # Authoritative transfer eligibility
    can_initiate_transfer = (
        not is_pending
        and report_status not in ('tampered', 'missing', 'archived')
        and (viewer_role == 'admin' or is_viewer_custodian)
    )

    # Human-readable holder summary
    if is_pending:
        dest_desc = 'Destination Custodian'
        if active_transfer.get('destination_custodian_id'):
            d_info = resolve_custodian_info(active_transfer.get('destination_custodian_id'), db)
            dest_desc = d_info['facility_name']
        elif active_transfer.get('destination_station_type'):
            dest_desc = f"{active_transfer.get('destination_station_type').title()} #{active_transfer.get('destination_station_id')}"
        custody_holder_summary = f"In Transit -> {dest_desc}"
    else:
        custody_holder_summary = f"{custodian_facility} ({custodian_info['user_name']})"

    return {
        'current_custodian_id': effective_custodian_id,
        'custodian_name': custodian_info['user_name'],
        'custodian_role': custodian_role,
        'custodian_facility_name': custodian_facility,
        'custody_holder_summary': custody_holder_summary,
        'custody_status': custody_status,
        'canonical_custody_status': canonical_status,
        'custody_state_code': canonical_code,
        'is_pending_transfer': is_pending,
        'active_transfer_code': active_transfer_code,
        'transfer_code': transfer_code,
        'is_viewer_custodian': is_viewer_custodian,
        'can_initiate_transfer': can_initiate_transfer,
    }


def enrich_evidence_lifecycle(
    report: Dict[str, Any],
    db,
    viewer_role: Optional[str] = None,
    viewer_login_id: Optional[int] = None,
    viewer_facility_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Combines authoritative metadata, custody status, and examination status into a report dictionary.
    """
    custody = resolve_custody_state(
        report=report,
        db=db,
        viewer_role=viewer_role,
        viewer_login_id=viewer_login_id,
        viewer_facility_id=viewer_facility_id,
    )
    meta = resolve_evidence_metadata(
        report_id=int(report['report_id']),
        file_name=report.get('file_name'),
        db=db,
        crime_venue_city=report.get('venue_city'),
        custodian_name_fallback=custody.get('custodian_name'),
    )
    exam = resolve_examination_status(int(report['report_id']), db)
    return {
        **meta,
        **custody,
        **exam,
    }


def enrich_examination_dict_sa(
    exam,
    session,
    viewer_role: Optional[str] = None,
    viewer_login_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    SQLAlchemy-session-safe enrichment of ForensicExamination.to_dict() with
    authoritative evidence name and current custody status (never altering historical data).
    """
    from app.models import CustodyTransfer, Login, PoliceStation, Lab, Hospital, Doctor

    d = exam.to_dict()
    report = exam.report
    if not report:
        return d

    # Resolve friendly evidence_name when COLLECTION ChainOfCustody JSON is missing
    if not d.get('evidence_name') or d.get('evidence_name') == report.file_name:
        transfers = session.query(CustodyTransfer).filter(
            CustodyTransfer.report_id == report.report_id,
            CustodyTransfer.notes.isnot(None)
        ).order_by(CustodyTransfer.transfer_id.asc()).all()
        for t in transfers:
            extracted = _extract_name_from_transfer_notes(t.notes)
            if extracted:
                d['evidence_name'] = extracted
                break

    # Resolve current custody state using the same session
    now = utc_now_naive()
    active_trf = session.query(CustodyTransfer).filter(
        CustodyTransfer.report_id == report.report_id,
        CustodyTransfer.status == 'PENDING',
    ).order_by(CustodyTransfer.transfer_id.desc()).first()

    is_pending = False
    if active_trf:
        exp = active_trf.expires_at
        now_cmp = datetime.datetime.now(datetime.timezone.utc) if (exp and getattr(exp, 'tzinfo', None) is not None) else now
        if exp and exp > now_cmp:
            is_pending = True

    custodian_id = report.current_custodian_id
    custodian_role = 'unassigned'
    custodian_name = 'Unassigned'
    facility_name = 'Unassigned'
    custodian_lab_id = None

    if custodian_id:
        user_row = session.query(Login).filter_by(login_id=custodian_id).first()
        if user_row:
            custodian_name = user_row.user_name
            custodian_role = user_row.type
            if custodian_role == 'police':
                st = session.query(PoliceStation).filter_by(login_id=custodian_id).first()
                facility_name = st.station_name if st else custodian_name
            elif custodian_role == 'lab':
                lb = session.query(Lab).filter_by(login_id=custodian_id).first()
                custodian_lab_id = lb.lab_id if lb else None
                facility_name = lb.name if lb else custodian_name
            elif custodian_role == 'hospital':
                hp = session.query(Hospital).filter_by(login_id=custodian_id).first()
                facility_name = hp.name if hp else custodian_name
            elif custodian_role == 'doctor':
                doc = session.query(Doctor).filter_by(login_id=custodian_id).first()
                if doc and doc.hospital_id:
                    hp = session.query(Hospital).filter_by(hospital_id=doc.hospital_id).first()
                    facility_name = hp.name if hp else doc.name
                else:
                    facility_name = doc.name if doc else custodian_name
            else:
                facility_name = custodian_name

    has_accepted = session.query(CustodyTransfer).filter(
        CustodyTransfer.report_id == report.report_id,
        CustodyTransfer.status.in_(['ACCEPTED', 'COMPLETED'])
    ).first() is not None

    report_status = (report.status or 'collected').lower()
    if is_pending:
        canonical = 'Transfer Pending'
    elif report_status == 'archived':
        canonical = 'Archived'
    elif custodian_role == 'lab':
        canonical = 'In Laboratory Custody'
    elif custodian_role in ('hospital', 'doctor'):
        canonical = 'In Hospital Custody'
    elif custodian_role == 'police':
        canonical = 'Returned to Police' if has_accepted else 'Registered'
    else:
        canonical = 'Registered'

    custody_display = canonical
    if viewer_role == 'lab' and not is_pending and report_status != 'archived':
        viewer_lab = session.query(Lab).filter_by(login_id=viewer_login_id).first() if viewer_login_id else None
        is_this_lab = (
            custodian_role == 'lab'
            and ((viewer_login_id and custodian_id == viewer_login_id) or (viewer_lab and custodian_lab_id == viewer_lab.lab_id))
        )
        if is_this_lab:
            custody_display = 'In Laboratory Custody'
        elif custodian_role == 'police' and has_accepted:
            custody_display = 'Returned to Police'
        elif has_accepted:
            custody_display = 'Transferred to Another Custodian'
        else:
            custody_display = 'Assigned to Laboratory'
    elif is_pending:
        custody_display = 'Pending Transfer'

    d['current_custodian_id'] = custodian_id
    d['custodian_name'] = custodian_name
    d['custodian_role'] = custodian_role
    d['custodian_facility_name'] = facility_name
    d['custody_holder_summary'] = f"{facility_name} ({custodian_name})" if custodian_id else 'Unassigned'
    d['custody_status'] = custody_display
    d['canonical_custody_status'] = canonical
    d['is_pending_transfer'] = is_pending
    return d
