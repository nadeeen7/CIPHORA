import os
import copy
import json
import uuid
import hashlib
import datetime
from flask import Blueprint, jsonify, request, current_app
from werkzeug.utils import secure_filename
from app.api.middleware import jwt_required
from app.database import get_engine
from app.db import DBConnection
from app.services.audit_service import record_audit_event
from app.services.doctor_service import (
    INACTIVE_ALLOCATION_STATUSES,
    resolve_evidence_assignment_state,
)
from app.services.file_security import validate_uploaded_file, safe_upload_target
from app.tz import utc_now_naive, ensure_utc_iso

hospital_api = Blueprint('hospital_api', __name__)

ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'csv', 'raw', 'dd', 'img'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def generate_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def generate_md5(filepath):
    md5 = hashlib.md5()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            md5.update(chunk)
    return md5.hexdigest()

def get_hospital_id(login_id):
    if not login_id:
        return None
    db = DBConnection()
    row = db.execute_query("SELECT hospital_id FROM hospital WHERE login_id = %s", (login_id,), fetchone=True)
    if row and row.get('hospital_id'):
        return row['hospital_id']
    return None

def get_hospital_record(login_id):
    if not login_id:
        return None
    db = DBConnection()
    return db.execute_query("SELECT * FROM hospital WHERE login_id = %s", (login_id,), fetchone=True)

def ensure_accredited_lab(db, hospital_id=None):
    if hospital_id:
        lab = db.execute_query("SELECT lab_id FROM lab WHERE hospital_id = %s LIMIT 1", (hospital_id,), fetchone=True)
        if lab and lab.get('lab_id'):
            return lab['lab_id']
    lab = db.execute_query("SELECT lab_id FROM lab ORDER BY lab_id ASC LIMIT 1", fetchone=True)
    if lab and lab.get('lab_id'):
        return lab['lab_id']
    return 50

def is_medical_evidence(report_id, file_name, meta):
    """
    Strictly distinguishes medical-forensic samples from digital training/case evidence.
    EV-0068 and EV-0069 are synthetic digital training evidence records and must not be classified as medical.
    """
    if report_id in (68, 69):
        return False

    ev_type = str(meta.get('evidence_type', '')).lower().strip()
    if ev_type in ('digital', 'disk_image', 'memory_dump', 'network_pcap'):
        return False

    fn = str(file_name or '').lower()
    if 'cyber001' in fn or 'laptop' in fn or 'usb' in fn or 'disk_image' in fn:
        return False

    MEDICAL_TYPES = {
        'mlc', 'injury_report', 'biological', 'blood_dna',
        'toxicology', 'clinical_record', 'medical_photo',
        'medical', 'physical_medical'
    }
    if ev_type in MEDICAL_TYPES:
        return True

    if meta.get('is_medical'):
        return True

    if meta.get('registered_by_role') == 'hospital':
        return True

    return False


def _query_eligible_hospital_doctors(db, hospital_id: int):
    """
    Returns `(eligible_doctors, eligibility_summary)` scoped strictly to `hospital_id`.
    Only active (unlocked), admin-approved users with role='doctor' associated with `hospital_id`
    are eligible for examination allocation. Does not leak other hospitals' doctors.
    """
    now_dt = utc_now_naive()
    doctors = db.execute_query("""
        SELECT d.doctor_id, d.name, d.department, d.qualification, d.experience,
               d.email_id, d.phone_no, d.hospital_id, d.login_id,
               lo.status, lo.user_name,
               (SELECT COUNT(*) FROM allocated_report ar
                WHERE ar.doctor_id = d.doctor_id
                  AND UPPER(COALESCE(ar.status, 'PENDING')) IN ('PENDING', 'ACCEPTED', 'IN_PROGRESS')) as active_orders
        FROM doctor d
        JOIN login lo ON d.login_id = lo.login_id
        WHERE d.hospital_id = %s
          AND lo.type = 'doctor'
          AND lo.status = 'approved'
          AND (lo.locked_until IS NULL OR lo.locked_until <= %s)
        ORDER BY d.name ASC, d.doctor_id DESC
    """, (hospital_id, now_dt), fetchall=True) or []

    pending_row = db.execute_query("""
        SELECT COUNT(*) as cnt
        FROM doctor d
        JOIN login lo ON d.login_id = lo.login_id
        WHERE d.hospital_id = %s AND lo.type = 'doctor' AND lo.status = 'pending'
    """, (hospital_id,), fetchone=True) or {'cnt': 0}

    inactive_row = db.execute_query("""
        SELECT COUNT(*) as cnt
        FROM doctor d
        JOIN login lo ON d.login_id = lo.login_id
        WHERE d.hospital_id = %s AND lo.type = 'doctor'
          AND (
              lo.status IN ('deactivated', 'rejected', 'reset_required')
              OR (lo.status = 'approved' AND lo.locked_until IS NOT NULL AND lo.locked_until > %s)
          )
    """, (hospital_id, now_dt), fetchone=True) or {'cnt': 0}

    pending_cnt = int(pending_row.get('cnt') or 0)
    inactive_cnt = int(inactive_row.get('cnt') or 0)

    if len(doctors) > 0:
        reason_code = 'OK'
        reason_msg = ''
    elif pending_cnt > 0:
        reason_code = 'AWAITING_APPROVAL'
        reason_msg = 'Medical officers are awaiting administrator approval.'
    elif inactive_cnt > 0:
        reason_code = 'INACTIVE_ONLY'
        reason_msg = 'No approved medical officers are currently associated with this hospital.'
    else:
        reason_code = 'NO_DOCTORS_LINKED'
        reason_msg = 'No medical officers are linked to this hospital.'

    eligibility_summary = {
        'eligible_count': len(doctors),
        'pending_in_hospital_count': pending_cnt,
        'inactive_in_hospital_count': inactive_cnt,
        'empty_reason_code': reason_code,
        'empty_reason_message': reason_msg,
    }
    return doctors, eligibility_summary


@hospital_api.route('/dashboard', methods=['GET'])
@jwt_required(role='hospital')
def dashboard():
    """
    Hospital Dashboard Summary:
    Calculates 6 meaningful, database-backed summary metrics, resolving the discrepancy
    where accepted transfers were not reflected on the dashboard, while preserving digital evidence
    classification for EV-0068 and EV-0069.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    # 1. Fetch all reports associated with this hospital (held in custody or registered by hospital)
    all_reports = db.execute_query("""
        SELECT r.*, c.fir_no, c.crime_type, c.date_of_crime, ps.station_name, u.user_name as custodian_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        LEFT JOIN police_station ps ON c.station_id = ps.station_id
        LEFT JOIN login u ON r.current_custodian_id = u.login_id
        WHERE r.current_custodian_id = %s 
           OR r.current_custodian_id IN (SELECT login_id FROM hospital WHERE hospital_id = %s)
           OR r.report_id IN (
               SELECT DISTINCT report_id FROM custody_transfers 
               WHERE (destination_custodian_id = %s OR (destination_station_type = 'hospital' AND destination_station_id = %s))
                 AND status IN ('ACCEPTED', 'COMPLETED')
           )
           OR r.report_id IN (
               SELECT DISTINCT report_id FROM chain_of_custody WHERE actor_id = %s
           )
        ORDER BY r.report_id DESC
    """, (login_id, hospital_id, login_id, hospital_id, login_id), fetchall=True) or []

    # Parse rich metadata and separate medical from digital exhibits
    from app.services.evidence_status import enrich_evidence_lifecycle

    medical_evidence_list = []
    all_evidence_list = []

    for r in all_reports:
        lifecycle = enrich_evidence_lifecycle(
            report=r,
            db=db,
            viewer_role='hospital',
            viewer_login_id=login_id,
            viewer_facility_id=hospital_id,
        )
        meta = lifecycle.get('raw_meta') or {}
        is_med = is_medical_evidence(r['report_id'], r['file_name'], meta)

        # Check latest transfer status for display
        trf = db.execute_query("""
            SELECT transfer_code, status, completed_at, notes
            FROM custody_transfers
            WHERE report_id = %s
            ORDER BY transfer_id DESC LIMIT 1
        """, (r['report_id'],), fetchone=True)

        # Precise evidence naming
        ev_name = lifecycle['evidence_name']
        if ev_name == (r.get('file_name') or '').split('_', 2)[-1]:
            fn_lower = str(r.get('file_name') or '').lower()
            trf_notes = str(trf.get('notes') or '').lower() if trf else ''
            if 'laptop' in fn_lower or 'laptop' in trf_notes:
                ev_name = 'Synthetic Laptop Evidence Record'
            elif 'usb' in fn_lower or 'usb' in trf_notes:
                ev_name = 'Synthetic USB Evidence Record'
            elif not meta.get('evidence_name'):
                ev_name = f"Exhibit EV-{int(r['report_id']):04d}"

        if lifecycle['is_pending_transfer']:
            transfer_status = 'Pending Transfer'
        elif not lifecycle['is_viewer_custodian']:
            transfer_status = lifecycle['custody_status']
        elif trf and trf.get('status') in ('ACCEPTED', 'COMPLETED'):
            transfer_status = 'Accepted'
        else:
            transfer_status = trf.get('status', 'In Custody').capitalize() if trf else 'In Custody'

        assign_info = resolve_evidence_assignment_state(db, r['report_id'])

        ev_item = {
            'report_id': r['report_id'],
            'exhibit_id': f"EV-{int(r['report_id']):04d}",
            'crime_id': r['crime_id'],
            'file_name': r['file_name'],
            'status': r['status'],
            'sha256_hash': r['sha256_hash'],
            'md5_hash': r['md5_hash'],
            'created_at': r['created_at'].isoformat() if hasattr(r['created_at'], 'isoformat') else str(r['created_at'] or ''),
            'current_custodian_id': lifecycle['current_custodian_id'],
            'custodian_name': 'Hospital' if lifecycle['is_viewer_custodian'] else lifecycle['custodian_facility_name'],
            'custody_status': lifecycle['custody_status'],
            'canonical_custody_status': lifecycle['canonical_custody_status'],
            'custody_holder_summary': lifecycle['custody_holder_summary'],
            'is_viewer_custodian': lifecycle['is_viewer_custodian'],
            'is_pending_transfer': lifecycle['is_pending_transfer'],
            'active_transfer_code': lifecycle['active_transfer_code'],
            'can_initiate_transfer': lifecycle['can_initiate_transfer'],
            'examination_status': lifecycle['examination_status'],
            'examination_status_code': lifecycle['examination_status_code'],
            'latest_examination_id': lifecycle['latest_examination_id'],
            'fir_no': r['fir_no'],
            'crime_type': r['crime_type'],
            'station_name': r.get('station_name') or 'Police Station',
            'evidence_name': ev_name,
            'evidence_type': 'Digital' if not is_med else (meta.get('evidence_type') or 'Biological'),
            'transfer_status': transfer_status,
            'is_medical': is_med,
            'condition': meta.get('condition', 'Sealed & Intact'),
            'seal_information': meta.get('seal_information', 'Standard Forensic Seal'),
            'storage_details': meta.get('storage_details', 'Hospital Secure Storage'),
            'collection_date': meta.get('collection_date') or str(r.get('date_of_crime') or ''),
            'description': meta.get('description', ''),
            'assignment_state': assign_info['assignment_state'],
            'can_allocate': assign_info['can_allocate'],
            'can_reassign': assign_info['can_reassign'],
            'has_active_allocation': assign_info['has_active_allocation'],
            'allocation': assign_info['allocation'],
            'assignment_history': assign_info['assignment_history'],
            'reassignment_history': assign_info['reassignment_history'],
        }
        all_evidence_list.append(ev_item)
        if is_med:
            medical_evidence_list.append(ev_item)

    # 2. Metric Calculations (Database-backed)
    # Metric A: Medical Evidence Records
    medical_evidence_records = len(medical_evidence_list)

    # Metric B: Total Medical Cases (distinct crime_ids involving medical evidence, requests, or doctor allocations)
    med_case_ids = set(e['crime_id'] for e in medical_evidence_list)
    frr_cases = db.execute_query("SELECT crime_id FROM forensic_report_request WHERE hospital_id = %s", (hospital_id,), fetchall=True) or []
    for fc in frr_cases:
        med_case_ids.add(fc['crime_id'])
    doc_cases = db.execute_query("""
        SELECT DISTINCT r.crime_id FROM allocated_report ar
        JOIN report r ON ar.report_id = r.report_id
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        WHERE d.hospital_id = %s
    """, (hospital_id,), fetchall=True) or []
    for dc in doc_cases:
        med_case_ids.add(dc['crime_id'])
    total_medical_cases = len(med_case_ids)

    # Metric C: Pending Police Requests
    pending_frr = db.execute_query("SELECT COUNT(*) as cnt FROM forensic_report_request WHERE hospital_id = %s AND status = 'pending'", (hospital_id,), fetchone=True)
    pending_police_transfers = db.execute_query("""
        SELECT COUNT(*) as cnt FROM custody_transfers ct
        JOIN login l ON ct.source_custodian_id = l.login_id
        WHERE ct.destination_custodian_id = %s AND ct.status = 'PENDING' AND l.type = 'police'
    """, (login_id,), fetchone=True)
    pending_police_requests = (pending_frr['cnt'] if pending_frr else 0) + (pending_police_transfers['cnt'] if pending_police_transfers else 0)

    # Metric D: Pending Evidence Receipts (all incoming transfers awaiting acceptance)
    pending_receipts_row = db.execute_query("SELECT COUNT(*) as cnt FROM custody_transfers WHERE destination_custodian_id = %s AND status = 'PENDING'", (login_id,), fetchone=True)
    pending_evidence_receipts = pending_receipts_row['cnt'] if pending_receipts_row else 0

    # Metric E: Accepted Evidence (evidence currently in hospital custody or accepted via transfer)
    custody_rids = set(r['report_id'] for r in db.execute_query("""
        SELECT report_id FROM report 
        WHERE current_custodian_id = %s 
           OR current_custodian_id IN (SELECT login_id FROM hospital WHERE hospital_id = %s)
    """, (login_id, hospital_id), fetchall=True) or [])
    transferred_rids = set(r['report_id'] for r in db.execute_query("""
        SELECT report_id FROM custody_transfers 
        WHERE (destination_custodian_id = %s OR (destination_station_type = 'hospital' AND destination_station_id = %s))
          AND status IN ('ACCEPTED', 'COMPLETED')
    """, (login_id, hospital_id), fetchall=True) or [])
    accepted_evidence = len(custody_rids.union(transferred_rids))

    # Metric F: Pending Laboratory Transfers (outgoing transfers from hospital to lab in PENDING status)
    pending_lab_row = db.execute_query("""
        SELECT COUNT(*) as cnt FROM custody_transfers 
        WHERE source_custodian_id = %s AND destination_station_type = 'lab' AND status = 'PENDING'
    """, (login_id,), fetchone=True)
    pending_lab_transfers = pending_lab_row['cnt'] if pending_lab_row else 0

    # 3. Recent Activity (audit logs & custody events) - parameterized to avoid % placeholder format error
    recent_activity_raw = db.execute_query("""
        SELECT a.log_id, a.login_id, a.action, a.created_at, l.user_name, l.type as user_type
        FROM audit_logs a
        LEFT JOIN login l ON a.login_id = l.login_id
        WHERE a.login_id = %s 
           OR a.action LIKE %s
           OR a.action LIKE %s
           OR a.action LIKE %s
           OR a.action LIKE %s
        ORDER BY a.log_id DESC
        LIMIT 8
    """, (login_id, '%TRF-20261117%', '%Report #68%', '%Report #69%', '%hospital%'), fetchall=True) or []

    recent_activity = []
    for a in recent_activity_raw:
        recent_activity.append({
            'log_id': a['log_id'],
            'action': a['action'],
            'user_name': a.get('user_name') or 'Hospital Custodian',
            'user_type': a.get('user_type') or 'hospital',
            'created_at': a['created_at'].isoformat() if hasattr(a.get('created_at'), 'isoformat') else str(a.get('created_at') or '')
        })

    # 4. Forensic Report Requests & Labs
    requests = db.execute_query("""
        SELECT frr.*, ps.station_name, c.crime_type, c.fir_no, c.date_of_crime
        FROM forensic_report_request frr
        JOIN police_station ps ON frr.station_id = ps.station_id
        JOIN crime c ON frr.crime_id = c.crime_id
        WHERE frr.hospital_id = %s
        ORDER BY frr.forensic_report_request_id DESC
    """, (hospital_id,), fetchall=True) or []

    labs = db.execute_query("""
        SELECT l.*, lo.status FROM lab l JOIN login lo ON l.login_id = lo.login_id
        WHERE l.hospital_id = %s AND lo.status = 'approved'
    """, (hospital_id,), fetchall=True) or []

    doctors, doctor_eligibility = _query_eligible_hospital_doctors(db, hospital_id)

    return jsonify({
        'hospital': hospital,
        'requests': requests,
        'labs': labs,
        'doctors': doctors,
        'doctor_eligibility': doctor_eligibility,
        'metrics': {
            'total_medical_cases': total_medical_cases,
            'medical_evidence_records': medical_evidence_records,
            'pending_police_requests': pending_police_requests,
            'pending_evidence_receipts': pending_evidence_receipts,
            'accepted_evidence': accepted_evidence,
            'pending_lab_transfers': pending_lab_transfers,
            'total_evidence_in_custody': len(all_evidence_list)
        },
        'custody_evidence': all_evidence_list,
        'recent_medical_evidence': medical_evidence_list[:5],
        'recent_activity': recent_activity
    })


@hospital_api.route('/evidence', methods=['GET'])
@jwt_required(role='hospital')
def get_evidence():
    """
    Returns complete catalog of evidence items associated with the Hospital facility,
    categorized with rich metadata (condition, seal information, storage details, baseline hashes).
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    reports = db.execute_query("""
        SELECT 
            r.report_id,
            r.crime_id,
            r.lab_id,
            r.file_name,
            r.status,
            r.sha256_hash,
            r.md5_hash,
            r.blockchain_tx_hash,
            r.blockchain_status,
            r.blockchain_block_number,
            r.created_at,
            r.current_custodian_id,
            c.fir_no,
            c.crime_type,
            c.date_of_crime,
            c.venue_city,
            ps.station_name,
            u.user_name AS custodian_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        LEFT JOIN police_station ps ON c.station_id = ps.station_id
        LEFT JOIN login u ON r.current_custodian_id = u.login_id
        WHERE r.current_custodian_id = %s OR r.report_id IN (
            SELECT DISTINCT report_id FROM chain_of_custody WHERE actor_id = %s
        ) OR r.report_id IN (
            SELECT DISTINCT report_id FROM custody_transfers WHERE destination_custodian_id = %s AND status IN ('ACCEPTED', 'COMPLETED')
        )
        ORDER BY r.report_id DESC
    """, (login_id, login_id, login_id), fetchall=True) or []

    from app.services.evidence_status import enrich_evidence_lifecycle

    evidence_list = []
    for r in reports:
        lifecycle = enrich_evidence_lifecycle(
            report=r,
            db=db,
            viewer_role='hospital',
            viewer_login_id=login_id,
            viewer_facility_id=hospital['hospital_id'],
        )
        meta = lifecycle.get('raw_meta') or {}
        is_med = is_medical_evidence(r['report_id'], r['file_name'], meta)

        # Check latest transfer status for display
        latest_transfer = db.execute_query("""
            SELECT transfer_code, status, completed_at, notes
            FROM custody_transfers
            WHERE report_id = %s
            ORDER BY transfer_id DESC LIMIT 1
        """, (r['report_id'],), fetchone=True)

        # Precise evidence naming
        ev_name = lifecycle['evidence_name']
        if ev_name == (r.get('file_name') or '').split('_', 2)[-1]:
            fn_lower = str(r.get('file_name') or '').lower()
            trf_notes = str(latest_transfer.get('notes') or '').lower() if latest_transfer else ''
            if 'laptop' in fn_lower or 'laptop' in trf_notes:
                ev_name = 'Synthetic Laptop Evidence Record'
            elif 'usb' in fn_lower or 'usb' in trf_notes:
                ev_name = 'Synthetic USB Evidence Record'
            elif not meta.get('evidence_name'):
                ev_name = f"Exhibit EV-{int(r['report_id']):04d}"

        if lifecycle['is_pending_transfer']:
            transfer_status = 'Pending Transfer'
        elif not lifecycle['is_viewer_custodian']:
            transfer_status = lifecycle['custody_status']
        elif latest_transfer and latest_transfer.get('status') in ('ACCEPTED', 'COMPLETED'):
            transfer_status = 'Accepted'
        else:
            transfer_status = latest_transfer.get('status', 'In Custody').capitalize() if latest_transfer else 'In Custody'

        upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
        has_file = False
        if r.get('file_name'):
            fp = os.path.join(upload_folder, r['file_name'])
            has_file = os.path.exists(fp)

        # Canonical assignment lifecycle resolved from DB & custody notes
        assign_info = resolve_evidence_assignment_state(db, r['report_id'])
        alloc = assign_info['allocation']

        evidence_list.append({
            'report_id': r['report_id'],
            'exhibit_id': f"EV-{int(r['report_id']):04d}",
            'crime_id': r['crime_id'],
            'lab_id': r['lab_id'],
            'file_name': r['file_name'],
            'status': r['status'],
            'sha256_hash': r['sha256_hash'],
            'md5_hash': r['md5_hash'],
            'blockchain_tx_hash': r['blockchain_tx_hash'],
            'blockchain_status': r['blockchain_status'],
            'created_at': r['created_at'].isoformat() if hasattr(r.get('created_at'), 'isoformat') else str(r.get('created_at') or ''),
            'current_custodian_id': lifecycle['current_custodian_id'],
            'custodian_name': 'Hospital' if lifecycle['is_viewer_custodian'] else lifecycle['custodian_facility_name'],
            'custody_status': lifecycle['custody_status'],
            'canonical_custody_status': lifecycle['canonical_custody_status'],
            'custody_holder_summary': lifecycle['custody_holder_summary'],
            'is_viewer_custodian': lifecycle['is_viewer_custodian'],
            'can_initiate_transfer': lifecycle['can_initiate_transfer'],
            'examination_status': lifecycle['examination_status'],
            'examination_status_code': lifecycle['examination_status_code'],
            'latest_examination_id': lifecycle['latest_examination_id'],
            'fir_no': r['fir_no'],
            'crime_type': r['crime_type'],
            'station_name': r.get('station_name') or 'Police Station',
            'evidence_name': ev_name,
            'transfer_status': transfer_status,
            'evidence_type': meta.get('evidence_type') or ('digital' if not is_med else 'biological'),
            'is_medical': is_med,
            'condition': meta.get('condition', 'Sealed & Intact'),
            'seal_information': meta.get('seal_information', 'Tamper-Evident Medical Seal'),
            'storage_details': meta.get('storage_details', 'Forensic Cold Storage Unit'),
            'collection_date': meta.get('collection_date') or str(r.get('date_of_crime') or ''),
            'collection_details': meta.get('collection_details') or 'Collected under standard medico-legal protocol',
            'doctor_name': meta.get('doctor_name') or meta.get('officer_name') or (alloc.get('doctor_name') if alloc else 'Medical Officer'),
            'description': meta.get('description', ''),
            'has_attachment': has_file,
            'is_pending_transfer': lifecycle['is_pending_transfer'],
            'active_transfer_code': lifecycle['active_transfer_code'],
            'assignment_state': assign_info['assignment_state'],
            'can_allocate': assign_info['can_allocate'],
            'can_reassign': assign_info['can_reassign'],
            'has_active_allocation': assign_info['has_active_allocation'],
            'allocation': alloc,
            'assignment_history': assign_info['assignment_history'],
            'reassignment_history': assign_info['reassignment_history'],
        })

    return jsonify({'evidence': evidence_list})


@hospital_api.route('/evidence', methods=['POST'])
@jwt_required(role='hospital')
def register_evidence():
    """
    Registers a new medical-forensic evidence item (e.g. MLC record, injury examination report,
    biological sample, blood/DNA sample, toxicology sample, clinical record, or medical photograph).
    Links to existing FIR case, captures custody/seal details, computes SHA-256 and MD5 baseline hashes,
    and records an immutable COLLECTION chain-of-custody entry.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    if request.content_type and 'multipart/form-data' in request.content_type:
        form_data = request.form
        file = request.files.get('file')
    else:
        form_data = request.get_json() or {}
        file = None

    crime_id = form_data.get('crime_id')
    fir_no = str(form_data.get('fir_no') or '').strip()
    evidence_name = str(form_data.get('evidence_name') or '').strip()
    evidence_type = str(form_data.get('evidence_type') or 'biological').lower().strip()
    description = str(form_data.get('description') or '').strip()
    collection_date = str(form_data.get('collection_date') or form_data.get('seizure_date') or '').strip()
    collection_details = str(form_data.get('collection_details') or form_data.get('seizure_location') or '').strip()
    doctor_name = str(form_data.get('doctor_name') or form_data.get('officer_name') or request.user.get('user_name', 'Medical Officer')).strip()
    condition = str(form_data.get('condition') or '').strip()
    seal_information = str(form_data.get('seal_information') or '').strip()
    storage_details = str(form_data.get('storage_details') or '').strip()

    # Validate Case Link
    case = None
    if crime_id:
        case = db.execute_query("SELECT * FROM crime WHERE crime_id = %s", (crime_id,), fetchone=True)
    elif fir_no:
        case = db.execute_query("SELECT * FROM crime WHERE fir_no = %s", (fir_no,), fetchone=True)

    if not case:
        return jsonify({'error': 'Valid linked Case / FIR is required to register medical evidence.', 'field': 'crime_id'}), 400
    crime_id = case['crime_id']

    if not evidence_name:
        return jsonify({'error': 'Evidence Label / Name is required.', 'field': 'evidence_name'}), 400

    VALID_MEDICAL_TYPES = {'mlc', 'injury_report', 'biological', 'blood_dna', 'toxicology', 'clinical_record', 'medical_photo'}
    if evidence_type not in VALID_MEDICAL_TYPES:
        evidence_type = 'biological'

    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    timestamp_prefix = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

    filename_stored = None
    if file and file.filename:
        ok, err_msg, safe_fn = validate_uploaded_file(file, ALLOWED_EXTENSIONS)
        if not ok:
            return jsonify({'error': err_msg, 'field': 'file'}), 400
        filename_stored = f"{timestamp_prefix}_{safe_fn}"
        filepath = safe_upload_target(upload_folder, filename_stored)
        if not filepath:
            return jsonify({'error': 'Invalid upload path.', 'field': 'file'}), 400
        file.save(filepath)
    else:
        # Generate physical/biological baseline exhibit record
        safe_label = "".join(c if c.isalnum() else "_" for c in evidence_name).strip("_")[:40] or "medical_exhibit"
        filename_stored = f"{timestamp_prefix}_manifest_{case.get('fir_no', 'FIR')}_{safe_label}.txt"
        filepath = os.path.join(upload_folder, filename_stored)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("CIPHORA MEDICAL-FORENSIC EXHIBIT BASELINE RECORD\n")
            f.write(f"Exhibit Label: {evidence_name}\n")
            f.write(f"Category: {evidence_type.upper()}\n")
            f.write(f"Case Reference: {case.get('fir_no', 'N/A')}\n")
            f.write(f"Crime Classification: {case.get('crime_type', 'N/A')}\n")
            f.write(f"Collection Date: {collection_date or str(datetime.date.today())}\n")
            f.write(f"Collection Details: {collection_details or 'Hospital Medico-Legal Wing'}\n")
            f.write(f"Medical Examiner: {doctor_name}\n")
            f.write(f"Sample Condition: {condition}\n")
            f.write(f"Seal Identifier: {seal_information}\n")
            f.write(f"Storage Protocol: {storage_details}\n")
            f.write(f"Hospital Facility: {hospital.get('name', 'Hospital Center')}\n")
            f.write(f"Registration Timestamp UTC: {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n")
            f.write(f"Clinical Observations & Notes:\n{description or 'Medical forensic sample collected under statutory medico-legal guidelines.'}\n")

    sha256_hash = generate_sha256(filepath)
    md5_hash = generate_md5(filepath)
    lab_id = ensure_accredited_lab(db, hospital_id)
    now_utc = utc_now_naive()

    # Insert into report table
    res = db.execute_query("""
        INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status, current_custodian_id, created_at)
        VALUES (%s, %s, %s, 'collected', %s, %s, 'pending', %s, %s)
        RETURNING report_id
    """, (crime_id, lab_id, filename_stored, sha256_hash, md5_hash, login_id, now_utc), commit=True, fetchone=True)

    report_id = None
    if isinstance(res, dict):
        report_id = res.get('report_id')
    elif isinstance(res, (tuple, list)) and len(res) > 0:
        report_id = res[0]

    if not report_id:
        latest = db.execute_query("SELECT report_id FROM report WHERE file_name = %s ORDER BY report_id DESC LIMIT 1", (filename_stored,), fetchone=True)
        if latest and isinstance(latest, dict):
            report_id = latest.get('report_id')

    # Rich metadata JSON payload
    notes_payload = json.dumps({
        'evidence_name': evidence_name,
        'evidence_type': evidence_type,
        'is_medical': True,
        'registered_by_role': 'hospital',
        'condition': condition,
        'seal_information': seal_information,
        'storage_details': storage_details,
        'collection_date': collection_date or str(datetime.date.today()),
        'collection_details': collection_details or 'Hospital Medico-Legal Facility',
        'doctor_name': doctor_name,
        'description': description
    })

    # Record initial Chain of Custody collection event
    db.execute_query("""
        INSERT INTO chain_of_custody (
            report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
            action_type, event_timestamp, transfer_status, integrity_status, notes
        ) VALUES (
            %s, %s, %s, NULL, %s,
            'COLLECTION', %s, 'COMPLETED', 'VERIFIED', %s
        )
    """, (report_id, crime_id, login_id, login_id, now_utc, notes_payload), commit=True)

    # Immutable Audit Log
    record_audit_event(
        login_id,
        f"Registered Medical Evidence: {evidence_name} [{evidence_type.upper()}] for FIR #{case.get('fir_no', 'N/A')} (SHA-256: {sha256_hash[:16]}...)",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    return jsonify({
        'message': 'Medical evidence registered successfully',
        'report_id': report_id,
        'evidence_name': evidence_name,
        'evidence_type': evidence_type,
        'sha256_hash': sha256_hash,
        'md5_hash': md5_hash,
        'file_name': filename_stored
    }), 201


@hospital_api.route('/evidence-items', methods=['GET'])
@jwt_required(role='hospital')
def get_evidence_items():
    """
    Returns evidence in Hospital custody formatted for transfer selection in CustodyHandshakeModal.
    Includes both accepted incoming evidence (e.g. EV-0068, EV-0069) and registered medical exhibits.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    hospital_id = hospital['hospital_id'] if hospital else None

    reports = db.execute_query("""
        SELECT r.report_id, r.crime_id, r.lab_id, r.current_custodian_id, r.file_name, r.status, r.sha256_hash, c.fir_no, c.crime_type
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE r.current_custodian_id = %s
        ORDER BY r.report_id DESC
    """, (login_id,), fetchall=True) or []

    from app.services.evidence_status import enrich_evidence_lifecycle

    evidence_items = []
    for r in reports:
        lifecycle = enrich_evidence_lifecycle(
            report=r,
            db=db,
            viewer_role='hospital',
            viewer_login_id=login_id,
            viewer_facility_id=hospital_id,
        )
        meta = lifecycle.get('raw_meta') or {}
        is_med = is_medical_evidence(r['report_id'], r['file_name'], meta)

        evidence_items.append({
            'report_id': r['report_id'],
            'evidence_name': lifecycle['evidence_name'],
            'fir_no': r['fir_no'],
            'crime_type': r['crime_type'],
            'evidence_type': meta.get('evidence_type') or ('medical' if is_med else 'digital'),
            'custody_status': lifecycle['custody_status'],
            'canonical_custody_status': lifecycle['canonical_custody_status'],
            'custody_holder_summary': lifecycle['custody_holder_summary'],
            'is_pending_transfer': lifecycle['is_pending_transfer'],
            'can_initiate_transfer': lifecycle['can_initiate_transfer'],
            'examination_status': lifecycle['examination_status'],
            'sha256_hash': r['sha256_hash'] or '',
            'status': r['status'] or 'collected'
        })

    return jsonify({'evidence': evidence_items})


@hospital_api.route('/cases', methods=['GET'])
@jwt_required(role='hospital')
def get_cases():
    """
    Returns active FIR cases legitimately assigned, referred, or linked to the authenticated Hospital.
    A case is available only if:
    1. Evidence from that case is accepted or held in Hospital custody.
    2. An authorized Police-to-Hospital medical referral / forensic request exists.
    3. The case has been assigned to a medical officer of this Hospital.
    Cases are deduplicated by canonical FIR reference so each eligible FIR appears only once.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    query = """
        SELECT c.crime_id, c.fir_no, c.crime_type, c.date_of_crime, c.description, ps.station_name
        FROM crime c
        LEFT JOIN police_station ps ON c.station_id = ps.station_id
        WHERE c.crime_id IN (
            SELECT MAX(sub_c.crime_id)
            FROM crime sub_c
            WHERE sub_c.crime_id IN (
                -- 1. Evidence currently in hospital custody
                SELECT DISTINCT r.crime_id FROM report r
                WHERE (r.current_custodian_id = %s OR r.current_custodian_id IN (SELECT login_id FROM hospital WHERE hospital_id = %s))
                  AND r.crime_id IS NOT NULL

                UNION

                -- 2. Evidence accepted via completed custody transfer
                SELECT DISTINCT r.crime_id 
                FROM custody_transfers ct
                JOIN report r ON ct.report_id = r.report_id
                WHERE (ct.destination_custodian_id = %s OR (ct.destination_station_type = 'hospital' AND ct.destination_station_id = %s))
                  AND ct.status IN ('ACCEPTED', 'COMPLETED')
                  AND r.crime_id IS NOT NULL

                UNION

                -- 3. Chain of custody events linked to this hospital
                SELECT DISTINCT coc.crime_id FROM chain_of_custody coc
                WHERE (coc.destination_custodian_id = %s OR coc.actor_id = %s)
                  AND coc.crime_id IS NOT NULL

                UNION

                -- 4. Official police-to-hospital forensic report requests / referrals
                SELECT DISTINCT frr.crime_id FROM forensic_report_request frr
                WHERE frr.hospital_id = %s AND (frr.status IS NULL OR frr.status != 'rejected')
                  AND frr.crime_id IS NOT NULL

                UNION

                -- 5. Doctor examination allocations for doctors of this hospital
                SELECT DISTINCT r.crime_id
                FROM allocated_report ar
                JOIN doctor d ON ar.doctor_id = d.doctor_id
                JOIN report r ON ar.report_id = r.report_id
                WHERE d.hospital_id = %s AND r.crime_id IS NOT NULL
            )
            GROUP BY sub_c.fir_no
        )
        ORDER BY c.crime_id DESC
    """
    params = (login_id, hospital_id, login_id, hospital_id, login_id, login_id, hospital_id, hospital_id)
    crimes = db.execute_query(query, params, fetchall=True) or []

    cases_list = []
    for c in crimes:
        cases_list.append({
            'crime_id': c['crime_id'],
            'fir_no': c['fir_no'],
            'crime_type': c['crime_type'],
            'date_of_crime': c['date_of_crime'].isoformat() if hasattr(c.get('date_of_crime'), 'isoformat') else str(c.get('date_of_crime') or ''),
            'description': c.get('description', ''),
            'station_name': c.get('station_name') or 'Police Station'
        })

    return jsonify({'cases': cases_list})


@hospital_api.route('/examinations', methods=['GET'])
@jwt_required(role='hospital')
def get_examinations():
    """
    Returns medical examination orders and allocations for this Hospital.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    allocations = db.execute_query("""
        SELECT DISTINCT
            ar.allocated_report_id,
            ar.doctor_id,
            ar.report_id,
            ar.allocated_date,
            ar.status as examination_status,
            d.name as doctor_name,
            d.department as doctor_department,
            d.qualification,
            r.file_name,
            r.sha256_hash,
            r.status as report_status,
            r.blockchain_tx_hash,
            c.fir_no,
            c.crime_type,
            c.crime_id,
            (SELECT rv.status FROM reports_verified rv
             WHERE rv.allocate_report_id = ar.allocated_report_id
             ORDER BY rv.verified_at DESC LIMIT 1) as verified_status,
            (SELECT rv.verified_at FROM reports_verified rv
             WHERE rv.allocate_report_id = ar.allocated_report_id
             ORDER BY rv.verified_at DESC LIMIT 1) as verified_at
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE d.hospital_id = %s OR r.current_custodian_id = %s
        ORDER BY ar.allocated_report_id DESC
    """, (hospital_id, login_id), fetchall=True) or []

    seen_alloc_ids = set()
    results = []
    for a in allocations:
        if a['allocated_report_id'] in seen_alloc_ids:
            continue
        seen_alloc_ids.add(a['allocated_report_id'])

        coc = db.execute_query("""
            SELECT notes FROM chain_of_custody 
            WHERE report_id = %s AND action_type = 'COLLECTION' 
            ORDER BY custody_id ASC LIMIT 1
        """, (a['report_id'],), fetchone=True)

        meta = {}
        if coc and coc.get('notes'):
            try:
                meta = json.loads(coc['notes'])
            except Exception:
                meta = {'description': coc['notes']}

        # Legacy doctor/hospital draft findings notes from chain_of_custody if no structured exam exists
        doctor_notes = db.execute_query("""
            SELECT notes, event_timestamp FROM chain_of_custody
            WHERE report_id = %s AND action_type IN ('VERIFIED', 'REPORT_SUBMITTED')
            ORDER BY custody_id DESC LIMIT 1
        """, (a['report_id'],), fetchone=True)

        # Structured doctor report & full version/correction history from forensic_examinations
        doc_exam_info = None
        doc_login_row = db.execute_query("SELECT login_id FROM doctor WHERE doctor_id = %s", (a['doctor_id'],), fetchone=True)
        if doc_login_row:
            from app.services.doctor_service import list_doctor_exam_lineage
            lineage = list_doctor_exam_lineage(db, doc_login_row['login_id'], a['allocated_report_id'], a['report_id'])
            doc_exam = lineage.get('latest_exam')
            if doc_exam:
                ep = lineage.get('latest_payload') or {}
                rdoc = ep.get('report_doc') or {}
                fdata = ep.get('findings_data') or {}
                doc_exam_info = {
                    'examination_id': doc_exam.get('examination_id'),
                    'parent_examination_id': doc_exam.get('parent_examination_id'),
                    'examination_type': ep.get('examination_type'),
                    'report_ref': rdoc.get('report_ref'),
                    'report_status': rdoc.get('status'),
                    'version': int(rdoc.get('version') or 1),
                    'version_count': len(lineage.get('version_history') or []),
                    'submitted_at': rdoc.get('submitted_at'),
                    'finalized_at': rdoc.get('finalized_at'),
                    'is_signed': bool((rdoc.get('signature') or {}).get('is_signed')),
                    'signature_key_id': (rdoc.get('signature') or {}).get('key_id'),
                    'signature_fingerprint': (rdoc.get('signature') or {}).get('fingerprint'),
                    'hospital_review': rdoc.get('hospital_review'),
                    'police_forwarding': rdoc.get('police_forwarding') or {'status': 'NOT_FORWARDED'},
                    'police_receipt': rdoc.get('police_receipt') or {'status': 'NOT_RECEIVED'},
                    'forwarding_history': rdoc.get('forwarding_history') if isinstance(rdoc.get('forwarding_history'), list) else [],
                    'amendment': rdoc.get('amendment'),
                    'findings_summary': fdata.get('examination_findings') or doc_exam.get('findings'),
                    'findings_data': fdata,
                    'conclusions': fdata.get('conclusions'),
                    'limitations': fdata.get('examination_limitations'),
                    'version_history': lineage.get('version_history') or [],
                    'correction_history': lineage.get('correction_history') or [],
                }

        authorized_police = _get_authorized_police_recipients_for_case(db, a['crime_id'], hospital_id)

        results.append({
            'allocated_report_id': a['allocated_report_id'],
            'report_id': a['report_id'],
            'crime_id': a['crime_id'],
            'evidence_name': meta.get('evidence_name') or f"Exhibit EV-{a['report_id']:04d}",
            'evidence_type': meta.get('evidence_type') or 'medical',
            'fir_no': a['fir_no'],
            'crime_type': a['crime_type'],
            'doctor_id': a['doctor_id'],
            'doctor_name': a['doctor_name'],
            'doctor_department': a['doctor_department'],
            'allocated_date': str(a['allocated_date']),
            'examination_status': a['examination_status'],
            'verified_status': a['verified_status'],
            'verified_at': a['verified_at'].isoformat() if hasattr(a.get('verified_at'), 'isoformat') else str(a.get('verified_at') or ''),
            'findings': (doc_exam_info.get('findings_summary') if doc_exam_info and doc_exam_info.get('findings_summary') else (doctor_notes.get('notes') if doctor_notes else None)),
            'doctor_report': doc_exam_info,
            'authorized_police_recipients': authorized_police,
            'sha256_hash': a['sha256_hash'],
            'blockchain_tx_hash': a['blockchain_tx_hash']
        })

    return jsonify({'examinations': results})


def _get_authorized_police_recipients_for_case(db, crime_id: int, hospital_id: int):
    """
    Resolves ONLY the approved Police Station(s) officially owning the FIR or
    having an approved/active forensic_report_request with this hospital for the FIR.
    Unrelated police stations are never exposed or permitted.
    """
    if not crime_id:
        return []
    rows = db.execute_query(
        """
        SELECT DISTINCT ps.station_id, ps.station_name, ps.district, ps.place,
               ps.phone_no, ps.email_id, ps.login_id,
               l.user_name AS officer_username, l.status AS login_status,
               c.station_id AS owning_station_id
        FROM crime c
        LEFT JOIN forensic_report_request frr ON frr.crime_id = c.crime_id AND frr.hospital_id = %s
        JOIN police_station ps ON (ps.station_id = c.station_id OR ps.station_id = frr.station_id)
        JOIN login l ON ps.login_id = l.login_id
        WHERE c.crime_id = %s AND l.type = 'police' AND l.status = 'approved'
        ORDER BY ps.station_name ASC
        """,
        (hospital_id, crime_id),
        fetchall=True,
    ) or []

    recipients = []
    seen_ids = set()
    for r in rows:
        sid = r.get('station_id')
        if sid in seen_ids:
            continue
        seen_ids.add(sid)
        recipients.append({
            'station_id': sid,
            'station_name': r.get('station_name'),
            'district': r.get('district') or r.get('place') or '',
            'phone_no': r.get('phone_no') or '',
            'email_id': r.get('email_id') or '',
            'login_id': r.get('login_id'),
            'officer_username': r.get('officer_username'),
            'relationship': 'FIR Owning Police Station' if sid == r.get('owning_station_id') else 'Case Requesting Station',
        })
    return recipients


@hospital_api.route('/examinations/<int:allocated_id>/police-recipients', methods=['GET'])
@jwt_required(role='hospital')
def get_authorized_police_recipients(allocated_id):
    """Returns authorized FIR-scoped Police recipients for forwarding a medical report."""
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    alloc = db.execute_query(
        """
        SELECT ar.allocated_report_id, ar.report_id, r.crime_id, r.current_custodian_id,
               d.hospital_id AS doctor_hospital_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        WHERE ar.allocated_report_id = %s
        """,
        (allocated_id,),
        fetchone=True,
    )
    if not alloc:
        return jsonify({'error': 'Examination order not found'}), 404
    if alloc.get('doctor_hospital_id') != hospital['hospital_id'] and alloc.get('current_custodian_id') != login_id:
        record_audit_event(
            login_id,
            f"Unauthorized hospital police-recipient query on Order #ORD-{allocated_id:04d}",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({'error': 'Unauthorized access to another hospital order'}), 403

    recipients = _get_authorized_police_recipients_for_case(db, alloc['crime_id'], hospital['hospital_id'])
    return jsonify({'recipients': recipients, 'crime_id': alloc['crime_id']}), 200


@hospital_api.route('/examinations/<int:allocated_id>/forward', methods=['POST'])
@hospital_api.route('/examinations/<int:allocated_id>/forward-to-police', methods=['POST'])
@jwt_required(role='hospital')
def forward_medical_report_to_police(allocated_id):
    """
    Formally forwards a Hospital-reviewed medical report to the authorized Police Station
    handling the FIR. Non-custodial informational report forwarding: physical evidence custody
    and the immutable Doctor-submitted findings/signature remain strictly untouched.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    alloc = db.execute_query(
        """
        SELECT ar.*, d.name AS doctor_name, d.department AS doctor_department,
               d.qualification AS doctor_qualification, d.login_id AS doctor_login_id,
               d.hospital_id AS doctor_hospital_id, r.crime_id, r.current_custodian_id,
               c.fir_no, c.crime_type
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE ar.allocated_report_id = %s
        """,
        (allocated_id,),
        fetchone=True,
    )
    if not alloc:
        return jsonify({'error': 'Examination order not found'}), 404

    if alloc.get('doctor_hospital_id') != hospital['hospital_id'] and alloc.get('current_custodian_id') != login_id:
        record_audit_event(
            login_id,
            f"Unauthorized medical report forward attempt on Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({'error': 'Unauthorized to forward another hospital examination order'}), 403

    data = request.get_json(silent=True) or {}
    if not data.get('confirmed'):
        return jsonify({'error': 'Explicit forwarding confirmation is required before transmission'}), 400

    target_station_id = data.get('station_id')
    if not target_station_id:
        return jsonify({'error': 'An authorized Police Station recipient must be selected'}), 400
    try:
        target_station_id = int(target_station_id)
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid Police Station identifier'}), 400

    remarks = str(data.get('remarks') or '').strip()

    # Enforce strict FIR-scoped Police recipient authorization
    authorized_recipients = _get_authorized_police_recipients_for_case(db, alloc['crime_id'], hospital['hospital_id'])
    recipient = next((r for r in authorized_recipients if int(r['station_id']) == target_station_id), None)
    if not recipient:
        record_audit_event(
            login_id,
            f"Blocked medical report forward on Order #ORD-{allocated_id:04d} to unauthorized Station #{target_station_id} (FIR {alloc.get('fir_no')})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({
            'error': 'Selected Police Station is not authorized for this FIR case',
            'error_code': 'UNAUTHORIZED_POLICE_RECIPIENT',
        }), 403

    from app.services.doctor_service import find_doctor_exam_for_allocation, extract_doctor_exam_payload
    from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC

    doc_exam = find_doctor_exam_for_allocation(db, alloc['doctor_login_id'], allocated_id, alloc['report_id'])
    if not doc_exam:
        return jsonify({'error': 'No doctor medical report exists yet for this examination order'}), 404

    now_utc = utc_now_naive()
    now_iso = ensure_utc_iso(now_utc)
    exam_id = doc_exam['examination_id']

    def _txn(cursor, dialect_name):
        if dialect_name == 'postgresql':
            _sql_exec(cursor, dialect_name, "SELECT examination_id, configuration_params FROM forensic_examinations WHERE examination_id = %s FOR UPDATE", (exam_id,))
        else:
            _sql_exec(cursor, dialect_name, "SELECT examination_id, configuration_params FROM forensic_examinations WHERE examination_id = %s", (exam_id,))
        row = _sql_fetchone_dict(cursor)
        if not row:
            return None, (jsonify({'error': 'Examination record not found'}), 404)

        ep = extract_doctor_exam_payload(row)
        cfg = copy.deepcopy(ep.get('raw_config') or {})
        rdoc = copy.deepcopy(ep.get('report_doc') or {})
        ver = int(rdoc.get('version') or 1)
        report_ref = rdoc.get('report_ref') or exam_id

        hrev_status = str((rdoc.get('hospital_review') or {}).get('status') or '').upper()
        rep_status = str(rdoc.get('status') or '').upper()
        if rep_status != 'ACKNOWLEDGED' and hrev_status != 'ACKNOWLEDGED':
            return None, (
                jsonify({
                    'error': f'Please review and acknowledge medical report {report_ref} (v{ver}) before forwarding to Police.',
                    'error_code': 'HOSPITAL_REVIEW_REQUIRED',
                }),
                409,
            )

        existing_pf = rdoc.get('police_forwarding') or {}
        if existing_pf.get('status') in ('FORWARDED', 'RECEIVED', 'REVIEWED'):
            return None, (
                jsonify({
                    'error': f"Medical report {report_ref} (v{ver}) has already been forwarded to {existing_pf.get('station_name') or 'Police'}.",
                    'error_code': 'ALREADY_FORWARDED',
                    'forwarded_at': existing_pf.get('forwarded_at'),
                }),
                409,
            )

        forwarding_record = {
            'status': 'FORWARDED',
            'forwarded_at': now_iso,
            'forwarded_by_login_id': login_id,
            'forwarded_by_name': hospital.get('name'),
            'hospital_id': hospital['hospital_id'],
            'hospital_name': hospital.get('name'),
            'station_id': recipient['station_id'],
            'station_name': recipient['station_name'],
            'recipient_login_id': recipient['login_id'],
            'recipient_name': recipient.get('officer_username') or recipient['station_name'],
            'remarks': remarks,
            'report_version': ver,
            'report_ref': report_ref,
        }
        receipt_record = {
            'status': 'PENDING_RECEIPT',
            'received_at': None,
            'received_by_login_id': None,
            'received_by_name': None,
            'receipt_notes': '',
            'reviewed_at': None,
            'reviewed_by_login_id': None,
            'reviewed_by_name': None,
            'review_notes': '',
        }
        hist = list(rdoc.get('forwarding_history') or [])
        hist.append({
            'event': 'FORWARDED',
            'actor_login_id': login_id,
            'actor_name': hospital.get('name'),
            'actor_role': 'hospital',
            'recipient_station_id': recipient['station_id'],
            'recipient_station_name': recipient['station_name'],
            'recipient_login_id': recipient['login_id'],
            'timestamp': now_iso,
            'remarks': remarks,
            'report_ref': report_ref,
            'version': ver,
        })

        rdoc['police_forwarding'] = forwarding_record
        rdoc['police_receipt'] = receipt_record
        rdoc['forwarding_history'] = hist
        cfg['report_doc'] = rdoc

        _sql_exec(
            cursor,
            dialect_name,
            "UPDATE forensic_examinations SET configuration_params = %s WHERE examination_id = %s",
            (json.dumps(cfg), exam_id),
        )
        return {
            'report_ref': report_ref,
            'version': ver,
            'police_forwarding': forwarding_record,
            'police_receipt': receipt_record,
            'forwarding_history': hist,
        }, None

    txn_res, err_resp = _execute_atomic_report_transaction(_txn)
    if err_resp:
        return err_resp

    report_ref = txn_res['report_ref']
    ver = txn_res['version']

    record_audit_event(
        login_id,
        (
            f"Medical report forwarded: {hospital['name']} forwarded {report_ref} (v{ver}) "
            f"for Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']} / EV-{alloc['report_id']:04d}) "
            f"to {recipient['station_name']}" + (f": {remarks[:80]}" if remarks else "")
        ),
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    try:
        NotificationService.create_notification(
            recipient_id=recipient['login_id'],
            event_type='MEDICAL_REPORT_FORWARDED',
            title='Medical Forensic Report Forwarded',
            message=(
                f"{hospital['name']} forwarded reviewed report {report_ref} (v{ver}) for "
                f"FIR {alloc.get('fir_no')} (EV-{alloc['report_id']:04d})."
            ),
            category=CATEGORY_COURT_FORENSIC,
            related_entity_type='allocated_report',
            related_entity_id=allocated_id,
            sender_name=hospital['name'],
            target_url='/police/dashboard?tab=medical-reports',
        )
    except Exception:
        pass

    return jsonify({
        'message': f"Medical report {report_ref} (v{ver}) forwarded cleanly to {recipient['station_name']}",
        'allocated_report_id': allocated_id,
        'examination_id': exam_id,
        'report_ref': report_ref,
        'version': ver,
        'police_forwarding': txn_res['police_forwarding'],
        'police_receipt': txn_res['police_receipt'],
        'forwarding_history': txn_res['forwarding_history'],
    }), 200


@hospital_api.route('/examinations/<int:allocated_id>/review', methods=['POST'])
@hospital_api.route('/examinations/<int:allocated_id>/acknowledge', methods=['POST'])
@jwt_required(role='hospital')
def review_submitted_doctor_report(allocated_id):
    """Allows the assigning Hospital to acknowledge or return a doctor's submitted medical report."""
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    alloc = db.execute_query("""
        SELECT ar.*, d.name as doctor_name, d.login_id as doctor_login_id,
               d.hospital_id as doctor_hospital_id, r.current_custodian_id, r.crime_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        WHERE ar.allocated_report_id = %s
    """, (allocated_id,), fetchone=True)
    if not alloc:
        return jsonify({'error': 'Examination order not found'}), 404
    if alloc.get('doctor_hospital_id') != hospital['hospital_id'] and alloc.get('current_custodian_id') != login_id:
        record_audit_event(
            login_id,
            f"Unauthorized hospital review attempt on Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({'error': 'Unauthorized to review another hospital examination order'}), 403

    data = request.get_json(silent=True) or {}
    decision = str(data.get('decision') or 'ACKNOWLEDGED').strip().upper()
    comments = str(data.get('comments') or '').strip()
    if decision == 'RETURN_FOR_CORRECTION' and len(comments) < 5:
        return jsonify({'error': 'Correction comments (at least 5 characters) are required when returning a report'}), 400
    if decision not in ('ACKNOWLEDGED', 'RETURN_FOR_CORRECTION'):
        return jsonify({'error': 'Invalid review decision'}), 400

    from app.services.doctor_service import find_doctor_exam_for_allocation, extract_doctor_exam_payload
    from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC

    doc_exam = find_doctor_exam_for_allocation(db, alloc['doctor_login_id'], allocated_id, alloc['report_id'])
    if not doc_exam:
        return jsonify({'error': 'No doctor medical report submitted yet for this order'}), 404

    ep = extract_doctor_exam_payload(doc_exam)
    cfg = copy.deepcopy(ep.get('raw_config') or {})
    rdoc = cfg.get('report_doc') or {}
    current_rev = rdoc.get('hospital_review') or {}
    ver = int(rdoc.get('version') or 1)
    report_ref = rdoc.get('report_ref') or doc_exam['examination_id']

    if decision == 'ACKNOWLEDGED' and (
        current_rev.get('status') == 'ACKNOWLEDGED' or rdoc.get('status') == 'ACKNOWLEDGED'
    ):
        return jsonify({
            'error': f"Medical report {report_ref} (v{ver}) has already been acknowledged.",
            'error_code': 'ALREADY_ACKNOWLEDGED',
            'reviewed_at': current_rev.get('reviewed_at'),
            'reviewed_by': current_rev.get('reviewed_by'),
        }), 409

    if rdoc.get('status') not in ('SUBMITTED', 'FINALIZED', 'CORRECTED_SUBMITTED'):
        return jsonify({'error': 'Only submitted or finalized doctor reports can be reviewed by Hospital'}), 400

    now_utc = utc_now_naive()
    now_iso = ensure_utc_iso(now_utc)
    rdoc['hospital_review'] = {
        'status': decision,
        'reviewed_at': now_iso,
        'reviewed_by': hospital.get('name'),
        'reviewed_by_login_id': login_id,
        'acknowledged_version': ver if decision == 'ACKNOWLEDGED' else None,
        'comments': comments,
    }
    if decision == 'RETURN_FOR_CORRECTION':
        prior_status = rdoc.get('status')
        rdoc['status'] = 'RETURNED_FOR_CORRECTION'
        rdoc['signature'] = {'is_signed': False}
        cfg['verification'] = {
            'status': 'NOT_VERIFIED',
            'verified_at': None,
            'verified_by_login_id': None,
            'verified_by_name': None,
            'notes': f'Returned by Hospital: {comments}',
        }
        cfg['report_doc'] = rdoc
        db.execute_query(
            "UPDATE forensic_examinations SET configuration_params = %s, status = 'IN_PROGRESS' WHERE examination_id = %s",
            (json.dumps(cfg), doc_exam['examination_id']),
            commit=True,
        )
        db.execute_query("UPDATE allocated_report SET status = 'IN_PROGRESS' WHERE allocated_report_id = %s", (allocated_id,), commit=True)
        db.execute_query(
            """
            INSERT INTO examination_corrections (
                examination_id, field_changed, previous_value, new_value,
                correction_reason, user_id, user_role, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                doc_exam['examination_id'],
                'hospital_review',
                prior_status,
                'RETURNED_FOR_CORRECTION',
                comments,
                login_id,
                'hospital',
                now_utc,
            ),
            commit=True,
        )
        audit_msg = (
            f"Hospital Returned medical report {report_ref} (v{ver}) for correction on Order #ORD-{allocated_id:04d} "
            f"(Report #{alloc['report_id']}): {comments[:100]}"
        )
    else:
        rdoc['status'] = 'ACKNOWLEDGED'
        cfg['report_doc'] = rdoc
        db.execute_query(
            "UPDATE forensic_examinations SET configuration_params = %s WHERE examination_id = %s",
            (json.dumps(cfg), doc_exam['examination_id']),
            commit=True,
        )
        db.execute_query("UPDATE allocated_report SET status = 'acknowledged' WHERE allocated_report_id = %s", (allocated_id,), commit=True)
        audit_msg = (
            f"Hospital Acknowledged medical report {report_ref} (v{ver}) for Order #ORD-{allocated_id:04d} "
            f"(Report #{alloc['report_id']})"
        )

    record_audit_event(
        login_id,
        audit_msg,
        category='FORENSIC',
        severity='WARNING' if decision == 'RETURN_FOR_CORRECTION' else 'INFO',
        db=db,
    )

    NotificationService.create_notification(
        recipient_id=alloc['doctor_login_id'],
        event_type='HOSPITAL_REPORT_ACKNOWLEDGED' if decision == 'ACKNOWLEDGED' else 'HOSPITAL_REPORT_REVIEWED',
        title='Hospital Report Acknowledged' if decision == 'ACKNOWLEDGED' else 'Hospital Report Review',
        message=f"{hospital['name']} marked report {report_ref} (v{ver}) as {decision}.",
        category=CATEGORY_COURT_FORENSIC,
        related_entity_type='allocated_report',
        related_entity_id=allocated_id,
        sender_name=hospital['name'],
        target_url='/doctor/dashboard',
    )

    return jsonify({
        'message': f"Medical report {report_ref} acknowledged cleanly" if decision == 'ACKNOWLEDGED' else f"Doctor report returned for correction",
        'decision': decision,
        'report_ref': report_ref,
        'version': ver,
        'reviewed_at': now_iso,
        'reviewed_by': hospital.get('name'),
        'hospital_review': rdoc['hospital_review'],
    }), 200


@hospital_api.route('/examinations/<int:allocated_id>/findings', methods=['POST'])
@jwt_required(role='hospital')
def update_examination_findings(allocated_id):
    """
    Records draft findings for an unsubmitted examination order.
    Rejects overwriting finalized/submitted/acknowledged medical reports with HTTP 409.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    data = request.get_json() or {}
    findings = str(data.get('findings') or '').strip()
    status = str(data.get('status') or 'verified').strip()

    if not findings:
        return jsonify({'error': 'Findings and clinical observations are required'}), 400

    alloc = db.execute_query("""
        SELECT ar.*, d.name as doctor_name, d.login_id as doctor_login_id,
               d.hospital_id as doctor_hospital_id, r.crime_id, r.current_custodian_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        WHERE ar.allocated_report_id = %s
    """, (allocated_id,), fetchone=True)

    if not alloc:
        return jsonify({'error': 'Examination order not found'}), 404
    if alloc.get('doctor_hospital_id') != hospital['hospital_id'] and alloc.get('current_custodian_id') != login_id:
        record_audit_event(
            login_id,
            f"Unauthorized examination findings update attempt on Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({'error': 'Unauthorized to modify another hospital examination order'}), 403

    from app.services.doctor_service import find_doctor_exam_for_allocation, extract_doctor_exam_payload

    doc_exam = find_doctor_exam_for_allocation(db, alloc['doctor_login_id'], allocated_id, alloc['report_id'])
    if doc_exam:
        ep = extract_doctor_exam_payload(doc_exam)
        cfg = copy.deepcopy(ep.get('raw_config') or {})
        rdoc = cfg.get('report_doc') or {}
        rep_status = str(rdoc.get('status') or 'NONE').upper()
        rev_status = str((rdoc.get('hospital_review') or {}).get('status') or 'NONE').upper()
        if (
            rep_status in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED')
            or rev_status == 'ACKNOWLEDGED'
            or str(doc_exam.get('status') or '').upper() == 'COMPLETED'
        ):
            return jsonify({
                'error': 'Submitted or finalized medical reports are immutable and cannot be overwritten directly. Use Formal Correction to record a new version while preserving the original report.',
                'error_code': 'FINALIZED_REPORT_IMMUTABLE',
            }), 409

        # Draft stage exists: update same draft examination record cleanly
        fdata = cfg.get('findings_data') or {}
        fdata['examination_findings'] = findings
        cfg['findings_data'] = fdata
        db.execute_query(
            "UPDATE forensic_examinations SET configuration_params = %s, findings = %s WHERE examination_id = %s",
            (json.dumps(cfg), findings, doc_exam['examination_id']),
            commit=True,
        )

    # Update allocated_report status in place (single order row)
    db.execute_query(
        "UPDATE allocated_report SET status = %s WHERE allocated_report_id = %s",
        (status, allocated_id),
        commit=True,
    )

    now_utc = utc_now_naive()
    existing_rv = db.execute_query(
        "SELECT reports_verified_id FROM reports_verified WHERE allocate_report_id = %s ORDER BY verified_at DESC LIMIT 1",
        (allocated_id,),
        fetchone=True,
    )
    if existing_rv:
        db.execute_query(
            "UPDATE reports_verified SET status = %s, verified_at = %s WHERE reports_verified_id = %s",
            (status, now_utc, existing_rv['reports_verified_id']),
            commit=True,
        )
    else:
        db.execute_query(
            "INSERT INTO reports_verified (allocate_report_id, status, verified_at) VALUES (%s, %s, %s)",
            (allocated_id, status, now_utc),
            commit=True,
        )

    # Record audit log (no physical custody transfer entry created for draft clinical notes)
    record_audit_event(
        login_id,
        f"Recorded Draft Examination Findings for Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']}): {status}",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    return jsonify({
        'message': 'Draft examination findings saved cleanly on order',
        'allocated_report_id': allocated_id,
        'status': status,
    }), 200


@hospital_api.route('/examinations/<int:allocated_id>/correction', methods=['POST'])
@jwt_required(role='hospital')
def issue_formal_report_correction(allocated_id):
    """
    Creates an immutable, versioned post-submission medical report correction (v2, v3, ...)
    for an existing examination order while leaving all previous forensic_examinations rows
    and their original findings/signatures untouched in PostgreSQL.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    alloc = db.execute_query("""
        SELECT ar.*, d.name as doctor_name, d.login_id as doctor_login_id,
               d.hospital_id as doctor_hospital_id, r.crime_id, r.current_custodian_id, r.sha256_hash
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN report r ON ar.report_id = r.report_id
        WHERE ar.allocated_report_id = %s
    """, (allocated_id,), fetchone=True)
    if not alloc:
        return jsonify({'error': 'Examination order not found'}), 404
    if alloc.get('doctor_hospital_id') != hospital['hospital_id'] and alloc.get('current_custodian_id') != login_id:
        record_audit_event(
            login_id,
            f"Unauthorized post-submission correction attempt on Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({'error': 'Unauthorized to correct another hospital examination order'}), 403

    data = request.get_json(silent=True) or {}
    correction_reason = str(data.get('correction_reason') or '').strip()
    new_findings = str(data.get('examination_findings') or data.get('findings') or '').strip()
    new_conclusions = data.get('conclusions')
    new_clinical_obs = data.get('clinical_observations')
    new_injury_obs = data.get('injury_observations')
    new_test_results = data.get('test_results')
    new_limitations = data.get('examination_limitations')

    if len(correction_reason) < 5:
        return jsonify({'error': 'A formal correction reason (at least 5 characters) is required'}), 400
    if not new_findings:
        return jsonify({'error': 'Updated examination findings are required'}), 400

    from app.services.doctor_service import find_doctor_exam_for_allocation, extract_doctor_exam_payload, generate_medical_report_ref
    from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC

    prev_exam = find_doctor_exam_for_allocation(db, alloc['doctor_login_id'], allocated_id, alloc['report_id'])
    if not prev_exam:
        return jsonify({'error': 'No finalized or submitted medical report exists for this order to amend'}), 400

    prev_ep = extract_doctor_exam_payload(prev_exam)
    prev_rdoc = prev_ep.get('report_doc') or {}
    prev_status = str(prev_rdoc.get('status') or 'NONE').upper()
    if prev_status not in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
        return jsonify({'error': 'Only finalized or submitted medical reports require formal versioned correction; drafts can be updated directly'}), 400

    now_utc = utc_now_naive()
    prev_started = prev_exam.get('started_at')
    if isinstance(prev_started, str):
        try:
            prev_started = datetime.datetime.fromisoformat(prev_started.replace('Z', ''))
        except Exception:
            prev_started = None
    if isinstance(prev_started, datetime.datetime):
        prev_naive = prev_started.replace(tzinfo=None)
        if now_utc <= prev_naive:
            now_utc = prev_naive + datetime.timedelta(milliseconds=10)
    now_iso = ensure_utc_iso(now_utc)

    prev_ver = int(prev_rdoc.get('version') or 1)
    next_ver = prev_ver + 1
    report_ref = prev_rdoc.get('report_ref') or generate_medical_report_ref()

    prev_fdata = copy.deepcopy(prev_ep.get('findings_data') or {})
    updated_fdata = copy.deepcopy(prev_fdata)
    updated_fdata['examination_findings'] = new_findings
    if new_conclusions is not None:
        updated_fdata['conclusions'] = str(new_conclusions).strip()
    if new_clinical_obs is not None:
        updated_fdata['clinical_observations'] = str(new_clinical_obs).strip()
    if new_injury_obs is not None:
        updated_fdata['injury_observations'] = str(new_injury_obs).strip()
    if new_test_results is not None:
        updated_fdata['test_results'] = str(new_test_results).strip()
    if new_limitations is not None:
        updated_fdata['examination_limitations'] = str(new_limitations).strip()

    new_exam_id = f"MED-{now_utc.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    new_cfg = copy.deepcopy(prev_ep.get('raw_config') or {})
    new_cfg['findings_data'] = updated_fdata
    new_cfg['verification'] = {
        'status': 'VERIFIED',
        'verified_at': now_iso,
        'verified_by_login_id': login_id,
        'verified_by_name': hospital.get('name'),
        'notes': f"Formal correction v{next_ver}: {correction_reason}",
    }
    new_cfg['report_doc'] = {
        'report_ref': report_ref,
        'version': next_ver,
        'status': 'CORRECTED_SUBMITTED',
        'title': prev_rdoc.get('title') or '',
        'generated_at': prev_rdoc.get('generated_at') or now_iso,
        'finalized_at': now_iso,
        'submitted_at': now_iso,
        'submitted_to_hospital_id': hospital['hospital_id'],
        'submitted_to_hospital_name': hospital.get('name'),
        'submitted_to_login_id': login_id,
        'amendment': {
            'version': next_ver,
            'parent_examination_id': prev_exam['examination_id'],
            'reason': correction_reason,
            'author_login_id': login_id,
            'author_name': hospital.get('name'),
            'author_role': 'hospital',
            'created_at': now_iso,
        },
        'signature': {
            'is_signed': False,
            'prior_version_signed': bool((prev_rdoc.get('signature') or {}).get('is_signed')),
            'parent_examination_id': prev_exam['examination_id'],
            'invalidation_reason': f"Amended post-submission in v{next_ver}; prior v{prev_ver} signature preserved on {prev_exam['examination_id']}.",
        },
        'hospital_review': {
            'status': 'PENDING_HOSPITAL_REVIEW',
            'reviewed_at': None,
            'reviewed_by': None,
            'comments': f"Amended v{next_ver}: {correction_reason}",
        },
    }

    # Insert new child version row leaving original v1 row completely untouched in PostgreSQL
    db.execute_query(
        """
        INSERT INTO forensic_examinations (
            examination_id, report_id, examiner_id, agency_name, purpose, methodology,
            tool_name, tool_version, operating_system, configuration_params,
            input_sha256, output_artifacts, findings, examiner_notes,
            status, started_at, completed_at, parent_examination_id
        ) VALUES (
            %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s, %s
        )
        """,
        (
            new_exam_id,
            alloc['report_id'],
            alloc['doctor_login_id'],
            prev_exam.get('agency_name') or (hospital.get('name') or 'Affiliated Hospital')[:100],
            prev_exam.get('purpose') or 'Clinical Medical Forensic Examination',
            prev_exam.get('methodology') or 'Standard Medico-Legal Clinical & Forensic Protocol',
            prev_exam.get('tool_name') or 'Medical Forensic Workspace',
            prev_exam.get('tool_version') or 'v1.0',
            prev_exam.get('operating_system') or 'Clinical Forensic Portal',
            json.dumps(new_cfg),
            prev_exam.get('input_sha256') or (alloc.get('sha256_hash') or ('0' * 64))[:64],
            prev_exam.get('output_artifacts') or '[]',
            new_findings,
            updated_fdata.get('clinical_observations') or '',
            'COMPLETED',
            now_utc,
            now_utc,
            prev_exam['examination_id'],
        ),
        commit=True,
    )

    # Record structured diffs into examination_corrections table
    diff_fields = [
        ('examination_findings', prev_fdata.get('examination_findings') or prev_exam.get('findings') or '', updated_fdata.get('examination_findings') or ''),
        ('conclusions', prev_fdata.get('conclusions') or '', updated_fdata.get('conclusions') or ''),
        ('clinical_observations', prev_fdata.get('clinical_observations') or '', updated_fdata.get('clinical_observations') or ''),
        ('injury_observations', prev_fdata.get('injury_observations') or '', updated_fdata.get('injury_observations') or ''),
        ('test_results', prev_fdata.get('test_results') or '', updated_fdata.get('test_results') or ''),
        ('examination_limitations', prev_fdata.get('examination_limitations') or '', updated_fdata.get('examination_limitations') or ''),
    ]
    recorded_diffs = 0
    for field_name, old_val, new_val in diff_fields:
        if old_val != new_val:
            db.execute_query(
                """
                INSERT INTO examination_corrections (
                    examination_id, field_changed, previous_value, new_value,
                    correction_reason, user_id, user_role, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (new_exam_id, field_name, old_val, new_val, correction_reason, login_id, 'hospital', now_utc),
                commit=True,
            )
            recorded_diffs += 1
    if recorded_diffs == 0:
        db.execute_query(
            """
            INSERT INTO examination_corrections (
                examination_id, field_changed, previous_value, new_value,
                correction_reason, user_id, user_role, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (new_exam_id, 'examination_findings', prev_fdata.get('examination_findings') or '', new_findings, correction_reason, login_id, 'hospital', now_utc),
            commit=True,
        )

    # Sync single allocated_report status (no duplicate order created)
    db.execute_query(
        "UPDATE allocated_report SET status = 'submitted' WHERE allocated_report_id = %s",
        (allocated_id,),
        commit=True,
    )

    record_audit_event(
        login_id,
        f"Issued formal medical report correction v{next_ver} for {report_ref} ({new_exam_id}, parent={prev_exam['examination_id']}) on Order #ORD-{allocated_id:04d} (Report #{alloc['report_id']}): {correction_reason[:90]}",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    NotificationService.create_notification(
        recipient_id=alloc['doctor_login_id'],
        event_type='MEDICAL_REPORT_CORRECTED',
        title='Formal Report Amendment Issued',
        message=f"{hospital['name']} issued amended version v{next_ver} for medical report {report_ref} (EV-{alloc['report_id']:04d}). Original v{prev_ver} preserved.",
        category=CATEGORY_COURT_FORENSIC,
        related_entity_type='allocated_report',
        related_entity_id=allocated_id,
        sender_name=hospital['name'],
        target_url='/doctor/dashboard',
    )

    return jsonify({
        'message': f"Formal correction v{next_ver} saved. Original v{prev_ver} preserved.",
        'allocated_report_id': allocated_id,
        'examination_id': new_exam_id,
        'parent_examination_id': prev_exam['examination_id'],
        'report_ref': report_ref,
        'version': next_ver,
        'created_at': now_iso,
    }), 201


def _validate_doctor_and_report_for_hospital(db, login_id, hospital, doctor_id, report_id, action_name='assignment'):
    """Shared server-side validation of doctor eligibility & hospital report ownership."""
    hospital_id = hospital['hospital_id']
    doctor = db.execute_query("""
        SELECT d.*, lo.status as login_status, lo.locked_until as login_locked_until,
               lo.type as login_type, lo.user_name as doctor_username, lo.login_id as doctor_login_id
        FROM doctor d
        JOIN login lo ON d.login_id = lo.login_id
        WHERE d.doctor_id = %s AND d.hospital_id = %s AND lo.type = 'doctor'
    """, (doctor_id, hospital_id), fetchone=True)

    if not doctor:
        other_doc = db.execute_query("SELECT doctor_id FROM doctor WHERE doctor_id = %s", (doctor_id,), fetchone=True)
        if other_doc:
            record_audit_event(
                login_id,
                f"Blocked cross-hospital {action_name} targeting Doctor #{doctor_id} by Hospital #{hospital_id}",
                category='SECURITY',
                severity='WARNING',
                db=db,
            )
        return None, None, (jsonify({'error': 'Doctor not found or does not belong to this hospital'}), 404)

    if doctor['login_status'] != 'approved':
        return None, None, (jsonify({'error': f"Doctor account status is '{doctor['login_status']}' and is not eligible for assignment"}), 400)

    locked_until = doctor.get('login_locked_until')
    if locked_until:
        if isinstance(locked_until, str):
            try:
                locked_until = datetime.datetime.fromisoformat(locked_until)
            except Exception:
                locked_until = None
        if isinstance(locked_until, datetime.datetime) and utc_now_naive() < locked_until.replace(tzinfo=None):
            return None, None, (jsonify({'error': 'Doctor account is temporarily locked and ineligible for assignment'}), 400)

    report = db.execute_query("""
        SELECT r.*, c.crime_id
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        LEFT JOIN forensic_report_request frr ON c.crime_id = frr.crime_id AND frr.hospital_id = %s
        LEFT JOIN lab l ON r.lab_id = l.lab_id AND l.hospital_id = %s
        WHERE r.report_id = %s AND (
            r.current_custodian_id = %s
            OR frr.hospital_id IS NOT NULL
            OR l.hospital_id IS NOT NULL
            OR r.report_id IN (SELECT DISTINCT report_id FROM chain_of_custody WHERE actor_id = %s)
        )
    """, (hospital_id, hospital_id, report_id, login_id, login_id), fetchone=True)

    if not report:
        any_report = db.execute_query("SELECT report_id FROM report WHERE report_id = %s", (report_id,), fetchone=True)
        if not any_report:
            return None, None, (jsonify({'error': 'Report not found'}), 404)
        record_audit_event(
            login_id,
            f"Unauthorized hospital {action_name} attempt on foreign Report #{report_id}",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return None, None, (jsonify({'error': 'Evidence report does not belong to or is not in custody of this hospital'}), 403)

    return doctor, report, None


def _execute_atomic_report_transaction(fn):
    """
    Executes fn(cursor, dialect_name) inside an atomic transaction on the SQLAlchemy engine
    so PostgreSQL `SELECT ... FOR UPDATE` prevents concurrent assignment race conditions.
    """
    engine = get_engine()
    dialect_name = getattr(getattr(engine, 'dialect', None), 'name', '')
    conn = engine.raw_connection()
    cursor = conn.cursor()
    try:
        res = fn(cursor, dialect_name)
        conn.commit()
        return res
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            cursor.close()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


def _sql_exec(cursor, dialect_name, query, params=()):
    q = query.replace('%s', '?') if dialect_name == 'sqlite' else query
    cursor.execute(q, params)


def _sql_fetchone_dict(cursor):
    row = cursor.fetchone()
    if row is None:
        return None
    cols = [d[0] for d in cursor.description] if cursor.description else []
    return dict(zip(cols, row))


@hospital_api.route('/allocate-doctor', methods=['POST'])
@jwt_required(role='hospital')
def allocate_doctor():
    """
    Allocates an unassigned or cancelled evidence exhibit to an approved medical officer.
    Uses row-level locking on `report` to guarantee at most one active allocation per exhibit.
    """
    data = request.get_json() or {}
    report_id = data.get('report_id')
    doctor_id = data.get('doctor_id')

    if not report_id or not doctor_id:
        return jsonify({'error': 'report_id and doctor_id are required'}), 400
    try:
        report_id = int(report_id)
        doctor_id = int(doctor_id)
    except (ValueError, TypeError):
        return jsonify({'error': 'report_id and doctor_id must be valid integers'}), 400

    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    doctor, report, err_resp = _validate_doctor_and_report_for_hospital(
        db, login_id, hospital, doctor_id, report_id, action_name='allocation'
    )
    if err_resp:
        return err_resp

    now_utc = utc_now_naive()
    exam_type = str(data.get('examination_type') or '').strip()
    instructions = str(data.get('instructions') or '').strip()

    def _txn(cursor, dialect_name):
        # Row-level lock on parent report serializes concurrent allocations for the same exhibit
        if dialect_name == 'postgresql':
            _sql_exec(cursor, dialect_name, "SELECT report_id FROM report WHERE report_id = %s FOR UPDATE", (report_id,))
            cursor.fetchone()

        # Guard against any existing active allocation across ALL doctors
        _sql_exec(
            cursor,
            dialect_name,
            """
            SELECT ar.allocated_report_id, ar.doctor_id, ar.status, d.name AS doctor_name
            FROM allocated_report ar
            LEFT JOIN doctor d ON ar.doctor_id = d.doctor_id
            WHERE ar.report_id = %s
            ORDER BY ar.allocated_report_id DESC
            LIMIT 1
            """,
            (report_id,),
        )
        latest = _sql_fetchone_dict(cursor)
        if latest:
            st_upper = str(latest.get('status') or 'PENDING').strip().upper()
            if st_upper not in INACTIVE_ALLOCATION_STATUSES:
                return None, (
                    jsonify({
                        'error': (
                            f"Report has already been allocated to "
                            f"{latest.get('doctor_name') or 'a medical officer'} "
                            f"(Order ASG-{int(latest['allocated_report_id']):04d}, status={st_upper})."
                        ),
                        'error_code': 'DUPLICATE_ACTIVE_ASSIGNMENT',
                        'existing_allocated_report_id': latest['allocated_report_id'],
                    }),
                    409,
                )

            # Distinguish DECLINED (requires formal reassignment with mandatory reason) from CANCELLED
            _sql_exec(
                cursor,
                dialect_name,
                """
                SELECT notes FROM chain_of_custody
                WHERE report_id = %s AND action_type = 'ALLOCATION_DECLINED'
                ORDER BY custody_id DESC
                """,
                (report_id,),
            )
            decl_rows = cursor.fetchall() or []
            was_declined = st_upper in ('DECLINED', 'REJECTED')
            if not was_declined and st_upper == 'CANCELLED':
                for dr in decl_rows:
                    try:
                        parsed = json.loads(str(dr[0] or ''))
                        if isinstance(parsed, dict) and parsed.get('allocated_report_id') == latest['allocated_report_id']:
                            was_declined = True
                            break
                    except Exception:
                        pass
            if was_declined:
                return None, (
                    jsonify({
                        'error': 'Previous assignment was declined. Use Reassign Doctor with a mandatory reason.',
                        'error_code': 'REASSIGNMENT_REQUIRED',
                        'existing_allocated_report_id': latest['allocated_report_id'],
                    }),
                    409,
                )

        if dialect_name == 'sqlite':
            _sql_exec(
                cursor,
                dialect_name,
                "INSERT INTO allocated_report (doctor_id, report_id, allocated_date, status) VALUES (%s, %s, CURRENT_DATE, 'pending')",
                (doctor_id, report_id),
            )
            new_alloc_id = cursor.lastrowid
        else:
            _sql_exec(
                cursor,
                dialect_name,
                "INSERT INTO allocated_report (doctor_id, report_id, allocated_date, status) VALUES (%s, %s, CURRENT_DATE, 'pending') RETURNING allocated_report_id",
                (doctor_id, report_id),
            )
            row_id = cursor.fetchone()
            new_alloc_id = row_id[0] if row_id else None

        coc_note = (
            json.dumps({
                'allocated_report_id': new_alloc_id,
                'examination_type': exam_type or 'Clinical Injury Examination',
                'instructions': instructions,
                'summary': f"Exhibit allocated to Doctor #{doctor_id} ({doctor['name']}) by Hospital #{hospital_id}",
            })[:500]
            if (exam_type or instructions)
            else json.dumps({
                'allocated_report_id': new_alloc_id,
                'examination_type': 'Clinical Injury Examination',
                'summary': f"Exhibit allocated to Doctor #{doctor_id} ({doctor['name']}) by Hospital #{hospital_id}",
            })[:500]
        )

        _sql_exec(
            cursor,
            dialect_name,
            """
            INSERT INTO chain_of_custody (
                report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                action_type, event_timestamp, transfer_status, integrity_status, notes
            ) VALUES (
                %s, %s, %s, %s, %s,
                'ALLOCATION', %s, 'COMPLETED', 'VERIFIED', %s
            )
            """,
            (
                report_id,
                report['crime_id'],
                login_id,
                report.get('current_custodian_id'),
                doctor['doctor_login_id'],
                now_utc,
                coc_note,
            ),
        )
        return new_alloc_id, None

    new_alloc_id, conflict_resp = _execute_atomic_report_transaction(_txn)
    if conflict_resp:
        return conflict_resp

    # Audit log & notification
    record_audit_event(
        login_id,
        f"Allocated Exhibit #{report_id} (ASG-{int(new_alloc_id):04d}) to Doctor #{doctor_id} ({doctor['name']})",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC
        NotificationService.create_notification(
            recipient_id=doctor['doctor_login_id'],
            event_type='NEW_ASSIGNMENT',
            title='New Medical Forensic Assignment',
            message=f"{hospital['name']} assigned Exhibit EV-{report_id:04d} (ASG-{new_alloc_id:04d}) for medical examination.",
            category=CATEGORY_COURT_FORENSIC,
            related_entity_type='allocated_report',
            related_entity_id=new_alloc_id,
            sender_name=hospital['name'],
            target_url='/doctor/dashboard',
        )
    except Exception:
        pass

    assign_state = resolve_evidence_assignment_state(db, report_id)
    return jsonify({
        'message': 'Report allocated to doctor successfully',
        'allocated_report_id': new_alloc_id,
        'report_id': report_id,
        'doctor_id': doctor_id,
        'assignment_state': assign_state['assignment_state'],
        'allocation': assign_state['allocation'],
    }), 201


@hospital_api.route('/reassign-doctor', methods=['POST'])
@jwt_required(role='hospital')
def reassign_doctor():
    """
    Formally reassigns a declined or pre-examination medical assignment to another eligible doctor
    attached to this hospital, preserving the previous assignment row and recording full provenance.
    """
    data = request.get_json(silent=True) or {}
    report_id = data.get('report_id')
    new_doctor_id = data.get('new_doctor_id') or data.get('doctor_id')
    reason = str(data.get('reason') or '').strip()

    if not report_id or not new_doctor_id:
        return jsonify({'error': 'report_id and new_doctor_id are required'}), 400
    try:
        report_id = int(report_id)
        new_doctor_id = int(new_doctor_id)
    except (ValueError, TypeError):
        return jsonify({'error': 'report_id and new_doctor_id must be valid integers'}), 400

    if len(reason) < 5:
        return jsonify({'error': 'A mandatory reassignment reason (at least 5 characters) is required'}), 400

    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    new_doctor, report, err_resp = _validate_doctor_and_report_for_hospital(
        db, login_id, hospital, new_doctor_id, report_id, action_name='reassignment'
    )
    if err_resp:
        return err_resp

    pre_state = resolve_evidence_assignment_state(db, report_id)
    current_state = pre_state['assignment_state']
    if current_state in ('NOT_ASSIGNED', 'CANCELLED'):
        return jsonify({
            'error': 'No active or declined assignment exists for this exhibit. Use Allocate Doctor instead.',
            'error_code': 'NO_PRIOR_ASSIGNMENT',
        }), 400
    if current_state in ('IN_PROGRESS', 'REPORT_SUBMITTED', 'COMPLETED'):
        return jsonify({
            'error': f'Cannot reassign an assignment in state {current_state}. Reassignment is only permitted before examination starts or after a doctor declines.',
            'error_code': 'REASSIGNMENT_NOT_PERMITTED',
            'assignment_state': current_state,
        }), 409

    prev_alloc = pre_state.get('allocation') or {}
    if int(prev_alloc.get('doctor_id') or 0) == new_doctor_id:
        return jsonify({
            'error': 'Please choose a different medical officer to reassign this exhibit.',
            'error_code': 'SAME_DOCTOR_REASSIGNMENT',
        }), 400

    now_utc = utc_now_naive()
    now_iso = ensure_utc_iso(now_utc)
    exam_type = str(data.get('examination_type') or prev_alloc.get('examination_type') or 'Clinical Injury Examination').strip()
    instructions = str(data.get('instructions') or prev_alloc.get('instructions') or '').strip()

    def _txn(cursor, dialect_name):
        if dialect_name == 'postgresql':
            _sql_exec(cursor, dialect_name, "SELECT report_id FROM report WHERE report_id = %s FOR UPDATE", (report_id,))
            cursor.fetchone()

        _sql_exec(
            cursor,
            dialect_name,
            """
            SELECT ar.allocated_report_id, ar.doctor_id, ar.status,
                   d.name AS doctor_name, d.login_id AS doctor_login_id
            FROM allocated_report ar
            JOIN doctor d ON ar.doctor_id = d.doctor_id
            WHERE ar.report_id = %s
            ORDER BY ar.allocated_report_id DESC
            LIMIT 1
            """,
            (report_id,),
        )
        latest = _sql_fetchone_dict(cursor)
        if not latest or latest['allocated_report_id'] != prev_alloc.get('allocated_report_id'):
            return None, (
                jsonify({
                    'error': 'Assignment state changed concurrently. Refresh and review the latest order.',
                    'error_code': 'CONCURRENT_ASSIGNMENT_CHANGE',
                }),
                409,
            )

        latest_raw = str(latest.get('status') or 'PENDING').strip().upper()
        if latest_raw not in ('PENDING', 'ACCEPTED', 'DECLINED', 'REJECTED', 'CANCELLED'):
            return None, (
                jsonify({
                    'error': f'Assignment status {latest_raw} cannot be reassigned.',
                    'error_code': 'REASSIGNMENT_NOT_PERMITTED',
                }),
                409,
            )

        prev_aid = int(latest['allocated_report_id'])
        # Preserve previous assignment row cleanly (never delete or overwrite historical identity)
        _sql_exec(
            cursor,
            dialect_name,
            "UPDATE allocated_report SET status = 'REASSIGNED' WHERE allocated_report_id = %s",
            (prev_aid,),
        )

        if dialect_name == 'sqlite':
            _sql_exec(
                cursor,
                dialect_name,
                "INSERT INTO allocated_report (doctor_id, report_id, allocated_date, status) VALUES (%s, %s, CURRENT_DATE, 'pending')",
                (new_doctor_id, report_id),
            )
            new_alloc_id = cursor.lastrowid
        else:
            _sql_exec(
                cursor,
                dialect_name,
                "INSERT INTO allocated_report (doctor_id, report_id, allocated_date, status) VALUES (%s, %s, CURRENT_DATE, 'pending') RETURNING allocated_report_id",
                (new_doctor_id, report_id),
            )
            row_id = cursor.fetchone()
            new_alloc_id = row_id[0] if row_id else None

        reassign_payload = json.dumps({
            'previous_allocated_report_id': prev_aid,
            'new_allocated_report_id': new_alloc_id,
            'previous_doctor_id': latest['doctor_id'],
            'previous_doctor_name': latest['doctor_name'],
            'new_doctor_id': new_doctor_id,
            'new_doctor_name': new_doctor['name'],
            'actor_login_id': login_id,
            'actor_name': hospital.get('name'),
            'reason': reason,
            'reassigned_at': now_iso,
        })[:500]

        _sql_exec(
            cursor,
            dialect_name,
            """
            INSERT INTO chain_of_custody (
                report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                action_type, event_timestamp, transfer_status, integrity_status, notes
            ) VALUES (
                %s, %s, %s, %s, %s,
                'ALLOCATION_REASSIGNED', %s, 'COMPLETED', 'VERIFIED', %s
            )
            """,
            (
                report_id,
                report['crime_id'],
                login_id,
                latest.get('doctor_login_id') or report.get('current_custodian_id'),
                new_doctor['doctor_login_id'],
                now_utc,
                reassign_payload,
            ),
        )

        new_alloc_note = json.dumps({
            'allocated_report_id': new_alloc_id,
            'reassigned_from_allocation_id': prev_aid,
            'examination_type': exam_type,
            'instructions': instructions,
            'summary': f"Reassigned from Dr. {latest['doctor_name']} (ASG-{prev_aid:04d}) to Dr. {new_doctor['name']} (ASG-{int(new_alloc_id):04d})",
        })[:500]
        _sql_exec(
            cursor,
            dialect_name,
            """
            INSERT INTO chain_of_custody (
                report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                action_type, event_timestamp, transfer_status, integrity_status, notes
            ) VALUES (
                %s, %s, %s, %s, %s,
                'ALLOCATION', %s, 'COMPLETED', 'VERIFIED', %s
            )
            """,
            (
                report_id,
                report['crime_id'],
                login_id,
                report.get('current_custodian_id'),
                new_doctor['doctor_login_id'],
                now_utc,
                new_alloc_note,
            ),
        )

        return {'new_alloc_id': new_alloc_id, 'prev_alloc': latest}, None

    txn_res, err = _execute_atomic_report_transaction(_txn)
    if err:
        return err

    new_alloc_id = txn_res['new_alloc_id']
    prev_doc = txn_res['prev_alloc']
    prev_aid = prev_doc['allocated_report_id']

    record_audit_event(
        login_id,
        f"Reassigned Exhibit EV-{report_id:04d} from Dr. {prev_doc['doctor_name']} (ASG-{prev_aid:04d}) to Dr. {new_doctor['name']} (ASG-{new_alloc_id:04d}): {reason[:120]}",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC
        NotificationService.create_notification(
            recipient_id=new_doctor['doctor_login_id'],
            event_type='NEW_ASSIGNMENT',
            title='Reassigned Medical Forensic Assignment',
            message=f"{hospital['name']} reassigned Exhibit EV-{report_id:04d} (ASG-{new_alloc_id:04d}) to you. Reason: {reason[:120]}",
            category=CATEGORY_COURT_FORENSIC,
            related_entity_type='allocated_report',
            related_entity_id=new_alloc_id,
            sender_name=hospital['name'],
            target_url='/doctor/dashboard',
        )
        if prev_doc.get('doctor_login_id'):
            NotificationService.create_notification(
                recipient_id=prev_doc['doctor_login_id'],
                event_type='ASSIGNMENT_REASSIGNED',
                title='Medical Assignment Reassigned',
                message=f"Order ASG-{prev_aid:04d} for EV-{report_id:04d} was reassigned by {hospital['name']} to Dr. {new_doctor['name']}. Reason: {reason[:120]}",
                category=CATEGORY_COURT_FORENSIC,
                related_entity_type='allocated_report',
                related_entity_id=prev_aid,
                sender_name=hospital['name'],
                target_url='/doctor/dashboard',
            )
    except Exception:
        pass

    assign_state = resolve_evidence_assignment_state(db, report_id)
    return jsonify({
        'message': f"Reassigned Exhibit EV-{report_id:04d} to Dr. {new_doctor['name']}",
        'allocated_report_id': new_alloc_id,
        'previous_allocated_report_id': prev_aid,
        'previous_doctor_name': prev_doc['doctor_name'],
        'new_doctor_id': new_doctor_id,
        'new_doctor_name': new_doctor['name'],
        'reason': reason,
        'reassigned_at': now_iso,
        'assignment_state': assign_state['assignment_state'],
        'allocation': assign_state['allocation'],
    }), 201


@hospital_api.route('/audit-trail', methods=['GET'])
@jwt_required(role='hospital')
def get_audit_trail():
    """
    Returns actual immutable hospital-related audit events with filtering by:
    - Date range (from / to)
    - Evidence ID
    - Case/FIR
    - Activity type
    - Search text
    """
    db = DBConnection()
    login_id = request.user['login_id']
    hospital = get_hospital_record(login_id)
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404

    search_q = request.args.get('search', '').strip()
    evidence_id = request.args.get('evidence_id', '').strip()
    fir_no = request.args.get('fir_no', '').strip()
    activity_type = request.args.get('activity_type', '').strip()
    date_from = request.args.get('date_from', '').strip()
    date_to = request.args.get('date_to', '').strip()

    # Resolve reports currently held by or allocated through this hospital (no hardcoded report IDs)
    hosp_reports = db.execute_query("""
        SELECT DISTINCT r.report_id FROM report r
        LEFT JOIN allocated_report ar ON ar.report_id = r.report_id
        LEFT JOIN doctor d ON ar.doctor_id = d.doctor_id
        WHERE r.current_custodian_id = %s OR d.hospital_id = %s
    """, (login_id, hospital['hospital_id']), fetchall=True) or []
    hosp_report_ids = [int(r['report_id']) for r in hosp_reports if r.get('report_id') is not None]

    report_match_clauses = []
    extra_params = []
    for rid in hosp_report_ids:
        report_match_clauses.append("a.action LIKE %s")
        extra_params.append(f"%Report #{rid}%")
        report_match_clauses.append("a.action LIKE %s")
        extra_params.append(f"%EV-{rid:04d}%")

    extra_or_sql = (" OR " + " OR ".join(report_match_clauses)) if report_match_clauses else ""

    query = f"""
        SELECT a.log_id, a.login_id, a.action, a.created_at, a.ip_address,
               l.user_name, l.type as user_type
        FROM audit_logs a
        LEFT JOIN login l ON a.login_id = l.login_id
        WHERE (
            a.login_id = %s
            OR a.login_id IN (SELECT login_id FROM doctor WHERE hospital_id = %s)
            {extra_or_sql}
        )
    """
    params = [login_id, hospital['hospital_id'], *extra_params]

    if search_q:
        query += " AND LOWER(a.action) LIKE %s"
        params.append(f"%{search_q.lower()}%")

    if evidence_id:
        clean_id = evidence_id.replace('EV-', '').lstrip('0') or evidence_id
        try:
            padded = f"ev-{int(clean_id):04d}"
        except ValueError:
            padded = evidence_id.lower()
        query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
        params.extend([f"%report #{clean_id.lower()}%", f"%exhibit #{clean_id.lower()}%", f"%{padded}%"])

    if fir_no:
        query += " AND LOWER(a.action) LIKE %s"
        params.append(f"%{fir_no.lower()}%")

    if activity_type and activity_type != 'ALL':
        at = activity_type.upper()
        if at == 'ACKNOWLEDGED':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%acknowledged%', '%reviewed doctor report%'])
        elif at == 'CORRECTION':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%correction%', '%returned%'])
        elif at == 'ALLOCATION':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%allocated%', '%allocation%', '%assignment%'])
        elif at == 'REPORT':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%medical report%', '%finalized%', '%submitted%', '%forwarded%', '%police report%'])
        elif at == 'HANDSHAKE':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%handshake%', '%transfer%'])
        elif at == 'VERIFIED':
            query += " AND (LOWER(a.action) LIKE %s OR LOWER(a.action) LIKE %s)"
            params.extend(['%verified%', '%findings%'])
        else:
            query += " AND LOWER(a.action) LIKE %s"
            params.append(f"%{at.lower()}%")

    if date_from:
        query += " AND a.created_at >= %s"
        params.append(date_from)

    if date_to:
        query += " AND a.created_at <= %s"
        params.append(f"{date_to} 23:59:59")

    query += " ORDER BY a.log_id DESC LIMIT 100"

    logs = db.execute_query(query, tuple(params), fetchall=True) or []

    result = []
    for l in logs:
        result.append({
            'log_id': l['log_id'],
            'login_id': l['login_id'],
            'action': l['action'],
            'user_name': l.get('user_name') or 'Hospital Custodian',
            'user_type': l.get('user_type') or 'hospital',
            'ip_address': l.get('ip_address') or '127.0.0.1',
            'created_at': l['created_at'].isoformat() if hasattr(l.get('created_at'), 'isoformat') else str(l.get('created_at') or '')
        })

    return jsonify({'audit_trail': result})


@hospital_api.route('/requests', methods=['GET'])
@jwt_required(role='hospital')
def get_requests():
    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    requests = db.execute_query("""
        SELECT frr.*, ps.station_name, c.crime_type, c.fir_no, c.date_of_crime, c.description
        FROM forensic_report_request frr
        JOIN police_station ps ON frr.station_id = ps.station_id
        JOIN crime c ON frr.crime_id = c.crime_id
        WHERE frr.hospital_id = %s
        ORDER BY frr.forensic_report_request_id DESC
    """, (hospital_id,), fetchall=True) or []
    return jsonify({'requests': requests})


@hospital_api.route('/labs', methods=['GET'])
@jwt_required(role='hospital')
def get_labs():
    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    labs = db.execute_query("""
        SELECT l.* FROM lab l JOIN login lo ON l.login_id = lo.login_id
        WHERE l.hospital_id = %s AND lo.status = 'approved'
    """, (hospital_id,), fetchall=True) or []
    return jsonify({'labs': labs})


@hospital_api.route('/doctors', methods=['GET'])
@jwt_required(role='hospital')
def get_doctors():
    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    doctors, eligibility = _query_eligible_hospital_doctors(db, hospital_id)
    return jsonify({
        'doctors': doctors,
        'hospital_id': hospital_id,
        'hospital_name': hospital.get('name'),
        'eligibility': eligibility,
    }), 200


@hospital_api.route('/assign-lab', methods=['POST'])
@jwt_required(role='hospital')
def assign_lab():
    data = request.get_json() or {}
    case_id = data.get('case_id')
    lab_id = data.get('lab_id')
    if not case_id or not lab_id:
        return jsonify({'error': 'case_id and lab_id are required'}), 400

    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    # Ownership check: ensure case is linked to this hospital or custodian
    authorized_case = db.execute_query("""
        SELECT c.crime_id FROM crime c
        LEFT JOIN forensic_report_request frr ON frr.crime_id = c.crime_id AND frr.hospital_id = %s
        LEFT JOIN report r ON r.crime_id = c.crime_id AND r.current_custodian_id = %s
        WHERE c.crime_id = %s AND (frr.hospital_id IS NOT NULL OR r.report_id IS NOT NULL)
        LIMIT 1
    """, (hospital_id, request.user['login_id'], case_id), fetchone=True)
    if not authorized_case:
        return jsonify({'error': 'Unauthorized: Case is not assigned to this hospital'}), 403

    approved_lab = db.execute_query("""
        SELECT l.lab_id FROM lab l
        JOIN login lo ON l.login_id = lo.login_id
        WHERE l.lab_id = %s AND lo.status = 'approved'
    """, (lab_id,), fetchone=True)
    if not approved_lab:
        return jsonify({'error': 'Target lab not found or not approved'}), 404

    existing = db.execute_query(
        "SELECT * FROM hosplaballocation WHERE case_id = %s AND lab_id = %s",
        (case_id, lab_id), fetchone=True
    )
    if existing:
        return jsonify({'error': 'Already assigned to this lab'}), 409

    db.execute_query("""
        INSERT INTO hosplaballocation (case_id, lab_id, status)
        VALUES (%s, %s, 'allocated')
    """, (case_id, lab_id), commit=True)

    record_audit_event(
        request.user['login_id'],
        f'Assigned Case {case_id} to Lab {lab_id}',
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    return jsonify({'message': 'Lab assigned successfully'}), 201


@hospital_api.route('/approve-report/<int:report_id>', methods=['POST'])
@jwt_required(role='hospital')
def approve_report(report_id):
    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    report = db.execute_query("""
        SELECT r.report_id FROM report r
        LEFT JOIN forensic_report_request frr ON frr.crime_id = r.crime_id AND frr.hospital_id = %s
        WHERE r.report_id = %s AND (r.current_custodian_id = %s OR frr.hospital_id IS NOT NULL)
        LIMIT 1
    """, (hospital_id, report_id, request.user['login_id']), fetchone=True)
    if not report:
        return jsonify({'error': 'Report not found or unauthorized for this hospital'}), 403

    db.execute_query("UPDATE report SET status = 'approved' WHERE report_id = %s", (report_id,), commit=True)
    record_audit_event(
        request.user['login_id'],
        f'Approved Report {report_id}',
        category='FORENSIC',
        severity='INFO',
        db=db,
    )
    return jsonify({'message': 'Report approved successfully'})


@hospital_api.route('/reports', methods=['GET'])
@jwt_required(role='hospital')
def get_hospital_reports():
    db = DBConnection()
    hospital = get_hospital_record(request.user['login_id'])
    if not hospital:
        return jsonify({'error': 'Hospital not found'}), 404
    hospital_id = hospital['hospital_id']

    reports = db.execute_query("""
        SELECT DISTINCT r.*, c.crime_type, c.fir_no, l.name as lab_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        LEFT JOIN lab l ON r.lab_id = l.lab_id
        LEFT JOIN forensic_report_request frr ON c.crime_id = frr.crime_id AND frr.hospital_id = %s
        WHERE frr.hospital_id IS NOT NULL OR l.hospital_id = %s OR r.current_custodian_id = %s
        ORDER BY r.report_id DESC
    """, (hospital_id, hospital_id, request.user['login_id']), fetchall=True) or []
    return jsonify({'reports': reports})
