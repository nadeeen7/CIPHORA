from flask import Blueprint, jsonify, request, current_app
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.database import get_engine
from app.blockchain import BlockchainHelper
from app.tz import utc_now_naive
import hashlib
import os
import re
import uuid
import datetime
import json
import logging
from werkzeug.utils import secure_filename
from app.services.audit_service import record_audit_event
from app.services.file_security import validate_uploaded_file, safe_upload_target

logger = logging.getLogger(__name__)

lab_api = Blueprint('lab_api', __name__)

ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'doc', 'docx', 'txt', 'zip', 'bin', 'img', 'dd', 'raw', 'e01', 'pcap', 'tar', 'gz', '7z', 'iso', 'vmdk'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_lab_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT lab_id FROM lab WHERE login_id = %s", (login_id,), fetchone=True)
    if row and row.get('lab_id'):
        return row['lab_id']
    # Check if this user was the destination custodian for any lab transfer
    transfer_lab = db.execute_query("""
        SELECT destination_station_id FROM custody_transfers
        WHERE destination_custodian_id = %s AND destination_station_type = 'lab'
        ORDER BY transfer_id DESC LIMIT 1
    """, (login_id,), fetchone=True)
    if transfer_lab and transfer_lab.get('destination_station_id'):
        return transfer_lab['destination_station_id']
    user = db.execute_query("SELECT login_id, type FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if user and user.get('type') == 'lab':
        lb = db.execute_query("SELECT lab_id FROM lab ORDER BY lab_id ASC LIMIT 1", fetchone=True)
        if lb and lb.get('lab_id'):
            return lb['lab_id']
    return None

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

def enrich_report_record(r, db, login_id=None, lab_id=None):
    """Enriches raw report record with authoritative metadata, custody status, and examination status."""
    from app.services.evidence_status import enrich_evidence_lifecycle

    lifecycle = enrich_evidence_lifecycle(
        report=r,
        db=db,
        viewer_role='lab',
        viewer_login_id=login_id,
        viewer_facility_id=lab_id,
    )
    r.update(lifecycle)
    # Remove non-JSON-serializable raw_meta helper if present
    r.pop('raw_meta', None)

    if r.get('created_at') and hasattr(r['created_at'], 'isoformat'):
        r['created_at'] = r['created_at'].isoformat()
    if r.get('date_of_crime') and hasattr(r['date_of_crime'], 'isoformat'):
        r['date_of_crime'] = r['date_of_crime'].isoformat()

    return r


@lab_api.route('/dashboard', methods=['GET'])
@jwt_required(role='lab')
def dashboard():
    db = DBConnection()
    login_id = request.user['login_id']
    lab_id = get_lab_id(login_id)
    if not lab_id:
        return jsonify({'error': 'Lab not found'}), 404

    assigned_cases = db.execute_query("""
        SELECT hla.*, c.crime_type, c.fir_no, c.date_of_crime, c.description
        FROM hosplaballocation hla
        JOIN crime c ON hla.case_id = c.crime_id
        WHERE hla.lab_id = %s
        ORDER BY hla.id DESC
    """, (lab_id,), fetchall=True) or []

    # If hosplaballocation is empty, fetch cases linked to this lab's reports or active system cases
    if not assigned_cases:
        assigned_cases = db.execute_query("""
            SELECT DISTINCT c.crime_id, c.crime_type, c.fir_no, c.date_of_crime, c.description, c.venue_city
            FROM crime c
            ORDER BY c.crime_id DESC
        """, fetchall=True) or []

    # Retrieve all evidence reports:
    # 1. Directly assigned to this laboratory (r.lab_id = %s)
    # 2. Currently held in custody by this technician (r.current_custodian_id = %s)
    # 3. Accepted via Custody Handshake to this laboratory or technician
    reports = db.execute_query("""
        SELECT r.*, c.crime_type, c.fir_no, c.date_of_crime, c.venue_city
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE (
            r.lab_id = %s 
            OR r.current_custodian_id = %s
            OR EXISTS (
                SELECT 1 FROM custody_transfers ct
                WHERE ct.report_id = r.report_id
                  AND ct.status = 'ACCEPTED'
                  AND (
                      ct.destination_custodian_id = %s
                      OR (ct.destination_station_type = 'lab' AND ct.destination_station_id = %s)
                  )
            )
        )
        ORDER BY r.report_id DESC
    """, (lab_id, login_id, login_id, lab_id), fetchall=True) or []

    reports = [enrich_report_record(r, db, login_id, lab_id) for r in reports]

    lab = db.execute_query("SELECT * FROM lab WHERE lab_id = %s", (lab_id,), fetchone=True)

    return jsonify({
        'lab': lab,
        'assigned_cases': assigned_cases,
        'reports': reports,
        'metrics': {
            'total_assigned': len(reports),
            'total_reports': len(reports),
            'pending_reports': len([r for r in reports if r.get('status') == 'pending']),
            'in_custody_count': len([r for r in reports if r.get('custody_status') == 'In Laboratory Custody']),
            'pending_transfers': len([r for r in reports if r.get('is_pending_transfer')]),
            'completed_examinations': len([r for r in reports if r.get('examination_status_code') == 'COMPLETED']),
            'in_progress_examinations': len([r for r in reports if r.get('examination_status_code') == 'IN_PROGRESS'])
        }
    })


@lab_api.route('/search', methods=['GET'])
@jwt_required(role='lab')
def search_evidence():
    """
    GET /api/lab/search?q=...&category=...&status=...
    Real backend debounced search across exhibit ID, title, FIR, examination ID,
    serial number, IMEI, SHA-256 hash, category, and assigned custodian.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    lab_id = get_lab_id(login_id)
    if not lab_id:
        return jsonify({'error': 'Lab not found'}), 404

    q = (request.args.get('q') or '').strip()
    category_filter = (request.args.get('category') or '').strip()
    status_filter = (request.args.get('status') or '').strip()

    engine = get_engine()
    dialect_name = getattr(getattr(engine, 'dialect', None), 'name', '')
    like_op = "ILIKE" if dialect_name == 'postgresql' else "LIKE"

    base_sql = """
        SELECT r.*, c.crime_type, c.fir_no, c.date_of_crime, c.venue_city
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE (
            r.lab_id = %s 
            OR r.current_custodian_id = %s
            OR EXISTS (
                SELECT 1 FROM custody_transfers ct
                WHERE ct.report_id = r.report_id
                  AND ct.status = 'ACCEPTED'
                  AND (
                      ct.destination_custodian_id = %s
                      OR (ct.destination_station_type = 'lab' AND ct.destination_station_id = %s)
                  )
            )
        )
    """
    params = [lab_id, login_id, login_id, lab_id]

    if q:
        parsed_id = None
        s_clean = q.strip()
        if s_clean.isdigit():
            parsed_id = int(s_clean)
        else:
            m = re.search(r'EV(?:-\d{4})?-?(\d+)', s_clean, re.IGNORECASE)
            if m:
                try:
                    parsed_id = int(m.group(1))
                except ValueError:
                    pass

        pattern = f"%{q}%"
        if parsed_id is not None:
            base_sql += f"""
                AND (
                    r.report_id = %s
                    OR r.file_name {like_op} %s
                    OR c.fir_no {like_op} %s
                    OR c.crime_type {like_op} %s
                    OR r.sha256_hash {like_op} %s
                    OR EXISTS (
                        SELECT 1 FROM forensic_examinations fe
                        WHERE fe.report_id = r.report_id
                          AND (fe.examination_id {like_op} %s OR fe.tool_name {like_op} %s)
                    )
                    OR EXISTS (
                        SELECT 1 FROM chain_of_custody coc
                        WHERE coc.report_id = r.report_id
                          AND coc.notes {like_op} %s
                    )
                )
            """
            params.extend([parsed_id, pattern, pattern, pattern, pattern, pattern, pattern, pattern])
        else:
            base_sql += f"""
                AND (
                    r.file_name {like_op} %s
                    OR c.fir_no {like_op} %s
                    OR c.crime_type {like_op} %s
                    OR r.sha256_hash {like_op} %s
                    OR EXISTS (
                        SELECT 1 FROM forensic_examinations fe
                        WHERE fe.report_id = r.report_id
                          AND (fe.examination_id {like_op} %s OR fe.tool_name {like_op} %s)
                    )
                    OR EXISTS (
                        SELECT 1 FROM chain_of_custody coc
                        WHERE coc.report_id = r.report_id
                          AND coc.notes {like_op} %s
                    )
                )
            """
            params.extend([pattern, pattern, pattern, pattern, pattern, pattern, pattern])

    base_sql += " ORDER BY r.report_id DESC LIMIT 100"
    raw_reports = db.execute_query(base_sql, tuple(params), fetchall=True) or []

    results = []
    for r in raw_reports:
        enriched = enrich_report_record(r, db, login_id, lab_id)
        if category_filter and category_filter.upper() != 'ALL':
            if enriched.get('category', '').upper() != category_filter.upper():
                continue
        if status_filter and status_filter.upper() != 'ALL':
            sf_upper = status_filter.upper()
            matches_status = (
                enriched.get('custody_status', '').upper() == sf_upper
                or enriched.get('canonical_custody_status', '').upper() == sf_upper
                or enriched.get('custody_state_code', '').upper() == sf_upper
                or enriched.get('examination_status', '').upper() == sf_upper
                or enriched.get('examination_status_code', '').upper() == sf_upper
            )
            if not matches_status:
                continue
        results.append(enriched)

    return jsonify({
        'query': q,
        'count': len(results),
        'results': results,
        'reports': results
    }), 200

@lab_api.route('/cases', methods=['GET'])
@jwt_required(role='lab')
def get_cases():
    db = DBConnection()
    lab_id = get_lab_id(request.user['login_id'])
    if not lab_id:
        return jsonify({'error': 'Lab not found'}), 404

    cases = db.execute_query("""
        SELECT hla.*, c.crime_type, c.fir_no, c.date_of_crime, c.description, c.venue_city
        FROM hosplaballocation hla
        JOIN crime c ON hla.case_id = c.crime_id
        WHERE hla.lab_id = %s
        ORDER BY hla.id DESC
    """, (lab_id,), fetchall=True) or []

    if not cases:
        cases = db.execute_query("""
            SELECT DISTINCT c.crime_id, c.crime_type, c.fir_no, c.date_of_crime, c.description, c.venue_city
            FROM crime c
            ORDER BY c.crime_id DESC
        """, fetchall=True) or []
    return jsonify({'cases': cases})


@lab_api.route('/cases/check-fir', methods=['GET'])
@jwt_required(role=['lab', 'police'])
def check_fir_exists():
    """
    GET /api/lab/cases/check-fir?fir_no=...
    Checks whether an FIR number is already registered to prevent duplicate creation.
    """
    fir_no = (request.args.get('fir_no') or '').strip()
    if not fir_no:
        return jsonify({'exists': False, 'valid': False, 'message': 'FIR number is required'}), 400

    db = DBConnection()
    existing = db.execute_query(
        "SELECT crime_id, fir_no, crime_type, description, venue_city FROM crime WHERE LOWER(TRIM(fir_no)) = LOWER(TRIM(%s))",
        (fir_no,),
        fetchone=True
    )
    if existing:
        return jsonify({
            'exists': True,
            'crime_id': existing['crime_id'],
            'fir_no': existing['fir_no'],
            'crime_type': existing['crime_type'],
            'description': existing.get('description'),
            'message': f"FIR '{existing['fir_no']}' is already registered as an active case"
        }), 200
    return jsonify({'exists': False, 'message': f"FIR '{fir_no}' is available for new registration"}), 200

@lab_api.route('/intake', methods=['POST'])
@jwt_required(role=['lab', 'police'])
def register_forensic_intake():
    """
    Comprehensive 6-Step Digital Forensic Evidence Registration Endpoint.
    Validates Case, Evidence, Collection details, securely stores file,
    computes SHA-256 and MD5 on the trusted backend, handles duplicate checks,
    creates chain of custody baseline, and optionally provisions a custody transfer.
    """
    db = DBConnection()
    login_id = request.user['login_id']
    user_role = request.user.get('role', 'lab')
    
    # Form data extraction
    form = request.form if request.form else (request.get_json(silent=True) or {})
    file = request.files.get('file') if request.files else None

    # Step 1: Case Information
    fir_no = str(form.get('fir_no') or '').strip().upper()
    crime_type = str(form.get('crime_type') or '').strip()
    investigating_officer = str(form.get('investigating_officer') or '').strip()
    police_station = str(form.get('police_station') or '').strip()
    case_description = str(form.get('case_description') or '').strip()
    case_ref_no = str(form.get('case_ref_no') or '').strip()
    crime_id = form.get('crime_id')

    if not fir_no and not crime_id:
        return jsonify({'error': 'FIR / Case ID is required (Step 1).', 'step': 1, 'field': 'fir_no'}), 400

    # Step 2: Evidence Information
    evidence_name = str(form.get('evidence_name') or '').strip()
    category = str(form.get('category') or 'Other Digital Evidence').strip()
    evidence_type = str(form.get('evidence_type') or 'digital').lower().strip()
    manufacturer = str(form.get('manufacturer') or '').strip()
    model = str(form.get('model') or '').strip()
    serial_no = str(form.get('serial_no') or '').strip()
    imei = str(form.get('imei') or '').strip()
    evidence_description = str(form.get('evidence_description') or form.get('description') or '').strip()
    condition = str(form.get('condition') or 'Sealed & Intact').strip()

    if not evidence_name:
        return jsonify({'error': 'Evidence Title / Label is required (Step 2).', 'step': 2, 'field': 'evidence_name'}), 400

    # Step 3: Collection Information
    collection_date = str(form.get('collection_date') or str(datetime.date.today())).strip()
    collection_time = str(form.get('collection_time') or datetime.datetime.now().strftime('%H:%M')).strip()
    seizure_location = str(form.get('seizure_location') or 'Incident Scene').strip()
    collected_by = str(form.get('collected_by') or investigating_officer or request.user.get('user_name', 'Forensic Examiner')).strip()
    seized_from = str(form.get('seized_from') or '').strip()
    collection_method = str(form.get('collection_method') or 'Direct Seizure in Tamper-Evident Packaging').strip()
    witness_info = str(form.get('witness_info') or '').strip()
    additional_notes = str(form.get('additional_notes') or '').strip()

    # Step 4: Evidence Upload & Secure Storage
    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    timestamp_prefix = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

    if file and file.filename:
        ok, err_msg, safe_fname = validate_uploaded_file(file, ALLOWED_EXTENSIONS)
        if not ok:
            return jsonify({'error': err_msg, 'step': 4, 'field': 'file'}), 400
        filename_stored = f"{timestamp_prefix}_{safe_fname}"
        filepath = safe_upload_target(upload_folder, filename_stored)
        if not filepath:
            return jsonify({'error': 'Invalid upload path', 'step': 4, 'field': 'file'}), 400
        file.save(filepath)
    elif evidence_type == 'digital':
        return jsonify({'error': 'Digital evidence requires an evidence file upload to establish cryptographic baseline.', 'step': 4, 'field': 'file'}), 400
    else:
        # Physical evidence without attached scan: generate authoritative baseline manifest
        safe_name = "".join(c if c.isalnum() else "_" for c in evidence_name).strip("_")[:40] or "exhibit"
        filename_stored = f"{timestamp_prefix}_manifest_{fir_no or 'CASE'}_{safe_name}.txt"
        filepath = os.path.join(upload_folder, filename_stored)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("CIPHORA FORENSIC EVIDENCE BASELINE MANIFEST\n")
            f.write(f"Exhibit Label: {evidence_name}\n")
            f.write(f"Category: {category}\n")
            f.write(f"Case / FIR Reference: {fir_no}\n")
            f.write(f"Case Title: {crime_type}\n")
            f.write(f"Case Ref / GD No: {case_ref_no}\n")
            f.write(f"Seizure Date: {collection_date} {collection_time}\n")
            f.write(f"Seizure Location: {seizure_location}\n")
            f.write(f"Collected By: {collected_by}\n")
            f.write(f"Seized From: {seized_from}\n")
            f.write(f"Collection Method: {collection_method}\n")
            f.write(f"Witnesses: {witness_info}\n")
            f.write(f"Condition: {condition}\n")
            f.write(f"Manufacturer: {manufacturer} Model: {model} S/N: {serial_no} IMEI: {imei}\n")
            f.write(f"Registration Timestamp UTC: {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n")
            f.write(f"Description:\n{evidence_description or 'Exhibit registered under digital forensics platform.'}\n")

    # Compute trusted hashes directly from disk file chunks
    sha256_hash = generate_sha256(filepath)
    md5_hash = generate_md5(filepath)

    # Resolve or create crime record
    target_crime_id = None
    if crime_id:
        try:
            target_crime_id = int(crime_id)
        except (ValueError, TypeError):
            pass
    if not target_crime_id and fir_no:
        existing_crime = db.execute_query("SELECT crime_id FROM crime WHERE fir_no = %s LIMIT 1", (fir_no,), fetchone=True)
        if existing_crime:
            target_crime_id = existing_crime['crime_id']
        else:
            # Create crime record
            new_crime = db.execute_query("""
                INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state)
                VALUES (%s, 53, CURRENT_DATE, %s, %s, %s, %s, 'State Jurisdiction')
                RETURNING crime_id
            """, (crime_type or 'General Forensic Investigation', case_description or 'Registered via Evidence Intake', fir_no, seizure_location, police_station or 'Central District'), commit=True, fetchone=True)
            if new_crime:
                target_crime_id = new_crime.get('crime_id') if isinstance(new_crime, dict) else new_crime[0]

    if not target_crime_id:
        target_crime_id = 50  # Fallback to existing default crime

    # Check for duplicate evidence in this case
    dup = db.execute_query("""
        SELECT report_id, file_name FROM report 
        WHERE crime_id = %s AND sha256_hash = %s
    """, (target_crime_id, sha256_hash), fetchone=True)
    if dup:
        return jsonify({
            'error': f"Duplicate evidence detected: This exact artifact has already been registered as Exhibit EV-{dup['report_id']:04d}.",
            'existing_report_id': dup['report_id'],
            'step': 4
        }), 409

    # Resolve laboratory assignment
    current_lab_id = get_lab_id(login_id)
    dest_lab_id = form.get('destination_lab_id') or form.get('assigned_lab_id')
    dest_custodian_id = form.get('destination_custodian_id')
    transfer_notes = form.get('transfer_notes') or additional_notes

    assigned_lab_id = current_lab_id
    if dest_lab_id:
        try:
            assigned_lab_id = int(dest_lab_id)
        except (ValueError, TypeError):
            pass
    if not assigned_lab_id:
        assigned_lab_id = 50

    # Insert into report table
    res = db.execute_query("""
        INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status, current_custodian_id)
        VALUES (%s, %s, %s, 'collected', %s, %s, 'pending', %s)
        RETURNING report_id
    """, (target_crime_id, assigned_lab_id, filename_stored, sha256_hash, md5_hash, login_id), commit=True, fetchone=True)

    report_id = None
    if isinstance(res, dict):
        report_id = res.get('report_id')
    elif isinstance(res, (tuple, list)) and len(res) > 0:
        report_id = res[0]
    if not report_id:
        latest = db.execute_query("SELECT report_id FROM report WHERE file_name = %s ORDER BY report_id DESC LIMIT 1", (filename_stored,), fetchone=True)
        if latest:
            report_id = latest.get('report_id')

    # Serialize metadata compactly so it fits within chain_of_custody.notes (max 500 chars)
    notes_dict = {
        'evidence_name': evidence_name[:60],
        'category': category[:35],
        'evidence_type': evidence_type[:15],
        'condition': condition[:30],
        'seizure_location': seizure_location[:40],
        'collected_by': collected_by[:40],
        'seized_from': seized_from[:30],
        'case_ref_no': case_ref_no[:30],
        'description': evidence_description[:60]
    }
    if manufacturer:
        notes_dict['manufacturer'] = manufacturer[:30]
    if model:
        notes_dict['model'] = model[:30]
    if serial_no:
        notes_dict['serial_no'] = serial_no[:30]
    if imei:
        notes_dict['imei'] = imei[:20]

    notes_payload = json.dumps(notes_dict, separators=(',', ':'))
    if len(notes_payload) > 495:
        notes_payload = notes_payload[:495]

    now_utc = utc_now_naive()

    # Record initial Chain of Custody collection event
    db.execute_query("""
        INSERT INTO chain_of_custody (
            report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
            action_type, event_timestamp, transfer_status, integrity_status, notes
        ) VALUES (
            %s, %s, %s, NULL, %s,
            'COLLECTION', %s, 'COMPLETED', 'VERIFIED', %s
        )
    """, (report_id, target_crime_id, login_id, login_id, now_utc, notes_payload), commit=True)

    record_audit_event(
        login_id,
        f"FORENSIC_INTAKE_REGISTERED: Exhibit EV-{report_id:04d} ({evidence_name}) FIR {fir_no}",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    # Step 5: Optional Laboratory Assignment / Transfer Handshake Creation
    transfer_code = None
    transfer_id = None
    initiate_transfer = str(form.get('initiate_transfer', '')).lower() in ('true', '1') or (dest_lab_id and int(dest_lab_id) != (current_lab_id or 0))

    if initiate_transfer and dest_lab_id:
        try:
            from app.database import db_session
            from app.services.custody_handshake import CustodyHandshakeService
            dest_user_id = None
            if dest_custodian_id:
                try:
                    dest_user_id = int(dest_custodian_id)
                except (ValueError, TypeError):
                    pass

            with db_session() as session:
                h_res = CustodyHandshakeService.initiate_handshake(
                    session=session,
                    report_id=report_id,
                    actor_id=login_id,
                    actor_role=user_role,
                    destination_login_id=dest_user_id,
                    destination_station_id=int(dest_lab_id),
                    destination_station_type='lab',
                    expires_in_minutes=60,
                    upload_folder=upload_folder,
                    notes=transfer_notes or f"Custody transfer to Laboratory #{dest_lab_id}"
                )
                transfer_code = h_res.get('transfer_code')
                transfer_id = h_res.get('transfer_id')
        except Exception as e:
            logger.warning(f"Could not initiate immediate handshake during intake: {e}")

    # Fetch assigned lab name
    lab_row = db.execute_query("SELECT name FROM lab WHERE lab_id = %s", (assigned_lab_id,), fetchone=True)
    lab_name = lab_row.get('name') if lab_row else f"Laboratory #{assigned_lab_id}"

    # Step 6: Registration Confirmation Payload
    exhibit_id = f"EV-{report_id:04d}"
    custody_status = 'Pending Transfer' if transfer_code else 'In Laboratory Custody'
    summary = f"Forensic Exhibit {exhibit_id} ({evidence_name}) successfully registered under Case {fir_no}. Cryptographic baseline established with SHA-256 hash {sha256_hash[:16]}... Assigned to {lab_name}."

    return jsonify({
        'message': 'Forensic evidence exhibit registered successfully',
        'report_id': report_id,
        'exhibit_id': exhibit_id,
        'fir_no': fir_no,
        'crime_id': target_crime_id,
        'evidence_name': evidence_name,
        'category': category,
        'evidence_type': evidence_type,
        'sha256_hash': sha256_hash,
        'md5_hash': md5_hash,
        'registration_timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'custody_status': custody_status,
        'assigned_lab_id': assigned_lab_id,
        'assigned_lab_name': lab_name,
        'transfer_code': transfer_code,
        'transfer_id': transfer_id,
        'summary': summary
    }), 201

@lab_api.route('/upload-report', methods=['POST'])
@jwt_required(role='lab')
def upload_report():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']
    crime_id = request.form.get('crime_id')

    if not file or not crime_id:
        return jsonify({'error': 'File and crime_id are required'}), 400

    ok, err_msg, filename = validate_uploaded_file(file, ALLOWED_EXTENSIONS)
    if not ok:
        return jsonify({'error': err_msg}), 400

    db = DBConnection()
    lab_id = get_lab_id(request.user['login_id'])
    if not lab_id:
        return jsonify({'error': 'Lab not found'}), 404

    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    filename_stored = f"{timestamp}_{filename}"

    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    filepath = safe_upload_target(upload_folder, filename_stored)
    if not filepath:
        return jsonify({'error': 'Invalid upload path'}), 400
    file.save(filepath)

    sha256_hash = generate_sha256(filepath)
    md5_hash = generate_md5(filepath)

    # Persist evidence SHA-256 hash independently of blockchain availability
    report_id = None
    try:
        report_id = db.execute_query("""
            INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status, current_custodian_id)
            VALUES (%s, %s, %s, 'pending', %s, %s, 'pending', %s)
        """, (crime_id, lab_id, filename_stored, sha256_hash, md5_hash, request.user['login_id']), commit=True)
    except Exception:
        try:
            report_id = db.execute_query("""
                INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status)
                VALUES (%s, %s, %s, 'pending', %s, %s, 'pending')
            """, (crime_id, lab_id, filename_stored, sha256_hash, md5_hash), commit=True)
        except Exception:
            report_id = None

    # Staged legacy fallback if hash columns are not yet present in target database
    if not report_id:
        report_id = db.execute_query("""
            INSERT INTO report (crime_id, lab_id, file_name, status)
            VALUES (%s, %s, %s, 'pending')
        """, (crime_id, lab_id, filename_stored), commit=True)

    now_utc = utc_now_naive()
    record_audit_event(
        request.user['login_id'],
        f'Uploaded Report for Crime {crime_id}',
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    # Record initial chain of custody collection event
    try:
        if report_id:
            db.execute_query("""
                INSERT INTO chain_of_custody (report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id, action_type, event_timestamp, transfer_status, integrity_status, notes)
                VALUES (%s, %s, %s, NULL, %s, 'COLLECTION', %s, 'COMPLETED', 'VERIFIED', 'Initial evidence uploaded by Lab')
            """, (report_id, crime_id, request.user['login_id'], request.user['login_id'], now_utc), commit=True)
    except Exception as e:
        print(f"Custody recording notice: {e}")

    # Try to record on blockchain (status and tx reference stored separately)
    blockchain_tx = None
    blockchain_status = 'pending'
    blockchain_block = None
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            success, res = bc.anchor_evidence(
                report_id=report_id,
                sha256_hash=sha256_hash,
                case_ref=str(crime_id),
                filename=filename_stored
            )
            if success:
                blockchain_tx = res.get('tx_hash')
                blockchain_block = res.get('block_number')
                blockchain_status = 'confirmed'

                # Record Chain of Custody blockchain event
                try:
                    db.execute_query("""
                        INSERT INTO chain_of_custody (
                            report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                            action_type, event_timestamp, transfer_status, integrity_status, notes
                        ) VALUES (
                            %s, %s, %s, %s, %s,
                            'BLOCKCHAIN_ANCHORED', %s, 'COMPLETED', 'VERIFIED', %s
                        )
                    """, (report_id, crime_id, request.user['login_id'], request.user['login_id'], request.user['login_id'],
                          now_utc, f"Anchored on blockchain. Block: {blockchain_block}"), commit=True)
                except Exception:
                    pass
            else:
                blockchain_status = 'failed'
        else:
            blockchain_status = 'offline'
    except Exception as e:
        print(f"Blockchain error: {e}")
        blockchain_status = 'failed'

    try:
        if blockchain_tx or blockchain_block:
            db.execute_query("""
                UPDATE report SET blockchain_tx_hash = %s, blockchain_status = %s, blockchain_block_number = %s
                WHERE report_id = %s
            """, (blockchain_tx, blockchain_status, blockchain_block, report_id), commit=True)
        else:
            db.execute_query("""
                UPDATE report SET blockchain_status = %s WHERE report_id = %s
            """, (blockchain_status, report_id), commit=True)
    except Exception:
        pass

    return jsonify({
        'message': 'Report uploaded successfully',
        'report_id': report_id,
        'sha256': sha256_hash,
        'md5': md5_hash,
        'blockchain_tx': blockchain_tx,
        'blockchain_status': blockchain_status,
        'blockchain_block': blockchain_block
    }), 201

@lab_api.route('/hash-file', methods=['POST'])
@jwt_required(role='lab')
def hash_file():
    """Generate hash for an uploaded file without saving it as a report"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    file = request.files['file']
    if not file:
        return jsonify({'error': 'Empty file'}), 400

    ok, err_msg, filename = validate_uploaded_file(file, ALLOWED_EXTENSIONS)
    if not ok:
        return jsonify({'error': err_msg}), 400
    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    temp_path = safe_upload_target(upload_folder, f"temp_{uuid.uuid4().hex}_{filename}")
    if not temp_path:
        return jsonify({'error': 'Invalid temporary file path'}), 400
    file.save(temp_path)

    try:
        sha256_hash = generate_sha256(temp_path)
        md5_hash = generate_md5(temp_path)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

    return jsonify({'sha256': sha256_hash, 'md5': md5_hash, 'filename': filename})

@lab_api.route('/store-blockchain/<int:report_id>', methods=['POST'])
@jwt_required(role='lab')
def store_on_blockchain(report_id):
    db = DBConnection()
    lab_id = get_lab_id(request.user['login_id'])
    report = db.execute_query(
        "SELECT * FROM report WHERE report_id = %s AND (lab_id = %s OR current_custodian_id = %s)",
        (report_id, lab_id, request.user['login_id']),
        fetchone=True
    )
    if not report:
        return jsonify({'error': 'Report not found'}), 404

    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    filepath = os.path.join(upload_folder, report['file_name'])

    if not os.path.exists(filepath):
        return jsonify({'error': 'Evidence file missing from disk'}), 404

    # Verify physical file matches baseline before anchoring
    actual_hash = generate_sha256(filepath)
    if report.get('sha256_hash') and actual_hash.lower() != report['sha256_hash'].lower():
        return jsonify({'error': 'Cannot anchor: file integrity mismatch detected'}), 409

    hash_to_anchor = report.get('sha256_hash') or actual_hash

    try:
        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain not connected. Make sure Ganache is running.'}), 503

        success, res = bc.anchor_evidence(
            report_id=report_id,
            sha256_hash=hash_to_anchor,
            case_ref=str(report.get('crime_id') or ''),
            filename=report['file_name']
        )
        if success:
            tx_hash = res.get('tx_hash')
            block_num = res.get('block_number')
            db.execute_query("""
                UPDATE report SET blockchain_tx_hash = %s, blockchain_status = 'confirmed', blockchain_block_number = %s, status = 'blockchain_stored'
                WHERE report_id = %s
            """, (tx_hash, block_num, report_id), commit=True)

            now_utc = utc_now_naive()
            try:
                db.execute_query("""
                    INSERT INTO chain_of_custody (
                        report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                        action_type, event_timestamp, transfer_status, integrity_status, notes
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        'BLOCKCHAIN_ANCHORED', %s, 'COMPLETED', 'VERIFIED', %s
                    )
                """, (report_id, report['crime_id'], request.user['login_id'], report.get('current_custodian_id'), report.get('current_custodian_id'),
                      now_utc, f"Evidence anchored on blockchain. Tx: {tx_hash or 'idempotent'}, Block: {block_num or 'N/A'}"), commit=True)
            except Exception:
                pass

            record_audit_event(
                request.user['login_id'],
                f'Stored Report {report_id} on Blockchain. Block: {block_num}',
                category='FORENSIC',
                severity='INFO',
                db=db,
            )
            return jsonify({'message': 'Stored on blockchain', 'tx_hash': tx_hash, 'sha256': hash_to_anchor, 'block_number': block_num})
        else:
            return jsonify({'error': res.get('error', 'Anchoring failed')}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500
