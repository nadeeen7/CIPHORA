import os
import io
import copy
import json
import hashlib
import datetime
import logging
from flask import Blueprint, jsonify, request, current_app, send_file
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash
from app.api.middleware import jwt_required
from app.database import get_engine
from app.db import DBConnection
from app.blockchain import BlockchainHelper
from app.services.audit_service import record_audit_event
from app.services.file_security import validate_uploaded_file, safe_upload_target
from app.tz import utc_now_naive, ensure_utc_iso

logger = logging.getLogger(__name__)

police_api = Blueprint('police_api', __name__)

ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'doc', 'docx', 'txt', 'zip', 'bin', 'img', 'dd', 'e01', 'pcap', 'raw', 'csv', 'json'}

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

def ensure_accredited_lab(db):
    """
    Ensures that at least one accredited laboratory exists in the system
    so that report.lab_id foreign key constraint is satisfied.
    """
    lab = db.execute_query("SELECT lab_id, name FROM lab LIMIT 1", fetchone=True)
    if lab and lab.get('lab_id'):
        return lab['lab_id']

    # 1. Hospital
    hosp = db.execute_query("SELECT hospital_id FROM hospital LIMIT 1", fetchone=True)
    hosp_id = hosp.get('hospital_id') if hosp else None

    if not hosp_id:
        hosp_login = db.execute_query("SELECT login_id FROM login WHERE user_name = 'hospital_central'", fetchone=True)
        if not hosp_login:
            pw_hash = generate_password_hash('HospitalCentral123!', method='scrypt')
            db.execute_query(
                "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, 'hospital', 'approved')",
                ('hospital_central', pw_hash), commit=True
            )
            hosp_login = db.execute_query("SELECT login_id FROM login WHERE user_name = 'hospital_central'", fetchone=True)

        h_login_id = hosp_login['login_id'] if hosp_login else 1
        db.execute_query("""
            INSERT INTO hospital (name, place, post, pin, district, state, phone_no, email_id, login_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, ('Central Forensic & Medico-Legal Center', 'State Judicial Complex', 'Central PO', 682001, 'Central District', 'National', '0484-2391001', 'forensics@central.gov', h_login_id), commit=True)
        hosp = db.execute_query("SELECT hospital_id FROM hospital WHERE name = 'Central Forensic & Medico-Legal Center'", fetchone=True)
        hosp_id = hosp.get('hospital_id') if hosp else 1

    # 2. Lab user login
    lab_login = db.execute_query("SELECT login_id FROM login WHERE user_name = 'fsl_central'", fetchone=True)
    if not lab_login:
        pw_hash = generate_password_hash('LabCentral123!', method='scrypt')
        db.execute_query(
            "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, 'lab', 'approved')",
            ('fsl_central', pw_hash), commit=True
        )
        lab_login = db.execute_query("SELECT login_id FROM login WHERE user_name = 'fsl_central'", fetchone=True)

    l_login_id = lab_login['login_id'] if lab_login else 1

    # 3. Create lab entry
    db.execute_query("""
        INSERT INTO lab (hospital_id, name, phone_no, email_id, login_id)
        VALUES (%s, %s, %s, %s, %s)
    """, (hosp_id, 'Central Forensic Science Laboratory (CFSL)', '0484-2391002', 'cfsl@central.gov', l_login_id), commit=True)

    created_lab = db.execute_query("SELECT lab_id, name FROM lab WHERE name = 'Central Forensic Science Laboratory (CFSL)'", fetchone=True)
    return created_lab.get('lab_id') if created_lab else 1

def get_station_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT station_id FROM police_station WHERE login_id = %s", (login_id,), fetchone=True)
    if row and row.get('station_id'):
        return row['station_id']

    # Fallback: if user is an authorized police officer, inherit/associate with primary active police station
    user = db.execute_query("SELECT login_id, type FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if user and user.get('type') == 'police':
        default_station = db.execute_query("SELECT station_id FROM police_station ORDER BY station_id ASC LIMIT 1", fetchone=True)
        if default_station and default_station.get('station_id'):
            return default_station['station_id']
        # If no station exists at all, auto-create default central station
        db.execute_query("""
            INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, ('Central Police Station', 'City Center', 'Main PO', 682001, 'Central District', 'State', '0484-2391000', 'police@central.gov', login_id), commit=True)
        st = db.execute_query("SELECT station_id FROM police_station WHERE login_id = %s", (login_id,), fetchone=True)
        return st.get('station_id') if st else 1
    return None

@police_api.route('/dashboard', methods=['GET'])
@jwt_required(role='police')
def dashboard():
    db = DBConnection()
    login_id = request.user['login_id']
    station_id = get_station_id(login_id)
    if not station_id:
        return jsonify({'error': 'Police station not found'}), 404

    crimes = db.execute_query("SELECT * FROM crime WHERE station_id = %s ORDER BY crime_id DESC", (station_id,), fetchall=True) or []
    pending_requests = db.execute_query(
        "SELECT frr.*, h.name AS hospital_name FROM forensic_report_request frr "
        "JOIN hospital h ON frr.hospital_id = h.hospital_id "
        "WHERE frr.station_id = %s ORDER BY frr.forensic_report_request_id DESC",
        (station_id,), fetchall=True
    ) or []

    total_cases = len(crimes)
    pending = len([r for r in pending_requests if r['status'] == 'pending'])
    approved = len([r for r in pending_requests if r['status'] == 'approved'])

    # Evidence items count for this station
    ev_row = db.execute_query("""
        SELECT COUNT(*) AS cnt FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE c.station_id = %s
    """, (station_id,), fetchone=True)
    evidence_count = ev_row['cnt'] if ev_row else 0

    # In-Transfer count: strictly count active pending transfers (excluding CANCELLED, EXPIRED, ACCEPTED, REJECTED)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    tr_row = db.execute_query("""
        SELECT COUNT(DISTINCT r.report_id) AS cnt
        FROM custody_transfers ct
        JOIN report r ON ct.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE c.station_id = %s AND ct.status = 'PENDING'
        AND (ct.expires_at IS NULL OR ct.expires_at > %s)
    """, (station_id, now_iso), fetchone=True)
    in_transfer = tr_row['cnt'] if tr_row else 0

    # Findings count: continuity findings + completed examinations with findings
    findings_count = 0
    try:
        from app.database import get_engine
        from sqlalchemy import inspect
        engine = get_engine()
        inspector = inspect(engine)
        table_names = set(inspector.get_table_names())

        if 'anomalies' in table_names:
            f_row = db.execute_query("""
                SELECT COUNT(*) AS cnt FROM anomalies a
                WHERE a.report_id IN (
                    SELECT r.report_id FROM report r
                    JOIN crime c ON r.crime_id = c.crime_id
                    WHERE c.station_id = %s
                )
            """, (station_id,), fetchone=True)
            if f_row:
                findings_count += f_row.get('cnt', 0)

        if 'forensic_examinations' in table_names:
            fe_row = db.execute_query("""
                SELECT COUNT(*) AS cnt FROM forensic_examinations fe
                WHERE fe.status = 'COMPLETED' AND fe.findings IS NOT NULL AND fe.findings != ''
                AND fe.report_id IN (
                    SELECT r.report_id FROM report r
                    JOIN crime c ON r.crime_id = c.crime_id
                    WHERE c.station_id = %s
                )
            """, (station_id,), fetchone=True)
            if fe_row:
                findings_count += fe_row.get('cnt', 0)
    except Exception:
        pass

    station = db.execute_query("SELECT * FROM police_station WHERE station_id = %s", (station_id,), fetchone=True)

    return jsonify({
        'station': station,
        'crimes': crimes,
        'requests': pending_requests,
        'findings': findings_count,
        'metrics': {
            'total_cases': total_cases,
            'evidence_count': evidence_count,
            'in_transfer': in_transfer,
            'findings': findings_count,
            'pending_requests': pending,
            'approved_reports': approved
        }
    })

@police_api.route('/cases', methods=['GET'])
@jwt_required(role='police')
def get_cases():
    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Station not found'}), 404
    crimes = db.execute_query("SELECT * FROM crime WHERE station_id = %s ORDER BY crime_id DESC", (station_id,), fetchall=True) or []
    return jsonify({'cases': crimes})

@police_api.route('/cases', methods=['POST'])
@jwt_required(role='police')
def create_case():
    data = request.get_json() or {}

    fir_no = str(data.get('fir_no', '')).strip()
    crime_type = str(data.get('crime_type', '')).strip()
    date_of_crime = str(data.get('date_of_crime', '')).strip()
    description = str(data.get('description', '')).strip()

    # Field-specific validation for core FIR fields
    missing_fields = []
    if not fir_no:
        missing_fields.append('fir_no')
    if not crime_type:
        missing_fields.append('crime_type')
    if not date_of_crime:
        missing_fields.append('date_of_crime')
    if not description:
        missing_fields.append('description')

    if missing_fields:
        field_labels = {
            'fir_no': 'FIR Number',
            'crime_type': 'Investigation Title / Crime Type',
            'date_of_crime': 'Date of Crime',
            'description': 'Description & Seizure Details'
        }
        missing_names = [field_labels.get(f, f) for f in missing_fields]
        return jsonify({
            'error': f"Missing required fields: {', '.join(missing_names)}.",
            'missing_fields': missing_fields,
            'field': missing_fields[0],
            'error_code': 'MISSING_REQUIRED_FIELDS'
        }), 400

    # Validate Date of Crime format (YYYY-MM-DD)
    try:
        from datetime import datetime
        parsed_date = datetime.strptime(date_of_crime, '%Y-%m-%d').date()
    except (ValueError, TypeError):
        return jsonify({
            'error': 'Invalid Date of Crime format. Please select a valid date (YYYY-MM-DD).',
            'field': 'date_of_crime',
            'error_code': 'INVALID_DATE'
        }), 400

    # Validate Description length (String(500) database constraint)
    if len(description) > 500:
        return jsonify({
            'error': f"Description exceeds maximum allowed length of 500 characters (currently {len(description)}).",
            'field': 'description',
            'error_code': 'DESCRIPTION_TOO_LONG'
        }), 400

    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Police station not found for current session.'}), 404

    # Check for duplicate FIR number to prevent collision
    existing_fir = db.execute_query(
        "SELECT crime_id, fir_no FROM crime WHERE LOWER(TRIM(fir_no)) = LOWER(TRIM(%s))",
        (fir_no,),
        fetchone=True
    )
    if existing_fir:
        return jsonify({
            'error': f"FIR Number '{fir_no}' is already registered in the system.",
            'field': 'fir_no',
            'error_code': 'DUPLICATE_FIR_NUMBER'
        }), 409

    # Default venue location from station profile if not explicitly supplied
    station = db.execute_query("SELECT * FROM police_station WHERE station_id = %s", (station_id,), fetchone=True) or {}
    station_place = station.get('place') if station.get('place') and station.get('place') != 'N/A' else 'Station Jurisdiction'
    station_district = station.get('district') if station.get('district') and station.get('district') != 'N/A' else (station.get('station_name') or 'Central District')
    station_state = station.get('state') if station.get('state') and station.get('state') != 'N/A' else 'National Jurisdiction'

    venue_place = (str(data.get('venue_place') or '').strip() or station_place)[:60]
    venue_city = (str(data.get('venue_city') or '').strip() or station_district)[:60]
    venue_state = (str(data.get('venue_state') or '').strip() or station_state)[:60]

    res = db.execute_query("""
        INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING crime_id
    """, (crime_type, station_id, date_of_crime, description,
          fir_no, venue_place, venue_city, venue_state), commit=True, fetchone=True)

    crime_id = None
    if isinstance(res, dict):
        crime_id = res.get('crime_id')
    elif isinstance(res, (tuple, list)) and len(res) > 0:
        crime_id = res[0]

    if not crime_id or crime_id is True:
        latest = db.execute_query("SELECT crime_id FROM crime WHERE fir_no = %s ORDER BY crime_id DESC LIMIT 1", (fir_no,), fetchone=True)
        if latest and isinstance(latest, dict):
            crime_id = latest.get('crime_id')

    record_audit_event(request.user['login_id'], f'Created Case: FIR #{fir_no}', category='FORENSIC', severity='INFO', db=db)

    try:
        from app.services.notification_service import NotificationService, CATEGORY_CASE_MGMT
        NotificationService.notify_station(
            station_id=station_id,
            event_type='CASE_REGISTERED',
            title='New Case FIR Registered',
            message=f"Case FIR {fir_no} ({crime_type}) registered under station jurisdiction.",
            category=CATEGORY_CASE_MGMT,
            related_entity_type='crime',
            related_entity_id=crime_id,
            sender_name=request.user.get('username', 'Officer'),
            target_url='/police/dashboard?tab=cases'
        )
        NotificationService.notify_admins(
            event_type='CASE_REGISTERED',
            title='New FIR Registered',
            message=f"FIR {fir_no} registered under station custody.",
            category=CATEGORY_CASE_MGMT,
            related_entity_type='crime',
            related_entity_id=crime_id,
            sender_name=request.user.get('username', 'Officer'),
            target_url='/admin/dashboard?tab=cases'
        )
    except Exception as e:
        logger.error(f"Failed to send case registration notification: {e}")

    return jsonify({
        'message': f"Case FIR #{fir_no} registered successfully.",
        'crime_id': crime_id,
        'fir_no': fir_no
    }), 201

@police_api.route('/hospitals', methods=['GET'])
@jwt_required(role='police')
def get_hospitals():
    db = DBConnection()
    hospitals = db.execute_query(
        "SELECT h.* FROM hospital h JOIN login l ON h.login_id = l.login_id WHERE l.status = 'approved'",
        fetchall=True
    ) or []
    return jsonify({'hospitals': hospitals})

@police_api.route('/assign-hospital', methods=['POST'])
@jwt_required(role='police')
def assign_hospital():
    data = request.get_json() or {}
    crime_id = data.get('crime_id')
    hospital_id = data.get('hospital_id')
    if not crime_id or not hospital_id:
        return jsonify({'error': 'crime_id and hospital_id are required'}), 400

    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Police station not found'}), 404

    owned_case = db.execute_query(
        "SELECT crime_id FROM crime WHERE crime_id = %s AND station_id = %s",
        (crime_id, station_id), fetchone=True
    )
    if not owned_case:
        return jsonify({'error': 'Unauthorized: Case does not belong to your police station'}), 403

    existing = db.execute_query(
        "SELECT * FROM forensic_report_request WHERE crime_id = %s AND hospital_id = %s",
        (crime_id, hospital_id), fetchone=True
    )
    if existing:
        return jsonify({'error': 'Already assigned to this hospital'}), 409

    db.execute_query("""
        INSERT INTO forensic_report_request (station_id, crime_id, hospital_id, status)
        VALUES (%s, %s, %s, 'pending')
    """, (station_id, crime_id, hospital_id), commit=True)

    record_audit_event(
        request.user['login_id'],
        f'Assigned Case {crime_id} to Hospital {hospital_id}',
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    return jsonify({'message': 'Hospital assigned successfully'}), 201

@police_api.route('/evidence', methods=['GET'])
@jwt_required(role='police')
def get_evidence():
    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Police station not found'}), 404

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
            l.name AS lab_name,
            u.user_name AS custodian_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        JOIN police_station ps ON c.station_id = ps.station_id
        LEFT JOIN lab l ON r.lab_id = l.lab_id
        LEFT JOIN login u ON r.current_custodian_id = u.login_id
        WHERE c.station_id = %s
        ORDER BY r.report_id DESC
    """, (station_id,), fetchall=True) or []

    from app.services.evidence_status import enrich_evidence_lifecycle
    login_id = request.user['login_id']

    evidence_list = []
    for r in reports:
        lifecycle = enrich_evidence_lifecycle(
            report=r,
            db=db,
            viewer_role='police',
            viewer_login_id=login_id,
            viewer_facility_id=station_id,
        )

        item = {
            'report_id': r['report_id'],
            'crime_id': r['crime_id'],
            'fir_no': r['fir_no'],
            'crime_type': r['crime_type'],
            'evidence_name': lifecycle['evidence_name'],
            'evidence_type': lifecycle['evidence_type'],
            'category': lifecycle['category'],
            'condition': lifecycle['condition'],
            'seizure_location': lifecycle['seizure_location'],
            'officer_name': lifecycle['officer_name'],
            'description': lifecycle['description'],
            'file_name': r['file_name'],
            'sha256_hash': r['sha256_hash'],
            'md5_hash': r['md5_hash'],
            'status': r['status'],
            'custody_status': lifecycle['custody_status'],
            'canonical_custody_status': lifecycle['canonical_custody_status'],
            'custody_state_code': lifecycle['custody_state_code'],
            'custody_holder_summary': lifecycle['custody_holder_summary'],
            'custodian_role': lifecycle['custodian_role'],
            'custodian_facility_name': lifecycle['custodian_facility_name'],
            'is_pending_transfer': lifecycle['is_pending_transfer'],
            'active_transfer_code': lifecycle['active_transfer_code'],
            'can_initiate_transfer': lifecycle['can_initiate_transfer'],
            'examination_status': lifecycle['examination_status'],
            'examination_status_code': lifecycle['examination_status_code'],
            'latest_examination_id': lifecycle['latest_examination_id'],
            'blockchain_status': r['blockchain_status'] or 'unanchored',
            'blockchain_tx_hash': r['blockchain_tx_hash'],
            'blockchain_block_number': r['blockchain_block_number'],
            'created_at': r['created_at'].isoformat() if hasattr(r['created_at'], 'isoformat') else str(r['created_at'] or ''),
            'current_custodian_id': lifecycle['current_custodian_id'],
            'custodian_name': lifecycle['custodian_name'],
            'lab_id': r['lab_id'],
            'lab_name': r['lab_name']
        }
        evidence_list.append(item)

    # Compute live metrics
    total_items = len(evidence_list)
    physical_count = sum(1 for e in evidence_list if e['evidence_type'] == 'physical')
    digital_count = sum(1 for e in evidence_list if e['evidence_type'] == 'digital')
    pending_transfers = sum(1 for e in evidence_list if e['is_pending_transfer'])

    return jsonify({
        'evidence': evidence_list,
        'metrics': {
            'total_items': total_items,
            'physical_count': physical_count,
            'digital_count': digital_count,
            'pending_transfers': pending_transfers
        }
    })

@police_api.route('/evidence', methods=['POST'])
@jwt_required(role='police')
def register_evidence():
    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Police station not found'}), 404

    # Handle multipart/form-data and JSON
    if request.content_type and 'multipart/form-data' in request.content_type:
        form_data = request.form
        file = request.files.get('file')
    else:
        form_data = request.get_json() or {}
        file = None

    crime_id = form_data.get('crime_id')
    evidence_name = str(form_data.get('evidence_name') or '').strip()
    evidence_type = str(form_data.get('evidence_type') or 'digital').lower().strip()
    description = str(form_data.get('description') or '').strip()
    seizure_date = str(form_data.get('seizure_date') or form_data.get('collection_date') or '').strip()
    seizure_location = str(form_data.get('seizure_location') or '').strip()
    officer_name = str(form_data.get('officer_name') or '').strip()
    condition = str(form_data.get('condition') or 'Sealed & Intact').strip()

    if not crime_id:
        return jsonify({'error': 'Linked Case / FIR is required.', 'field': 'crime_id'}), 400
    if not evidence_name:
        return jsonify({'error': 'Evidence Name / Label is required.', 'field': 'evidence_name'}), 400

    # Verify crime belongs to station
    case = db.execute_query("SELECT * FROM crime WHERE crime_id = %s AND station_id = %s", (crime_id, station_id), fetchone=True)
    if not case:
        return jsonify({'error': 'Case FIR not found for this police station.', 'field': 'crime_id'}), 404

    station = db.execute_query("SELECT * FROM police_station WHERE station_id = %s", (station_id,), fetchone=True) or {}
    station_name = station.get('station_name', 'Police Station')

    if not seizure_location:
        seizure_location = case.get('venue_place') or case.get('venue_city') or 'Incident Scene'
    if not officer_name:
        officer_name = request.user.get('user_name', 'Station Officer')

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
            return jsonify({'error': 'Invalid upload destination path.', 'field': 'file'}), 400
        file.save(filepath)
    elif evidence_type == 'digital':
        return jsonify({'error': 'Digital evidence requires an evidence file upload to establish cryptographic baseline.', 'field': 'file'}), 400
    else:
        # Physical evidence without attached photo: generate cryptographic exhibit baseline manifest
        safe_name = "".join(c if c.isalnum() else "_" for c in evidence_name).strip("_")[:40] or "exhibit"
        filename_stored = f"{timestamp_prefix}_manifest_{case.get('fir_no', 'FIR')}_{safe_name}.txt"
        filepath = os.path.join(upload_folder, filename_stored)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(f"CIPHORA PHYSICAL FORENSIC EXHIBIT BASELINE RECORD\n")
            f.write(f"Exhibit Label: {evidence_name}\n")
            f.write(f"Case Reference: {case.get('fir_no', 'N/A')}\n")
            f.write(f"Crime Classification: {case.get('crime_type', 'N/A')}\n")
            f.write(f"Seizure Date: {seizure_date or str(datetime.date.today())}\n")
            f.write(f"Seizure Location: {seizure_location}\n")
            f.write(f"Seizing Officer: {officer_name}\n")
            f.write(f"Condition at Seizure: {condition}\n")
            f.write(f"Police Facility: {station_name}\n")
            f.write(f"Registration Timestamp UTC: {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n")
            f.write(f"Description & Chain Notes:\n{description or 'Exhibit seized under active investigation.'}\n")

    sha256_hash = generate_sha256(filepath)
    md5_hash = generate_md5(filepath)

    lab_id = ensure_accredited_lab(db)

    now_utc = utc_now_naive()

    # Insert into report
    res = db.execute_query("""
        INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status, current_custodian_id, created_at)
        VALUES (%s, %s, %s, 'collected', %s, %s, 'pending', %s, %s)
        RETURNING report_id
    """, (crime_id, lab_id, filename_stored, sha256_hash, md5_hash, request.user['login_id'], now_utc), commit=True, fetchone=True)

    report_id = None
    if isinstance(res, dict):
        report_id = res.get('report_id')
    elif isinstance(res, (tuple, list)) and len(res) > 0:
        report_id = res[0]

    if not report_id:
        latest = db.execute_query("SELECT report_id FROM report WHERE file_name = %s ORDER BY report_id DESC LIMIT 1", (filename_stored,), fetchone=True)
        if latest and isinstance(latest, dict):
            report_id = latest.get('report_id')

    # Serialize rich metadata in collection note
    notes_payload = json.dumps({
        'evidence_name': evidence_name,
        'evidence_type': evidence_type,
        'condition': condition,
        'seizure_location': seizure_location,
        'officer_name': officer_name,
        'description': description
    })

    # Record initial Chain of Custody collection event using consistent UTC
    db.execute_query("""
        INSERT INTO chain_of_custody (
            report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
            action_type, event_timestamp, transfer_status, integrity_status, notes
        ) VALUES (
            %s, %s, %s, NULL, %s,
            'COLLECTION', %s, 'COMPLETED', 'VERIFIED', %s
        )
    """, (report_id, crime_id, request.user['login_id'], request.user['login_id'], now_utc, notes_payload), commit=True)

    # Log to audit_logs using consistent UTC and trusted client IP
    record_audit_event(
        request.user['login_id'],
        f"Registered Evidence: {evidence_name} for FIR #{case.get('fir_no')} (SHA-256: {sha256_hash[:16]}...)",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    # Blockchain anchoring attempt
    blockchain_status = 'pending'
    blockchain_tx = None
    blockchain_block = None
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            success, bc_res = bc.anchor_evidence(
                report_id=report_id,
                sha256_hash=sha256_hash,
                case_ref=str(case.get('fir_no', crime_id)),
                filename=filename_stored
            )
            if success:
                blockchain_tx = bc_res.get('tx_hash')
                blockchain_block = bc_res.get('block_number')
                blockchain_status = 'confirmed'
                db.execute_query("""
                    UPDATE report 
                    SET blockchain_tx_hash = %s, blockchain_block_number = %s, blockchain_status = 'confirmed'
                    WHERE report_id = %s
                """, (blockchain_tx, blockchain_block, report_id), commit=True)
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
                          now_utc, f"Anchored on blockchain. Tx: {blockchain_tx or 'idempotent'}, Block: {blockchain_block}"), commit=True)
                except Exception:
                    pass
            else:
                blockchain_status = 'failed'
        else:
            blockchain_status = 'offline'
    except Exception:
        blockchain_status = 'failed'

    try:
        from app.services.notification_service import NotificationService, CATEGORY_EVIDENCE_MGMT
        exhibit_code = f"EV-{report_id:04d}" if report_id else "EV-NEW"
        NotificationService.notify_station(
            station_id=station_id,
            event_type='EVIDENCE_REGISTERED',
            title='New Evidence Exhibit Registered',
            message=f"Exhibit {exhibit_code} ({evidence_name}) registered under FIR {case.get('fir_no')} with verified SHA-256 baseline.",
            category=CATEGORY_EVIDENCE_MGMT,
            related_entity_type='report',
            related_entity_id=report_id,
            sender_name=request.user.get('username', 'Officer'),
            target_url='/police/dashboard?tab=evidence'
        )
    except Exception as e:
        logger.error(f"Failed to send evidence notification: {e}")

    return jsonify({
        'message': f"Evidence '{evidence_name}' registered with verified SHA-256 baseline.",
        'evidence': {
            'report_id': report_id,
            'crime_id': crime_id,
            'fir_no': case.get('fir_no'),
            'evidence_name': evidence_name,
            'evidence_type': evidence_type,
            'sha256_hash': sha256_hash,
            'md5_hash': md5_hash,
            'file_name': filename_stored,
            'status': 'collected',
            'blockchain_status': blockchain_status,
            'blockchain_tx_hash': blockchain_tx,
            'blockchain_block_number': blockchain_block
        }
    }), 201

@police_api.route('/recipients', methods=['GET'])
@jwt_required()
def get_recipients():
    db = DBConnection()
    labs = db.execute_query("""
        SELECT l.lab_id, l.name, l.phone_no, l.email_id, l.login_id, 'lab' AS role, h.name AS facility_parent
        FROM lab l
        JOIN login log ON l.login_id = log.login_id
        LEFT JOIN hospital h ON l.hospital_id = h.hospital_id
        WHERE log.status = 'approved'
        ORDER BY l.name ASC
    """, fetchall=True) or []

    hospitals = db.execute_query("""
        SELECT h.hospital_id, h.name, h.place, h.district, h.phone_no, h.email_id, h.login_id, 'hospital' AS role
        FROM hospital h
        JOIN login log ON h.login_id = log.login_id
        WHERE log.status = 'approved'
        ORDER BY h.name ASC
    """, fetchall=True) or []

    stations = db.execute_query("""
        SELECT ps.station_id, ps.station_name AS name, ps.district, ps.phone_no, ps.email_id, ps.login_id, 'police' AS role
        FROM police_station ps
        JOIN login log ON ps.login_id = log.login_id
        WHERE log.status = 'approved' AND ps.login_id != %s
        ORDER BY ps.station_name ASC
    """, (request.user['login_id'],), fetchall=True) or []

    return jsonify({
        'labs': labs,
        'hospitals': hospitals,
        'stations': stations
    })


# =====================================================================
# RECEIVED MEDICAL REPORTS WORKFLOW (Hospital -> Police)
# =====================================================================

def _get_strict_police_station(db, login_id):
    """
    Strictly resolves the authenticated Police officer's own police_station record.
    Never falls back to another station to guarantee zero cross-station BOLA/IDOR leaks.
    """
    if not login_id:
        return None
    return db.execute_query(
        """
        SELECT ps.*, l.user_name AS officer_username
        FROM police_station ps
        JOIN login l ON ps.login_id = l.login_id
        WHERE ps.login_id = %s AND l.type = 'police'
        """,
        (login_id,),
        fetchone=True,
    )


def _format_forwarded_medical_report_for_police(db, alloc_row, station):
    """
    Builds a read-only Police view of an immutable Doctor-submitted & Hospital-reviewed
    medical report ONLY if forwarded to this Police Station for its FIR.
    """
    from app.services.doctor_service import list_doctor_exam_lineage
    from app.services.evidence_status import resolve_evidence_metadata

    lineage = list_doctor_exam_lineage(
        db,
        alloc_row['doctor_login_id'],
        alloc_row['allocated_report_id'],
        alloc_row['report_id'],
    )
    doc_exam = lineage.get('latest_exam')
    if not doc_exam:
        return None
    ep = lineage.get('latest_payload') or {}
    rdoc = ep.get('report_doc') or {}
    pf = rdoc.get('police_forwarding') or {}
    pr = rdoc.get('police_receipt') or {}

    if pf.get('status') not in ('FORWARDED', 'RECEIVED', 'REVIEWED'):
        return None
    if int(pf.get('station_id') or 0) != int(station['station_id']):
        return None

    fdata = ep.get('findings_data') or {}
    sig = rdoc.get('signature') or {}
    meta = resolve_evidence_metadata(
        report_id=alloc_row['report_id'],
        file_name=alloc_row.get('file_name'),
        db=db,
    )

    pr_status = str(pr.get('status') or 'PENDING_RECEIPT').upper()
    if pr_status not in ('RECEIVED', 'REVIEWED'):
        receipt_label = 'PENDING_RECEIPT'
    else:
        receipt_label = pr_status

    return {
        'allocated_report_id': alloc_row['allocated_report_id'],
        'examination_id': doc_exam.get('examination_id'),
        'report_ref': rdoc.get('report_ref') or doc_exam.get('examination_id'),
        'report_version': int(rdoc.get('version') or 1),
        'report_id': alloc_row['report_id'],
        'exhibit_id': f"EV-{int(alloc_row['report_id']):04d}",
        'crime_id': alloc_row['crime_id'],
        'fir_no': alloc_row.get('fir_no'),
        'crime_type': alloc_row.get('crime_type'),
        'evidence_name': meta.get('evidence_name') or f"Exhibit EV-{int(alloc_row['report_id']):04d}",
        'sha256_hash': alloc_row.get('sha256_hash'),
        'station_id': station['station_id'],
        'station_name': station.get('station_name'),
        'hospital_id': pf.get('hospital_id') or alloc_row.get('hospital_id'),
        'hospital_name': pf.get('hospital_name') or alloc_row.get('hospital_name'),
        'hospital_login_id': alloc_row.get('hospital_login_id'),
        'doctor_id': alloc_row.get('doctor_id'),
        'doctor_name': alloc_row.get('doctor_name'),
        'doctor_department': alloc_row.get('doctor_department'),
        'doctor_qualification': alloc_row.get('doctor_qualification'),
        'examination_type': ep.get('examination_type'),
        'forwarded_date': pf.get('forwarded_at'),
        'report_status': rdoc.get('status') or 'ACKNOWLEDGED',
        'receipt_status': receipt_label,
        'submitted_at': rdoc.get('submitted_at'),
        'finalized_at': rdoc.get('finalized_at'),
        'is_signed': bool(sig.get('is_signed')),
        'signature_key_id': sig.get('key_id'),
        'signature_fingerprint': sig.get('fingerprint'),
        'signature_hex': sig.get('signature_hex'),
        'findings_summary': fdata.get('examination_findings') or doc_exam.get('findings') or '',
        'findings_data': fdata,
        'hospital_review': rdoc.get('hospital_review') or {},
        'police_forwarding': pf,
        'police_receipt': pr,
        'forwarding_history': rdoc.get('forwarding_history') if isinstance(rdoc.get('forwarding_history'), list) else [],
        'version_history': lineage.get('version_history') or [],
    }


def _load_authorized_police_medical_report(db, login_id, station, allocated_id):
    """
    Loads a single forwarded medical report strictly scoped to the requesting Police Station's FIRs
    and explicit recipient match. Logs SECURITY alerts on any cross-station IDOR attempt.
    """
    row = db.execute_query(
        """
        SELECT ar.allocated_report_id, ar.doctor_id, ar.report_id, ar.allocated_date, ar.status,
               d.name AS doctor_name, d.department AS doctor_department,
               d.qualification AS doctor_qualification, d.login_id AS doctor_login_id,
               d.hospital_id AS hospital_id,
               h.name AS hospital_name, h.login_id AS hospital_login_id,
               r.crime_id, r.file_name, r.sha256_hash,
               c.fir_no, c.crime_type, c.station_id AS crime_station_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN hospital h ON d.hospital_id = h.hospital_id
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE ar.allocated_report_id = %s
        """,
        (allocated_id,),
        fetchone=True,
    )
    if not row:
        return None, None, (jsonify({'error': 'Medical report order not found'}), 404)

    if int(row.get('crime_station_id') or 0) != int(station['station_id']):
        record_audit_event(
            login_id,
            f"Unauthorized Police medical report access attempt on Order #ORD-{allocated_id:04d} (FIR {row.get('fir_no')})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return None, None, (jsonify({'error': 'Access denied: Medical report does not belong to your Police Station FIR'}), 403)

    formatted = _format_forwarded_medical_report_for_police(db, row, station)
    if not formatted:
        record_audit_event(
            login_id,
            f"Blocked unforwarded Police medical report access attempt on Order #ORD-{allocated_id:04d} (FIR {row.get('fir_no')})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return None, None, (jsonify({'error': 'Access denied: Medical report has not been forwarded to your Police Station'}), 403)

    return row, formatted, None


def _execute_police_exam_txn(exam_id, fn):
    engine = get_engine()
    dialect_name = getattr(getattr(engine, 'dialect', None), 'name', '')
    conn = engine.raw_connection()
    cursor = conn.cursor()
    try:
        q = (
            "SELECT examination_id, configuration_params FROM forensic_examinations WHERE examination_id = %s FOR UPDATE"
            if dialect_name == 'postgresql'
            else "SELECT examination_id, configuration_params FROM forensic_examinations WHERE examination_id = %s"
        )
        cursor.execute(q.replace('%s', '?') if dialect_name == 'sqlite' else q, (exam_id,))
        row = cursor.fetchone()
        if not row:
            conn.rollback()
            return None, (jsonify({'error': 'Examination record not found'}), 404)
        cols = [d[0] for d in cursor.description] if cursor.description else []
        row_dict = dict(zip(cols, row))
        res, err = fn(cursor, dialect_name, row_dict)
        if err:
            conn.rollback()
            return None, err
        conn.commit()
        return res, None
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


@police_api.route('/medical-reports', methods=['GET'])
@jwt_required(role='police')
def list_received_medical_reports():
    """Lists all Hospital-forwarded medical forensic reports scoped strictly to the Police Station's FIRs."""
    db = DBConnection()
    login_id = request.user['login_id']
    station = _get_strict_police_station(db, login_id)
    if not station:
        return jsonify({'error': 'Police station profile not found'}), 404

    receipt_filter = str(request.args.get('receipt_status') or '').strip().upper()
    search_q = str(request.args.get('search') or '').strip().lower()
    fir_filter = str(request.args.get('fir_no') or '').strip().lower()

    rows = db.execute_query(
        """
        SELECT ar.allocated_report_id, ar.doctor_id, ar.report_id, ar.allocated_date, ar.status,
               d.name AS doctor_name, d.department AS doctor_department,
               d.qualification AS doctor_qualification, d.login_id AS doctor_login_id,
               d.hospital_id AS hospital_id,
               h.name AS hospital_name, h.login_id AS hospital_login_id,
               r.crime_id, r.file_name, r.sha256_hash,
               c.fir_no, c.crime_type, c.station_id AS crime_station_id
        FROM allocated_report ar
        JOIN doctor d ON ar.doctor_id = d.doctor_id
        JOIN hospital h ON d.hospital_id = h.hospital_id
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE c.station_id = %s
        ORDER BY ar.allocated_report_id DESC
        """,
        (station['station_id'],),
        fetchall=True,
    ) or []

    reports = []
    for row in rows:
        item = _format_forwarded_medical_report_for_police(db, row, station)
        if not item:
            continue
        if receipt_filter and receipt_filter != 'ALL' and item['receipt_status'] != receipt_filter:
            continue
        if fir_filter and fir_filter != 'all' and str(item.get('fir_no') or '').lower() != fir_filter:
            continue
        if search_q:
            haystack = ' '.join([
                str(item.get('report_ref') or ''),
                str(item.get('fir_no') or ''),
                str(item.get('exhibit_id') or ''),
                str(item.get('evidence_name') or ''),
                str(item.get('hospital_name') or ''),
                str(item.get('doctor_name') or ''),
            ]).lower()
            if search_q not in haystack:
                continue
        reports.append(item)

    return jsonify({'reports': reports, 'station': station}), 200


@police_api.route('/medical-reports/<int:allocated_id>', methods=['GET'])
@jwt_required(role='police')
def get_received_medical_report_detail(allocated_id):
    """Returns full immutable details + forwarding history for an authorized forwarded medical report."""
    db = DBConnection()
    login_id = request.user['login_id']
    station = _get_strict_police_station(db, login_id)
    if not station:
        return jsonify({'error': 'Police station profile not found'}), 404

    _, formatted, err = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    if err:
        return err
    return jsonify({'report': formatted}), 200


@police_api.route('/medical-reports/<int:allocated_id>/receive', methods=['POST'])
@jwt_required(role='police')
def receive_forwarded_medical_report(allocated_id):
    """Marks a Hospital-forwarded medical report as received by the authorized Police Station."""
    db = DBConnection()
    login_id = request.user['login_id']
    station = _get_strict_police_station(db, login_id)
    if not station:
        return jsonify({'error': 'Police station profile not found'}), 404

    alloc_row, formatted, err = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    notes = str(data.get('receipt_notes') or data.get('notes') or '').strip()
    now_utc = utc_now_naive()
    now_iso = ensure_utc_iso(now_utc)
    exam_id = formatted['examination_id']

    from app.services.doctor_service import extract_doctor_exam_payload

    def _txn(cursor, dialect_name, row_dict):
        ep = extract_doctor_exam_payload(row_dict)
        cfg = copy.deepcopy(ep.get('raw_config') or {})
        rdoc = copy.deepcopy(ep.get('report_doc') or {})
        pf = dict(rdoc.get('police_forwarding') or {})
        pr = dict(rdoc.get('police_receipt') or {})
        ver = int(rdoc.get('version') or 1)
        report_ref = rdoc.get('report_ref') or exam_id

        if pr.get('status') in ('RECEIVED', 'REVIEWED'):
            return None, (
                jsonify({
                    'error': f"Medical report {report_ref} (v{ver}) has already been marked received.",
                    'error_code': 'ALREADY_RECEIVED',
                    'received_at': pr.get('received_at'),
                }),
                409,
            )

        pf['status'] = 'RECEIVED'
        pr.update({
            'status': 'RECEIVED',
            'received_at': now_iso,
            'received_by_login_id': login_id,
            'received_by_name': station.get('station_name'),
            'receipt_notes': notes,
        })
        hist = list(rdoc.get('forwarding_history') or [])
        hist.append({
            'event': 'RECEIVED',
            'actor_login_id': login_id,
            'actor_name': station.get('station_name'),
            'actor_role': 'police',
            'timestamp': now_iso,
            'remarks': notes,
            'report_ref': report_ref,
            'version': ver,
        })
        rdoc['police_forwarding'] = pf
        rdoc['police_receipt'] = pr
        rdoc['forwarding_history'] = hist
        cfg['report_doc'] = rdoc

        upd = "UPDATE forensic_examinations SET configuration_params = %s WHERE examination_id = %s"
        cursor.execute(upd.replace('%s', '?') if dialect_name == 'sqlite' else upd, (json.dumps(cfg), exam_id))
        return {'report_ref': report_ref, 'version': ver}, None

    res_txn, err_resp = _execute_police_exam_txn(exam_id, _txn)
    if err_resp:
        return err_resp

    report_ref = res_txn['report_ref']
    ver = res_txn['version']

    record_audit_event(
        login_id,
        (
            f"Police report received: {station.get('station_name')} confirmed receipt of {report_ref} (v{ver}) "
            f"for Order #ORD-{allocated_id:04d} (Report #{alloc_row['report_id']} / EV-{alloc_row['report_id']:04d})"
            + (f": {notes[:80]}" if notes else "")
        ),
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC
        if alloc_row.get('hospital_login_id'):
            NotificationService.create_notification(
                recipient_id=alloc_row['hospital_login_id'],
                event_type='MEDICAL_REPORT_RECEIVED',
                title='Police Confirmed Medical Report Receipt',
                message=f"{station.get('station_name')} marked {report_ref} (v{ver}, EV-{alloc_row['report_id']:04d}) as received.",
                category=CATEGORY_COURT_FORENSIC,
                related_entity_type='allocated_report',
                related_entity_id=allocated_id,
                sender_name=station.get('station_name'),
                target_url='/hospital/dashboard',
            )
    except Exception:
        pass

    _, updated, _ = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    return jsonify({
        'message': f"Medical report {report_ref} marked as received",
        'report': updated,
    }), 200


@police_api.route('/medical-reports/<int:allocated_id>/review', methods=['POST'])
@jwt_required(role='police')
def review_forwarded_medical_report(allocated_id):
    """Records Police review notes on a received medical report without altering immutable Doctor findings."""
    db = DBConnection()
    login_id = request.user['login_id']
    station = _get_strict_police_station(db, login_id)
    if not station:
        return jsonify({'error': 'Police station profile not found'}), 404

    alloc_row, formatted, err = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    review_notes = str(data.get('review_notes') or data.get('notes') or data.get('comments') or '').strip()
    if len(review_notes) < 5:
        return jsonify({'error': 'Review notes (at least 5 characters) are required'}), 400

    now_utc = utc_now_naive()
    now_iso = ensure_utc_iso(now_utc)
    exam_id = formatted['examination_id']

    from app.services.doctor_service import extract_doctor_exam_payload

    def _txn(cursor, dialect_name, row_dict):
        ep = extract_doctor_exam_payload(row_dict)
        cfg = copy.deepcopy(ep.get('raw_config') or {})
        rdoc = copy.deepcopy(ep.get('report_doc') or {})
        pf = dict(rdoc.get('police_forwarding') or {})
        pr = dict(rdoc.get('police_receipt') or {})
        ver = int(rdoc.get('version') or 1)
        report_ref = rdoc.get('report_ref') or exam_id

        if pr.get('status') not in ('RECEIVED', 'REVIEWED'):
            return None, (
                jsonify({
                    'error': 'Please mark the forwarded medical report as received before logging Police review.',
                    'error_code': 'RECEIPT_REQUIRED',
                }),
                400,
            )

        pf['status'] = 'REVIEWED'
        pr.update({
            'status': 'REVIEWED',
            'reviewed_at': now_iso,
            'reviewed_by_login_id': login_id,
            'reviewed_by_name': station.get('station_name'),
            'review_notes': review_notes,
        })
        hist = list(rdoc.get('forwarding_history') or [])
        hist.append({
            'event': 'REVIEWED',
            'actor_login_id': login_id,
            'actor_name': station.get('station_name'),
            'actor_role': 'police',
            'timestamp': now_iso,
            'remarks': review_notes,
            'report_ref': report_ref,
            'version': ver,
        })
        rdoc['police_forwarding'] = pf
        rdoc['police_receipt'] = pr
        rdoc['forwarding_history'] = hist
        cfg['report_doc'] = rdoc

        upd = "UPDATE forensic_examinations SET configuration_params = %s WHERE examination_id = %s"
        cursor.execute(upd.replace('%s', '?') if dialect_name == 'sqlite' else upd, (json.dumps(cfg), exam_id))
        return {'report_ref': report_ref, 'version': ver}, None

    res_txn, err_resp = _execute_police_exam_txn(exam_id, _txn)
    if err_resp:
        return err_resp

    report_ref = res_txn['report_ref']
    ver = res_txn['version']

    record_audit_event(
        login_id,
        (
            f"Police report reviewed: {station.get('station_name')} reviewed {report_ref} (v{ver}) "
            f"for Order #ORD-{allocated_id:04d} (Report #{alloc_row['report_id']} / EV-{alloc_row['report_id']:04d}): {review_notes[:80]}"
        ),
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC
        if alloc_row.get('hospital_login_id'):
            NotificationService.create_notification(
                recipient_id=alloc_row['hospital_login_id'],
                event_type='MEDICAL_REPORT_REVIEWED',
                title='Police Reviewed Medical Report',
                message=f"{station.get('station_name')} completed review of {report_ref} (v{ver}, EV-{alloc_row['report_id']:04d}).",
                category=CATEGORY_COURT_FORENSIC,
                related_entity_type='allocated_report',
                related_entity_id=allocated_id,
                sender_name=station.get('station_name'),
                target_url='/hospital/dashboard',
            )
    except Exception:
        pass

    _, updated, _ = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    return jsonify({
        'message': f"Police review saved for {report_ref}",
        'report': updated,
    }), 200


@police_api.route('/medical-reports/<int:allocated_id>/download', methods=['GET'])
@jwt_required(role='police')
def download_authorized_medical_report_copy(allocated_id):
    """Streams an official read-only PDF or JSON copy of an authorized Hospital-forwarded medical report."""
    db = DBConnection()
    login_id = request.user['login_id']
    station = _get_strict_police_station(db, login_id)
    if not station:
        return jsonify({'error': 'Police station profile not found'}), 404

    alloc_row, formatted, err = _load_authorized_police_medical_report(db, login_id, station, allocated_id)
    if err:
        return err

    fmt = str(request.args.get('format') or 'pdf').strip().lower()
    report_ref = formatted['report_ref']
    ver = formatted['report_version']

    record_audit_event(
        login_id,
        f"Downloaded Authorized Medical Report Copy {report_ref} (v{ver}, {fmt.upper()}) for Order #ORD-{allocated_id:04d} (Report #{alloc_row['report_id']} / EV-{alloc_row['report_id']:04d})",
        category='FORENSIC',
        severity='INFO',
        db=db,
    )

    if fmt == 'json':
        raw = json.dumps(formatted, indent=2, ensure_ascii=False).encode('utf-8')
        return send_file(
            io.BytesIO(raw),
            mimetype='application/json',
            as_attachment=True,
            download_name=f"{report_ref}_v{ver}_POLICE_COPY.json",
        )

    from app.services.medical_report_pdf import generate_medical_report_copy_pdf
    pdf_bytes = generate_medical_report_copy_pdf(formatted)
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f"{report_ref}_v{ver}_POLICE_COPY.pdf",
    )
