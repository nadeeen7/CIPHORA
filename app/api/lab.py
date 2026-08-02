from flask import Blueprint, jsonify, request, current_app
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
import hashlib
import os
import datetime
from werkzeug.utils import secure_filename

lab_api = Blueprint('lab_api', __name__)

ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'doc', 'docx', 'txt', 'zip'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_lab_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT lab_id FROM lab WHERE login_id = %s", (login_id,), fetchone=True)
    return row['lab_id'] if row else None

def generate_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def generate_md5(filepath):
    md5 = hashlib.md5()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(4096), b''):
            md5.update(chunk)
    return md5.hexdigest()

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

    reports = db.execute_query("""
        SELECT r.*, c.crime_type, c.fir_no 
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE r.lab_id = %s
        ORDER BY r.report_id DESC
    """, (lab_id,), fetchall=True) or []

    lab = db.execute_query("SELECT * FROM lab WHERE lab_id = %s", (lab_id,), fetchone=True)

    return jsonify({
        'lab': lab,
        'assigned_cases': assigned_cases,
        'reports': reports,
        'metrics': {
            'total_assigned': len(assigned_cases),
            'total_reports': len(reports),
            'pending_reports': len([r for r in reports if r['status'] == 'pending'])
        }
    })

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
    return jsonify({'cases': cases})

@lab_api.route('/upload-report', methods=['POST'])
@jwt_required(role='lab')
def upload_report():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']
    crime_id = request.form.get('crime_id')

    if not file or not crime_id:
        return jsonify({'error': 'File and crime_id are required'}), 400

    if not allowed_file(file.filename):
        return jsonify({'error': 'File type not allowed'}), 400

    db = DBConnection()
    lab_id = get_lab_id(request.user['login_id'])
    if not lab_id:
        return jsonify({'error': 'Lab not found'}), 404

    filename = secure_filename(file.filename)
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    filename_stored = f"{timestamp}_{filename}"

    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    filepath = os.path.join(upload_folder, filename_stored)
    file.save(filepath)

    sha256_hash = generate_sha256(filepath)
    md5_hash = generate_md5(filepath)

    report_id = db.execute_query("""
        INSERT INTO report (crime_id, lab_id, file_name, status)
        VALUES (%s, %s, %s, 'pending')
    """, (crime_id, lab_id, filename_stored), commit=True)

    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Uploaded Report for Crime {crime_id}'), commit=True)

    # Try to record on blockchain
    blockchain_tx = None
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            success, tx_hash = bc.add_report(
                fileid=str(report_id),
                lid=str(lab_id),
                date=str(datetime.date.today()),
                description=sha256_hash,
                refid=str(crime_id),
                status='pending',
                filename=filename_stored
            )
            if success:
                blockchain_tx = tx_hash
    except Exception as e:
        print(f"Blockchain error: {e}")

    return jsonify({
        'message': 'Report uploaded successfully',
        'report_id': report_id,
        'sha256': sha256_hash,
        'md5': md5_hash,
        'blockchain_tx': blockchain_tx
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

    filename = secure_filename(file.filename)
    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    os.makedirs(upload_folder, exist_ok=True)
    temp_path = os.path.join(upload_folder, f"temp_{filename}")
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
    report = db.execute_query("SELECT * FROM report WHERE report_id = %s AND lab_id = %s", (report_id, lab_id), fetchone=True)
    if not report:
        return jsonify({'error': 'Report not found'}), 404

    upload_folder = current_app.config.get('UPLOAD_FOLDER', 'app/static/uploads')
    filepath = os.path.join(upload_folder, report['file_name'])
    
    sha256_hash = None
    if os.path.exists(filepath):
        sha256_hash = generate_sha256(filepath)

    try:
        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain not connected. Make sure Ganache is running.'}), 503
        
        success, tx_hash = bc.add_report(
            fileid=str(report_id),
            lid=str(lab_id),
            date=str(datetime.date.today()),
            description=sha256_hash or report['file_name'],
            refid=str(report['crime_id']),
            status='verified',
            filename=report['file_name']
        )
        if success:
            db.execute_query("UPDATE report SET status = 'blockchain_stored' WHERE report_id = %s", (report_id,), commit=True)
            db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                             (request.user['login_id'], f'Stored Report {report_id} on Blockchain'), commit=True)
            return jsonify({'message': 'Stored on blockchain', 'tx_hash': tx_hash, 'sha256': sha256_hash})
        else:
            return jsonify({'error': tx_hash}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500
