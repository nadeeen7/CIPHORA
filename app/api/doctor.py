from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
import datetime

doctor_api = Blueprint('doctor_api', __name__)

def get_doctor_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT doctor_id FROM doctor WHERE login_id = %s", (login_id,), fetchone=True)
    return row['doctor_id'] if row else None

@doctor_api.route('/dashboard', methods=['GET'])
@jwt_required(role='doctor')
def dashboard():
    db = DBConnection()
    login_id = request.user['login_id']
    doctor_id = get_doctor_id(login_id)
    if not doctor_id:
        return jsonify({'error': 'Doctor not found'}), 404

    allocated_reports = db.execute_query("""
        SELECT ar.*, r.file_name, r.status AS report_status, c.crime_type, c.fir_no, c.date_of_crime
        FROM allocated_report ar
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE ar.doctor_id = %s
        ORDER BY ar.allocated_report_id DESC
    """, (doctor_id,), fetchall=True) or []

    doctor = db.execute_query("SELECT * FROM doctor WHERE doctor_id = %s", (doctor_id,), fetchone=True)

    pending = len([r for r in allocated_reports if r['status'] == 'pending'])
    verified = len([r for r in allocated_reports if r['status'] == 'verified'])

    return jsonify({
        'doctor': doctor,
        'allocated_reports': allocated_reports,
        'metrics': {
            'total_reports': len(allocated_reports),
            'pending_review': pending,
            'verified_reports': verified
        }
    })

@doctor_api.route('/reports', methods=['GET'])
@jwt_required(role='doctor')
def get_reports():
    db = DBConnection()
    doctor_id = get_doctor_id(request.user['login_id'])
    if not doctor_id:
        return jsonify({'error': 'Doctor not found'}), 404

    reports = db.execute_query("""
        SELECT ar.*, r.file_name, r.status AS report_status, c.crime_type, c.fir_no, c.description
        FROM allocated_report ar
        JOIN report r ON ar.report_id = r.report_id
        JOIN crime c ON r.crime_id = c.crime_id
        WHERE ar.doctor_id = %s
        ORDER BY ar.allocated_report_id DESC
    """, (doctor_id,), fetchall=True) or []
    return jsonify({'reports': reports})

@doctor_api.route('/verify-report/<int:allocated_report_id>', methods=['POST'])
@jwt_required(role='doctor')
def verify_report(allocated_report_id):
    data = request.get_json() or {}
    status = data.get('status', 'verified')
    
    db = DBConnection()
    doctor_id = get_doctor_id(request.user['login_id'])

    allocated = db.execute_query(
        "SELECT * FROM allocated_report WHERE allocated_report_id = %s AND doctor_id = %s",
        (allocated_report_id, doctor_id), fetchone=True
    )
    if not allocated:
        return jsonify({'error': 'Report not found or unauthorized'}), 404

    # Update allocated_report status
    db.execute_query(
        "UPDATE allocated_report SET status = %s WHERE allocated_report_id = %s",
        (status, allocated_report_id), commit=True
    )

    # Insert into reports_verified
    db.execute_query(
        "INSERT INTO reports_verified (allocate_report_id, status) VALUES (%s, %s)",
        (allocated_report_id, status), commit=True
    )

    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Verified Report {allocated_report_id}: {status}'), commit=True)

    # Store verification on blockchain
    blockchain_tx = None
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            report = db.execute_query(
                "SELECT * FROM report WHERE report_id = %s", (allocated['report_id'],), fetchone=True
            )
            if report:
                success, tx_hash = bc.add_report(
                    fileid=str(allocated_report_id),
                    lid=str(doctor_id),
                    date=str(datetime.date.today()),
                    description=f'Doctor Verification: {status}',
                    refid=str(allocated['report_id']),
                    status=status,
                    filename=report['file_name']
                )
                if success:
                    blockchain_tx = tx_hash
    except Exception as e:
        print(f"Blockchain error: {e}")

    return jsonify({
        'message': f'Report marked as {status}',
        'blockchain_tx': blockchain_tx
    })

@doctor_api.route('/blockchain-verify', methods=['GET'])
@jwt_required(role='doctor')
def blockchain_records():
    try:
        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain not connected. Make sure Ganache is running.'}), 503
        reports = bc.get_all_reports()
        return jsonify({'records': reports})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
