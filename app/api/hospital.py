from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection

hospital_api = Blueprint('hospital_api', __name__)

def get_hospital_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT hospital_id FROM hospital WHERE login_id = %s", (login_id,), fetchone=True)
    return row['hospital_id'] if row else None

@hospital_api.route('/dashboard', methods=['GET'])
@jwt_required(role='hospital')
def dashboard():
    db = DBConnection()
    login_id = request.user['login_id']
    hospital_id = get_hospital_id(login_id)
    if not hospital_id:
        return jsonify({'error': 'Hospital not found'}), 404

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

    hospital = db.execute_query("SELECT * FROM hospital WHERE hospital_id = %s", (hospital_id,), fetchone=True)

    pending = len([r for r in requests if r['status'] == 'pending'])
    approved = len([r for r in requests if r['status'] == 'approved'])

    return jsonify({
        'hospital': hospital,
        'requests': requests,
        'labs': labs,
        'metrics': {
            'pending_requests': pending,
            'approved_requests': approved,
            'total_labs': len(labs)
        }
    })

@hospital_api.route('/requests', methods=['GET'])
@jwt_required(role='hospital')
def get_requests():
    db = DBConnection()
    hospital_id = get_hospital_id(request.user['login_id'])
    if not hospital_id:
        return jsonify({'error': 'Hospital not found'}), 404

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
    hospital_id = get_hospital_id(request.user['login_id'])
    if not hospital_id:
        return jsonify({'error': 'Hospital not found'}), 404
    labs = db.execute_query("""
        SELECT l.* FROM lab l JOIN login lo ON l.login_id = lo.login_id
        WHERE l.hospital_id = %s AND lo.status = 'approved'
    """, (hospital_id,), fetchall=True) or []
    return jsonify({'labs': labs})

@hospital_api.route('/assign-lab', methods=['POST'])
@jwt_required(role='hospital')
def assign_lab():
    data = request.get_json() or {}
    case_id = data.get('case_id')
    lab_id = data.get('lab_id')
    if not case_id or not lab_id:
        return jsonify({'error': 'case_id and lab_id are required'}), 400

    db = DBConnection()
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

    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Assigned Case {case_id} to Lab {lab_id}'), commit=True)

    return jsonify({'message': 'Lab assigned successfully'}), 201

@hospital_api.route('/approve-report/<int:report_id>', methods=['POST'])
@jwt_required(role='hospital')
def approve_report(report_id):
    db = DBConnection()
    db.execute_query("UPDATE report SET status = 'approved' WHERE report_id = %s", (report_id,), commit=True)
    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Approved Report {report_id}'), commit=True)
    return jsonify({'message': 'Report approved successfully'})
