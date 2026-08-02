from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection
import datetime

police_api = Blueprint('police_api', __name__)

def get_station_id(login_id):
    db = DBConnection()
    row = db.execute_query("SELECT station_id FROM police_station WHERE login_id = %s", (login_id,), fetchone=True)
    return row['station_id'] if row else None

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

    station = db.execute_query("SELECT * FROM police_station WHERE station_id = %s", (station_id,), fetchone=True)

    return jsonify({
        'station': station,
        'crimes': crimes,
        'requests': pending_requests,
        'metrics': {
            'total_cases': total_cases,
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
    required = ['crime_type', 'date_of_crime', 'description', 'fir_no', 'venue_place', 'venue_city', 'venue_state']
    if not all(data.get(k) for k in required):
        return jsonify({'error': 'Missing required fields'}), 400

    db = DBConnection()
    station_id = get_station_id(request.user['login_id'])
    if not station_id:
        return jsonify({'error': 'Station not found'}), 404

    crime_id = db.execute_query("""
        INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
    """, (data['crime_type'], station_id, data['date_of_crime'], data['description'],
          data['fir_no'], data['venue_place'], data['venue_city'], data['venue_state']), commit=True)

    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Created Case: FIR #{data["fir_no"]}'), commit=True)

    return jsonify({'message': 'Case created successfully', 'crime_id': crime_id}), 201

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

    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Assigned Case {crime_id} to Hospital {hospital_id}'), commit=True)

    return jsonify({'message': 'Hospital assigned successfully'}), 201
