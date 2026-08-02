from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
import datetime

user_api = Blueprint('user_api', __name__)

@user_api.route('/me', methods=['GET'])
@jwt_required()
def get_profile():
    db = DBConnection()
    login_id = request.user['login_id']
    role = request.user['role']
    
    user = db.execute_query("SELECT login_id, user_name, type, status FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    profile = {'login': user}

    if role == 'police':
        station = db.execute_query("SELECT * FROM police_station WHERE login_id = %s", (login_id,), fetchone=True)
        profile['station'] = station
    elif role == 'hospital':
        hospital = db.execute_query("SELECT * FROM hospital WHERE login_id = %s", (login_id,), fetchone=True)
        profile['hospital'] = hospital
    elif role == 'lab':
        lab = db.execute_query("SELECT * FROM lab WHERE login_id = %s", (login_id,), fetchone=True)
        profile['lab'] = lab
    elif role == 'doctor':
        doctor = db.execute_query("SELECT * FROM doctor WHERE login_id = %s", (login_id,), fetchone=True)
        profile['doctor'] = doctor

    return jsonify({'profile': profile})

@user_api.route('/notifications', methods=['GET'])
@jwt_required()
def get_notifications():
    db = DBConnection()
    login_id = request.user['login_id']
    notifications = db.execute_query(
        "SELECT * FROM notifications WHERE login_id = %s ORDER BY created_at DESC LIMIT 20",
        (login_id,), fetchall=True
    ) or []
    return jsonify({'notifications': notifications})

@user_api.route('/notifications/read', methods=['POST'])
@jwt_required()
def mark_notifications_read():
    db = DBConnection()
    login_id = request.user['login_id']
    db.execute_query("UPDATE notifications SET is_read = TRUE WHERE login_id = %s", (login_id,), commit=True)
    return jsonify({'message': 'Notifications marked as read'})

@user_api.route('/audit-logs', methods=['GET'])
@jwt_required()
def get_audit_logs():
    db = DBConnection()
    login_id = request.user['login_id']
    logs = db.execute_query(
        "SELECT * FROM audit_logs WHERE login_id = %s ORDER BY created_at DESC LIMIT 50",
        (login_id,), fetchall=True
    ) or []
    return jsonify({'logs': logs})

@user_api.route('/change-password', methods=['POST'])
@jwt_required()
def change_password():
    import bcrypt
    from werkzeug.security import check_password_hash
    
    data = request.get_json() or {}
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    
    if not current_password or not new_password:
        return jsonify({'error': 'Current and new password are required'}), 400
    
    if len(new_password) < 8:
        return jsonify({'error': 'New password must be at least 8 characters'}), 400
    
    db = DBConnection()
    login_id = request.user['login_id']
    user = db.execute_query("SELECT * FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Verify current password
    stored = user['password']
    valid = False
    if stored.startswith('pbkdf2:sha256:'):
        valid = check_password_hash(stored, current_password)
    elif stored.startswith('$2b$') or stored.startswith('$2a$'):
        try:
            valid = bcrypt.checkpw(current_password.encode('utf-8'), stored.encode('utf-8'))
        except:
            valid = False
    
    if not valid:
        return jsonify({'error': 'Current password is incorrect'}), 401
    
    new_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    db.execute_query("UPDATE login SET password = %s WHERE login_id = %s", (new_hash, login_id), commit=True)
    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (login_id, 'Password Changed'), commit=True)
    
    return jsonify({'message': 'Password changed successfully'})
