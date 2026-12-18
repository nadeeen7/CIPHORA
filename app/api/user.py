from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
from app.services.notification_service import NotificationService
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
    login_id = request.user['login_id']
    category = request.args.get('category')
    unread_only = request.args.get('unread_only', 'false').lower() in ['true', '1']
    limit = int(request.args.get('limit', 50))
    offset = int(request.args.get('offset', 0))
    
    result = NotificationService.get_user_notifications(
        login_id=login_id,
        category=category,
        unread_only=unread_only,
        limit=limit,
        offset=offset
    )
    return jsonify(result)

@user_api.route('/notifications/unread-count', methods=['GET'])
@jwt_required()
def get_unread_count():
    login_id = request.user['login_id']
    count = NotificationService.get_unread_count(login_id)
    return jsonify({'unread_count': count})

@user_api.route('/notifications/<int:notification_id>/read', methods=['POST'])
@jwt_required()
def mark_single_notification_read(notification_id):
    login_id = request.user['login_id']
    NotificationService.mark_as_read(login_id, notification_id)
    return jsonify({'message': 'Notification marked as read', 'notification_id': notification_id})

@user_api.route('/notifications/read', methods=['POST'])
@user_api.route('/notifications/read-all', methods=['POST'])
@jwt_required()
def mark_all_notifications_read():
    login_id = request.user['login_id']
    category = (request.get_json(silent=True) or {}).get('category')
    NotificationService.mark_all_read(login_id, category=category)
    return jsonify({'message': 'All notifications marked as read'})

@user_api.route('/notifications/<int:notification_id>', methods=['DELETE'])
@jwt_required()
def delete_single_notification(notification_id):
    login_id = request.user['login_id']
    NotificationService.delete_notification(login_id, notification_id)
    return jsonify({'message': 'Notification dismissed', 'notification_id': notification_id})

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
    from app.services.audit_service import record_audit_event, get_trusted_client_ip
    from app.services.password_policy import (
        validate_password_policy,
        hash_password_secure,
        verify_password_compatible,
    )
    from app.services.rate_limiter import enforce_rate_limit

    login_id = request.user['login_id']
    pw_limited = enforce_rate_limit(
        'password_change',
        'CIPHORA_PASSWORD_RATE_LIMIT',
        '5/300',
        identifier=f"{get_trusted_client_ip()}:{login_id}",
        actor_login_id=login_id,
        message='Too many password change attempts. Please wait before trying again.',
    )
    if pw_limited:
        return pw_limited

    data = request.get_json() or {}
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    confirm_password = data.get('confirm_password')

    if not current_password or not new_password:
        return jsonify({'error': 'Current and new password are required'}), 400

    is_strong, err_msg = validate_password_policy(
        new_password,
        confirm_password=confirm_password,
        enforce_confirm=(confirm_password is not None),
    )
    if not is_strong:
        return jsonify({'error': err_msg}), 400

    if new_password == current_password:
        return jsonify({'error': 'New password must be different from your current password.'}), 400

    db = DBConnection()
    user = db.execute_query("SELECT * FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    if not verify_password_compatible(user['password'], current_password):
        record_audit_event(login_id, 'Failed Password Change (Incorrect Current Password)', category='SECURITY', severity='WARNING', db=db)
        return jsonify({'error': 'Current password is incorrect'}), 401

    new_hash = hash_password_secure(new_password)
    new_status = 'approved' if user.get('status') == 'reset_required' else user.get('status')
    db.execute_query(
        "UPDATE login SET password = %s, status = %s WHERE login_id = %s",
        (new_hash, new_status, login_id),
        commit=True,
    )

    auth_header = request.headers.get('Authorization', '')
    curr_token = auth_header.split()[1] if len(auth_header.split()) == 2 else ''
    if curr_token:
        db.execute_query("DELETE FROM sessions WHERE login_id = %s AND token != %s", (login_id, curr_token), commit=True)

    record_audit_event(login_id, 'Password Changed', category='AUTH', severity='INFO', db=db)

    return jsonify({'message': 'Password changed successfully'})
