from flask import Blueprint, jsonify, request
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
import datetime

admin_extended_api = Blueprint('admin_extended_api', __name__)

@admin_extended_api.route('/dashboard', methods=['GET'])
@jwt_required(role='admin')
def dashboard():
    db = DBConnection()

    total_users = db.execute_query("SELECT COUNT(*) as count FROM login WHERE type != 'admin'", fetchone=True) or {'count': 0}
    pending_users = db.execute_query("SELECT COUNT(*) as count FROM login WHERE status = 'pending'", fetchone=True) or {'count': 0}
    total_cases = db.execute_query("SELECT COUNT(*) as count FROM crime", fetchone=True) or {'count': 0}
    total_reports = db.execute_query("SELECT COUNT(*) as count FROM report", fetchone=True) or {'count': 0}
    verified_reports = db.execute_query("SELECT COUNT(*) as count FROM reports_verified", fetchone=True) or {'count': 0}

    recent_logs = db.execute_query("""
        SELECT al.*, l.user_name, l.type as role 
        FROM audit_logs al 
        LEFT JOIN login l ON al.login_id = l.login_id 
        ORDER BY al.created_at DESC LIMIT 10
    """, fetchall=True) or []

    # Blockchain status
    blockchain_status = 'offline'
    blockchain_count = 0
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            blockchain_status = 'online'
            reports = bc.get_all_reports()
            blockchain_count = len(reports)
    except:
        pass

    return jsonify({
        'metrics': {
            'total_users': total_users['count'],
            'pending_approvals': pending_users['count'],
            'total_cases': total_cases['count'],
            'total_reports': total_reports['count'],
            'verified_reports': verified_reports['count'],
            'blockchain_status': blockchain_status,
            'blockchain_transactions': blockchain_count
        },
        'recent_activity': recent_logs
    })

@admin_extended_api.route('/users', methods=['GET'])
@jwt_required(role='admin')
def get_all_users():
    db = DBConnection()
    users = db.execute_query("""
        SELECT login_id, user_name, type, status, failed_attempts, locked_until
        FROM login 
        WHERE type != 'admin' 
        ORDER BY login_id DESC
    """, fetchall=True) or []
    return jsonify({'users': users})

@admin_extended_api.route('/users/pending', methods=['GET'])
@jwt_required(role='admin')
def get_pending_users():
    db = DBConnection()
    pending = db.execute_query("""
        SELECT login_id, user_name, type, status
        FROM login 
        WHERE status = 'pending'
        ORDER BY login_id DESC
    """, fetchall=True) or []
    return jsonify({'pending': pending})

@admin_extended_api.route('/users/approve/<int:login_id>', methods=['POST'])
@jwt_required(role='admin')
def approve_user(login_id):
    db = DBConnection()
    db.execute_query("UPDATE login SET status = 'approved' WHERE login_id = %s", (login_id,), commit=True)
    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Approved user {login_id}'), commit=True)
    return jsonify({'message': 'User approved successfully'})

@admin_extended_api.route('/users/reject/<int:login_id>', methods=['POST'])
@jwt_required(role='admin')
def reject_user(login_id):
    db = DBConnection()
    db.execute_query("UPDATE login SET status = 'rejected' WHERE login_id = %s", (login_id,), commit=True)
    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Rejected user {login_id}'), commit=True)
    return jsonify({'message': 'User rejected'})

@admin_extended_api.route('/users/delete/<int:login_id>', methods=['DELETE'])
@jwt_required(role='admin')
def delete_user(login_id):
    db = DBConnection()
    db.execute_query("DELETE FROM login WHERE login_id = %s AND type != 'admin'", (login_id,), commit=True)
    db.execute_query("INSERT INTO audit_logs (login_id, action) VALUES (%s, %s)",
                     (request.user['login_id'], f'Deleted user {login_id}'), commit=True)
    return jsonify({'message': 'User deleted'})

@admin_extended_api.route('/cases', methods=['GET'])
@jwt_required(role='admin')
def get_all_cases():
    db = DBConnection()
    cases = db.execute_query("""
        SELECT c.*, ps.station_name
        FROM crime c
        JOIN police_station ps ON c.station_id = ps.station_id
        ORDER BY c.crime_id DESC
    """, fetchall=True) or []
    return jsonify({'cases': cases})

@admin_extended_api.route('/reports', methods=['GET'])
@jwt_required(role='admin')
def get_all_reports():
    db = DBConnection()
    reports = db.execute_query("""
        SELECT r.*, c.crime_type, c.fir_no, l.name as lab_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        JOIN lab l ON r.lab_id = l.lab_id
        ORDER BY r.report_id DESC
    """, fetchall=True) or []
    return jsonify({'reports': reports})

@admin_extended_api.route('/audit-logs', methods=['GET'])
@jwt_required(role='admin')
def get_audit_logs():
    db = DBConnection()
    page = request.args.get('page', 1, type=int)
    per_page = 50
    offset = (page - 1) * per_page

    logs = db.execute_query("""
        SELECT al.*, l.user_name, l.type as role 
        FROM audit_logs al 
        LEFT JOIN login l ON al.login_id = l.login_id 
        ORDER BY al.created_at DESC
        LIMIT %s OFFSET %s
    """, (per_page, offset), fetchall=True) or []

    total = db.execute_query("SELECT COUNT(*) as count FROM audit_logs", fetchone=True) or {'count': 0}
    return jsonify({'logs': logs, 'total': total['count'], 'page': page, 'per_page': per_page})

@admin_extended_api.route('/blockchain', methods=['GET'])
@jwt_required(role='admin')
def blockchain_data():
    try:
        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain not connected. Ensure Ganache is running on port 7545.', 'records': [], 'connected': False})
        reports = bc.get_all_reports()
        return jsonify({'records': reports, 'connected': True, 'count': len(reports)})
    except Exception as e:
        return jsonify({'error': str(e), 'records': [], 'connected': False})

@admin_extended_api.route('/blockchain/status', methods=['GET'])
@jwt_required(role='admin')
def blockchain_status():
    try:
        bc = BlockchainHelper()
        connected = bc.is_connected()
        return jsonify({'connected': connected, 'ganache_url': 'http://127.0.0.1:7545'})
    except Exception as e:
        return jsonify({'connected': False, 'error': str(e)})
