import jwt
import datetime
import logging
from flask import Blueprint, request, jsonify, current_app
from werkzeug.security import check_password_hash, generate_password_hash
import bcrypt
from app.db import DBConnection

auth_api = Blueprint('auth_api', __name__)

import uuid

def generate_jwt(login_id, role, username):
    payload = {
        'login_id': login_id,
        'role': role,
        'username': username,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=8)
    }
    return jwt.encode(payload, current_app.config.get('SECRET_KEY', 'default_secret_key'), algorithm='HS256')

def is_account_locked(user):
    if user.get('locked_until'):
        if datetime.datetime.utcnow() < user['locked_until']:
            return True
    return False

def verify_password(stored_password, provided_password):
    if not stored_password or not provided_password:
        return False
    
    # 1. Try Werkzeug check_password_hash (handles scrypt:, pbkdf2:, sha256:, etc.)
    try:
        if check_password_hash(stored_password, provided_password):
            return True
    except Exception as e:
        logging.debug(f"Werkzeug check_password_hash failed: {e}")

    # 2. Try bcrypt checkpw (handles $2b$, $2a$, $2y$)
    if stored_password.startswith(('$2b$', '$2a$', '$2y$')):
        try:
            return bcrypt.checkpw(provided_password.encode('utf-8'), stored_password.encode('utf-8'))
        except Exception as e:
            logging.error(f"Bcrypt checkpw error: {e}")
            return False

    return False

def record_session(db, login_id, token):
    try:
        session_id = str(uuid.uuid4())
        expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=8)
        db.execute_query(
            "INSERT INTO sessions (session_id, login_id, token, expires_at) VALUES (%s, %s, %s, %s)",
            (session_id, login_id, token, expires_at),
            commit=True
        )
    except Exception as e:
        logging.error(f"Failed to insert session: {e}")

@auth_api.route('/admin/login', methods=['POST'])
def admin_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    
    logging.info(f"Incoming Admin Login Request for username: '{username}'")

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400
    
    db = DBConnection()
    user = db.execute_query("SELECT * FROM login WHERE user_name = %s AND type = 'admin'", (username,), fetchone=True)
    
    if not user:
        logging.warning(f"Admin login failed: Account with username '{username}' not found in database.")
        return jsonify({'error': 'Invalid username or password'}), 401
        
    if is_account_locked(user):
        logging.warning(f"Admin login failed: Account '{username}' is locked until {user.get('locked_until')}")
        return jsonify({'error': 'Account locked due to consecutive failed attempts. Try again later.'}), 403
        
    if verify_password(user['password'], password):
        logging.info(f"Admin authentication SUCCESS for user '{username}' (ID: {user['login_id']})")
        db.execute_query("UPDATE login SET failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (user['login_id'],), commit=True)
        db.execute_query("INSERT INTO audit_logs (login_id, action, ip_address) VALUES (%s, %s, %s)",
                         (user['login_id'], 'Admin Login Successful', request.remote_addr), commit=True)
        
        token = generate_jwt(user['login_id'], user['type'], user['user_name'])
        record_session(db, user['login_id'], token)
        return jsonify({'token': token, 'user': {'username': user['user_name'], 'role': user['type']}})
    else:
        attempts = user.get('failed_attempts', 0) + 1
        logging.warning(f"Admin login failed: Invalid password attempt #{attempts} for user '{username}'")
        if attempts >= 5:
            lockout_time = datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
            db.execute_query("UPDATE login SET failed_attempts = %s, locked_until = %s WHERE login_id = %s", 
                             (attempts, lockout_time, user['login_id']), commit=True)
            db.execute_query("INSERT INTO audit_logs (login_id, action, ip_address) VALUES (%s, %s, %s)",
                             (user['login_id'], 'Account Locked (Too Many Failed Attempts)', request.remote_addr), commit=True)
            return jsonify({'error': 'Account locked due to too many failed attempts.'}), 403
        else:
            db.execute_query("UPDATE login SET failed_attempts = %s WHERE login_id = %s", (attempts, user['login_id']), commit=True)
            db.execute_query("INSERT INTO audit_logs (login_id, action, ip_address) VALUES (%s, %s, %s)",
                             (user['login_id'], f'Failed Login Attempt #{attempts}', request.remote_addr), commit=True)
            return jsonify({'error': 'Invalid username or password'}), 401

@auth_api.route('/user/login', methods=['POST'])
def user_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    
    logging.info(f"Incoming User Login Request for username: '{username}'")

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400
    
    db = DBConnection()
    user = db.execute_query("SELECT * FROM login WHERE user_name = %s AND type != 'admin'", (username,), fetchone=True)
    
    if not user:
        logging.warning(f"User login failed: User '{username}' not found.")
        return jsonify({'error': 'Invalid username or password'}), 401
        
    if is_account_locked(user):
        logging.warning(f"User login failed: Account '{username}' is locked.")
        return jsonify({'error': 'Account locked due to consecutive failed attempts. Try again later.'}), 403
        
    if user.get('status') == 'pending':
        logging.warning(f"User login failed: Account '{username}' pending approval.")
        return jsonify({'error': 'Your account registration is pending administrator approval.'}), 403
    elif user.get('status') == 'rejected':
        logging.warning(f"User login failed: Account '{username}' was rejected.")
        return jsonify({'error': 'Your account registration was rejected by administrator.'}), 403

    if verify_password(user['password'], password):
        logging.info(f"User authentication SUCCESS for user '{username}' (Role: {user['type']})")
        db.execute_query("UPDATE login SET failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (user['login_id'],), commit=True)
        db.execute_query("INSERT INTO audit_logs (login_id, action, ip_address) VALUES (%s, %s, %s)",
                         (user['login_id'], f'{user["type"].capitalize()} Login Successful', request.remote_addr), commit=True)
        
        token = generate_jwt(user['login_id'], user['type'], user['user_name'])
        record_session(db, user['login_id'], token)
        return jsonify({'token': token, 'user': {'username': user['user_name'], 'role': user['type']}})
    else:
        attempts = user.get('failed_attempts', 0) + 1
        logging.warning(f"User login failed: Invalid password attempt #{attempts} for '{username}'")
        if attempts >= 5:
            lockout_time = datetime.datetime.utcnow() + datetime.timedelta(minutes=15)
            db.execute_query("UPDATE login SET failed_attempts = %s, locked_until = %s WHERE login_id = %s", 
                             (attempts, lockout_time, user['login_id']), commit=True)
            return jsonify({'error': 'Account locked due to too many failed attempts.'}), 403
        else:
            db.execute_query("UPDATE login SET failed_attempts = %s WHERE login_id = %s", (attempts, user['login_id']), commit=True)
            return jsonify({'error': 'Invalid username or password'}), 401

@auth_api.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    role = data.get('role')
    name = data.get('name')
    email_id = data.get('email_id')
    phone_no = data.get('phone_no')
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    
    if not username or not password or not role:
        return jsonify({'error': 'Missing required fields'}), 400
        
    hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    db = DBConnection()
    existing = db.execute_query("SELECT login_id FROM login WHERE user_name = %s", (username,), fetchone=True)
    if existing:
        return jsonify({'error': 'Username already exists'}), 409
        
    login_id = db.execute_query(
        "INSERT INTO login (user_name, password, type, status) VALUES (%s, %s, %s, 'pending')",
        (username, hashed_pw, role), commit=True
    )
    
    # department and organization fields can be used for extra tables if needed
    department = data.get('department', 'N/A')
    
    if role == 'police':
        db.execute_query("""
            INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (name, 'N/A', 'N/A', 000000, department, 'N/A', phone_no, email_id, login_id), commit=True)
    elif role == 'hospital':
        db.execute_query("""
            INSERT INTO hospital (name, place, post, pin, district, state, phone_no, email_id, login_id)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (name, 'N/A', 'N/A', 000000, department, 'N/A', phone_no, email_id, login_id), commit=True)
    elif role == 'lab':
        # Requires hospital_id, we will assign a dummy one or 0 for now until admin links it, or make hospital_id optional
        # Let's insert into lab with a dummy hospital_id or 1
        db.execute_query("""
            INSERT INTO lab (hospital_id, name, phone_no, email_id, login_id)
            VALUES (1, %s, %s, %s, %s)
        """, (name, phone_no, email_id, login_id), commit=True)
    elif role == 'doctor':
        # Requires hospital_id, assign dummy 1
        db.execute_query("""
            INSERT INTO doctor (name, photo, qualification, experience, dob, place, pin, post, district, state, phone_no, email_id, department, login_id, hospital_id)
            VALUES (%s, '', 'N/A', '0', '1970-01-01', 'N/A', 000000, 'N/A', 'N/A', 'N/A', %s, %s, %s, %s, 1)
        """, (name, phone_no, email_id, department, login_id), commit=True)
        
    return jsonify({'message': 'Registration successful! Pending admin approval.'}), 201
