import jwt
import datetime
import logging
from flask import Blueprint, request, jsonify, current_app
from werkzeug.security import check_password_hash, generate_password_hash
import bcrypt
from app.db import DBConnection
from app.database import db_session
from app.services.anomaly_detector import AnomalyDetector
# pyrefly: ignore[missing-import]
from app.tz import utc_now_naive
from app.services.audit_service import record_audit_event, get_trusted_client_ip
from app.services.password_policy import (
    validate_password_policy,
    hash_password_secure,
    verify_password_compatible,
)
from app.services.rate_limiter import enforce_rate_limit
from app.services.user_schema_service import (
    has_column,
    get_departments_catalog,
    get_valid_department_names,
    normalize_email,
    create_user_account_atomic,
)

auth_api = Blueprint('auth_api', __name__)

import uuid
import re
from app.config import get_jwt_secret
from app.api.middleware import jwt_required

ALLOWED_USER_LOGIN_ROLES = {'police', 'hospital', 'lab', 'doctor'}
_LOGIN_ROLE_ALIASES = {'laboratory': 'lab'}
GENERIC_AUTH_ERROR = 'Invalid username or password. Please check your credentials and try again.'
# Precomputed dummy bcrypt hash used to equalize work when username/role is invalid without fixed sleeps
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(b'ciphora-dummy-timing-equalizer', bcrypt.gensalt()).decode('utf-8')


def _normalize_login_role(raw_role) -> str:
    val = str(raw_role or '').strip().lower()
    return _LOGIN_ROLE_ALIASES.get(val, val)


def _generic_auth_failure():
    return jsonify({'error': GENERIC_AUTH_ERROR}), 401


def validate_password_strength(password: str, confirm_password: str | None = None) -> tuple[bool, str]:
    return validate_password_policy(
        password,
        confirm_password=confirm_password,
        enforce_confirm=(confirm_password is not None),
    )

def generate_jwt(login_id, role, username, remember_me=False):
    lifetime = datetime.timedelta(days=30) if remember_me else datetime.timedelta(hours=8)
    now = utc_now_naive()
    payload = {
        'login_id': login_id,
        'role': role,
        'username': username,
        'user_name': username,
        'remember_me': bool(remember_me),
        'iat': now,
        'exp': now + lifetime
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm='HS256')

def is_account_locked(user):
    if user.get('locked_until'):
        locked = user['locked_until']
        if isinstance(locked, str):
            try:
                locked = datetime.datetime.fromisoformat(locked)
            except Exception:
                pass
        if isinstance(locked, datetime.datetime) and locked.tzinfo is not None:
            locked = locked.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        if utc_now_naive() < locked:
            return True
    return False

def verify_password(stored_password, provided_password):
    return verify_password_compatible(stored_password, provided_password)

def record_session(db, login_id, token, remember_me=False):
    try:
        session_id = str(uuid.uuid4())
        lifetime = datetime.timedelta(days=30) if remember_me else datetime.timedelta(hours=8)
        expires_at = utc_now_naive() + lifetime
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
    remember_me = bool(data.get('remember_me') or data.get('remember', False))
    has_role_param = ('role' in data) or ('selected_role' in data)
    raw_role = data['role'] if 'role' in data else data.get('selected_role')
    selected_role = _normalize_login_role(raw_role) if has_role_param else 'admin'

    ip_limited = enforce_rate_limit(
        'login_ip',
        'CIPHORA_LOGIN_IP_RATE_LIMIT',
        '20/60',
        identifier=get_trusted_client_ip(),
        message='Too many login attempts from this address. Please retry shortly.',
    )
    if ip_limited:
        return ip_limited

    if username:
        acct_limited = enforce_rate_limit(
            'login_account',
            'CIPHORA_LOGIN_RATE_LIMIT',
            '5/60',
            identifier=f"{get_trusted_client_ip()}:admin:{username.lower()}",
            message='Too many login attempts for this account from your address. Please wait before trying again.',
        )
        if acct_limited:
            return acct_limited

    logging.info(f"Incoming Admin Login Request for username: '{username}', remember_me: {remember_me}")

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    db = DBConnection()
    conn = db.connect()
    if not conn:
        logging.error("Admin login failed: Database connection is unavailable.")
        return jsonify({'error': 'Database service is unreachable. Please ensure PostgreSQL is running.'}), 503

    if has_role_param and selected_role != 'admin':
        verify_password(_DUMMY_PASSWORD_HASH, password)
        record_audit_event(
            None,
            f"Blocked Admin Login with mismatched role selection '{selected_role[:40]}'",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return _generic_auth_failure()

    user = db.execute_query("SELECT * FROM login WHERE user_name = %s AND type = 'admin'", (username,), fetchone=True)
    
    if not user:
        # Auto-provision default admin if no admin exists yet
        if username == 'admin' and password == 'admin':
            existing_admin = db.execute_query("SELECT login_id FROM login WHERE type = 'admin'", fetchone=True)
            if not existing_admin:
                logging.info("Auto-provisioning initial approved admin user...")
                hashed = generate_password_hash('admin', method='scrypt')
                db.execute_query(
                    "INSERT INTO login (user_name, password, type, status, failed_attempts) VALUES (%s, %s, %s, %s, %s)",
                    ('admin', hashed, 'admin', 'approved', 0),
                    commit=True
                )
                user = db.execute_query("SELECT * FROM login WHERE user_name = %s AND type = 'admin'", (username,), fetchone=True)

        if not user:
            verify_password(_DUMMY_PASSWORD_HASH, password)
            logging.warning(f"Admin login failed: Account with username '{username}' not found in database.")
            record_audit_event(None, f"Failed Admin Login (Unknown Username '{username[:40]}')", category='SECURITY', severity='WARNING', db=db)
            return _generic_auth_failure()
        
    if is_account_locked(user):
        logging.warning(f"Admin login failed: Account '{username}' is locked until {user.get('locked_until')}")
        record_audit_event(user['login_id'], "Blocked Admin Login Attempt on Locked Account", category='SECURITY', severity='WARNING', db=db)
        return jsonify({'error': 'Account locked due to consecutive failed attempts. Try again later.'}), 403

    pw_ok = verify_password(user['password'], password)
    if not pw_ok:
        attempts = user.get('failed_attempts', 0) + 1
        logging.warning(f"Admin login failed: Invalid password attempt #{attempts} for user '{username}'")
        if attempts >= 5:
            lockout_time = utc_now_naive() + datetime.timedelta(minutes=15)
            db.execute_query("UPDATE login SET failed_attempts = %s, locked_until = %s WHERE login_id = %s", 
                             (attempts, lockout_time, user['login_id']), commit=True)
            record_audit_event(user['login_id'], 'Account Locked (Too Many Failed Attempts)', category='SECURITY', severity='CRITICAL', db=db)
            try:
                with db_session() as session:
                    AnomalyDetector.check_brute_force(session)
            except Exception as ad_err:
                logging.error(f"Anomaly detector brute force check error: {ad_err}")
            return jsonify({'error': 'Account locked due to too many failed attempts.'}), 403
        else:
            db.execute_query("UPDATE login SET failed_attempts = %s WHERE login_id = %s", (attempts, user['login_id']), commit=True)
            record_audit_event(user['login_id'], f'Failed Login Attempt #{attempts}', category='SECURITY', severity='WARNING', db=db)
            return _generic_auth_failure()

    acct_status = user.get('status')
    if acct_status not in ('approved', 'reset_required'):
        logging.warning(f"Admin login failed: Account '{username}' status is '{acct_status}', expected approved/reset_required.")
        record_audit_event(
            user['login_id'],
            f"Blocked Admin Login on non-active account (status='{acct_status}')",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return _generic_auth_failure()

    logging.info(f"Admin authentication SUCCESS for user '{username}' (ID: {user['login_id']})")
    db.execute_query("UPDATE login SET failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (user['login_id'],), commit=True)
    record_audit_event(user['login_id'], 'Admin Login Successful', category='AUTH', severity='INFO', db=db)

    token = generate_jwt(user['login_id'], user['type'], user['user_name'], remember_me=remember_me)
    record_session(db, user['login_id'], token, remember_me=remember_me)
    must_change = (acct_status == 'reset_required')
    return jsonify({
        'token': token,
        'user': {
            'username': user['user_name'],
            'role': user['type'],
            'must_change_password': must_change,
            'status': acct_status
        }
    })

@auth_api.route('/user/login', methods=['POST'])
def user_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    remember_me = bool(data.get('remember_me') or data.get('remember', False))
    has_role_param = ('role' in data) or ('selected_role' in data)
    raw_role = data['role'] if 'role' in data else data.get('selected_role')
    selected_role = _normalize_login_role(raw_role) if has_role_param else None

    ip_limited = enforce_rate_limit(
        'login_ip',
        'CIPHORA_LOGIN_IP_RATE_LIMIT',
        '20/60',
        identifier=get_trusted_client_ip(),
        message='Too many login attempts from this address. Please retry shortly.',
    )
    if ip_limited:
        return ip_limited

    if username:
        acct_limited = enforce_rate_limit(
            'login_account',
            'CIPHORA_LOGIN_RATE_LIMIT',
            '5/60',
            identifier=f"{get_trusted_client_ip()}:user:{username.lower()}",
            message='Too many login attempts for this account from your address. Please wait before trying again.',
        )
        if acct_limited:
            return acct_limited
    
    logging.info(f"Incoming User Login Request for username: '{username}', remember_me: {remember_me}")

    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400

    db = DBConnection()
    conn = db.connect()
    if not conn:
        logging.error("User login failed: Database connection is unavailable.")
        return jsonify({'error': 'Database service is unreachable. Please ensure PostgreSQL is running.'}), 503

    if has_role_param and (not selected_role or selected_role not in ALLOWED_USER_LOGIN_ROLES):
        verify_password(_DUMMY_PASSWORD_HASH, password)
        record_audit_event(
            None,
            f"Blocked login with invalid/disallowed role selection '{str(selected_role)[:40]}' for '{username[:40]}'",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return _generic_auth_failure()

    user = db.execute_query("SELECT * FROM login WHERE user_name = %s", (username,), fetchone=True)
    
    if not user:
        verify_password(_DUMMY_PASSWORD_HASH, password)
        logging.warning(f"User login failed: User '{username}' not found.")
        record_audit_event(None, f"Failed User Login (Unknown Username '{username[:40]}')", category='SECURITY', severity='WARNING', db=db)
        return _generic_auth_failure()
        
    if is_account_locked(user):
        logging.warning(f"User login failed: Account '{username}' is locked.")
        record_audit_event(user['login_id'], "Blocked User Login Attempt on Locked Account", category='SECURITY', severity='WARNING', db=db)
        return jsonify({'error': 'Account locked due to consecutive failed attempts. Try again later.'}), 403

    if not verify_password(user['password'], password):
        attempts = user.get('failed_attempts', 0) + 1
        logging.warning(f"User login failed: Invalid password attempt #{attempts} for '{username}'")
        if attempts >= 5:
            lockout_time = utc_now_naive() + datetime.timedelta(minutes=15)
            db.execute_query("UPDATE login SET failed_attempts = %s, locked_until = %s WHERE login_id = %s", 
                             (attempts, lockout_time, user['login_id']), commit=True)
            record_audit_event(user['login_id'], 'Account Locked (Too Many Failed Attempts)', category='SECURITY', severity='CRITICAL', db=db)
            try:
                with db_session() as session:
                    AnomalyDetector.check_brute_force(session)
            except Exception as ad_err:
                logging.error(f"Anomaly detector brute force check error: {ad_err}")
            return jsonify({'error': 'Account locked due to too many failed attempts.'}), 403
        else:
            db.execute_query("UPDATE login SET failed_attempts = %s WHERE login_id = %s", (attempts, user['login_id']), commit=True)
            record_audit_event(user['login_id'], f'Failed Login Attempt #{attempts}', category='SECURITY', severity='WARNING', db=db)
            return _generic_auth_failure()

    acct_status = user.get('status')
    if acct_status not in ('approved', 'reset_required'):
        logging.warning(f"User login failed: Account '{username}' status is '{acct_status}'.")
        record_audit_event(
            user['login_id'],
            f"Blocked login on non-active account (status='{acct_status}')",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return _generic_auth_failure()

    actual_role = _normalize_login_role(user.get('type'))
    if actual_role not in ALLOWED_USER_LOGIN_ROLES or (selected_role is not None and actual_role != selected_role):
        logging.warning(
            f"User login role mismatch for '{username}': selected='{selected_role}', actual='{actual_role}'"
        )
        record_audit_event(
            user['login_id'],
            f"Blocked login attempt due to role mismatch (selected='{selected_role}', actual='{actual_role}')",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return _generic_auth_failure()

    logging.info(f"User authentication SUCCESS for user '{username}' (Role: {actual_role})")
    db.execute_query("UPDATE login SET failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (user['login_id'],), commit=True)
    record_audit_event(user['login_id'], f'{actual_role.capitalize()} Login Successful', category='AUTH', severity='INFO', db=db)

    token = generate_jwt(user['login_id'], actual_role, user['user_name'], remember_me=remember_me)
    record_session(db, user['login_id'], token, remember_me=remember_me)
    must_change = (acct_status == 'reset_required')
    return jsonify({
        'token': token,
        'user': {
            'username': user['user_name'],
            'role': actual_role,
            'must_change_password': must_change,
            'status': acct_status
        }
    })

@auth_api.route('/hospitals', methods=['GET'])
def list_registration_hospitals():
    """Public read-only directory of approved hospitals for Doctor/Lab registration selection."""
    db = DBConnection()
    hospitals = db.execute_query("""
        SELECT h.hospital_id, h.name, h.district, h.state
        FROM hospital h
        JOIN login l ON h.login_id = l.login_id
        WHERE l.status = 'approved'
        ORDER BY h.name ASC, h.hospital_id ASC
    """, fetchall=True) or []
    return jsonify({'hospitals': hospitals}), 200


@auth_api.route('/departments', methods=['GET'])
def list_departments():
    """Public read-only directory of standardized forensic/clinical departments."""
    db = DBConnection()
    return jsonify({'departments': get_departments_catalog(db)}), 200


@auth_api.route('/register', methods=['POST'])
def register():
    reg_limited = enforce_rate_limit(
        'register',
        'CIPHORA_REGISTER_RATE_LIMIT',
        '5/300',
        identifier=get_trusted_client_ip(),
        message='Too many registration attempts from this address. Please try again later.',
    )
    if reg_limited:
        return reg_limited

    data = request.get_json() or {}
    role = (data.get('role') or '').strip().lower()
    name = (data.get('name') or '').strip()
    email_id = normalize_email(data.get('email_id') or data.get('email'))
    phone_no = (data.get('phone_no') or '').strip()
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    confirm_password = data.get('confirm_password')
    raw_dept = (data.get('department') or '').strip()
    organization = (data.get('organization') or name or '').strip()
    district = (data.get('district') or 'N/A').strip() or 'N/A'

    if not username or not password or not role:
        return jsonify({'error': 'Missing required fields'}), 400

    if not email_id or '@' not in email_id or len(email_id) > 120:
        return jsonify({'error': 'A valid official email address is required.', 'field': 'email_id'}), 400

    # Security: Prohibit public registration for administrative accounts
    if role == 'admin':
        logging.warning(f"Registration rejected: Unauthorized attempt to register as 'admin' for user '{username}'")
        record_audit_event(None, f"Blocked unauthorized admin registration attempt for '{username[:40]}'", category='SECURITY', severity='WARNING')
        return jsonify({'error': 'Public registration for administrative accounts is strictly prohibited.'}), 400

    ALLOWED_ROLES = {'police', 'hospital', 'lab', 'doctor'}
    if role not in ALLOWED_ROLES:
        return jsonify({'error': f"Invalid role '{role}'. Allowed roles are: {', '.join(sorted(ALLOWED_ROLES))}"}), 400

    db = DBConnection()
    department_val = None
    if raw_dept and raw_dept.upper() != 'N/A':
        valid_depts = get_valid_department_names(db)
        if raw_dept not in valid_depts:
            return jsonify({
                'error': f"Invalid department '{raw_dept}'. Allowed departments: {', '.join(sorted(valid_depts))}",
                'field': 'department',
            }), 400
        department_val = raw_dept

    is_strong, pw_err = validate_password_policy(
        password,
        confirm_password=confirm_password,
        enforce_confirm=(confirm_password is not None),
    )
    if not is_strong:
        return jsonify({'error': pw_err}), 400

    selected_hospital_id = None
    raw_hosp_id = data.get('hospital_id')
    if raw_hosp_id not in (None, '', 0, '0'):
        try:
            cand_hosp_id = int(raw_hosp_id)
            hosp_row = db.execute_query("""
                SELECT h.hospital_id FROM hospital h
                JOIN login l ON h.login_id = l.login_id
                WHERE h.hospital_id = %s AND l.status = 'approved'
            """, (cand_hosp_id,), fetchone=True)
            if hosp_row:
                selected_hospital_id = hosp_row['hospital_id']
        except (ValueError, TypeError):
            selected_hospital_id = None

    hashed_pw = hash_password_secure(password)
    login_id, conflict_field, conflict_err = create_user_account_atomic(
        username=username,
        hashed_password=hashed_pw,
        role=role,
        status='pending',
        email_id=email_id,
        name=name,
        organization=organization,
        district=district,
        department=department_val,
        phone_no=phone_no,
        hospital_id=selected_hospital_id,
        created_at=utc_now_naive(),
    )
    if conflict_err:
        return jsonify({'error': conflict_err, 'field': conflict_field}), 409
    if not login_id:
        return jsonify({'error': 'Failed to create account record.'}), 500

    record_audit_event(
        login_id,
        f"New {role.upper()} account registration submitted for '{username}' (Pending Admin Approval)",
        category='AUTH',
        severity='INFO',
        db=db,
    )
        
    try:
        from app.services.notification_service import NotificationService, CATEGORY_USER_MGMT
        NotificationService.notify_admins(
            event_type='USER_REGISTRATION',
            title='New User Registration Request',
            message=f"New {role.upper()} registration request for '{username}' ({name or 'Staff'}). Approval required.",
            category=CATEGORY_USER_MGMT,
            related_entity_type='user',
            related_entity_id=login_id,
            sender_name=username,
            target_url='/admin/dashboard?tab=users'
        )
    except Exception as e:
        logging.error(f"Failed to create registration notification: {e}")

    return jsonify({'message': 'Registration successful! Pending admin approval.'}), 201

@auth_api.route('/logout', methods=['POST'])
@jwt_required()
def logout():
    """
    Terminates user session, deletes token record from sessions table,
    and logs the sign-out event in audit trail.
    """
    auth_header = request.headers.get('Authorization', '')
    token = auth_header.split()[1] if len(auth_header.split()) == 2 else None
    user = getattr(request, 'user', {})
    
    db = DBConnection()
    if token:
        # Mark session as expired in the past so any future attempt with this token is immediately rejected
        past_time = utc_now_naive() - datetime.timedelta(hours=2)
        db.execute_query(
            "UPDATE sessions SET expires_at = %s WHERE token = %s",
            (past_time, token),
            commit=True
        )
        
    if user and user.get('login_id'):
        record_audit_event(
            user['login_id'],
            f"User '{user.get('username')}' logged out",
            category='AUTH',
            severity='INFO',
            db=db,
        )
        
    return jsonify({'message': 'Successfully logged out'}), 200

@auth_api.route('/change-password', methods=['POST'])
@jwt_required()
def change_password():
    """
    Allows authenticated user to change their password (required after admin temporary password reset).
    """
    data = request.get_json() or {}
    current_password = data.get('current_password', '').strip()
    new_password = data.get('new_password', '').strip()
    confirm_password = data.get('confirm_password')
    user = getattr(request, 'user', {})
    login_id = user.get('login_id')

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

    if not current_password or not new_password:
        return jsonify({'error': 'Current password and new password are required'}), 400

    is_strong, msg = validate_password_policy(
        new_password,
        confirm_password=confirm_password,
        enforce_confirm=(confirm_password is not None),
    )
    if not is_strong:
        return jsonify({'error': msg}), 400

    if new_password == current_password:
        return jsonify({'error': 'New password must be different from your current password.'}), 400

    db = DBConnection()
    account = db.execute_query("SELECT * FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not account:
        return jsonify({'error': 'Account not found'}), 404

    if not verify_password(account['password'], current_password):
        record_audit_event(login_id, f"Failed password change attempt (wrong current password) for '{user.get('username')}'", category='SECURITY', severity='WARNING', db=db)
        return jsonify({'error': 'Current password is incorrect'}), 400

    hashed = hash_password_secure(new_password)
    # Update password and normalize status to approved if was reset_required
    new_status = 'approved' if account.get('status') == 'reset_required' else account.get('status')
    db.execute_query(
        "UPDATE login SET password = %s, status = %s, failed_attempts = 0, locked_until = NULL WHERE login_id = %s",
        (hashed, new_status, login_id),
        commit=True
    )

    # Revoke any other active sessions for this user while preserving the current token
    auth_header = request.headers.get('Authorization', '')
    curr_token = auth_header.split()[1] if len(auth_header.split()) == 2 else ''
    if curr_token:
        db.execute_query("DELETE FROM sessions WHERE login_id = %s AND token != %s", (login_id, curr_token), commit=True)

    record_audit_event(
        login_id,
        f"User '{user.get('username')}' updated account password",
        category='AUTH',
        severity='INFO',
        db=db,
    )

    return jsonify({'message': 'Password updated successfully', 'status': new_status}), 200

