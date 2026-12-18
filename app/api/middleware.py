import jwt
from functools import wraps
from flask import request, jsonify, current_app
from app.config import get_jwt_secret

def jwt_required(role=None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            token = None
            auth_header = request.headers.get('Authorization', '')
            if auth_header:
                parts = auth_header.split()
                if len(parts) == 2 and parts[0].lower() == 'bearer':
                    token = parts[1]

            if not token:
                return jsonify({'error': 'Authentication token is missing'}), 401

            try:
                payload = jwt.decode(
                    token,
                    get_jwt_secret(),
                    algorithms=['HS256']
                )
                request.user = payload
            except jwt.ExpiredSignatureError:
                return jsonify({'error': 'Token has expired. Please login again.'}), 401
            except jwt.InvalidTokenError:
                return jsonify({'error': 'Invalid authentication token'}), 401

            # Validate account status, database role consistency, and session revocation
            from app.db import DBConnection
            from app.services.audit_service import record_audit_event
            db = DBConnection()
            login_id = payload.get('login_id')
            effective_role = payload.get('role')
            if login_id:
                user = db.execute_query("SELECT status, type FROM login WHERE login_id = %s", (login_id,), fetchone=True)
                if user:
                    if user.get('status') == 'deactivated':
                        return jsonify({'error': 'Your account has been deactivated. Please contact an administrator.'}), 403
                    if user.get('status') == 'rejected':
                        return jsonify({'error': 'Your account registration was rejected by administrator.'}), 403
                    if user.get('status') == 'pending':
                        return jsonify({'error': 'Your account is pending administrative approval.'}), 403
                    if user.get('type'):
                        effective_role = user.get('type')
                        payload['role'] = effective_role

                # Session revocation check: if user has registered sessions, require this token to be active in sessions table
                session_count = db.execute_query(
                    "SELECT COUNT(*) as c FROM sessions WHERE login_id = %s",
                    (login_id,),
                    fetchone=True
                )
                if session_count and session_count.get('c', 0) > 0:
                    sess = db.execute_query(
                        "SELECT session_id, expires_at FROM sessions WHERE token = %s",
                        (token,),
                        fetchone=True
                    )
                    if not sess:
                        return jsonify({'error': 'Session has been invalidated. Please log in again.'}), 401
                    from app.tz import utc_now_naive
                    import datetime
                    expires_at = sess.get('expires_at')
                    if expires_at and isinstance(expires_at, str):
                        try:
                            expires_at = datetime.datetime.fromisoformat(expires_at)
                        except Exception:
                            pass
                    if expires_at and utc_now_naive() > expires_at:
                        return jsonify({'error': 'Session has expired. Please log in again.'}), 401

            # Role check - if role is specified, enforce it
            if role:
                authorized = (effective_role in role) if isinstance(role, (list, tuple, set)) else (effective_role == role)
                if not authorized:
                    try:
                        record_audit_event(
                            login_id,
                            f"Unauthorized access denied to {request.path} (actor role '{effective_role}')",
                            category='SECURITY',
                            severity='WARNING',
                            db=db,
                        )
                    except Exception:
                        pass
                    if isinstance(role, (list, tuple, set)):
                        return jsonify({'error': f'Unauthorized: This endpoint requires one of the following roles: {", ".join(role)}'}), 403
                    return jsonify({'error': f'Unauthorized: This endpoint requires the {role} role'}), 403

            return f(*args, **kwargs)
        return decorated_function
    return decorator
