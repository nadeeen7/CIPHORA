import jwt
from functools import wraps
from flask import request, jsonify, current_app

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
                    current_app.config.get('SECRET_KEY', 'default-secret-key'),
                    algorithms=['HS256']
                )
                request.user = payload
            except jwt.ExpiredSignatureError:
                return jsonify({'error': 'Token has expired. Please login again.'}), 401
            except jwt.InvalidTokenError:
                return jsonify({'error': 'Invalid authentication token'}), 401

            # Role check - if role is specified, enforce it
            if role and payload.get('role') != role:
                return jsonify({'error': f'Unauthorized: This endpoint requires the {role} role'}), 403

            return f(*args, **kwargs)
        return decorated_function
    return decorator
