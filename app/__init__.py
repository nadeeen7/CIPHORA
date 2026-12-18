from flask import Flask, jsonify, request, redirect
from flask_cors import CORS
from urllib.parse import unquote
import os
import posixpath
from .config import Config

DEFAULT_DEV_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


def _resolve_cors_origins():
    raw = (os.environ.get('CIPHORA_CORS_ORIGINS') or '').strip()
    if raw:
        if raw == '*' and str(Config.ENV).lower() not in ('production', 'prod'):
            return "*"
        origins = [o.strip() for o in raw.split(',') if o.strip() and o.strip() != '*']
        return origins or DEFAULT_DEV_ORIGINS
    return DEFAULT_DEV_ORIGINS


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.setdefault('MAX_CONTENT_LENGTH', int(os.environ.get('CIPHORA_MAX_UPLOAD_BYTES', str(64 * 1024 * 1024))))
    CORS(app, resources={r"/api/*": {"origins": _resolve_cors_origins()}}, supports_credentials=False)

    # Register API Blueprints
    from .api.auth import auth_api
    from .api.admin import admin_extended_api
    from .api.police import police_api
    from .api.hospital import hospital_api
    from .api.lab import lab_api
    from .api.doctor import doctor_api
    from .api.user import user_api
    from .api.evidence import evidence_api
    from .api.anomaly import anomaly_api
    from .api.public_verify import public_verify_api
    from .api.federation import federation_api
    from .api.examination import examination_api
    from .api.continuity import continuity_api

    app.register_blueprint(auth_api, url_prefix='/api/auth')
    app.register_blueprint(admin_extended_api, url_prefix='/api/admin')
    app.register_blueprint(police_api, url_prefix='/api/police')
    app.register_blueprint(hospital_api, url_prefix='/api/hospital')
    app.register_blueprint(lab_api, url_prefix='/api/lab')
    app.register_blueprint(doctor_api, url_prefix='/api/doctor')
    app.register_blueprint(user_api, url_prefix='/api/user')
    app.register_blueprint(evidence_api, url_prefix='/api/evidence')
    app.register_blueprint(anomaly_api, url_prefix='/api/anomalies')
    app.register_blueprint(public_verify_api, url_prefix='/api/public')
    app.register_blueprint(federation_api, url_prefix='/api/federation')
    app.register_blueprint(examination_api, url_prefix='/api/examinations')
    app.register_blueprint(continuity_api, url_prefix='/api/continuity')

    @app.before_request
    def block_unauthorized_static_uploads():
        """
        Security Enforcement: Disallow direct static URL access to uploaded evidence
        and court dossier exhibits. All evidence downloads must route through authenticated,
        audited, and SHA-256 integrity-verified API endpoints.
        """
        raw_path = unquote(unquote(request.path)).replace('\\', '/')
        norm_path = posixpath.normpath(raw_path).lower()
        if norm_path == '/static/uploads' or norm_path.startswith('/static/uploads/') or (norm_path.startswith('/static/') and '/uploads' in norm_path):
            return jsonify({'error': 'Direct public access to uploaded forensic evidence is strictly prohibited'}), 403

    @app.route('/')
    def index():
        return jsonify({"status": "Forensic Security API Running", "version": "2.0.0"})

    @app.route('/support')
    @app.route('/help-evidence')
    def redirect_legacy_help_routes():
        return redirect('/help', code=301)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'no-referrer')
        response.headers.setdefault('Permissions-Policy', 'camera=(self), microphone=()')
        response.headers.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
        )
        if request.is_secure or os.environ.get('CIPHORA_ENABLE_HSTS') == '1':
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
        if request.path.startswith(('/api/auth/', '/api/admin/', '/api/user/')):
            response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'error': 'Not found'}), 404

    @app.errorhandler(413)
    def payload_too_large(e):
        return jsonify({'error': 'Request payload exceeds maximum allowed size'}), 413

    @app.errorhandler(500)
    def server_error(e):
        return jsonify({'error': 'Internal server error'}), 500

    return app
