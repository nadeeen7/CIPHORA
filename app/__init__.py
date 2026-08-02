from flask import Flask, jsonify, request
from flask_cors import CORS
from .config import Config

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    CORS(app, resources={r"/api/*": {"origins": "*"}})

    # Register API Blueprints
    from .api.auth import auth_api
    from .api.admin import admin_extended_api
    from .api.police import police_api
    from .api.hospital import hospital_api
    from .api.lab import lab_api
    from .api.doctor import doctor_api
    from .api.user import user_api

    app.register_blueprint(auth_api, url_prefix='/api/auth')
    app.register_blueprint(admin_extended_api, url_prefix='/api/admin')
    app.register_blueprint(police_api, url_prefix='/api/police')
    app.register_blueprint(hospital_api, url_prefix='/api/hospital')
    app.register_blueprint(lab_api, url_prefix='/api/lab')
    app.register_blueprint(doctor_api, url_prefix='/api/doctor')
    app.register_blueprint(user_api, url_prefix='/api/user')

    @app.route('/')
    def index():
        return jsonify({"status": "Forensic Security API Running", "version": "2.0.0"})

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'error': 'Not found'}), 404

    @app.errorhandler(500)
    def server_error(e):
        return jsonify({'error': 'Internal server error'}), 500

    return app
