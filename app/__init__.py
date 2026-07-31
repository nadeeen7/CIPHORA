from flask import Flask, render_template, redirect, url_for
from .config import Config

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Register blueprints
    from .blueprints.auth import auth_bp
    from .blueprints.admin import admin_bp
    from .blueprints.police import police_bp
    from .blueprints.hospital import hospital_bp
    from .blueprints.doctor import doctor_bp
    from .blueprints.lab import lab_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp, url_prefix='/admin')
    app.register_blueprint(police_bp, url_prefix='/police')
    app.register_blueprint(hospital_bp, url_prefix='/hospital')
    app.register_blueprint(doctor_bp, url_prefix='/doctor')
    app.register_blueprint(lab_bp, url_prefix='/lab')

    # Root redirect
    @app.route('/')
    def index():
        return redirect(url_for('auth.login'))

    # Error handlers
    @app.errorhandler(404)
    def not_found(e):
        return render_template('404.html'), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template('500.html'), 500

    return app
