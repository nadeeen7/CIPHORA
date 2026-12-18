import os
# pyrefly: ignore [missing-import]
from dotenv import load_dotenv

load_dotenv()

KNOWN_INSECURE_SECRETS = {
    'default_secret_key',
    'default-secret-key',
    'change-me-to-a-secure-random-64-character-hex-key',
    'secret',
    'secret_key',
    'changeme',
    'password',
    '123456',
    'admin'
}


def validate_jwt_secret(secret: str | None, environment: str = 'development') -> str:
    """
    Validates the JWT secret key.
    In production:
      - Fails closed if missing/empty.
      - Rejects known default or weak secrets (< 32 characters).
    In development/testing:
      - Falls back safely to 'default_secret_key' if missing.
    """
    is_prod = str(environment).lower() in ('production', 'prod')
    sec_str = (secret or '').strip()
    if is_prod:
        if not sec_str:
            raise ValueError("Production security violation: JWT secret key (SECRET_KEY) must not be empty.")
        if sec_str in KNOWN_INSECURE_SECRETS or len(sec_str) < 32:
            raise ValueError("Production security violation: SECRET_KEY is too weak or uses a known default.")
        return sec_str
    
    # Dev / test environment
    if not sec_str:
        return 'default_secret_key'
    return sec_str


def get_jwt_secret(app=None) -> str:
    """
    Retrieves and validates the JWT secret key from Flask current_app or environment.
    """
    try:
        from flask import current_app
        active_app = app or (current_app._get_current_object() if current_app else None)
    except Exception:
        active_app = None

    env = os.environ.get('FLASK_ENV', os.environ.get('ENV', 'development')).lower()
    
    if active_app and hasattr(active_app, 'config'):
        secret = active_app.config.get('SECRET_KEY')
        env = str(active_app.config.get('ENV', env)).lower()
    else:
        secret = os.environ.get('SECRET_KEY')
        
    return validate_jwt_secret(secret, env)


class Config:
    ENV = os.environ.get('FLASK_ENV', os.environ.get('ENV', 'development')).lower()
    _raw_secret = os.environ.get('SECRET_KEY', '')
    if ENV in ('production', 'prod'):
        SECRET_KEY = validate_jwt_secret(_raw_secret, ENV)
    else:
        SECRET_KEY = _raw_secret if _raw_secret else 'default_secret_key'

    DB_HOST = os.environ.get('DB_HOST', 'localhost')
    DB_USER = os.environ.get('DB_USER', 'root')
    DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
    DB_NAME = os.environ.get('DB_NAME', 'forensic_db')

    # PostgreSQL / SQLAlchemy configuration
    DATABASE_URL = os.environ.get('DATABASE_URL')
    if not DATABASE_URL:
        pg_user = os.environ.get('PG_USER', 'postgres')
        pg_password = os.environ.get('PG_PASSWORD', 'postgres')
        pg_host = os.environ.get('PG_HOST', 'localhost')
        pg_port = os.environ.get('PG_PORT', '5432')
        pg_db = os.environ.get('PG_DB', 'ciphora_db')
        DATABASE_URL = f"postgresql+psycopg://{pg_user}:{pg_password}@{pg_host}:{pg_port}/{pg_db}"
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    
    GANACHE_URL = os.environ.get('GANACHE_URL', 'http://127.0.0.1:7545')
    CONTRACT_ADDRESS = os.environ.get('CONTRACT_ADDRESS', '')
    _raw_net_id = os.environ.get('CIPHORA_EXPECTED_NETWORK_ID', os.environ.get('CIPHORA_EXPECTED_CHAIN_ID', '5777')).strip()
    EXPECTED_NETWORK_ID = int(_raw_net_id) if _raw_net_id.isdigit() else 5777
    BC_ADAPTER_PORT = int(os.environ.get('CIPHORA_BC_ADAPTER_PORT', '5055') or 5055)
    BC_ADAPTER_URL = os.environ.get('CIPHORA_BC_ADAPTER_URL', f'http://127.0.0.1:{BC_ADAPTER_PORT}').strip()
    BC_ADAPTER_TOKEN = os.environ.get('CIPHORA_BC_ADAPTER_TOKEN', '').strip()
    BC_ADAPTER_MODE = os.environ.get('CIPHORA_BC_ADAPTER_MODE', 'auto').strip().lower()
    
    UPLOAD_FOLDER = os.path.join(os.getcwd(), 'app', 'static', 'uploads')
    KEYS_DIR = os.environ.get('CIPHORA_KEYS_DIR', os.path.join(os.getcwd(), 'keys'))
    KMS_PROVIDER = os.environ.get('CIPHORA_KMS_PROVIDER', '')
    DEFAULT_SIGNING_KEY_ID = os.environ.get('CIPHORA_DEFAULT_SIGNING_KEY_ID', 'ciphora-ed25519-2026-v1')
    QR_SECRET_KEY = os.environ.get('CIPHORA_QR_SECRET_KEY', '')


def get_crypto_config_status() -> dict:
    """Returns non-secret readiness status for Ed25519 signing and CQRF HMAC keys."""
    keys_dir = os.environ.get('CIPHORA_KEYS_DIR', Config.KEYS_DIR)
    default_kid = os.environ.get('CIPHORA_DEFAULT_SIGNING_KEY_ID', Config.DEFAULT_SIGNING_KEY_ID)
    key_file_exists = any(
        os.path.exists(p)
        for p in (
            os.path.join(keys_dir, f"{default_kid}.key"),
            os.path.join(keys_dir, "private", f"{default_kid}.key"),
        )
    )
    pub_file_exists = any(
        os.path.exists(p)
        for p in (
            os.path.join(keys_dir, "public", f"{default_kid}.pub"),
            os.path.join(keys_dir, "public", f"{default_kid}.hex"),
            os.path.join(keys_dir, f"{default_kid}.pub"),
        )
    )
    has_env_ed25519 = bool(os.environ.get('CIPHORA_SIGNING_KEY_ED25519_HEX') or os.environ.get('CIPHORA_SIGNING_KEYS_JSON'))
    qr_secret = (os.environ.get('CIPHORA_QR_SECRET_KEY') or os.environ.get('QR_SECRET_KEY') or '').strip()
    app_secret = (os.environ.get('SECRET_KEY') or '').strip()
    qr_is_dedicated = bool(qr_secret and qr_secret not in KNOWN_INSECURE_SECRETS and len(qr_secret) >= 32)
    qr_fallback_ok = bool(app_secret and app_secret not in KNOWN_INSECURE_SECRETS and len(app_secret) >= 32)
    return {
        'kms_provider_configured': os.environ.get('CIPHORA_KMS_PROVIDER') or 'auto',
        'default_signing_key_id': default_kid,
        'persistent_signing_key_present': bool(key_file_exists or has_env_ed25519),
        'persistent_public_key_present': bool(pub_file_exists or key_file_exists or has_env_ed25519),
        'dedicated_qr_hmac_configured': qr_is_dedicated,
        'qr_hmac_effective': bool(qr_is_dedicated or qr_fallback_ok),
    }
