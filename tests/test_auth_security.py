import pytest
from tests.conftest import make_jwt
from app.api.auth import verify_password
from werkzeug.security import generate_password_hash
import bcrypt

class TestAuthenticationHardening:
    """Regression and verification tests for authentication and authorization security."""

    def test_public_registration_with_admin_role_is_strictly_prohibited(self, client):
        """Security Rule: Reject public registration requests that specify the admin role."""
        payload = {
            'username': 'malicious_admin_attempt',
            'password': 'Password123!',
            'role': 'admin',
            'name': 'Hacker',
            'email_id': 'hacker@attack.com',
            'phone_no': '1234567890'
        }
        res = client.post('/api/auth/register', json=payload)
        assert res.status_code == 400
        data = res.get_json()
        assert 'prohibited' in data['error'].lower()

    def test_public_registration_with_invalid_role_is_rejected(self, client):
        """Verify role validation: invalid roles must be rejected."""
        payload = {
            'username': 'fake_role_user',
            'password': 'Password123!',
            'role': 'super_overlord',
            'name': 'Nobody',
            'email_id': 'fake@example.com',
            'phone_no': '1234567890'
        }
        res = client.post('/api/auth/register', json=payload)
        assert res.status_code == 400
        data = res.get_json()
        assert 'invalid role' in data['error'].lower()

    def test_admin_login_requires_approved_status(self, client, seed_users):
        """Security Rule: Require approved status before granting administrative access.
        SEC-CRIT-01 regression: Pending admin account must be rejected without leaking account status.
        """
        res = client.post('/api/auth/admin/login', json={
            'username': 'pendingadmin',
            'password': 'AdminPassword123!'
        })
        assert res.status_code == 401
        data = res.get_json()
        assert 'token' not in data
        assert data == {'error': 'Invalid username or password. Please check your credentials and try again.'}

    def test_admin_login_with_rejected_status_is_denied(self, client, seed_users):
        """Rejected admin account must be denied with generic 401 without revealing status."""
        res = client.post('/api/auth/admin/login', json={
            'username': 'rejectedadmin',
            'password': 'AdminPassword123!'
        })
        assert res.status_code == 401
        data = res.get_json()
        assert 'token' not in data
        assert data == {'error': 'Invalid username or password. Please check your credentials and try again.'}

    def test_approved_admin_login_succeeds_and_issues_jwt(self, client, seed_users):
        """Approved admin user can authenticate successfully and receive valid JWT token."""
        res = client.post('/api/auth/admin/login', json={
            'username': 'superadmin',
            'password': 'AdminPassword123!'
        })
        assert res.status_code == 200
        data = res.get_json()
        assert 'token' in data
        assert data['user']['username'] == 'superadmin'
        assert data['user']['role'] == 'admin'

    def test_scrypt_hashed_admin_can_login(self, client, seed_users):
        """Verify backward compatibility: admin account seeded with scrypt hash can authenticate."""
        res = client.post('/api/auth/admin/login', json={
            'username': 'scryptadmin',
            'password': 'ScryptAdmin123!'
        })
        assert res.status_code == 200
        data = res.get_json()
        assert 'token' in data

    def test_admin_login_locks_after_repeated_failures(self, client, seed_users):
        """Verify account lockout defense after 5 consecutive failed login attempts."""
        for attempt in range(4):
            res = client.post('/api/auth/admin/login', json={
                'username': 'superadmin',
                'password': 'WrongPassword!'
            })
            assert res.status_code == 401

        # 5th attempt triggers account lockout
        res5 = client.post('/api/auth/admin/login', json={
            'username': 'superadmin',
            'password': 'WrongPassword!'
        })
        assert res5.status_code == 403
        data = res5.get_json()
        assert 'locked' in data['error'].lower()

    def test_jwt_validation_rejects_missing_token(self, client):
        """Protected endpoint without token returns HTTP 401."""
        res = client.get('/api/admin/dashboard')
        assert res.status_code == 401
        data = res.get_json()
        assert 'missing' in data['error'].lower()

    def test_jwt_validation_rejects_expired_token(self, client):
        """Expired token returns HTTP 401."""
        expired_token = make_jwt(1, 'admin', 'superadmin', expired=True)
        res = client.get('/api/admin/dashboard', headers={'Authorization': f'Bearer {expired_token}'})
        assert res.status_code == 401
        data = res.get_json()
        assert 'expired' in data['error'].lower()

    def test_jwt_role_authorization_enforcement(self, client, seed_users):
        """Police role token attempting to access admin endpoint returns HTTP 403."""
        police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
        res = client.get('/api/admin/dashboard', headers={'Authorization': f'Bearer {police_token}'})
        assert res.status_code == 403
        data = res.get_json()
        assert 'unauthorized' in data['error'].lower() or 'requires the admin role' in data['error'].lower()

    def test_verify_password_supports_all_secure_schemes(self):
        """Unit test for verify_password utility handling bcrypt, scrypt, and pbkdf2."""
        plain = 'SecurePassword2026!'
        
        # Bcrypt
        bcrypt_hash = bcrypt.hashpw(plain.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        assert verify_password(bcrypt_hash, plain) is True
        assert verify_password(bcrypt_hash, 'WrongPassword') is False

        # Scrypt (Werkzeug default)
        scrypt_hash = generate_password_hash(plain, method='scrypt')
        assert verify_password(scrypt_hash, plain) is True
        assert verify_password(scrypt_hash, 'WrongPassword') is False

        # PBKDF2
        pbkdf2_hash = generate_password_hash(plain, method='pbkdf2:sha256')
        assert verify_password(pbkdf2_hash, plain) is True
        assert verify_password(pbkdf2_hash, 'WrongPassword') is False

    def test_jwt_validation_rejects_invalid_signature(self, client):
        """Tokens signed with wrong secret key return HTTP 401."""
        import jwt as pyjwt
        from app.tz import utc_now_naive
        import datetime
        bad_token = pyjwt.encode(
            {'login_id': 1, 'role': 'admin', 'username': 'admin', 'exp': utc_now_naive() + datetime.timedelta(hours=1)},
            'untrusted_foreign_key_signature_attacker',
            algorithm='HS256'
        )
        res = client.get('/api/admin/dashboard', headers={'Authorization': f'Bearer {bad_token}'})
        assert res.status_code == 401
        assert 'invalid' in res.get_json()['error'].lower()

    def test_jwt_production_secret_fails_closed_when_missing(self):
        """In production environment, empty or missing JWT secret must raise ValueError."""
        from app.config import validate_jwt_secret
        with pytest.raises(ValueError) as exc_info:
            validate_jwt_secret("", environment="production")
        assert "must not be empty" in str(exc_info.value)

        with pytest.raises(ValueError) as exc_info:
            validate_jwt_secret(None, environment="production")
        assert "must not be empty" in str(exc_info.value)

    def test_jwt_production_secret_fails_closed_when_weak_or_default(self):
        """In production environment, known default or short secrets (< 32 chars) must be rejected."""
        from app.config import validate_jwt_secret
        with pytest.raises(ValueError) as exc_info:
            validate_jwt_secret("default_secret_key", environment="production")
        assert "too weak" in str(exc_info.value)

        with pytest.raises(ValueError) as exc_info:
            validate_jwt_secret("short_key_123", environment="production")
        assert "too weak" in str(exc_info.value)

    def test_jwt_development_secret_allows_safe_fallback(self):
        """In development and test environments, missing secret safely falls back without crashing."""
        from app.config import validate_jwt_secret
        assert validate_jwt_secret("", environment="development") == "default_secret_key"
        assert validate_jwt_secret(None, environment="test") == "default_secret_key"
        assert validate_jwt_secret("custom-dev-secret", environment="development") == "custom-dev-secret"

    def test_jwt_production_secret_accepts_strong_key(self):
        """A strong >= 32-character custom secret is accepted in production."""
        from app.config import validate_jwt_secret
        strong_key = "a" * 64
        assert validate_jwt_secret(strong_key, environment="production") == strong_key

    def test_middleware_and_auth_secret_consistency(self, client, app):
        """Tokens issued by generate_jwt must decode cleanly and consistently across middleware."""
        from app.api.auth import generate_jwt
        import jwt as pyjwt
        from app.config import get_jwt_secret

        with app.app_context():
            token = generate_jwt(login_id=42, role='admin', username='consistent_admin')
            decoded = pyjwt.decode(token, get_jwt_secret(), algorithms=['HS256'])
            assert decoded['login_id'] == 42
            assert decoded['role'] == 'admin'
            assert decoded['username'] == 'consistent_admin'
            assert decoded['user_name'] == 'consistent_admin'

