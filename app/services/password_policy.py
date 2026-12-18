"""
CIPHORA Password Policy & Cryptographic Hashing Service.
Every Trace Matters.

Enforces uniform password strength on newly created, changed, or reset passwords
without modifying or invalidating historical user password hashes.
"""

import re
from typing import Optional, Tuple

import bcrypt
from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    _ARGON2_HASHER = _Argon2Hasher()
    ARGON2_AVAILABLE = True
except ImportError:
    _ARGON2_HASHER = None
    ARGON2_AVAILABLE = False


def get_password_hasher_info() -> str:
    """Returns honest runtime password-hashing KDF description."""
    return "Argon2id" if ARGON2_AVAILABLE else "scrypt (memory-hard KDF)"


def validate_password_policy(
    password: Optional[str],
    confirm_password: Optional[str] = None,
    *,
    enforce_confirm: bool = False,
) -> Tuple[bool, str]:
    """
    Validates password complexity for new registrations, changes, and admin custom resets:
    - 8 to 128 characters
    - >= 1 uppercase letter (A-Z)
    - >= 1 lowercase letter (a-z)
    - >= 1 numeric digit (0-9)
    - >= 1 special character (non-alphanumeric, non-whitespace)
    - Rejects NUL bytes
    - Enforces confirmation match when supplied or required
    """
    if not password or not isinstance(password, str):
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."

    if '\x00' in password:
        return False, "Password contains invalid control characters."

    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."

    if len(password) > MAX_PASSWORD_LENGTH:
        return False, f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."

    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."

    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."

    if not re.search(r'\d', password):
        return False, "Password must contain at least one numeric digit."

    if not re.search(r'[^A-Za-z0-9\s]', password):
        return False, "Password must contain at least one special character (e.g., !@#$%^&*)."

    if enforce_confirm or confirm_password is not None:
        if password != (confirm_password or ''):
            return False, "Password confirmation does not match."

    return True, ""


def hash_password_secure(password: str) -> str:
    """
    Hashes newly created/updated passwords using Argon2id (if installed)
    or Werkzeug scrypt (memory-hard KDF compatible with Python 3.12 stdlib).
    Never called against existing untouched user records.
    """
    if ARGON2_AVAILABLE and _ARGON2_HASHER is not None:
        return _ARGON2_HASHER.hash(password)
    return generate_password_hash(password, method='scrypt')


def verify_password_compatible(stored_hash: Optional[str], provided_password: Optional[str]) -> bool:
    """
    Verifies passwords across Argon2id, bcrypt, Werkzeug scrypt/pbkdf2, and legacy hashes
    so all historical user accounts continue working without forced migrations or resets.
    """
    if not stored_hash or not provided_password:
        return False
    stored = str(stored_hash)

    if stored.startswith('$argon2') and ARGON2_AVAILABLE and _ARGON2_HASHER is not None:
        try:
            return bool(_ARGON2_HASHER.verify(stored, provided_password))
        except Exception:
            return False

    if stored.startswith(('$2b$', '$2a$', '$2y$')):
        try:
            return bcrypt.checkpw(provided_password.encode('utf-8'), stored.encode('utf-8'))
        except Exception:
            return False

    if stored.startswith(('scrypt:', 'pbkdf2:', 'sha256:')):
        try:
            return check_password_hash(stored, provided_password)
        except Exception:
            return False

    return stored == provided_password
