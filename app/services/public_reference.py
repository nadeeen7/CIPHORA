"""
CIPHORA Public QR Verification Reference Service.
Every Trace Matters.

Generates and validates tamper-evident, unguessable HMAC-SHA256 signed public
verification references for forensic court dossiers.
Allows external parties, courts, and defense counsel to verify authenticity via
QR code deep links without leaking database IDs or enabling enumeration attacks.
"""

import os
import time
import hmac
import hashlib
import base64
import logging
from typing import Tuple, Optional, Dict, Any

logger = logging.getLogger(__name__)

# Prefix identifying CIPHORA Public QR references
REFERENCE_PREFIX = "CQRF"
DEFAULT_TTL_SECONDS = 0  # 0 indicates perpetual court exhibit validity by default


def _get_qr_secret_key() -> bytes:
    """
    Retrieves the independent HMAC secret key from the environment.
    Falls back to application SECRET_KEY if dedicated key is not set.
    Never exposes or logs the secret key.
    Fails safely in strict/production mode if unconfigured or weak.
    """
    is_strict = (
        os.environ.get('FLASK_ENV') == 'production' or
        os.environ.get('CIPHORA_PRODUCTION') == '1' or
        os.environ.get('CIPHORA_STRICT_KEYS') == '1'
    )
    secret = (
        os.environ.get('CIPHORA_QR_SECRET_KEY') or
        os.environ.get('QR_SECRET_KEY') or
        os.environ.get('SECRET_KEY')
    )
    if secret:
        secret = secret.strip()

    insecure_defaults = {
        'default_secret_key',
        'default-secret-key',
        'change-me-to-a-secure-random-64-character-hex-key',
        'ciphora-default-qr-reference-secret-key-32b-min',
        'secret',
        'secret_key',
        'changeme',
    }
    if not secret or (is_strict and (secret in insecure_defaults or len(secret) < 32)):
        if is_strict:
            raise RuntimeError(
                "Production configuration error: Missing or weak mandatory HMAC secret key. "
                "Configure CIPHORA_QR_SECRET_KEY (min 32 chars) or strong SECRET_KEY."
            )
        if not secret:
            secret = 'ciphora-default-qr-reference-secret-key-32b-min'

    return secret.encode('utf-8')


def generate_public_reference(
    dossier_number: str,
    manifest_sha256: str,
    ttl_seconds: Optional[int] = None
) -> str:
    """
    Generates a cryptographically signed, unguessable public QR reference string.

    Format:
        CQRF.<encoded_payload>.<hmac_signature_hex>

    Payload (canonical string):
        {dossier_number}|{manifest_sha256_prefix}|{issued_at}|{expires_at}

    Args:
        dossier_number: Formal unique dossier identifier (e.g. DOS-20261102-R1-A1B2C3D4).
        manifest_sha256: 64-character lowercase hexadecimal manifest digest.
        ttl_seconds: Optional validity window in seconds. If 0 or None, perpetual.

    Returns:
        Unguessable, URL-safe verification reference string.
    """
    if not dossier_number or not isinstance(dossier_number, str):
        raise ValueError("dossier_number must be a non-empty string")
    if not manifest_sha256 or len(manifest_sha256) < 16:
        raise ValueError("manifest_sha256 must be a valid cryptographic digest")

    clean_dossier = dossier_number.strip()
    clean_sha = manifest_sha256.strip().lower()

    now = int(time.time())
    ttl = int(ttl_seconds if ttl_seconds is not None else DEFAULT_TTL_SECONDS)
    expires_at = (now + ttl) if ttl != 0 else 0

    # Payload elements bound into signed reference
    payload_str = f"{clean_dossier}|{clean_sha}|{now}|{expires_at}"
    payload_bytes = payload_str.encode('utf-8')
    encoded_payload = base64.urlsafe_b64encode(payload_bytes).decode('ascii').rstrip('=')

    # Compute HMAC-SHA256 signature over prefix and payload
    secret = _get_qr_secret_key()
    signature_data = f"{REFERENCE_PREFIX}:{payload_str}".encode('utf-8')
    signature = hmac.new(secret, signature_data, hashlib.sha256).hexdigest()

    return f"{REFERENCE_PREFIX}.{encoded_payload}.{signature}"


def _get_previous_qr_secret_keys() -> list[bytes]:
    """
    Retrieves optional retired QR verification keys (verification-only, never used for signing)
    so QR codes embedded in previously issued court dossiers remain verifiable across key rotation.
    """
    raw = os.environ.get('CIPHORA_QR_PREVIOUS_SECRET_KEYS', '').strip()
    if not raw:
        return []

    keys: list[str] = []
    if raw.startswith('['):
        import json
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                keys = [str(item).strip() for item in parsed if str(item).strip()]
        except Exception:
            keys = []
    else:
        keys = [part.strip() for part in raw.split(',') if part.strip()]

    primary = _get_qr_secret_key()
    result: list[bytes] = []
    for item in keys:
        encoded = item.encode('utf-8')
        if encoded != primary and encoded not in result:
            result.append(encoded)
    return result


def validate_public_reference(
    reference: str,
    current_time: Optional[int] = None
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Validates a public QR reference string using constant-time HMAC comparison.

    Args:
        reference: The reference string to validate.
        current_time: Optional unix timestamp override for deterministic testing.

    Returns:
        Tuple of (is_valid: bool, payload_dict: Optional[Dict], reason: str)
        Possible reasons:
            - 'VALID'
            - 'MALFORMED_REFERENCE'
            - 'INVALID_SIGNATURE'
            - 'EXPIRED_REFERENCE'
            - 'CORRUPTED_PAYLOAD'
    """
    if not reference or not isinstance(reference, str):
        return False, None, "MALFORMED_REFERENCE"

    parts = reference.strip().split('.')
    if len(parts) != 3 or parts[0] != REFERENCE_PREFIX:
        return False, None, "MALFORMED_REFERENCE"

    _, encoded_payload, claimed_sig = parts

    # Restore base64 padding
    padding = len(encoded_payload) % 4
    if padding:
        encoded_payload += '=' * (4 - padding)

    try:
        payload_bytes = base64.urlsafe_b64decode(encoded_payload)
        payload_str = payload_bytes.decode('utf-8')
    except Exception:
        return False, None, "CORRUPTED_PAYLOAD"

    fields = payload_str.split('|')
    if len(fields) != 4:
        return False, None, "CORRUPTED_PAYLOAD"

    dossier_number, manifest_sha, issued_at_str, expires_at_str = fields

    try:
        issued_at = int(issued_at_str)
        expires_at = int(expires_at_str)
    except ValueError:
        return False, None, "CORRUPTED_PAYLOAD"

    # Compute expected signature using constant-time comparison against active key,
    # then fall back to verification-only retired keys to preserve historical PDF QR links.
    signature_data = f"{REFERENCE_PREFIX}:{payload_str}".encode('utf-8')
    claimed_lower = claimed_sig.lower()
    verified_key = False
    for candidate_secret in [_get_qr_secret_key(), *_get_previous_qr_secret_keys()]:
        expected_sig = hmac.new(candidate_secret, signature_data, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected_sig, claimed_lower):
            verified_key = True
            break

    if not verified_key:
        return False, None, "INVALID_SIGNATURE"

    # Check expiration if configured
    now = current_time if current_time is not None else int(time.time())
    if expires_at > 0 and now > expires_at:
        return False, None, "EXPIRED_REFERENCE"

    payload_dict = {
        'dossier_number': dossier_number,
        'manifest_sha256': manifest_sha,
        'issued_at': issued_at,
        'expires_at': expires_at,
        'is_perpetual': (expires_at == 0)
    }

    return True, payload_dict, "VALID"

