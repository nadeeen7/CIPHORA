"""
CIPHORA Local Ed25519 Development & Testing Provider.
Every Trace Matters.

Provides local RFC 8032 Ed25519 digital signing for development, automated
testing, and CI pipelines. Strictly prohibited from running in production.
"""

import os
import json
import hashlib
import logging
from datetime import datetime
from typing import Optional, Dict, Any, Tuple

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from app.tz import utc_now_naive
from app.services.kms.base import (
    KmsProvider,
    SignatureResult,
    PublicKeyRecord,
    KeyMetadata,
    KmsConfigurationError,
    KmsKeyNotFoundError
)

logger = logging.getLogger(__name__)

# In-memory key store for session-level caching of loaded/ephemeral keys
_LOCAL_KEY_CACHE: Dict[str, ed25519.Ed25519PrivateKey] = {}
_LOCAL_KEY_SOURCES: Dict[str, str] = {}


def _is_ephemeral_allowed(explicit_flag: Optional[bool] = None) -> bool:
    """Returns True only in automated pytest runs or when explicitly opted in for dev."""
    is_strict = (
        os.environ.get('FLASK_ENV') == 'production' or
        os.environ.get('CIPHORA_PRODUCTION') == '1' or
        os.environ.get('CIPHORA_STRICT_KEYS') == '1'
    )
    if is_strict:
        return False
    if explicit_flag is not None:
        return bool(explicit_flag)
    if 'PYTEST_CURRENT_TEST' in os.environ:
        return True
    return os.environ.get('CIPHORA_ALLOW_EPHEMERAL_KEYS') == '1'


def _parse_ed25519_private_key(material: bytes | str) -> ed25519.Ed25519PrivateKey:
    """Parses Ed25519 private key from raw 32 bytes, 64-char hex, or PKCS#8 PEM."""
    if isinstance(material, str):
        stripped = material.strip()
        if '-----BEGIN' in stripped:
            loaded = serialization.load_pem_private_key(stripped.encode('utf-8'), password=None)
            if not isinstance(loaded, ed25519.Ed25519PrivateKey):
                raise ValueError("PEM private key is not Ed25519")
            return loaded
        raw_bytes = bytes.fromhex(stripped)
        return ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)

    if len(material) == 32:
        return ed25519.Ed25519PrivateKey.from_private_bytes(material)
    text = material.decode('utf-8', errors='ignore').strip()
    if '-----BEGIN' in text:
        loaded = serialization.load_pem_private_key(material, password=None)
        if not isinstance(loaded, ed25519.Ed25519PrivateKey):
            raise ValueError("PEM private key is not Ed25519")
        return loaded
    if len(text) == 64:
        return ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
    return ed25519.Ed25519PrivateKey.from_private_bytes(material)


class LocalEd25519Provider(KmsProvider):
    """
    Local software-backed Ed25519 provider for non-production environments.
    Guaranteed to abort if instantiated in production mode.
    Resolves persistent keys from keys/ or environment before failing or using
    test-only ephemeral keys.
    """

    def __init__(
        self,
        keys_dir: Optional[str] = None,
        allow_in_production: bool = False,
        allow_ephemeral: Optional[bool] = None
    ):
        self._check_production_boundary(allow_in_production)
        self.keys_dir = keys_dir or os.environ.get('CIPHORA_KEYS_DIR') or os.path.join(os.getcwd(), 'keys')
        self.allow_ephemeral = allow_ephemeral

    @property
    def provider_type(self) -> str:
        return "LOCAL"

    def _check_production_boundary(self, allow_in_production: bool):
        """Enforces mandatory ADR requirement: Local key provider is prohibited in production."""
        if allow_in_production:
            return

        is_production = (
            os.environ.get('FLASK_ENV') == 'production' or
            os.environ.get('CIPHORA_PRODUCTION') == '1' or
            os.environ.get('CIPHORA_STRICT_KEYS') == '1'
        )
        if is_production:
            raise KmsConfigurationError(
                "CRITICAL SECURITY POLICY VIOLATION: LocalEd25519Provider is prohibited in production mode. "
                "Configure HashiCorp Vault Transit or a sovereign KMS backend."
            )

    def _find_key_with_source(self, key_id: str) -> Tuple[Optional[ed25519.Ed25519PrivateKey], Optional[str]]:
        """Finds a persistent key (or cached key) without arbitrarily inventing unconfigured keys."""
        if not key_id or not isinstance(key_id, str):
            return None, None
        clean_id = key_id.strip()

        if clean_id in _LOCAL_KEY_CACHE:
            return _LOCAL_KEY_CACHE[clean_id], _LOCAL_KEY_SOURCES.get(clean_id, 'cached')

        # 1. Check persistent filesystem keys/ and keys/private/
        for key_path in (
            os.path.join(self.keys_dir, f"{clean_id}.key"),
            os.path.join(self.keys_dir, "private", f"{clean_id}.key"),
        ):
            if os.path.exists(key_path):
                try:
                    with open(key_path, 'rb') as f:
                        priv = _parse_ed25519_private_key(f.read())
                    _LOCAL_KEY_CACHE[clean_id] = priv
                    _LOCAL_KEY_SOURCES[clean_id] = 'local_file'
                    return priv, 'local_file'
                except Exception as e:
                    logger.warning(f"Failed to load key file at {key_path}: {e}")

        # 2. Check CIPHORA_SIGNING_KEYS_JSON mapping
        keys_json = os.environ.get('CIPHORA_SIGNING_KEYS_JSON')
        if keys_json:
            try:
                mapping = json.loads(keys_json)
                if clean_id in mapping and mapping[clean_id]:
                    priv = _parse_ed25519_private_key(str(mapping[clean_id]))
                    _LOCAL_KEY_CACHE[clean_id] = priv
                    _LOCAL_KEY_SOURCES[clean_id] = 'local_env_json'
                    return priv, 'local_env_json'
            except Exception as e:
                logger.warning(f"Failed to parse CIPHORA_SIGNING_KEYS_JSON: {e}")

        # 3. Check CIPHORA_SIGNING_KEY_ED25519_HEX for default active key ID
        default_kid = os.environ.get('CIPHORA_DEFAULT_SIGNING_KEY_ID', 'ciphora-ed25519-2026-v1')
        env_hex = os.environ.get('CIPHORA_SIGNING_KEY_ED25519_HEX')
        if env_hex and clean_id in (default_kid, 'ciphora-ed25519-2026-v1', 'default'):
            try:
                priv = _parse_ed25519_private_key(env_hex)
                _LOCAL_KEY_CACHE[clean_id] = priv
                _LOCAL_KEY_SOURCES[clean_id] = 'local_env'
                return priv, 'local_env'
            except Exception as e:
                logger.warning(f"Failed to parse CIPHORA_SIGNING_KEY_ED25519_HEX: {e}")

        # 4. Known test prefixes only generate ephemeral keys when ephemeral mode is allowed
        known_prefixes = ('ciphora-police-', 'ciphora-lab-', 'ciphora-hospital-', 'ciphora-court-', 'ciphora-ed25519-')
        if _is_ephemeral_allowed(self.allow_ephemeral) and (
            clean_id in ('ciphora-ed25519-2026-v1', 'default') or any(clean_id.startswith(p) for p in known_prefixes)
        ):
            priv = ed25519.Ed25519PrivateKey.generate()
            _LOCAL_KEY_CACHE[clean_id] = priv
            _LOCAL_KEY_SOURCES[clean_id] = 'local_ephemeral'
            return priv, 'local_ephemeral'

        return None, None

    def _find_key(self, key_id: str) -> Optional[ed25519.Ed25519PrivateKey]:
        """Finds an existing key without arbitrarily generating one in strict/persistent mode."""
        priv, _ = self._find_key_with_source(key_id)
        return priv

    def _get_or_create_key(self, key_id: str) -> ed25519.Ed25519PrivateKey:
        """Retrieves persistent key or generates an ephemeral key ONLY in test/opt-in mode."""
        if not key_id or not isinstance(key_id, str):
            raise KmsKeyNotFoundError("Key ID must be a non-empty string")

        clean_id = key_id.strip()
        priv, _ = self._find_key_with_source(clean_id)
        if priv:
            return priv

        if not _is_ephemeral_allowed(self.allow_ephemeral):
            raise KmsKeyNotFoundError(
                f"Persistent signing key '{clean_id}' not found. Configure keys/{clean_id}.key, "
                f"CIPHORA_SIGNING_KEY_ED25519_HEX, CIPHORA_SIGNING_KEYS_JSON, or Vault Transit "
                f"(or set CIPHORA_ALLOW_EPHEMERAL_KEYS=1 for non-persistent local testing)."
            )

        priv = ed25519.Ed25519PrivateKey.generate()
        _LOCAL_KEY_CACHE[clean_id] = priv
        _LOCAL_KEY_SOURCES[clean_id] = 'local_ephemeral'
        logger.debug(f"Generated ephemeral development key for '{clean_id}'")
        return priv

    def sign(
        self,
        payload: bytes,
        key_id: str,
        context: Optional[Dict[str, Any]] = None
    ) -> SignatureResult:
        if not payload:
            raise ValueError("Payload to sign cannot be empty")

        clean_id = (key_id or '').strip()
        priv = self._get_or_create_key(clean_id)
        key_source = _LOCAL_KEY_SOURCES.get(clean_id, 'local_ephemeral')
        pub = priv.public_key()
        raw_pub = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        fingerprint = hashlib.sha256(raw_pub).hexdigest()[:16]

        sig_bytes = priv.sign(payload)
        sig_hex = sig_bytes.hex()

        return SignatureResult(
            is_signed=True,
            algorithm="Ed25519",
            key_id=key_id,
            key_version="1",
            signature_hex=sig_hex,
            public_key_fingerprint=fingerprint,
            signed_at=utc_now_naive(),
            provider_type=self.provider_type,
            provider_metadata={'key_source': key_source}
        )

    def get_public_key(self, key_id: str, version: Optional[int] = None) -> PublicKeyRecord:
        clean_id = (key_id or '').strip()
        priv = self._find_key(clean_id)
        pub: Optional[ed25519.Ed25519PublicKey] = priv.public_key() if priv else None

        if pub is None:
            # Support historical verification-only public keys from keys/public/ or env
            for pub_path in (
                os.path.join(self.keys_dir, 'public', f"{clean_id}.pub"),
                os.path.join(self.keys_dir, 'public', f"{clean_id}.hex"),
                os.path.join(self.keys_dir, f"{clean_id}.pub"),
            ):
                if os.path.exists(pub_path):
                    with open(pub_path, 'rb') as f:
                        data = f.read()
                    text = data.decode('utf-8', errors='ignore').strip()
                    if '-----BEGIN' in text:
                        loaded = serialization.load_pem_public_key(data)
                        if isinstance(loaded, ed25519.Ed25519PublicKey):
                            pub = loaded
                    elif len(data) == 32:
                        pub = ed25519.Ed25519PublicKey.from_public_bytes(data)
                    elif len(text) == 64:
                        pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))
                    break

        if pub is None:
            raise KmsKeyNotFoundError(f"Signing key '{key_id}' not found in local provider")

        raw_bytes = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        pem_str = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        fingerprint = hashlib.sha256(raw_bytes).hexdigest()[:16]

        agency_type = "police"
        if "lab" in key_id.lower():
            agency_type = "lab"
        elif "hospital" in key_id.lower():
            agency_type = "hospital"
        elif "court" in key_id.lower():
            agency_type = "court"

        return PublicKeyRecord(
            key_id=key_id,
            algorithm="Ed25519",
            public_key_bytes=raw_bytes,
            public_key_pem=pem_str,
            fingerprint=fingerprint,
            status="ACTIVE",
            agency_type=agency_type,
            agency_id=1,
            created_at=utc_now_naive(),
            latest_version=1
        )

    def get_key_metadata(self, key_id: str) -> KeyMetadata:
        self._get_or_create_key(key_id)
        return KeyMetadata(
            key_id=key_id,
            key_type="ed25519",
            latest_version=1,
            exportable=True,  # Dev only
            deletion_allowed=True,
            created_time=utc_now_naive(),
            provider_type=self.provider_type,
            details={
                'environment': 'development',
                'key_source': _LOCAL_KEY_SOURCES.get(key_id.strip(), 'unknown')
            }
        )

    def health_check(self) -> Dict[str, Any]:
        persistent_count = 0
        if os.path.isdir(self.keys_dir):
            persistent_count = sum(1 for f in os.listdir(self.keys_dir) if f.endswith('.key'))
        return {
            'status': 'HEALTHY',
            'provider': self.provider_type,
            'latency_ms': 0.05,
            'details': {
                'active_keys_cached': len(_LOCAL_KEY_CACHE),
                'persistent_key_files': persistent_count,
                'ephemeral_allowed': _is_ephemeral_allowed(self.allow_ephemeral),
                'mode': 'development_local'
            }
        }
