"""
CIPHORA Ed25519 Digital Signing & Verification Module.
Every Trace Matters.

Provides cryptographic origin authenticity and non-repudiation for
forensic court dossiers using pure Ed25519 (RFC 8032).
Features a decoupled Public Key Registry enabling indefinite historical
signature verification without requiring legacy private signing keys.
"""

import os
import json
import hashlib
import logging
from typing import Optional, Tuple, Dict, Any, Union, List
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from app.services.kms.base import (
    DossierCryptoError,
    UnknownKeyIdError,
    MissingPublicKeyError,
    MalformedKeyError,
    FingerprintMismatchError,
    SignatureVerificationError,
    KmsProviderError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsAuthenticationError,
    KmsAuthorizationError,
    KmsKeyNotFoundError,
    KmsRateLimitError,
    KmsConfigurationError
)

logger = logging.getLogger(__name__)

DEFAULT_KEY_ID = "ciphora-ed25519-2026-v1"
ALGORITHM_IDENTIFIER = "Ed25519"


def get_default_signing_key_id() -> str:
    """Returns configured active default signing key ID."""
    return (os.environ.get('CIPHORA_DEFAULT_SIGNING_KEY_ID') or DEFAULT_KEY_ID).strip()


# ===========================================================================
# Trusted Public Key Registry
# ===========================================================================
class PublicKeyRegistry:
    """
    Manages trusted Ed25519 public keys for historical court exhibit verification.
    Permits verifying past dossiers using only public keys, without requiring
    archived or rotated private signing keys.
    """
    _registry: Dict[str, Dict[str, Any]] = {}

    @classmethod
    def register_public_key(
        cls,
        key_id: str,
        public_key_material: Union[bytes, str, ed25519.Ed25519PublicKey],
        status: str = 'ACTIVE'
    ) -> str:
        """
        Registers a public key in the trusted registry.

        Args:
            key_id: Stable identifier for the signing key (e.g. 'ciphora-ed25519-2026-v1').
            public_key_material: 32 raw bytes, 64-char hex string, PEM string, or Ed25519PublicKey object.
            status: Lifecycle status ('ACTIVE', 'RETIRED', 'REVOKED').

        Returns:
            The 16-character SHA-256 fingerprint of the registered public key.
        """
        if not key_id or not isinstance(key_id, str):
            raise ValueError("Key ID must be a non-empty string")

        raw_bytes: bytes

        if isinstance(public_key_material, ed25519.Ed25519PublicKey):
            raw_bytes = public_key_material.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
        elif isinstance(public_key_material, bytes):
            if len(public_key_material) == 32:
                raw_bytes = public_key_material
            else:
                # Try loading PEM bytes
                try:
                    loaded = serialization.load_pem_public_key(public_key_material)
                    if not isinstance(loaded, ed25519.Ed25519PublicKey):
                        raise MalformedKeyError("Loaded PEM key is not an Ed25519 public key")
                    raw_bytes = loaded.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw
                    )
                except Exception as e:
                    raise MalformedKeyError(f"Invalid public key bytes (expected 32 bytes or PEM): {e}")
        elif isinstance(public_key_material, str):
            clean_str = public_key_material.strip()
            if '-----BEGIN' in clean_str:
                try:
                    loaded = serialization.load_pem_public_key(clean_str.encode('utf-8'))
                    if not isinstance(loaded, ed25519.Ed25519PublicKey):
                        raise MalformedKeyError("Loaded PEM key is not an Ed25519 public key")
                    raw_bytes = loaded.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw
                    )
                except Exception as e:
                    raise MalformedKeyError(f"Invalid public key PEM string: {e}")
            else:
                try:
                    raw_bytes = bytes.fromhex(clean_str)
                    if len(raw_bytes) != 32:
                        raise MalformedKeyError(f"Public key hex string must decode to 32 bytes, got {len(raw_bytes)}")
                except ValueError as ve:
                    raise MalformedKeyError(f"Public key string is neither valid PEM nor 64-character hex: {ve}")
        else:
            raise MalformedKeyError(f"Unsupported public key material type: {type(public_key_material)}")

        # Validate by instantiating Ed25519PublicKey
        try:
            pub_obj = ed25519.Ed25519PublicKey.from_public_bytes(raw_bytes)
        except Exception as e:
            raise MalformedKeyError(f"Failed to parse Ed25519 public key: {e}")

        fingerprint = hashlib.sha256(raw_bytes).hexdigest()[:16]
        pem_str = pub_obj.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        cls._registry[key_id] = {
            'key_id': key_id,
            'public_key_bytes': raw_bytes,
            'fingerprint': fingerprint,
            'public_key_pem': pem_str,
            'status': status,
            'algorithm': ALGORITHM_IDENTIFIER
        }

        logger.debug(f"Registered trusted public key '{key_id}' [Fingerprint: {fingerprint}, Status: {status}]")
        return fingerprint

    @classmethod
    def get_public_key(cls, key_id: str) -> Dict[str, Any]:
        """
        Retrieves a public key record by key_id.
        Searches in-memory registry, filesystem keys/public/ directory, and environment.
        Raises UnknownKeyIdError if key is not found.
        """
        if not key_id:
            raise UnknownKeyIdError("Key ID cannot be empty")

        if key_id in cls._registry:
            return cls._registry[key_id]

        # 1. Check filesystem keys/public/<key_id>.pub or keys/<key_id>.pub
        keys_dir = os.environ.get('CIPHORA_KEYS_DIR') or os.path.join(os.getcwd(), 'keys')
        pub_paths = [
            os.path.join(keys_dir, 'public', f"{key_id}.pub"),
            os.path.join(keys_dir, 'public', f"{key_id}.hex"),
            os.path.join(keys_dir, f"{key_id}.pub")
        ]
        for p in pub_paths:
            if os.path.exists(p):
                try:
                    with open(p, 'rb') as f:
                        data = f.read()
                    status_val = 'ACTIVE'
                    status_path = f"{p}.status"
                    if os.path.exists(status_path):
                        with open(status_path, 'r', encoding='utf-8') as sf:
                            status_val = sf.read().strip().upper() or 'ACTIVE'
                    cls.register_public_key(key_id, data, status=status_val)
                    return cls._registry[key_id]
                except Exception as e:
                    logger.error(f"Failed to load public key from {p}: {e}")
                    raise MalformedKeyError(f"Corrupted public key file {p}: {e}")

        # 2. Check JSON environment variable: CIPHORA_PUBLIC_KEYS_JSON
        env_json = os.environ.get('CIPHORA_PUBLIC_KEYS_JSON')
        if env_json:
            try:
                mapping = json.loads(env_json)
                if key_id in mapping:
                    entry = mapping[key_id]
                    if isinstance(entry, dict):
                        mat = entry.get('public_key') or entry.get('hex') or entry.get('pem')
                        st = str(entry.get('status', 'ACTIVE')).upper()
                    else:
                        mat = entry
                        st = 'ACTIVE'
                    cls.register_public_key(key_id, mat, status=st)
                    return cls._registry[key_id]
            except MalformedKeyError:
                raise
            except Exception as e:
                logger.error(f"Failed to parse CIPHORA_PUBLIC_KEYS_JSON: {e}")

        # 3. Synchronize from configured sovereign KMS provider if available
        try:
            from app.services.kms import get_kms_provider
            provider = get_kms_provider()
            pub_rec = provider.get_public_key(key_id)
            cls.register_public_key(key_id, pub_rec.public_key_bytes, status=pub_rec.status)
            return cls._registry[key_id]
        except Exception as kms_e:
            logger.debug(f"KMS public key resolution skipped for '{key_id}': {kms_e}")

        raise UnknownKeyIdError(f"Signing key ID '{key_id}' is not in the trusted public key registry")

    @classmethod
    def get_public_key_bytes(cls, key_id: str) -> bytes:
        """Convenience method returning raw 32 bytes for an identified key."""
        rec = cls.get_public_key(key_id)
        return rec['public_key_bytes']

    @classmethod
    def has_key(cls, key_id: str) -> bool:
        """Returns True if the key ID can be resolved to a valid public key."""
        try:
            cls.get_public_key(key_id)
            return True
        except (UnknownKeyIdError, MalformedKeyError):
            return False

    @classmethod
    def list_keys(cls) -> List[Dict[str, Any]]:
        """Returns all registered public key metadata (safe for public disclosure)."""
        result = []
        for kid, rec in cls._registry.items():
            result.append({
                'key_id': rec['key_id'],
                'algorithm': rec['algorithm'],
                'fingerprint': rec['fingerprint'],
                'status': rec['status']
            })
        return result

    @classmethod
    def clear_for_testing(cls):
        """Clears the public key registry (test fixture use only)."""
        cls._registry.clear()


# Module-level cache for session in-memory keys across requests
_cached_dev_keys: Dict[str, ed25519.Ed25519PrivateKey] = {}


# ===========================================================================
# Dossier Signer & Verification Engine
# ===========================================================================
class DossierSigner:
    """
    Manages Ed25519 signing key lifecycle, manifest signing, and signature verification.
    Delegates private key operations to sovereign KMS/HSM providers (e.g. HashiCorp Vault)
    while maintaining 100% local, offline verification using PublicKeyRegistry.
    """

    def __init__(self, key_id: str = DEFAULT_KEY_ID, provider: Optional[Any] = None):
        self.key_id = key_id
        self._provider = provider
        self._private_key: Optional[ed25519.Ed25519PrivateKey] = None
        self._public_key: Optional[ed25519.Ed25519PublicKey] = None
        self._init_provider_or_key()

    def _init_provider_or_key(self):
        """Initializes KMS provider or local fallback for legacy/testing compatibility."""
        if self._provider is None:
            try:
                from app.services.kms import get_kms_provider
                self._provider = get_kms_provider()
            except Exception as e:
                logger.debug(f"KMS provider factory bypassed: {e}")

        # In local/testing mode, synchronize with local provider's key store
        if self._provider and getattr(self._provider, 'provider_type', '') == 'LOCAL':
            try:
                self._private_key = self._provider._get_or_create_key(self.key_id)
                self._public_key = self._private_key.public_key()
                raw_bytes = self._public_key.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
                PublicKeyRegistry.register_public_key(self.key_id, raw_bytes, status='ACTIVE')
            except Exception as e:
                logger.warning(f"Failed to sync key from LocalEd25519Provider: {e}")
                self._load_or_init_legacy_key()
        elif not self._provider:
            self._load_or_init_legacy_key()

    def _load_or_init_legacy_key(self):
        """
        Loads the Ed25519 key pair from environment or keys directory.
        Registers the public key with the PublicKeyRegistry.
        Fails safely in strict/production mode if signing key is missing.
        """
        is_strict = (
            os.environ.get('FLASK_ENV') == 'production' or
            os.environ.get('CIPHORA_PRODUCTION') == '1' or
            os.environ.get('CIPHORA_STRICT_KEYS') == '1'
        )

        # 1. Try environment variable
        hex_key = os.environ.get('CIPHORA_SIGNING_KEY_ED25519_HEX')
        if hex_key:
            try:
                raw_bytes = bytes.fromhex(hex_key.strip())
                self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)
                self._public_key = self._private_key.public_key()
                PublicKeyRegistry.register_public_key(self.key_id, self._public_key, status='ACTIVE')
                logger.info(f"Loaded Ed25519 signing key '{self.key_id}' from environment")
                return
            except Exception as e:
                logger.error(f"Failed to parse CIPHORA_SIGNING_KEY_ED25519_HEX: {e}")

        # 2. Try git-ignored keys/ directory
        keys_dir = os.environ.get('CIPHORA_KEYS_DIR') or os.path.join(os.getcwd(), 'keys')
        key_path = os.path.join(keys_dir, f"{self.key_id}.key")
        if os.path.exists(key_path):
            try:
                with open(key_path, 'rb') as f:
                    raw_bytes = f.read()
                if len(raw_bytes) == 32:
                    self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)
                else:
                    text = raw_bytes.decode('utf-8', errors='ignore').strip()
                    if '-----BEGIN' in text:
                        loaded = serialization.load_pem_private_key(raw_bytes, password=None)
                        if not isinstance(loaded, ed25519.Ed25519PrivateKey):
                            raise MalformedKeyError("PEM private key is not Ed25519")
                        self._private_key = loaded
                    else:
                        self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
                self._public_key = self._private_key.public_key()
                PublicKeyRegistry.register_public_key(self.key_id, self._public_key, status='ACTIVE')
                logger.info(f"Loaded Ed25519 signing key '{self.key_id}' from keys directory")
                return
            except Exception as e:
                logger.error(f"Failed to load key from {key_path}: {e}")

        # Fail safely if in strict production mode or when ephemeral keys are disabled
        ephemeral_ok = (
            not is_strict and
            ('PYTEST_CURRENT_TEST' in os.environ or os.environ.get('CIPHORA_ALLOW_EPHEMERAL_KEYS') == '1')
        )
        if not ephemeral_ok:
            raise RuntimeError(
                f"Signing key configuration error: Missing persistent Ed25519 signing key '{self.key_id}'. "
                f"Configure CIPHORA_SIGNING_KEY_ED25519_HEX, CIPHORA_SIGNING_KEYS_JSON, or place private key at {key_path}."
            )

        # 3. Development / testing fallback: generate or reuse in-memory session key
        if self.key_id not in _cached_dev_keys:
            _cached_dev_keys[self.key_id] = ed25519.Ed25519PrivateKey.generate()
            logger.info(f"Initialized in-memory Ed25519 signing key '{self.key_id}' for test session")
        self._private_key = _cached_dev_keys[self.key_id]
        self._public_key = self._private_key.public_key()
        PublicKeyRegistry.register_public_key(self.key_id, self._public_key, status='ACTIVE')

    @property
    def is_configured(self) -> bool:
        if self._provider:
            return True
        return self._private_key is not None

    def get_public_key_bytes(self) -> bytes:
        if self._public_key:
            return self._public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
        if self._provider:
            pub_rec = self._provider.get_public_key(self.key_id)
            return pub_rec.public_key_bytes
        raise RuntimeError("Ed25519 public key not initialized")

    def get_public_key_pem(self) -> str:
        if self._public_key:
            pem_bytes = self._public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return pem_bytes.decode('utf-8')
        if self._provider:
            pub_rec = self._provider.get_public_key(self.key_id)
            return pub_rec.public_key_pem
        raise RuntimeError("Ed25519 public key not initialized")

    def get_key_fingerprint(self) -> str:
        """Computes a 16-character hex fingerprint of the public key."""
        raw_pub = self.get_public_key_bytes()
        return hashlib.sha256(raw_pub).hexdigest()[:16]

    def sign_manifest_bytes(self, canonical_bytes: bytes, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Signs canonical manifest UTF-8 bytes using Ed25519 via sovereign KMS or local provider.
        Returns signature metadata dictionary.
        """
        if self._provider:
            sig_res = self._provider.sign(canonical_bytes, self.key_id, context=context)
            if not PublicKeyRegistry.has_key(self.key_id):
                try:
                    pub_rec = self._provider.get_public_key(self.key_id)
                    PublicKeyRegistry.register_public_key(self.key_id, pub_rec.public_key_bytes, status=pub_rec.status)
                except Exception:
                    pass
            return {
                'is_signed': sig_res.is_signed,
                'algorithm': sig_res.algorithm,
                'key_id': sig_res.key_id,
                'key_version': sig_res.key_version,
                'signature_hex': sig_res.signature_hex,
                'fingerprint': sig_res.public_key_fingerprint,
                'provider_type': sig_res.provider_type
            }

        if not self._private_key:
            return {
                'is_signed': False,
                'algorithm': ALGORITHM_IDENTIFIER,
                'key_id': 'unsigned',
                'signature_hex': None,
                'fingerprint': None
            }

        signature = self._private_key.sign(canonical_bytes)
        signature_hex = signature.hex()
        fingerprint = self.get_key_fingerprint()

        return {
            'is_signed': True,
            'algorithm': ALGORITHM_IDENTIFIER,
            'key_id': self.key_id,
            'signature_hex': signature_hex,
            'fingerprint': fingerprint
        }

    @classmethod
    def verify_dossier_signature(
        cls,
        canonical_bytes: bytes,
        signature_hex: str,
        key_id: str,
        expected_fingerprint: Optional[str] = None
    ) -> Tuple[bool, str, str]:
        """
        Verifies a canonical manifest signature against the trusted public key registry.
        Does NOT load, require, or expose any private signing keys.
        Does NOT use or accept untrusted public keys supplied by the requester.

        Returns:
            Tuple of (is_valid: bool, reason: str, status_code: str)
            Status codes:
              - 'VERIFIED'
              - 'MISSING_SIGNATURE'
              - 'UNKNOWN_KEY_ID'
              - 'MISSING_PUBLIC_KEY'
              - 'MALFORMED_KEY'
              - 'MALFORMED_SIGNATURE'
              - 'FINGERPRINT_MISMATCH'
              - 'INVALID_SIGNATURE'
              - 'VERIFICATION_ERROR'
        """
        if not signature_hex or not str(signature_hex).strip():
            return False, "Missing cryptographic signature hex in verification payload", "MISSING_SIGNATURE"

        if not key_id or not str(key_id).strip():
            return False, "Missing signing key ID for signature verification", "UNKNOWN_KEY_ID"

        clean_key_id = str(key_id).strip()

        # Lookup in trusted public key registry
        try:
            key_record = PublicKeyRegistry.get_public_key(clean_key_id)
        except UnknownKeyIdError:
            return False, f"Signing key ID '{clean_key_id}' is not in the trusted public key registry", "UNKNOWN_KEY_ID"
        except MalformedKeyError as mke:
            return False, f"Public key for '{clean_key_id}' is malformed or corrupted: {str(mke)}", "MALFORMED_KEY"
        except Exception as ke:
            return False, f"Failed to retrieve public key for '{clean_key_id}': {str(ke)}", "MISSING_PUBLIC_KEY"

        pub_bytes = key_record['public_key_bytes']
        reg_fingerprint = key_record['fingerprint']

        # Verify historical public key fingerprint
        if expected_fingerprint:
            if reg_fingerprint.lower() != expected_fingerprint.strip().lower():
                return False, (
                    f"Public key fingerprint mismatch: expected '{expected_fingerprint}', "
                    f"registry key has '{reg_fingerprint}'"
                ), "FINGERPRINT_MISMATCH"

        # Verify signature length and format
        try:
            sig_bytes = bytes.fromhex(str(signature_hex).strip())
        except ValueError as ve:
            return False, f"Signature is not a valid hexadecimal string: {str(ve)}", "MALFORMED_SIGNATURE"

        if len(sig_bytes) != 64:
            return False, f"Invalid signature length: expected 64 bytes, got {len(sig_bytes)}", "MALFORMED_SIGNATURE"

        # Mathematical Ed25519 verification
        try:
            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub_key.verify(sig_bytes, canonical_bytes)
            return True, f"Signature verified authentic using trusted public key '{clean_key_id}'", "VERIFIED"
        except InvalidSignature:
            return False, "Cryptographic signature verification failed: signature does not match canonical manifest content or key", "INVALID_SIGNATURE"
        except Exception as e:
            return False, f"Signature verification error: {str(e)}", "VERIFICATION_ERROR"

    @classmethod
    def verify_signature(
        cls,
        canonical_bytes: bytes,
        signature_hex: str,
        public_key_bytes: bytes
    ) -> Tuple[bool, str]:
        """
        Legacy direct signature verification helper (backward compatibility).
        Returns (is_valid: bool, reason: str).
        """
        if not signature_hex or not public_key_bytes:
            return False, "Missing signature or public key bytes"

        try:
            sig_bytes = bytes.fromhex(signature_hex.strip())
            if len(sig_bytes) != 64:
                return False, f"Invalid signature length: expected 64 bytes, got {len(sig_bytes)}"

            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pub_key.verify(sig_bytes, canonical_bytes)
            return True, "Signature verified authentic"
        except InvalidSignature:
            return False, "Cryptographic signature verification failed (content modified or wrong key)"
        except ValueError as ve:
            return False, f"Malformed signature or key format: {str(ve)}"
        except Exception as e:
            return False, f"Signature verification error: {str(e)}"
