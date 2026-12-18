"""
CIPHORA HashiCorp Vault Transit Secrets Engine Provider.
Every Trace Matters.

Implements pure RFC 8032 Ed25519 digital signing, public-key extraction,
AppRole authentication, and health telemetry via the Vault Transit Secrets Engine.
"""

import os
import time
import base64
import random
import logging
import hashlib
from datetime import datetime
from typing import Optional, Dict, Any, Tuple

import requests
from requests.exceptions import RequestException, Timeout, ConnectionError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from app.tz import utc_now_naive
from app.services.kms.base import (
    KmsProvider,
    SignatureResult,
    PublicKeyRecord,
    KeyMetadata,
    KmsProviderError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsAuthenticationError,
    KmsKeyNotFoundError,
    KmsRateLimitError,
    KmsConfigurationError
)

logger = logging.getLogger(__name__)


def _sanitize_error_message(msg: str) -> str:
    """Removes sensitive tokens and secret IDs from error text."""
    if not msg:
        return ""
    clean = str(msg)
    # Redact common token patterns
    import re
    clean = re.sub(r'hvs\.[A-Za-z0-9_-]{10,}', '[REDACTED_VAULT_TOKEN]', clean)
    clean = re.sub(r's\.[A-Za-z0-9_-]{10,}', '[REDACTED_VAULT_TOKEN]', clean)
    clean = re.sub(r'(["\']?(?:secret_id|role_id)["\']?\s*[:=]\s*)["\'][^"\']+["\']', r'\1"[REDACTED]"', clean)
    clean = re.sub(r'X-Vault-Token:\s*[^\s]+', 'X-Vault-Token: [REDACTED]', clean)
    return clean


class VaultTransitProvider(KmsProvider):
    """
    HashiCorp Vault Transit provider for production multi-agency Ed25519 signing.
    """

    def __init__(
        self,
        vault_url: Optional[str] = None,
        token: Optional[str] = None,
        role_id: Optional[str] = None,
        secret_id: Optional[str] = None,
        transit_mount: str = "transit",
        timeout_seconds: float = 3.0,
        max_retries: int = 2,
        session: Optional[requests.Session] = None
    ):
        self.vault_url = (vault_url or os.environ.get('VAULT_ADDR', 'http://127.0.0.1:8200')).rstrip('/')
        self._direct_token = token or os.environ.get('VAULT_TOKEN')
        self._role_id = role_id or os.environ.get('VAULT_ROLE_ID')
        self._secret_id = secret_id or os.environ.get('VAULT_SECRET_ID')
        self.transit_mount = transit_mount.strip('/')
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = int(max_retries)

        self._active_token: Optional[str] = None
        self._token_expires_at: Optional[float] = None
        self.http_session = session or requests.Session()

        if not self._direct_token and not (self._role_id and self._secret_id):
            logger.warning("VaultTransitProvider initialized without static token or AppRole credentials")

    @property
    def provider_type(self) -> str:
        return "VAULT"

    def _get_auth_token(self) -> str:
        """
        Retrieves a valid Vault authentication token.
        Supports static token or AppRole login with automatic re-authentication.
        """
        # 1. Use static token if provided
        if self._direct_token:
            return self._direct_token

        # 2. Check cached AppRole token
        now = time.time()
        if self._active_token and self._token_expires_at and (now < self._token_expires_at - 30):
            return self._active_token

        # 3. Perform AppRole login
        if not self._role_id or not self._secret_id:
            raise KmsAuthenticationError("Missing Vault credentials: must provide VAULT_TOKEN or VAULT_ROLE_ID/VAULT_SECRET_ID")

        login_url = f"{self.vault_url}/v1/auth/approle/login"
        payload = {
            "role_id": self._role_id,
            "secret_id": self._secret_id
        }

        try:
            resp = self.http_session.post(login_url, json=payload, timeout=self.timeout_seconds)
        except (Timeout, ConnectionError) as exc:
            raise KmsConnectionError(f"Vault authentication endpoint unreachable: {_sanitize_error_message(str(exc))}") from exc
        except RequestException as exc:
            raise KmsConnectionError(f"Vault authentication request error: {_sanitize_error_message(str(exc))}") from exc

        if resp.status_code == 200:
            data = resp.json()
            client_token = data.get('auth', {}).get('client_token')
            lease_duration = data.get('auth', {}).get('lease_duration', 3600)
            if not client_token:
                raise KmsAuthenticationError("Vault AppRole login succeeded but returned no client_token")
            self._active_token = client_token
            self._token_expires_at = time.time() + lease_duration
            logger.debug(f"Vault AppRole authentication successful (lease: {lease_duration}s)")
            return self._active_token
        elif resp.status_code in (401, 403):
            raise KmsAuthenticationError(f"Vault AppRole authentication rejected (HTTP {resp.status_code}): {_sanitize_error_message(resp.text)}")
        else:
            raise KmsUnavailableError(f"Vault AppRole login failed (HTTP {resp.status_code}): {_sanitize_error_message(resp.text)}")

    def _request_with_retry(self, method: str, path: str, json_data: Optional[Dict[str, Any]] = None) -> requests.Response:
        """Executes an authenticated HTTP request with bounded retries and exponential backoff."""
        url = f"{self.vault_url}{path}"
        last_exc: Optional[Exception] = None

        for attempt in range(self.max_retries + 1):
            token = self._get_auth_token()
            headers = {
                "X-Vault-Token": token,
                "Content-Type": "application/json"
            }

            try:
                if method.upper() == 'POST':
                    resp = self.http_session.post(url, json=json_data, headers=headers, timeout=self.timeout_seconds)
                else:
                    resp = self.http_session.get(url, headers=headers, timeout=self.timeout_seconds)

                # If token expired unexpectedly, clear cache and retry once
                if resp.status_code == 403 and self._role_id and attempt < self.max_retries:
                    self._active_token = None
                    time.sleep(0.05)
                    continue

                return resp

            except (Timeout, ConnectionError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    jitter = random.uniform(0.02, 0.08)
                    delay = (0.1 * (2 ** attempt)) + jitter
                    logger.warning(f"Vault request failed (attempt {attempt + 1}/{self.max_retries + 1}), retrying in {delay:.2f}s: {_sanitize_error_message(str(exc))}")
                    time.sleep(delay)
                else:
                    break

        raise KmsConnectionError(f"Vault request failed after {self.max_retries + 1} attempts: {_sanitize_error_message(str(last_exc))}")

    def sign(
        self,
        payload: bytes,
        key_id: str,
        context: Optional[Dict[str, Any]] = None
    ) -> SignatureResult:
        """
        Signs canonical payload bytes using Vault Transit Ed25519 key.
        Returns lossless 64-byte raw signature converted to 128 hex chars.
        """
        if not payload:
            raise ValueError("Payload to sign cannot be empty")
        if not key_id or not str(key_id).strip():
            raise ValueError("Key ID cannot be empty")

        clean_key = key_id.strip()
        b64_input = base64.b64encode(payload).decode('ascii')

        req_payload = {"input": b64_input}
        if context and 'context_bytes' in context:
            req_payload['context'] = base64.b64encode(context['context_bytes']).decode('ascii')

        path = f"/v1/{self.transit_mount}/sign/{clean_key}"

        try:
            resp = self._request_with_retry('POST', path, req_payload)
        except KmsConnectionError:
            raise
        except Exception as e:
            raise KmsConnectionError(f"Failed to communicate with Vault Transit engine: {_sanitize_error_message(str(e))}")

        if resp.status_code == 200:
            data = resp.json()
            sig_str = data.get('data', {}).get('signature')
            if not sig_str or not isinstance(sig_str, str):
                raise KmsProviderError(f"Vault response missing 'signature' string field: {resp.text}")

            # Parse standardized Vault format: vault:v<version>:<base64_sig>
            parts = sig_str.split(':')
            if len(parts) < 3 or parts[0] != 'vault':
                raise KmsProviderError(f"Unexpected Vault signature format: '{sig_str}' (expected 'vault:v<version>:<base64>')")

            version_str = parts[1].lstrip('v')
            b64_sig = parts[2]

            try:
                raw_sig_bytes = base64.b64decode(b64_sig)
            except Exception as b64e:
                raise KmsProviderError(f"Corrupted base64 signature returned by Vault: {b64e}")

            if len(raw_sig_bytes) != 64:
                raise KmsProviderError(f"Vault Ed25519 signature is not 64 bytes (got {len(raw_sig_bytes)} bytes)")

            sig_hex = raw_sig_bytes.hex()

            # Retrieve public key to compute fingerprint
            pub_rec = self.get_public_key(clean_key, version=int(version_str) if version_str.isdigit() else None)

            return SignatureResult(
                is_signed=True,
                algorithm="Ed25519",
                key_id=clean_key,
                key_version=version_str,
                signature_hex=sig_hex,
                public_key_fingerprint=pub_rec.fingerprint,
                signed_at=utc_now_naive(),
                provider_type=self.provider_type,
                provider_metadata={
                    'vault_mount': self.transit_mount,
                    'vault_signature_envelope': sig_str
                }
            )

        elif resp.status_code == 404:
            raise KmsKeyNotFoundError(f"Signing key '{clean_key}' not found in Vault transit mount '{self.transit_mount}'")
        elif resp.status_code in (401, 403):
            raise KmsAuthenticationError(f"Vault permission denied for key '{clean_key}': {_sanitize_error_message(resp.text)}")
        elif resp.status_code == 429:
            raise KmsRateLimitError(f"Vault rate limit exceeded while signing with '{clean_key}'")
        elif resp.status_code == 503:
            raise KmsUnavailableError(f"Vault transit engine unavailable or sealed (HTTP 503): {_sanitize_error_message(resp.text)}")
        else:
            raise KmsProviderError(f"Vault signing failed with HTTP {resp.status_code}: {_sanitize_error_message(resp.text)}")

    def get_public_key(self, key_id: str, version: Optional[int] = None) -> PublicKeyRecord:
        """
        Retrieves public key material from Vault Transit engine.
        Converts SPKI Base64 DER into 32 raw bytes and calculates 16-hex fingerprint.
        """
        if not key_id or not str(key_id).strip():
            raise ValueError("Key ID cannot be empty")

        clean_key = key_id.strip()
        path = f"/v1/{self.transit_mount}/keys/{clean_key}"

        try:
            resp = self._request_with_retry('GET', path)
        except KmsConnectionError:
            raise
        except Exception as e:
            raise KmsConnectionError(f"Failed to retrieve public key from Vault: {_sanitize_error_message(str(e))}")

        if resp.status_code == 200:
            data = resp.json().get('data', {})
            key_type = data.get('type')
            if key_type != 'ed25519':
                raise KmsConfigurationError(f"Vault key '{clean_key}' is of type '{key_type}', expected 'ed25519'")

            latest_version = data.get('latest_version', 1)
            target_version = version if version is not None else latest_version
            keys_map = data.get('keys', {})

            version_entry = keys_map.get(str(target_version))
            if not version_entry:
                raise KmsKeyNotFoundError(f"Version {target_version} of key '{clean_key}' not found in Vault")

            b64_pub_der = version_entry.get('public_key')
            if not b64_pub_der:
                raise KmsProviderError(f"Vault key '{clean_key}' version {target_version} missing 'public_key' field")

            try:
                der_bytes = base64.b64decode(b64_pub_der)
                pub_obj = serialization.load_der_public_key(der_bytes)
                if not isinstance(pub_obj, ed25519.Ed25519PublicKey):
                    raise KmsConfigurationError(f"Vault public key for '{clean_key}' is not an Ed25519 key")

                raw_32_bytes = pub_obj.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
                pem_str = pub_obj.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode('utf-8')
            except Exception as pe:
                raise KmsProviderError(f"Failed to parse public key DER from Vault: {pe}")

            fingerprint = hashlib.sha256(raw_32_bytes).hexdigest()[:16]

            agency_type = "police"
            if "lab" in clean_key.lower():
                agency_type = "lab"
            elif "hospital" in clean_key.lower():
                agency_type = "hospital"
            elif "court" in clean_key.lower():
                agency_type = "court"

            return PublicKeyRecord(
                key_id=clean_key,
                algorithm="Ed25519",
                public_key_bytes=raw_32_bytes,
                public_key_pem=pem_str,
                fingerprint=fingerprint,
                status="ACTIVE" if target_version == latest_version else "RETIRED",
                agency_type=agency_type,
                agency_id=1,
                created_at=utc_now_naive(),
                latest_version=latest_version
            )

        elif resp.status_code == 404:
            raise KmsKeyNotFoundError(f"Key '{clean_key}' not found in Vault transit mount '{self.transit_mount}'")
        elif resp.status_code in (401, 403):
            raise KmsAuthenticationError(f"Vault permission denied reading key '{clean_key}': {_sanitize_error_message(resp.text)}")
        elif resp.status_code == 503:
            raise KmsUnavailableError(f"Vault service unavailable or sealed (HTTP 503): {_sanitize_error_message(resp.text)}")
        else:
            raise KmsProviderError(f"Failed to read key from Vault (HTTP {resp.status_code}): {_sanitize_error_message(resp.text)}")

    def get_key_metadata(self, key_id: str) -> KeyMetadata:
        clean_key = key_id.strip()
        path = f"/v1/{self.transit_mount}/keys/{clean_key}"
        resp = self._request_with_retry('GET', path)

        if resp.status_code == 200:
            data = resp.json().get('data', {})
            return KeyMetadata(
                key_id=clean_key,
                key_type=data.get('type', 'ed25519'),
                latest_version=data.get('latest_version', 1),
                exportable=data.get('exportable', False),
                deletion_allowed=data.get('deletion_allowed', False),
                created_time=None,
                provider_type=self.provider_type,
                details={
                    'min_decryption_version': data.get('min_decryption_version'),
                    'min_encryption_version': data.get('min_encryption_version'),
                    'supports_signing': data.get('supports_signing', True)
                }
            )
        elif resp.status_code == 404:
            raise KmsKeyNotFoundError(f"Key '{clean_key}' not found in Vault")
        else:
            raise KmsProviderError(f"Vault metadata request failed (HTTP {resp.status_code})")

    def health_check(self) -> Dict[str, Any]:
        """Queries /v1/sys/health to evaluate Vault cluster health and responsiveness."""
        url = f"{self.vault_url}/v1/sys/health"
        start_t = time.time()

        try:
            resp = self.http_session.get(url, timeout=self.timeout_seconds)
            latency = (time.time() - start_t) * 1000.0

            # 200 = Active node, initialized and unsealed
            # 429 = Standby node in HA
            # 472 = Disaster recovery replication secondary
            # 473 = Performance replication secondary
            # 501 = Not initialized
            # 503 = Sealed
            if resp.status_code == 200:
                body = resp.json()
                return {
                    'status': 'HEALTHY',
                    'provider': self.provider_type,
                    'latency_ms': round(latency, 2),
                    'details': {
                        'initialized': body.get('initialized', True),
                        'sealed': body.get('sealed', False),
                        'cluster_name': body.get('cluster_name', 'vault'),
                        'version': body.get('version', 'unknown')
                    }
                }
            elif resp.status_code in (429, 472, 473):
                return {
                    'status': 'DEGRADED',
                    'provider': self.provider_type,
                    'latency_ms': round(latency, 2),
                    'details': {'status_code': resp.status_code, 'notice': 'Standby or secondary node'}
                }
            elif resp.status_code == 503:
                return {
                    'status': 'UNAVAILABLE',
                    'provider': self.provider_type,
                    'latency_ms': round(latency, 2),
                    'details': {'error': 'Vault is sealed'}
                }
            else:
                return {
                    'status': 'UNAVAILABLE',
                    'provider': self.provider_type,
                    'latency_ms': round(latency, 2),
                    'details': {'status_code': resp.status_code, 'error': _sanitize_error_message(resp.text)}
                }

        except Exception as e:
            latency = (time.time() - start_t) * 1000.0
            return {
                'status': 'UNAVAILABLE',
                'provider': self.provider_type,
                'latency_ms': round(latency, 2),
                'details': {'error': _sanitize_error_message(str(e))}
            }
