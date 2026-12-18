"""
CIPHORA Multi-Agency Cross-Jurisdictional Federation Protocol.
Every Trace Matters.

Enforces cryptographic mutual authentication, signed evidence-exchange requests,
custody integration, and replay protection across sovereign jurisdictions.
"""

import os
import time
import json
import uuid
import yaml
import hmac
import hashlib
import logging
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)
from cryptography.exceptions import InvalidSignature

from app.tz import utc_now_naive
from app.services.public_serialization import serialize_dossier_option_a

logger = logging.getLogger(__name__)

DEFAULT_FEDERATION_CONFIG_PATH = os.path.join(os.getcwd(), 'config', 'federation_agencies.yaml')


class FederationError(Exception):
    """Base exception for cross-jurisdictional federation protocol failures."""
    pass


class AgencyUnauthorizedError(FederationError):
    """Raised when an agency is unregistered, suspended, revoked, or lacks permission."""
    pass


class InvalidFederationSignatureError(FederationError):
    """Raised when a cryptographic signature on a federation request or receipt fails validation."""
    pass


class ReplayAttackError(FederationError):
    """Raised when a request nonce has already been consumed or timestamp is expired."""
    pass


class FederationAgencyRegistry:
    """
    Maintains the trusted directory of external forensic agencies, jurisdictions,
    and their verified RFC 8032 Ed25519 public keys.
    """

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or os.environ.get('CIPHORA_FEDERATION_CONFIG_PATH', DEFAULT_FEDERATION_CONFIG_PATH)
        self._agencies: Dict[str, Dict[str, Any]] = {}
        self._load_registry()

    def _load_registry(self):
        """Loads agency directory from YAML configuration or initializes empty dict."""
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    data = yaml.safe_load(f) or {}
                self._agencies = data.get('agencies', {})
                logger.info(f"Loaded {len(self._agencies)} federation agencies from {self.config_path}")
                return
            except Exception as e:
                logger.warning(f"Failed to read federation registry from {self.config_path}: {e}")
        self._agencies = {}

    def get_agency(self, agency_id: str) -> Optional[Dict[str, Any]]:
        """Returns registered agency metadata or None."""
        return self._agencies.get(agency_id)

    def is_agency_active(self, agency_id: str) -> bool:
        """Returns True if agency is registered and status is ACTIVE."""
        agy = self.get_agency(agency_id)
        return bool(agy and agy.get('status') == 'ACTIVE')

    def is_operation_permitted(self, agency_id: str, operation: str) -> bool:
        """Verifies if an agency is active and granted the specified operation."""
        if not self.is_agency_active(agency_id):
            return False
        agy = self.get_agency(agency_id)
        allowed = agy.get('allowed_operations', [])
        return operation in allowed

    def verify_agency_signature(self, agency_id: str, canonical_bytes: bytes, signature_hex: str) -> bool:
        """
        Cryptographically verifies an RFC 8032 Ed25519 signature against
        the registered agency's public key.
        """
        agy = self.get_agency(agency_id)
        if not agy:
            raise AgencyUnauthorizedError(f"Agency '{agency_id}' is not registered in the federation directory")

        if agy.get('status') != 'ACTIVE':
            raise AgencyUnauthorizedError(f"Agency '{agency_id}' status is '{agy.get('status')}' (not ACTIVE)")

        pubkey_hex = agy.get('public_key_hex')
        if not pubkey_hex or len(pubkey_hex) != 64:
            raise FederationError(f"Invalid or missing Ed25519 public key for agency '{agency_id}'")

        try:
            pub_bytes = bytes.fromhex(pubkey_hex)
            sig_bytes = bytes.fromhex(signature_hex)
            public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
            public_key.verify(sig_bytes, canonical_bytes)
            return True
        except (InvalidSignature, ValueError) as e:
            logger.warning(f"Signature verification failed for agency '{agency_id}': {e}")
            return False

    def register_dynamic_agency(self, agency_id: str, agency_data: Dict[str, Any]):
        """Registers or updates an agency in memory (e.g. for testing or dynamic trust roots)."""
        self._agencies[agency_id] = agency_data

    def list_agencies(self) -> List[Dict[str, Any]]:
        """Returns safe, public agency directory records."""
        result = []
        for aid, data in self._agencies.items():
            result.append({
                'agency_id': aid,
                'agency_name': data.get('agency_name'),
                'jurisdiction': data.get('jurisdiction'),
                'status': data.get('status'),
                'public_key_fingerprint': data.get('public_key_fingerprint'),
                'endpoint_url': data.get('endpoint_url'),
                'allowed_operations': data.get('allowed_operations', [])
            })
        return result


def canonical_json_bytes(data: Dict[str, Any]) -> bytes:
    """Deterministic, sorted JSON UTF-8 byte serialization for cryptographic signing."""
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode('utf-8')


class FederationProtocolService:
    """
    Orchestrates the multi-agency cross-jurisdictional evidence exchange workflow.
    """

    def __init__(self, registry: Optional[FederationAgencyRegistry] = None):
        self.registry = registry or FederationAgencyRegistry()
        self._requests_store: Dict[str, Dict[str, Any]] = {}
        self._used_nonces: Dict[str, float] = {}

    def _check_and_record_nonce(self, nonce: str, now_ts: float):
        """Enforces single-use nonce replay protection with sliding window cleanup."""
        # Evict expired nonces older than 3600s
        expired_keys = [n for n, t in self._used_nonces.items() if (now_ts - t) > 3600]
        for n in expired_keys:
            self._used_nonces.pop(n, None)

        if nonce in self._used_nonces:
            raise ReplayAttackError(f"Replay attack detected: Nonce '{nonce}' has already been consumed")
        self._used_nonces[nonce] = now_ts

    def create_federation_request(
        self,
        sender_agency_id: str,
        target_agency_id: str,
        dossier_number: str,
        purpose: str,
        transfer_mode: str = "DOSSIER_EXHIBIT",
        private_key: Optional[Ed25519PrivateKey] = None,
        ttl_seconds: int = 3600
    ) -> Dict[str, Any]:
        """
        Constructs and signs a new cross-jurisdictional evidence transfer request.
        """
        now = time.time()
        nonce = uuid.uuid4().hex
        request_id = f"FED-REQ-{int(now)}-{nonce[:8]}"

        issued_dt = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        expires_dt = datetime.fromtimestamp(now + ttl_seconds, tz=timezone.utc).isoformat()

        payload = {
            'request_id': request_id,
            'sender_agency_id': sender_agency_id,
            'target_agency_id': target_agency_id,
            'dossier_number': dossier_number,
            'purpose': purpose,
            'transfer_mode': transfer_mode,
            'issued_at': issued_dt,
            'expires_at': expires_dt,
            'nonce': nonce
        }

        signature_hex = None
        if private_key:
            canon_bytes = canonical_json_bytes(payload)
            sig_bytes = private_key.sign(canon_bytes)
            signature_hex = sig_bytes.hex()

        request_packet = {
            'payload': payload,
            'sender_signature_hex': signature_hex,
            'status': 'PENDING',
            'created_at': issued_dt,
            'approved_at': None,
            'rejected_at': None,
            'rejection_reason': None,
            'receipt': None
        }

        self._requests_store[request_id] = request_packet
        return request_packet

    def submit_and_verify_incoming_request(self, request_packet: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validates an incoming federation request packet:
        1. Verifies sender agency active & operation permitted.
        2. Validates timestamp and TTL expiry.
        3. Validates single-use nonce (replay attack protection).
        4. Cryptographically verifies Ed25519 signature.
        """
        payload = request_packet.get('payload') or {}
        sig_hex = request_packet.get('sender_signature_hex')

        req_id = payload.get('request_id')
        sender_id = payload.get('sender_agency_id')
        nonce = payload.get('nonce')
        expires_at_str = payload.get('expires_at')

        if not req_id or not sender_id or not nonce or not sig_hex:
            raise FederationError("Malformed federation request: missing required payload fields or signature")

        # 1. Agency authorization check
        if not self.registry.is_operation_permitted(sender_id, 'evidence_request'):
            raise AgencyUnauthorizedError(f"Agency '{sender_id}' is not authorized to initiate evidence requests")

        # 2. Expiration check
        now = time.time()
        try:
            exp_dt = datetime.fromisoformat(expires_at_str.replace('Z', '+00:00'))
            if now > exp_dt.timestamp():
                raise FederationError(f"Federation request '{req_id}' has expired")
        except Exception as e:
            raise FederationError(f"Invalid expires_at format in federation request: {e}")

        # 3. Replay attack check
        self._check_and_record_nonce(nonce, now)

        # 4. Signature verification
        canon_bytes = canonical_json_bytes(payload)
        is_valid = self.registry.verify_agency_signature(sender_id, canon_bytes, sig_hex)
        if not is_valid:
            raise InvalidFederationSignatureError(f"Cryptographic signature check failed for sender '{sender_id}'")

        # Record verified request in store
        verified_record = {
            'payload': payload,
            'sender_signature_hex': sig_hex,
            'status': 'PENDING',
            'created_at': datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            'approved_at': None,
            'rejected_at': None,
            'rejection_reason': None,
            'receipt': None
        }
        self._requests_store[req_id] = verified_record
        return verified_record

    def approve_federation_request(
        self,
        request_id: str,
        approving_user: Dict[str, Any],
        dossier_model: Any
    ) -> Dict[str, Any]:
        """
        Approves an incoming request and packages the certified Option A evidentiary payload.
        """
        record = self._requests_store.get(request_id)
        if not record:
            raise FederationError(f"Federation request '{request_id}' not found")

        if record.get('status') != 'PENDING':
            raise FederationError(f"Cannot approve request with status '{record.get('status')}'")

        payload = record['payload']
        now = time.time()
        now_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()

        # Serialize using strict Option A Standard Judicial Disclosure
        serialized_exhibit = serialize_dossier_option_a(dossier_model)

        record['status'] = 'APPROVED'
        record['approved_at'] = now_iso
        record['approved_by'] = approving_user.get('user_name', 'System Admin')
        record['exhibit_package'] = serialized_exhibit

        return {
            'request_id': request_id,
            'status': 'APPROVED',
            'approved_at': now_iso,
            'dossier_number': payload.get('dossier_number'),
            'exhibit_package': serialized_exhibit
        }

    def reject_federation_request(
        self,
        request_id: str,
        rejecting_user: Dict[str, Any],
        reason: str
    ) -> Dict[str, Any]:
        """Rejects a federation request with mandatory legal justification."""
        record = self._requests_store.get(request_id)
        if not record:
            raise FederationError(f"Federation request '{request_id}' not found")

        if not reason or not reason.strip():
            raise FederationError("A valid legal rejection reason is mandatory")

        now_iso = datetime.fromtimestamp(time.time(), tz=timezone.utc).isoformat()
        record['status'] = 'REJECTED'
        record['rejected_at'] = now_iso
        record['rejected_by'] = rejecting_user.get('user_name', 'System Admin')
        record['rejection_reason'] = reason.strip()

        return {
            'request_id': request_id,
            'status': 'REJECTED',
            'rejected_at': now_iso,
            'rejection_reason': reason.strip()
        }

    def acknowledge_transfer_receipt(
        self,
        request_id: str,
        recipient_agency_id: str,
        received_manifest_sha256: str,
        signature_hex: str,
        actual_manifest_sha256: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Processes signed delivery receipt from the recipient agency.
        Verifies signature, matches SHA-256 integrity, and finalizes transfer.
        """
        record = self._requests_store.get(request_id)
        if not record:
            raise FederationError(f"Federation request '{request_id}' not found")

        if record.get('status') != 'APPROVED':
            raise FederationError(f"Cannot acknowledge request in state '{record.get('status')}'")

        payload = record['payload']
        now = time.time()
        now_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        receipt_id = f"FED-REC-{int(now)}-{uuid.uuid4().hex[:8]}"

        receipt_payload = {
            'receipt_id': receipt_id,
            'request_id': request_id,
            'recipient_agency_id': recipient_agency_id,
            'dossier_number': payload.get('dossier_number'),
            'received_manifest_sha256': received_manifest_sha256,
            'acknowledged_at': now_iso
        }

        # Verify recipient agency signature
        canon_bytes = canonical_json_bytes(receipt_payload)
        is_valid = self.registry.verify_agency_signature(recipient_agency_id, canon_bytes, signature_hex)
        if not is_valid:
            raise InvalidFederationSignatureError(f"Recipient agency '{recipient_agency_id}' receipt signature is invalid")

        # Verify integrity of delivered manifest
        integrity_status = "VERIFIED"
        if actual_manifest_sha256:
            if not hmac.compare_digest(received_manifest_sha256.lower(), actual_manifest_sha256.lower()):
                integrity_status = "TAMPERED"

        receipt_record = {
            'receipt_id': receipt_id,
            'payload': receipt_payload,
            'recipient_signature_hex': signature_hex,
            'integrity_status': integrity_status,
            'acknowledged_at': now_iso
        }

        record['status'] = 'ACKNOWLEDGED'
        record['receipt'] = receipt_record

        return receipt_record

    def get_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        """Returns request details from store."""
        return self._requests_store.get(request_id)

    def list_requests(self, agency_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists requests filtered by agency or all."""
        result = []
        for req_id, rec in self._requests_store.items():
            pl = rec.get('payload', {})
            if agency_id:
                if pl.get('sender_agency_id') != agency_id and pl.get('target_agency_id') != agency_id:
                    continue
            result.append({
                'request_id': req_id,
                'sender_agency_id': pl.get('sender_agency_id'),
                'target_agency_id': pl.get('target_agency_id'),
                'dossier_number': pl.get('dossier_number'),
                'purpose': pl.get('purpose'),
                'transfer_mode': pl.get('transfer_mode'),
                'status': rec.get('status'),
                'created_at': rec.get('created_at'),
                'approved_at': rec.get('approved_at'),
                'rejection_reason': rec.get('rejection_reason'),
                'has_receipt': bool(rec.get('receipt'))
            })
        return result

