"""
CIPHORA Standardized Legal Exhibit Export Service (JSON-LD / NIST OSAC Aligned).
Every Trace Matters.

Produces structured, tamper-evident forensic export packages referencing NIST OSAC
Digital Evidence guidelines and ISO/IEC 27037 best-practice principles.
(Note: CIPHORA is an automated software platform and does not replace formal institutional
laboratory accreditation or judicial determination of evidence admissibility).
"""

import time
import json
import uuid
import hmac
import hashlib
import logging
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timezone

from app.services.federation_protocol import canonical_json_bytes
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry, get_default_signing_key_id
from app.services.public_serialization import redact_manifest_for_public

logger = logging.getLogger(__name__)

EXPORT_SCHEMA_VERSION = "1.0.0-osac-draft"

# JSON-LD Linked Data Context
LEGAL_EXPORT_CONTEXT = {
    "@version": 1.1,
    "ciphora": "https://ciphora.org/schema/v1/forensic#",
    "osac": "https://osac.nist.gov/standards/digital-evidence/v1#",
    "iso27037": "https://iso.org/standard/27037#",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "export_id": "ciphora:exportId",
    "schema_version": "ciphora:schemaVersion",
    "exported_at": {"@id": "ciphora:exportedAt", "@type": "xsd:dateTime"},
    "issuing_authority": "ciphora:issuingAuthority",
    "exhibit_metadata": "ciphora:exhibitMetadata",
    "manifest": "ciphora:canonicalManifest",
    "sovereign_signature": "ciphora:sovereignSignature",
    "custody_chain": "ciphora:custodyChain",
    "merkle_notarization": "ciphora:merkleNotarization",
    "blockchain_anchor": "ciphora:blockchainAnchor",
    "export_integrity_digest": "ciphora:exportIntegrityDigest",
    "export_signature": "ciphora:exportSignature"
}


class LegalExhibitExportService:
    """
    Assembles, canonicalizes, and cryptographically signs standardized legal exhibit packages.
    """

    def __init__(self, public_key_registry: Optional[PublicKeyRegistry] = None):
        self.public_key_registry = public_key_registry or PublicKeyRegistry()

    def generate_legal_export_package(
        self,
        dossier_model: Any,
        custody_events: Optional[List[Any]] = None,
        merkle_proof_data: Optional[Dict[str, Any]] = None,
        blockchain_record: Optional[Dict[str, Any]] = None,
        signer_instance: Optional[DossierSigner] = None,
        issuing_key_id: Optional[str] = None,
        redact_for_public: bool = False
    ) -> Dict[str, Any]:
        """
        Builds a complete, standardized JSON-LD legal exhibit package.
        """
        now = time.time()
        now_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        export_id = f"EXP-{int(now)}-{uuid.uuid4().hex[:8]}"
        resolved_key_id = issuing_key_id or get_default_signing_key_id()

        # Parse manifest payload
        raw_manifest = dossier_model.get_manifest_dict() if hasattr(dossier_model, 'get_manifest_dict') else {}
        manifest_dict = redact_manifest_for_public(raw_manifest) if redact_for_public else raw_manifest

        # Build sanitized custody chain
        sanitized_custody = []
        if custody_events:
            for ev in custody_events:
                if hasattr(ev, 'to_dict'):
                    d = ev.to_dict()
                elif isinstance(ev, dict):
                    d = ev
                else:
                    d = {}

                sanitized_custody.append({
                    'action_type': d.get('action_type', 'UNKNOWN'),
                    'event_timestamp': d.get('event_timestamp'),
                    'actor_role': 'Authorized Official' if redact_for_public else (d.get('actor_role') or d.get('actor_name')),
                    'transfer_status': d.get('transfer_status', 'COMPLETED'),
                    'integrity_status': d.get('integrity_status', 'VERIFIED'),
                    'notes': None if redact_for_public else d.get('notes')
                })

        db_exhibits = list(getattr(dossier_model, 'exhibits', None) or [])
        manifest_exhibits = manifest_dict.get('exhibits') or []
        exhibits_meta = [
            {
                'exhibit_code': ex.exhibit_code,
                'logical_filename': ex.logical_filename,
                'baseline_sha256': ex.baseline_sha256,
                'leaf_index': ex.leaf_index,
                'leaf_sha256': ex.leaf_sha256,
            }
            for ex in db_exhibits
        ] if db_exhibits else [
            {
                'exhibit_code': ex.get('exhibit_code'),
                'logical_filename': ex.get('file_name'),
                'baseline_sha256': ex.get('baseline_sha256'),
                'leaf_index': ex.get('leaf_index'),
                'leaf_sha256': ex.get('leaf_sha256'),
            }
            for ex in manifest_exhibits
        ]

        resolved_merkle = merkle_proof_data or manifest_dict.get('merkle_notarization') or {
            "included": bool(getattr(dossier_model, 'merkle_root', None)),
            "merkle_root": getattr(dossier_model, 'merkle_root', None),
            "algorithm": getattr(dossier_model, 'merkle_algorithm', 'rfc6962'),
            "notice": "Standalone exhibit notarization" if not getattr(dossier_model, 'merkle_root', None) else "Dossier RFC 6962 exhibit Merkle tree"
        }

        primary_filename = (
            manifest_dict.get('evidence_baseline', {}).get('file_name')
            or manifest_dict.get('evidence_exhibit', {}).get('filename')
            or (dossier_model.report.file_name if getattr(dossier_model, 'report', None) else None)
            or (exhibits_meta[0]['logical_filename'] if exhibits_meta else 'forensic_evidence_exhibit.raw')
        )
        primary_sha = (
            manifest_dict.get('evidence_baseline', {}).get('baseline_sha256')
            or manifest_dict.get('evidence_exhibit', {}).get('sha256_hash')
            or (dossier_model.report.sha256_hash if getattr(dossier_model, 'report', None) else None)
            or (exhibits_meta[0]['baseline_sha256'] if exhibits_meta else '')
        )

        # Assemble package payload
        package_payload = {
            "@context": LEGAL_EXPORT_CONTEXT,
            "@type": "ciphora:LegalForensicExhibit",
            "schema_version": EXPORT_SCHEMA_VERSION,
            "export_id": export_id,
            "exported_at": now_iso,
            "standard_alignments": [
                "NIST OSAC Digital Evidence Guideline for Forensic Verifiability",
                "ISO/IEC 27037:2012 Identification, collection, acquisition, and preservation of digital evidence",
                "RFC 8032 Edwards-Curve Digital Signature Algorithm (Ed25519)",
                "RFC 6962 Domain-Separated Cryptographic Hash Trees"
            ],
            "issuing_authority": {
                "organization": "CIPHORA Sovereign Forensics & Judicial Platform",
                "jurisdiction": "State Judiciary & Law Enforcement Division",
                "issuing_key_id": resolved_key_id,
                "station_name": getattr(dossier_model.station, 'station_name', None) if getattr(dossier_model, 'station', None) else "Authorized Precinct"
            },
            "exhibit_metadata": {
                "dossier_number": dossier_model.dossier_number,
                "dossier_scope": getattr(dossier_model, 'dossier_scope', 'SINGLE_EXHIBIT'),
                "exhibit_count": getattr(dossier_model, 'exhibit_count', len(exhibits_meta) or 1),
                "case_fir_no": getattr(dossier_model.crime, 'fir_no', 'FIR-CONFIDENTIAL') if getattr(dossier_model, 'crime', None) else 'FIR-CONFIDENTIAL',
                "crime_offense": getattr(dossier_model.crime, 'crime_type', 'Forensic Analysis') if getattr(dossier_model, 'crime', None) else 'Forensic Analysis',
                "logical_filename": primary_filename,
                "evidence_sha256": primary_sha,
                "exhibits": exhibits_meta,
                "merkle_root": getattr(dossier_model, 'merkle_root', None) or resolved_merkle.get('merkle_root'),
                "manifest_sha256": dossier_model.manifest_sha256,
                "pdf_sha256": dossier_model.pdf_sha256,
                "status": getattr(dossier_model, 'status', 'ACTIVE'),
                "issued_at": dossier_model.generated_at.isoformat() if hasattr(dossier_model.generated_at, 'isoformat') else str(dossier_model.generated_at)
            },
            "manifest": manifest_dict,
            "sovereign_signature": {
                "algorithm": dossier_model.signing_algorithm,
                "key_id": dossier_model.signing_key_id,
                "public_key_fingerprint": dossier_model.public_key_fingerprint,
                "signature_hex": dossier_model.signature_hex
            },
            "custody_chain": sanitized_custody,
            "merkle_notarization": resolved_merkle,
            "blockchain_anchor": blockchain_record or {
                "anchored": False,
                "status": "unanchored"
            }
        }

        # Calculate export integrity digest: SHA-256 over canonical JSON of the payload
        canon_bytes = canonical_json_bytes(package_payload)
        export_integrity_digest = hashlib.sha256(canon_bytes).hexdigest()

        # Sign the export package
        signer = signer_instance or DossierSigner(key_id=resolved_key_id)
        sig_res = signer.sign_manifest_bytes(export_integrity_digest.encode('utf-8'))

        final_package = dict(package_payload)
        final_package["export_integrity_digest"] = export_integrity_digest
        final_package["export_signature"] = {
            "algorithm": "Ed25519",
            "signing_key_id": resolved_key_id,
            "public_key_fingerprint": sig_res.get('fingerprint') or sig_res.get('public_key_fingerprint'),
            "signature_hex": sig_res.get('signature_hex')
        }

        return final_package

    def verify_legal_export_package(self, package: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """
        Validates the structure, cryptographic digest, and Ed25519 signature of an export package.
        """
        if not isinstance(package, dict):
            return False, {'error': "Export package must be a valid JSON dictionary"}

        # Schema checks
        if package.get('schema_version') != EXPORT_SCHEMA_VERSION:
            return False, {'error': f"Unsupported schema version '{package.get('schema_version')}' (expected {EXPORT_SCHEMA_VERSION})"}

        export_sig_obj = package.get('export_signature')
        if not export_sig_obj or not isinstance(export_sig_obj, dict):
            return False, {'error': "Missing or invalid export_signature object"}

        claimed_digest = package.get('export_integrity_digest')
        sig_hex = export_sig_obj.get('signature_hex')
        key_id = export_sig_obj.get('signing_key_id')
        fp = export_sig_obj.get('public_key_fingerprint')

        if not claimed_digest or not sig_hex or not key_id:
            return False, {'error': "Missing signature or digest metadata"}

        # Recompute digest over package excluding integrity_digest and export_signature
        payload_to_verify = {k: v for k, v in package.items() if k not in ('export_integrity_digest', 'export_signature')}
        canon_bytes = canonical_json_bytes(payload_to_verify)
        recomputed_digest = hashlib.sha256(canon_bytes).hexdigest()

        if not hmac.compare_digest(claimed_digest.lower(), recomputed_digest.lower()):
            return False, {
                'error': "Export integrity digest mismatch (package payload altered)",
                'claimed_digest': claimed_digest,
                'recomputed_digest': recomputed_digest
            }

        # Verify signature
        try:
            digest_bytes = claimed_digest.encode('utf-8')
            is_valid, reason, _ = DossierSigner.verify_dossier_signature(
                canonical_bytes=digest_bytes,
                signature_hex=sig_hex,
                key_id=key_id,
                expected_fingerprint=fp
            )
            if not is_valid:
                return False, {'error': f"Cryptographic export signature failed validation: {reason}"}
        except Exception as e:
            return False, {'error': f"Signature verification exception: {str(e)}"}

        return True, {
            'verified': True,
            'export_id': package.get('export_id'),
            'dossier_number': package.get('exhibit_metadata', {}).get('dossier_number'),
            'schema_version': EXPORT_SCHEMA_VERSION,
            'export_integrity_digest': claimed_digest,
            'signing_key_id': key_id
        }
