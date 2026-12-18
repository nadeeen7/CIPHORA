"""
CIPHORA Public Judicial Verification Engine.
Every Trace Matters.

Provides external 5-plane cryptographic verification for judicial authorities,
defense counsel, and independent forensic auditors.
Features complete decoupling between Mode A (uploaded PDF exhibit verification)
and Mode B (registered evidence baseline verification).
"""

import os
import re
import hashlib
import logging
from typing import Dict, Any, Optional, Tuple
from app.models.dossier import ForensicDossier
from app.models.evidence import Report
from app.models.custody import ChainOfCustody
from app.services.dossier_signer import DossierSigner, DEFAULT_KEY_ID
from app.services.manifest_generator import serialize_canonical_manifest, verify_manifest_exhibit_merkle_proofs
from app.services.dossier_storage import verify_dossier_artifact_on_disk
from app.blockchain import BlockchainHelper
from app.services.integrity_checker import calculate_sha256
from app.config import Config

logger = logging.getLogger(__name__)

# Maximum allowed PDF upload size (15 MB)
MAX_PDF_UPLOAD_BYTES = 15 * 1024 * 1024


def _get_upload_folder(upload_folder: Optional[str] = None) -> str:
    """Safely retrieves the configured upload folder across CLI, test, and request contexts."""
    if upload_folder:
        return upload_folder
    try:
        from flask import current_app
        if current_app:
            return current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)
    except Exception:
        pass
    return Config.UPLOAD_FOLDER


def extract_pdf_manifest_metadata(pdf_bytes: bytes) -> Dict[str, Any]:
    """
    Extracts evidentiary metadata, claimed dossier number, and manifest SHA-256
    from raw PDF bytes.

    Returns:
        Dict with keys:
            - is_valid_pdf: bool
            - pdf_sha256: str
            - dossier_number: Optional[str]
            - manifest_sha256: Optional[str]
            - error: Optional[str]
    """
    if not pdf_bytes or not isinstance(pdf_bytes, bytes):
        return {
            'is_valid_pdf': False,
            'pdf_sha256': '',
            'dossier_number': None,
            'manifest_sha256': None,
            'error': 'Empty or invalid file payload'
        }

    # Verify standard PDF magic bytes
    if not pdf_bytes.startswith(b'%PDF-'):
        return {
            'is_valid_pdf': False,
            'pdf_sha256': '',
            'dossier_number': None,
            'manifest_sha256': None,
            'error': 'Uploaded file is not a valid PDF exhibit (missing %PDF- header)'
        }

    actual_pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

    # Reject Verification Certificates explicitly so they are never mistaken for Court Dossier PDFs
    cert_pattern = re.compile(rb'%CIPHORA-VERIFICATION-CERTIFICATE:([A-Za-z0-9_\-]+):')
    cert_match = cert_pattern.search(pdf_bytes)
    if cert_match:
        return {
            'is_valid_pdf': True,
            'is_certificate_not_dossier': True,
            'pdf_sha256': actual_pdf_sha256,
            'dossier_number': cert_match.group(1).decode('utf-8', errors='ignore'),
            'manifest_sha256': None,
            'marker_present': False,
            'error': 'Uploaded document is a CIPHORA Verification Certificate, not an original Court Dossier exhibit PDF.'
        }

    # 1. Search for explicit CIPHORA marker comment: %CIPHORA-DOSSIER:<dossier_number>:<manifest_sha>%
    marker_pattern = re.compile(rb'%CIPHORA-DOSSIER:([A-Za-z0-9_\-]+):([a-f0-9]{64})%')
    marker_match = marker_pattern.search(pdf_bytes)
    if marker_match:
        try:
            d_num = marker_match.group(1).decode('utf-8')
            m_sha = marker_match.group(2).decode('utf-8').lower()
            return {
                'is_valid_pdf': True,
                'is_certificate_not_dossier': False,
                'pdf_sha256': actual_pdf_sha256,
                'dossier_number': d_num,
                'manifest_sha256': m_sha,
                'marker_present': True,
                'error': None
            }
        except Exception:
            pass

    # 2. Text / stream heuristic search for standard CIPHORA dossier number format
    dossier_num_match = re.search(rb'DOS-[A-Za-z0-9_\-]+', pdf_bytes)
    dossier_num = dossier_num_match.group(0).decode('utf-8') if dossier_num_match else None

    # Search for 64-char hex SHA-256 manifest hash
    manifest_sha_match = re.search(rb'[a-f0-9]{64}', pdf_bytes)
    manifest_sha = manifest_sha_match.group(0).decode('utf-8').lower() if manifest_sha_match else None

    return {
        'is_valid_pdf': True,
        'is_certificate_not_dossier': False,
        'pdf_sha256': actual_pdf_sha256,
        'dossier_number': dossier_num,
        'manifest_sha256': manifest_sha,
        'marker_present': False,
        'error': None
    }


def execute_public_5plane_verification(
    dossier: ForensicDossier,
    session,
    mode: str = 'REFERENCE',
    uploaded_pdf_bytes: Optional[bytes] = None,
    upload_folder: Optional[str] = None
) -> Dict[str, Any]:
    """
    Executes the comprehensive 5-plane cryptographic verification for public inquiry.

    Verification Modes:
        - Mode 'UPLOADED_PDF': Verifies submitted PDF exhibit bytes. Plane 4 strictly
          returns 'ORIGINAL_FILE_NOT_CHECKED' because the raw physical evidence file was
          not supplied.
        - Mode 'REFERENCE': Verifies against platform database and registered storage.
          Plane 4 checks stored evidence baseline integrity without leaking paths.

    Returns:
        Structured 5-plane verification results dictionary.
    """
    manifest_dict = dossier.get_manifest_dict()

    # -------------------------------------------------------------------------
    # Plane 1: Ed25519 Digital Signature Verification
    # -------------------------------------------------------------------------
    canonical_json, canonical_bytes, calc_manifest_sha = serialize_canonical_manifest(manifest_dict)
    is_sig_valid, sig_msg, sig_code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=dossier.signature_hex,
        key_id=dossier.signing_key_id or DEFAULT_KEY_ID,
        expected_fingerprint=dossier.public_key_fingerprint
    )

    plane1_sig = {
        'verified': is_sig_valid,
        'status_code': sig_code,
        'reason': sig_msg,
        'algorithm': dossier.signing_algorithm or 'Ed25519',
        'signing_key_id': dossier.signing_key_id,
        'public_key_fingerprint': dossier.public_key_fingerprint
    }

    # -------------------------------------------------------------------------
    # Plane 2: Digest Integrity (Canonical Manifest & PDF Exhibit)
    # -------------------------------------------------------------------------
    manifest_matched = (calc_manifest_sha.lower() == dossier.manifest_sha256.lower())

    if mode == 'UPLOADED_PDF' and uploaded_pdf_bytes is not None:
        actual_pdf_sha = hashlib.sha256(uploaded_pdf_bytes).hexdigest()
        artifact_matched = (actual_pdf_sha.lower() == dossier.pdf_sha256.lower())
        artifact_status = 'VERIFIED_AUTHENTIC' if artifact_matched else 'PDF_EXHIBIT_TAMPERED'
        artifact_details = {
            'mode': 'UPLOADED_EXHIBIT',
            'submitted_pdf_sha256': actual_pdf_sha,
            'registered_pdf_sha256': dossier.pdf_sha256,
            'matched': artifact_matched
        }
    else:
        resolved_folder = _get_upload_folder(upload_folder)
        abs_artifact = os.path.join(resolved_folder, dossier.pdf_file_path) if dossier.pdf_file_path else None
        if abs_artifact and os.path.exists(abs_artifact) and os.path.isfile(abs_artifact):
            actual_artifact_sha = calculate_sha256(abs_artifact).lower()
            artifact_matched = (actual_artifact_sha == dossier.pdf_sha256.lower())
            artifact_status = 'VERIFIED_AUTHENTIC' if artifact_matched else 'ARTIFACT_TAMPERED'
            artifact_details = {
                'mode': 'REGISTERED_STORAGE',
                'registered_pdf_sha256': dossier.pdf_sha256,
                'matched': artifact_matched
            }
        else:
            disk_verif = verify_dossier_artifact_on_disk(dossier.pdf_file_path, dossier.pdf_sha256)
            artifact_matched = disk_verif['matched']
            artifact_status = 'VERIFIED_AUTHENTIC' if artifact_matched else (
                'ARTIFACT_TAMPERED' if disk_verif.get('tampered') else 'ARTIFACT_MISSING'
            )
            artifact_details = {
                'mode': 'REGISTERED_STORAGE',
                'registered_pdf_sha256': dossier.pdf_sha256,
                'matched': artifact_matched
            }

    # Verify embedded marker manifest SHA if uploaded PDF contains a CIPHORA marker
    marker_manifest_matched = True
    if mode == 'UPLOADED_PDF' and uploaded_pdf_bytes is not None:
        pdf_meta = extract_pdf_manifest_metadata(uploaded_pdf_bytes)
        if pdf_meta.get('marker_present') and pdf_meta.get('manifest_sha256'):
            marker_manifest_matched = (pdf_meta['manifest_sha256'].lower() == dossier.manifest_sha256.lower())

    # RFC 6962 Merkle root & per-exhibit inclusion proof verification (for v1.1 / CASE_BUNDLE / Merkle-enabled manifests)
    merkle_check = verify_manifest_exhibit_merkle_proofs(manifest_dict)
    if getattr(dossier, 'merkle_root', None):
        if not merkle_check.get('applicable'):
            merkle_check = {
                'applicable': True,
                'valid': False,
                'checked': 0,
                'merkle_root': dossier.merkle_root,
                'failures': ['Dossier specifies merkle_root but manifest lacks merkle_notarization']
            }
        elif (merkle_check.get('merkle_root') or '').lower() != dossier.merkle_root.lower():
            merkle_check['valid'] = False
            merkle_check.setdefault('failures', []).append('Dossier merkle_root column differs from manifest merkle_root')

    merkle_ok = (not merkle_check.get('applicable')) or bool(merkle_check.get('valid'))

    plane2_digest = {
        'verified': (manifest_matched and artifact_matched and marker_manifest_matched and merkle_ok),
        'manifest_matched': manifest_matched,
        'marker_manifest_matched': marker_manifest_matched,
        'artifact_verified': artifact_matched,
        'artifact_status': artifact_status,
        'calculated_manifest_sha256': calc_manifest_sha,
        'registered_manifest_sha256': dossier.manifest_sha256,
        'merkle_verification': merkle_check,
        'artifact_details': artifact_details
    }

    # -------------------------------------------------------------------------
    # Plane 3: Database Synchronization & Lifecycle Status
    # -------------------------------------------------------------------------
    status_upper = (dossier.status or '').upper()
    is_revoked = (status_upper == 'REVOKED')
    is_issued_state = (status_upper in ('ACTIVE', 'ISSUED'))
    is_draft_state = (status_upper in ('DRAFT', 'NEW_VERSION_DRAFT'))
    db_exhibits = list(getattr(dossier, 'exhibits', None) or [])
    report_ids = [ex.report_id for ex in db_exhibits if ex.report_id is not None]
    if not report_ids and dossier.report_id is not None:
        report_ids = [dossier.report_id]

    live_coc_count = (
        session.query(ChainOfCustody).filter(ChainOfCustody.report_id.in_(report_ids)).count()
        if report_ids else 0
    )
    snapshot_coc_count = len(manifest_dict.get('custody_ledger', []))
    drift_events = live_coc_count - snapshot_coc_count

    if is_revoked:
        status_summary = 'REVOKED'
    elif status_upper == 'SUPERSEDED':
        status_summary = 'SUPERSEDED'
    elif status_upper == 'CORRECTION_REQUIRED':
        status_summary = 'CORRECTION_REQUIRED'
    elif is_draft_state:
        status_summary = 'DRAFT'
    else:
        status_summary = status_upper or 'ISSUED'

    plane3_sync = {
        'verified': (not is_revoked and is_issued_state),
        'dossier_status': dossier.status,
        'is_revoked': is_revoked,
        'revoked_at': dossier.revoked_at.isoformat() if (is_revoked and dossier.revoked_at) else None,
        'revocation_reason': dossier.revocation_reason if is_revoked else None,
        'snapshot_custody_events': snapshot_coc_count,
        'current_custody_events': live_coc_count,
        'custody_drift_events': drift_events,
        'status_summary': status_summary
    }

    # -------------------------------------------------------------------------
    # Plane 4: Live Physical Evidence File Check vs Decoupled Mode
    # -------------------------------------------------------------------------
    if mode == 'UPLOADED_PDF':
        # Strictly decoupled: uploaded exhibit alone cannot attest to physical storage
        primary_sha = dossier.report.sha256_hash if dossier.report else (
            db_exhibits[0].baseline_sha256 if db_exhibits else None
        )
        plane4_file = {
            'verified': None,  # Neutral
            'status': 'ORIGINAL_FILE_NOT_CHECKED',
            'message': 'Physical evidence file baseline was not submitted for live hash verification during standalone exhibit audit.',
            'baseline_sha256': primary_sha,
            'exhibits_checked': []
        }
    else:
        # Check platform physical evidence baseline across all exhibits without exposing storage paths
        target_reports = []
        if db_exhibits:
            for ex in db_exhibits:
                if ex.report:
                    target_reports.append((ex.exhibit_code, ex.baseline_sha256, ex.report))
        elif dossier.report:
            target_reports.append(('EXH-01', dossier.report.sha256_hash, dossier.report))

        resolved_upload_folder = _get_upload_folder(upload_folder)
        exhibit_results = []
        statuses = []
        for ex_code, expected_base_sha, rep in target_reports:
            item_res = {
                'exhibit_code': ex_code,
                'logical_filename': rep.file_name,
                'baseline_sha256': expected_base_sha or rep.sha256_hash,
                'verified': False,
                'status': 'UNAVAILABLE'
            }
            if rep.file_name and rep.sha256_hash:
                ev_path = os.path.join(resolved_upload_folder, rep.file_name)
                if os.path.exists(ev_path) and os.path.isfile(ev_path):
                    try:
                        actual_hash = calculate_sha256(ev_path)
                        if actual_hash.lower() == rep.sha256_hash.lower() and (not expected_base_sha or actual_hash.lower() == expected_base_sha.lower()):
                            item_res['verified'] = True
                            item_res['status'] = 'VERIFIED_AUTHENTIC'
                        else:
                            item_res['status'] = 'TAMPERED'
                    except Exception:
                        item_res['status'] = 'IO_ERROR'
                else:
                    item_res['status'] = 'FILE_MISSING'
            statuses.append(item_res['status'])
            exhibit_results.append(item_res)

        if not exhibit_results:
            agg_status = 'UNAVAILABLE'
            agg_verified = False
        elif all(s == 'VERIFIED_AUTHENTIC' for s in statuses):
            agg_status = 'VERIFIED_AUTHENTIC'
            agg_verified = True
        elif 'TAMPERED' in statuses:
            agg_status = 'TAMPERED'
            agg_verified = False
        elif 'FILE_MISSING' in statuses:
            agg_status = 'FILE_MISSING'
            agg_verified = False
        else:
            agg_status = statuses[0]
            agg_verified = False

        plane4_file = {
            'verified': agg_verified,
            'status': agg_status,
            'baseline_sha256': exhibit_results[0]['baseline_sha256'] if exhibit_results else None,
            'exhibits_checked': exhibit_results
        }

    # -------------------------------------------------------------------------
    # Plane 5: Blockchain Anchoring & Merkle Root Consensus
    # -------------------------------------------------------------------------
    plane5_chain = {
        'node_connected': False,
        'on_chain_matched': None,
        'merkle_root': getattr(dossier, 'merkle_root', None) or (manifest_dict.get('merkle_notarization') or {}).get('merkle_root'),
        'merkle_proofs_valid': merkle_ok,
        'status': 'BLOCKCHAIN_OFFLINE'
    }
    try:
        bc = BlockchainHelper()
        health = bc.get_health_details(use_cache=False)
        connected = bool(health.get('connected'))
        plane5_chain['node_connected'] = connected
        plane5_chain['state_code'] = health.get('state_code')
        if health.get('contract_address'):
            plane5_chain['contract_address'] = health.get('contract_address')
        if connected:
            chain_targets = []
            if db_exhibits:
                for ex in db_exhibits:
                    if ex.report and ex.report.sha256_hash:
                        chain_targets.append((ex.report_id, ex.report.sha256_hash))
            elif dossier.report and dossier.report.sha256_hash:
                chain_targets.append((dossier.report_id, dossier.report.sha256_hash))

            if chain_targets:
                anchored_any = False
                mismatch_any = False
                for rid, rhash in chain_targets:
                    on_chain = bc.verify_evidence_on_chain(rid, rhash)
                    if on_chain.get('anchored'):
                        anchored_any = True
                        if not on_chain.get('matched'):
                            mismatch_any = True
                if mismatch_any:
                    plane5_chain['on_chain_matched'] = False
                    plane5_chain['status'] = 'MISMATCH'
                elif anchored_any:
                    plane5_chain['on_chain_matched'] = True
                    plane5_chain['status'] = 'MATCH'
                else:
                    plane5_chain['on_chain_matched'] = None
                    plane5_chain['status'] = 'NOT_ANCHORED'
            else:
                plane5_chain['status'] = 'NOT_ANCHORED'
        else:
            plane5_chain['status'] = 'BLOCKCHAIN_OFFLINE'
    except Exception:
        plane5_chain['status'] = 'BLOCKCHAIN_OFFLINE'

    # -------------------------------------------------------------------------
    # Overall Cryptographic Authenticity Synthesis
    # -------------------------------------------------------------------------
    if mode == 'UPLOADED_PDF':
        overall_authentic = bool(
            plane1_sig['verified'] and
            plane2_digest['verified'] and
            plane3_sync['verified'] and
            (plane5_chain['status'] != 'MISMATCH')
        )
    else:
        overall_authentic = bool(
            plane1_sig['verified'] and
            plane2_digest['verified'] and
            plane3_sync['verified'] and
            (plane4_file['status'] == 'VERIFIED_AUTHENTIC') and
            (plane5_chain['status'] != 'MISMATCH')
        )

    if is_draft_state:
        overall_authentic = False
        verdict = 'DRAFT_NOT_ISSUED'
    elif is_revoked:
        verdict = 'REVOKED'
    elif status_upper == 'SUPERSEDED':
        verdict = 'SUPERSEDED'
    elif status_upper == 'CORRECTION_REQUIRED':
        verdict = 'CORRECTION_REQUIRED'
    elif not plane1_sig['verified']:
        verdict = 'INVALID_SIGNATURE'
    elif merkle_check.get('applicable') and not merkle_check.get('valid'):
        verdict = 'MERKLE_INVALID'
    elif not plane2_digest['verified'] or (mode == 'REFERENCE' and plane4_file['status'] == 'TAMPERED'):
        verdict = 'TAMPERED'
    elif plane5_chain['status'] == 'MISMATCH':
        verdict = 'BLOCKCHAIN_MISMATCH'
    elif overall_authentic:
        verdict = 'VERIFIED_AUTHENTIC'
    else:
        verdict = 'FAILED'

    return {
        'verification_mode': mode,
        'overall_authentic': overall_authentic,
        'verdict': verdict,
        'exhibit_count': getattr(dossier, 'exhibit_count', None) or len(db_exhibits) or 1,
        'dossier_number': dossier.dossier_number,
        'lifecycle_status': dossier.status,
        'plane_1_digital_signature': plane1_sig,
        'plane_2_manifest_and_artifact': plane2_digest,
        'plane_3_database_sync': plane3_sync,
        'plane_4_physical_evidence': plane4_file,
        'plane_5_blockchain': plane5_chain
    }
