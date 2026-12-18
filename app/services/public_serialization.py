"""
CIPHORA Public Serialization & PII Redaction Service.
Every Trace Matters.

Implements Option A Standard Judicial Disclosure for external judicial verification.
Redacts internal database primary keys, officer credentials, investigator PII,
and server filesystem paths while preserving full evidentiary and cryptographic proof.
"""

from typing import Dict, Any, Optional
from app.models.dossier import ForensicDossier


def serialize_public_dossier_dict(
    dossier: ForensicDossier,
    verification_summary: Optional[Dict[str, Any]] = None,
    public_reference: Optional[str] = None
) -> Dict[str, Any]:
    """
    Constructs a sanitized, PII-redacted dictionary for public judicial presentation.

    Strict Exclusions:
        - dossier_id, report_id, crime_id, station_id, generated_by_id, revoked_by_id
        - pdf_file_path and all server directory paths
        - Officer personal contact info or internal employee IDs
        - Raw private evidence download URLs

    Permitted Inclusions (Option A Judicial Disclosure):
        - dossier_number
        - case_fir_no, crime_offense
        - issuing_institution
        - issuance_timestamp_utc
        - status (ACTIVE, SUPERSEDED, REVOKED)
        - cryptographic_attestation (algorithm, key_id, fingerprint, manifest_sha256, pdf_sha256)
        - evidence_exhibit (logical_filename, baseline_sha256)
        - blockchain_anchor (status, contract_address, tx_hash, block_number)
        - verification_summary (if provided)
        - public_reference (if provided)
    """
    manifest_dict = dossier.get_manifest_dict()
    case_meta = manifest_dict.get('case_metadata', {})
    evidence_base = manifest_dict.get('evidence_baseline', {})
    bc_info = manifest_dict.get('blockchain_anchor', {})
    issuance_ctx = manifest_dict.get('issuance_context', {})

    # Institutional Attribution (Redacts personal names and employee IDs)
    institution = (
        case_meta.get('station_name') or
        (dossier.station.station_name if dossier.station else None) or
        "CIPHORA Authorized Forensic Unit"
    )

    # Format FIR & Offense
    fir_no = case_meta.get('fir_no') or (dossier.crime.fir_no if dossier.crime else "N/A")
    crime_type = case_meta.get('crime_type') or (dossier.crime.crime_type if dossier.crime else "N/A")

    # Cryptographic attestation metadata
    attestation = {
        'signing_algorithm': dossier.signing_algorithm or 'Ed25519',
        'signing_key_id': dossier.signing_key_id,
        'public_key_fingerprint': dossier.public_key_fingerprint,
        'manifest_sha256': dossier.manifest_sha256,
        'pdf_sha256': dossier.pdf_sha256,
        'has_signature': bool(dossier.signature_hex)
    }

    # Evidence exhibit identification (supports multi-exhibit CASE_BUNDLE & legacy SINGLE_EXHIBIT)
    manifest_exhibits = manifest_dict.get('exhibits') or []
    db_exhibits = list(getattr(dossier, 'exhibits', None) or [])
    merkle_sec = manifest_dict.get('merkle_notarization') or {}

    public_exhibits = []
    if db_exhibits:
        for ex in db_exhibits:
            public_exhibits.append({
                'exhibit_order': ex.exhibit_order,
                'exhibit_code': ex.exhibit_code,
                'logical_filename': ex.logical_filename,
                'baseline_sha256': ex.baseline_sha256,
                'md5_hash': ex.md5_hash,
                'leaf_index': ex.leaf_index,
                'leaf_sha256': ex.leaf_sha256,
                'inclusion_proof': ex.get_inclusion_proof(),
                'blockchain_status': ex.blockchain_status,
                'blockchain_tx_hash': ex.blockchain_tx_hash,
                'blockchain_block_number': ex.blockchain_block_number,
            })
    elif manifest_exhibits:
        for ex in manifest_exhibits:
            bc = ex.get('blockchain_anchor') or {}
            public_exhibits.append({
                'exhibit_order': ex.get('exhibit_order'),
                'exhibit_code': ex.get('exhibit_code'),
                'logical_filename': ex.get('file_name'),
                'baseline_sha256': ex.get('baseline_sha256'),
                'md5_hash': ex.get('md5_hash'),
                'leaf_index': ex.get('leaf_index'),
                'leaf_sha256': ex.get('leaf_sha256'),
                'inclusion_proof': ex.get('inclusion_proof') or [],
                'blockchain_status': bc.get('status', 'unanchored'),
                'blockchain_tx_hash': bc.get('tx_hash'),
                'blockchain_block_number': bc.get('block_number'),
            })
    else:
        primary_fn = evidence_base.get('file_name') or (dossier.report.file_name if dossier.report else "N/A")
        primary_sha = evidence_base.get('baseline_sha256') or (dossier.report.sha256_hash if dossier.report else None)
        public_exhibits.append({
            'exhibit_order': 1,
            'exhibit_code': 'EXH-01',
            'logical_filename': primary_fn,
            'baseline_sha256': primary_sha,
            'md5_hash': evidence_base.get('md5_hash'),
            'leaf_index': 0,
            'leaf_sha256': None,
            'inclusion_proof': [],
            'blockchain_status': bc_info.get('status', 'unanchored'),
            'blockchain_tx_hash': bc_info.get('tx_hash'),
            'blockchain_block_number': bc_info.get('block_number'),
        })

    primary_exhibit = public_exhibits[0] if public_exhibits else {}
    evidence_exhibit = {
        'logical_filename': evidence_base.get('file_name') or primary_exhibit.get('logical_filename') or "N/A",
        'baseline_sha256': evidence_base.get('baseline_sha256') or primary_exhibit.get('baseline_sha256')
    }

    # Blockchain ledger proof
    blockchain_anchor = {
        'status': bc_info.get('status', 'unanchored'),
        'contract_address': bc_info.get('contract_address'),
        'transaction_hash': bc_info.get('tx_hash'),
        'block_number': bc_info.get('block_number'),
        'registered_hash': bc_info.get('registered_hash')
    }

    merkle_attestation = {
        'algorithm': dossier.merkle_algorithm or merkle_sec.get('algorithm') or 'rfc6962',
        'merkle_root': dossier.merkle_root or merkle_sec.get('merkle_root'),
        'leaf_count': merkle_sec.get('leaf_count') or (len(public_exhibits) if (dossier.merkle_root or merkle_sec.get('merkle_root')) else 0),
    }

    sanitized_custody = [
        {
            'custody_sequence': c.get('custody_id'),
            'exhibit_code': c.get('exhibit_code'),
            'event_timestamp': c.get('event_timestamp'),
            'action_type': c.get('action_type'),
            'transfer_status': c.get('transfer_status'),
            'integrity_status': c.get('integrity_status'),
        }
        for c in (manifest_dict.get('custody_ledger') or [])
    ]

    is_revoked = (dossier.status == 'REVOKED')
    revoked_at_iso = dossier.revoked_at.isoformat() if (is_revoked and dossier.revoked_at) else None
    lifecycle_meta = dossier.get_lifecycle_meta() if hasattr(dossier, 'get_lifecycle_meta') else {}
    superseded_by_num = None
    try:
        if getattr(dossier, 'superseded_by', None):
            superseded_by_num = dossier.superseded_by.dossier_number
    except Exception:
        superseded_by_num = None

    # Construct clean public disclosure
    public_dict = {
        'dossier_number': dossier.dossier_number,
        'dossier_scope': getattr(dossier, 'dossier_scope', None) or manifest_dict.get('dossier_scope') or 'SINGLE_EXHIBIT',
        'exhibit_count': getattr(dossier, 'exhibit_count', None) or len(public_exhibits) or 1,
        'version': lifecycle_meta.get('version', 1),
        'issued_at': lifecycle_meta.get('issued_at') or issuance_ctx.get('generated_at') or (dossier.generated_at.isoformat() if dossier.generated_at else None),
        'superseded_by_dossier_number': superseded_by_num,
        'case_fir_no': fir_no,
        'crime_offense': crime_type,
        'issuing_institution': institution,
        'issuance_timestamp_utc': issuance_ctx.get('generated_at') or (dossier.generated_at.isoformat() if dossier.generated_at else None),
        'status': dossier.status,
        'is_revoked': is_revoked,
        'revoked_at': revoked_at_iso,
        'revocation_reason': dossier.revocation_reason if is_revoked else None,
        'cryptographic_attestation': attestation,
        'merkle_attestation': merkle_attestation,
        'evidence_exhibit': evidence_exhibit,
        'exhibits': public_exhibits,
        'custody_timeline': sanitized_custody,
        'blockchain_anchor': blockchain_anchor
    }

    if public_reference:
        public_dict['public_reference'] = public_reference

    if verification_summary:
        public_dict['verification_summary'] = verification_summary

    return public_dict


def redact_manifest_for_public(manifest_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Returns a copy of the canonical manifest with all internal user identifiers,
    reviewer names, and local server details sanitized.
    """
    sanitized = {
        'manifest_version': manifest_dict.get('manifest_version', '1.0'),
        'dossier_scope': manifest_dict.get('dossier_scope', 'SINGLE_EXHIBIT'),
        'exhibit_count': manifest_dict.get('exhibit_count', len(manifest_dict.get('exhibits') or []) or 1),
        'issuance_context': {
            'dossier_number': manifest_dict.get('issuance_context', {}).get('dossier_number'),
            'generated_at': manifest_dict.get('issuance_context', {}).get('generated_at'),
            'issuing_institution': manifest_dict.get('case_metadata', {}).get('station_name', 'Authorized Forensic Agency')
        },
        'case_metadata': {
            'fir_no': manifest_dict.get('case_metadata', {}).get('fir_no'),
            'crime_type': manifest_dict.get('case_metadata', {}).get('crime_type'),
            'station_name': manifest_dict.get('case_metadata', {}).get('station_name')
        },
        'evidence_baseline': {
            'file_name': manifest_dict.get('evidence_baseline', {}).get('file_name'),
            'baseline_sha256': manifest_dict.get('evidence_baseline', {}).get('baseline_sha256'),
            'md5_hash': manifest_dict.get('evidence_baseline', {}).get('md5_hash')
        },
        'exhibits': [
            {
                'exhibit_order': ex.get('exhibit_order'),
                'exhibit_code': ex.get('exhibit_code'),
                'file_name': ex.get('file_name'),
                'baseline_sha256': ex.get('baseline_sha256'),
                'md5_hash': ex.get('md5_hash'),
                'leaf_index': ex.get('leaf_index'),
                'leaf_sha256': ex.get('leaf_sha256'),
                'inclusion_proof': ex.get('inclusion_proof') or [],
                'blockchain_anchor': ex.get('blockchain_anchor', {}),
            }
            for ex in (manifest_dict.get('exhibits') or [])
        ],
        'merkle_notarization': manifest_dict.get('merkle_notarization'),
        'blockchain_anchor': manifest_dict.get('blockchain_anchor', {})
    }

    # Redact chain of custody records to preserve privacy of officers while showing audit continuity
    custody_events = manifest_dict.get('custody_ledger', [])
    sanitized_custody = []
    for c in custody_events:
        sanitized_custody.append({
            'custody_sequence': c.get('custody_id'),
            'event_timestamp': c.get('event_timestamp'),
            'action_type': c.get('action_type'),
            'transfer_status': c.get('transfer_status'),
            'integrity_status': c.get('integrity_status')
        })
    sanitized['custody_ledger'] = sanitized_custody

    # Anomaly intelligence summary (without internal investigator notes)
    anomalies = manifest_dict.get('anomaly_intelligence', [])
    sanitized_anomalies = []
    for a in anomalies:
        sanitized_anomalies.append({
            'anomaly_type': a.get('anomaly_type'),
            'severity': a.get('severity'),
            'risk_score': a.get('risk_score'),
            'status': a.get('status'),
            'detected_at': a.get('detected_at')
        })
    sanitized['anomaly_intelligence'] = sanitized_anomalies

    return sanitized


# Option A Standard Judicial Disclosure alias
serialize_dossier_option_a = serialize_public_dossier_dict

