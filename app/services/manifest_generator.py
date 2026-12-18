"""
CIPHORA Canonical Manifest & Digest Generator.
Every Trace Matters.

Implements deterministic UTF-8 JSON manifest serialization and SHA-256 digest
generation for forensic court dossiers.
"""

import hashlib
import json
import unicodedata
from typing import Dict, Any, List, Optional, Tuple
from app.tz import ensure_utc_iso


MANIFEST_SCHEMA_VERSION = "1.0"
MANIFEST_SCHEMA_VERSION_MULTI = "1.1"


def _format_custody_events(custody_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministically formats and orders custody events."""
    sorted_custody = sorted(
        custody_events or [],
        key=lambda e: (e.get('event_timestamp') or '', e.get('custody_id') or 0)
    )
    return [
        {
            'custody_id': c.get('custody_id'),
            'action_type': c.get('action_type'),
            'actor_name': c.get('actor_name'),
            'source_custodian_name': c.get('source_custodian_name'),
            'destination_custodian_name': c.get('destination_custodian_name'),
            'event_timestamp': c.get('event_timestamp'),
            'transfer_status': c.get('transfer_status'),
            'integrity_status': c.get('integrity_status'),
            'notes': c.get('notes')
        }
        for c in sorted_custody
    ]


def _format_anomalies(anomalies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministically formats and orders anomalies and their reviews."""
    sorted_anomalies = sorted(anomalies or [], key=lambda a: a.get('anomaly_id') or 0)
    formatted = []
    for a in sorted_anomalies:
        sorted_reviews = sorted(a.get('reviews') or [], key=lambda r: r.get('review_id') or 0)
        formatted_reviews = [
            {
                'review_id': r.get('review_id'),
                'reviewer_name': r.get('reviewer_name'),
                'previous_status': r.get('previous_status'),
                'new_status': r.get('new_status'),
                'review_notes': r.get('review_notes'),
                'created_at': r.get('created_at')
            }
            for r in sorted_reviews
        ]
        risk = a.get('risk_score', 0.5)
        formatted.append({
            'anomaly_id': a.get('anomaly_id'),
            'anomaly_type': a.get('anomaly_type'),
            'severity': a.get('severity'),
            'risk_score': f"{float(risk):.2f}",
            'status': a.get('status'),
            'title': a.get('title'),
            'detected_at': a.get('detected_at'),
            'occurrence_count': a.get('occurrence_count', 1),
            'reviews': formatted_reviews
        })
    return formatted


def normalize_unicode(val: Any) -> Any:
    """Recursively normalizes strings to Unicode NFC form."""
    if isinstance(val, str):
        return unicodedata.normalize('NFC', val)
    elif isinstance(val, dict):
        return {unicodedata.normalize('NFC', k): normalize_unicode(v) for k, v in val.items()}
    elif isinstance(val, list):
        return [normalize_unicode(item) for item in val]
    return val


def build_canonical_manifest(
    report_id: int,
    evidence_baseline: Dict[str, Any],
    case_metadata: Dict[str, Any],
    custody_events: List[Dict[str, Any]],
    blockchain_info: Dict[str, Any],
    anomalies: List[Dict[str, Any]],
    issuing_user: str,
    issuance_timestamp_utc: Optional[str] = None,
    dossier_number: Optional[str] = None
) -> Dict[str, Any]:
    """
    Constructs a structured, complete dictionary conforming to the canonical
    CIPHORA manifest schema.
    """
    sorted_custody = _format_custody_events(custody_events)
    formatted_anomalies = _format_anomalies(anomalies)
    formatted_custody = sorted_custody

    resolved_dossier_num = dossier_number or f"EXHIBIT-{case_metadata.get('fir_no', 'CASE')}-R{report_id}"

    manifest = {
        'manifest_version': MANIFEST_SCHEMA_VERSION,
        'issuance_context': {
            'dossier_number': resolved_dossier_num,
            'generated_at': issuance_timestamp_utc,
            'issuing_user': issuing_user
        },
        'case_metadata': {
            'crime_id': case_metadata.get('crime_id'),
            'fir_no': case_metadata.get('fir_no'),
            'crime_type': case_metadata.get('crime_type'),
            'date_of_crime': str(case_metadata.get('date_of_crime')) if case_metadata.get('date_of_crime') else None,
            'station_id': case_metadata.get('station_id'),
            'station_name': case_metadata.get('station_name')
        },
        'evidence_baseline': {
            'report_id': report_id,
            'file_name': evidence_baseline.get('file_name'),
            'baseline_sha256': (evidence_baseline.get('sha256_hash') or '').lower(),
            'md5_hash': (evidence_baseline.get('md5_hash') or '').lower() if evidence_baseline.get('md5_hash') else None,
            'lab_id': evidence_baseline.get('lab_id')
        },
        'blockchain_anchor': {
            'status': blockchain_info.get('status', 'unanchored'),
            'tx_hash': blockchain_info.get('tx_hash'),
            'block_number': blockchain_info.get('block_number'),
            'contract_address': blockchain_info.get('contract_address'),
            'registered_hash': (blockchain_info.get('registered_hash') or '').lower() if blockchain_info.get('registered_hash') else None
        },
        'custody_ledger': formatted_custody,
        'anomaly_intelligence': formatted_anomalies
    }

    return normalize_unicode(manifest)


def build_exhibit_merkle_leaf(
    report_id: int,
    exhibit_code: str,
    file_name: Optional[str],
    baseline_sha256: Optional[str]
) -> str:
    """
    Constructs the deterministic canonical leaf payload string for an exhibit in a v1.1 dossier.
    RFC 6962 hashing computes SHA-256(0x00 || leaf_payload_utf8).
    """
    leaf_obj = {
        'baseline_sha256': (baseline_sha256 or '').lower(),
        'exhibit_code': str(exhibit_code),
        'file_name': file_name or '',
        'report_id': int(report_id),
    }
    normalized = normalize_unicode(leaf_obj)
    return json.dumps(normalized, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def build_multi_exhibit_manifest(
    exhibits_data: List[Dict[str, Any]],
    case_metadata: Dict[str, Any],
    issuing_user: str,
    issuance_timestamp_utc: Optional[str] = None,
    dossier_number: Optional[str] = None,
    dossier_scope: Optional[str] = None
) -> Dict[str, Any]:
    """
    Constructs a canonical multi-exhibit manifest (v1.1) bound by a strict RFC 6962 Merkle tree.

    Each entry in `exhibits_data` supports:
        report_id, file_name, sha256_hash (or baseline_sha256), md5_hash, lab_id,
        blockchain_info (dict), custody_events (list), anomalies (list)
    """
    from app.services.merkle_tree import MerkleTree, hash_leaf

    if not exhibits_data:
        raise ValueError("Cannot build multi-exhibit manifest without at least one exhibit")

    ordered_inputs = sorted(exhibits_data, key=lambda x: (int(x.get('exhibit_order') or 0), int(x.get('report_id') or 0)))
    resolved_scope = dossier_scope or ('CASE_BUNDLE' if len(ordered_inputs) > 1 else 'SINGLE_EXHIBIT')
    resolved_dossier_num = dossier_number or f"CASE-{case_metadata.get('fir_no', 'CASE')}-BUNDLE"

    prelim_exhibits = []
    leaf_payloads: List[str] = []
    aggregated_custody: List[Dict[str, Any]] = []
    seen_custody_ids = set()
    aggregated_anomalies: List[Dict[str, Any]] = []
    seen_anomaly_ids = set()

    for idx, item in enumerate(ordered_inputs):
        rep_id = int(item['report_id'])
        exhibit_order = idx + 1
        exhibit_code = item.get('exhibit_code') or f"EXH-{exhibit_order:02d}"
        file_name = item.get('file_name') or item.get('logical_filename')
        base_sha = (item.get('baseline_sha256') or item.get('sha256_hash') or '').lower()
        md5_val = (item.get('md5_hash') or '').lower() if item.get('md5_hash') else None
        bc = item.get('blockchain_info') or item.get('blockchain_anchor') or {}

        ex_custody = _format_custody_events(item.get('custody_events') or [])
        for c in ex_custody:
            cid = c.get('custody_id')
            if cid is None or cid not in seen_custody_ids:
                if cid is not None:
                    seen_custody_ids.add(cid)
                aggregated_custody.append({**c, 'report_id': rep_id, 'exhibit_code': exhibit_code})

        ex_anomalies = _format_anomalies(item.get('anomalies') or [])
        for a in ex_anomalies:
            aid = a.get('anomaly_id')
            if aid is None or aid not in seen_anomaly_ids:
                if aid is not None:
                    seen_anomaly_ids.add(aid)
                aggregated_anomalies.append({**a, 'report_id': rep_id, 'exhibit_code': exhibit_code})

        leaf_payload = build_exhibit_merkle_leaf(
            report_id=rep_id,
            exhibit_code=exhibit_code,
            file_name=file_name,
            baseline_sha256=base_sha
        )
        leaf_payloads.append(leaf_payload)

        prelim_exhibits.append({
            'exhibit_order': exhibit_order,
            'exhibit_code': exhibit_code,
            'report_id': rep_id,
            'file_name': file_name,
            'baseline_sha256': base_sha,
            'md5_hash': md5_val,
            'lab_id': item.get('lab_id'),
            'leaf_index': idx,
            'leaf_sha256': hash_leaf(leaf_payload).hex(),
            'blockchain_anchor': {
                'status': bc.get('status', 'unanchored'),
                'tx_hash': bc.get('tx_hash'),
                'block_number': bc.get('block_number'),
                'contract_address': bc.get('contract_address'),
                'registered_hash': (bc.get('registered_hash') or '').lower() if bc.get('registered_hash') else None
            },
            'custody_ledger': ex_custody,
            'anomaly_intelligence': ex_anomalies
        })

    tree = MerkleTree(leaf_payloads, algorithm='v2')
    proofs_by_exhibit: Dict[str, Any] = {}
    for idx, ex in enumerate(prelim_exhibits):
        proof = tree.get_inclusion_proof(idx)
        ex['inclusion_proof'] = proof
        proofs_by_exhibit[ex['exhibit_code']] = {
            'report_id': ex['report_id'],
            'leaf_index': idx,
            'leaf_sha256': ex['leaf_sha256'],
            'inclusion_proof': proof
        }

    primary = prelim_exhibits[0]
    manifest = {
        'manifest_version': MANIFEST_SCHEMA_VERSION_MULTI,
        'dossier_scope': resolved_scope,
        'exhibit_count': len(prelim_exhibits),
        'issuance_context': {
            'dossier_number': resolved_dossier_num,
            'generated_at': issuance_timestamp_utc,
            'issuing_user': issuing_user
        },
        'case_metadata': {
            'crime_id': case_metadata.get('crime_id'),
            'fir_no': case_metadata.get('fir_no'),
            'crime_type': case_metadata.get('crime_type'),
            'date_of_crime': str(case_metadata.get('date_of_crime')) if case_metadata.get('date_of_crime') else None,
            'station_id': case_metadata.get('station_id'),
            'station_name': case_metadata.get('station_name')
        },
        'evidence_baseline': {
            'report_id': primary['report_id'],
            'file_name': primary['file_name'],
            'baseline_sha256': primary['baseline_sha256'],
            'md5_hash': primary['md5_hash'],
            'lab_id': primary['lab_id']
        },
        'blockchain_anchor': primary['blockchain_anchor'],
        'exhibits': prelim_exhibits,
        'merkle_notarization': {
            'algorithm': 'rfc6962',
            'domain_separation': {'leaf': '0x00', 'internal': '0x01'},
            'merkle_root': tree.root_hex,
            'leaf_count': len(prelim_exhibits),
            'proofs_by_exhibit': proofs_by_exhibit
        },
        'custody_ledger': sorted(aggregated_custody, key=lambda e: (e.get('event_timestamp') or '', e.get('custody_id') or 0)),
        'anomaly_intelligence': sorted(aggregated_anomalies, key=lambda a: (a.get('anomaly_id') or 0, a.get('report_id') or 0))
    }

    return normalize_unicode(manifest)


def verify_manifest_exhibit_merkle_proofs(manifest_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Recomputes every exhibit RFC 6962 leaf hash and verifies every inclusion proof against
    manifest['merkle_notarization']['merkle_root']. Returns summary dict with 'valid': bool.
    """
    from app.services.merkle_tree import MerkleTree, hash_leaf

    merkle_sec = manifest_dict.get('merkle_notarization') or {}
    exhibits = manifest_dict.get('exhibits') or []
    expected_root = merkle_sec.get('merkle_root')

    if not exhibits and not merkle_sec:
        return {'applicable': False, 'valid': True, 'checked': 0, 'failures': [], 'merkle_root': None}

    if not expected_root or not exhibits:
        return {'applicable': True, 'valid': False, 'checked': 0, 'failures': ['Missing merkle_root or exhibits list'], 'merkle_root': expected_root}

    failures: List[str] = []
    leaf_payloads: List[str] = []

    for idx, ex in enumerate(exhibits):
        ex_code = ex.get('exhibit_code') or f"EXH-{idx + 1:02d}"
        rep_id = ex.get('report_id')
        if rep_id is None:
            failures.append(f"{ex_code}: missing report_id")
            continue

        leaf_payload = build_exhibit_merkle_leaf(
            report_id=rep_id,
            exhibit_code=ex_code,
            file_name=ex.get('file_name'),
            baseline_sha256=ex.get('baseline_sha256')
        )
        leaf_payloads.append(leaf_payload)

        computed_leaf_sha = hash_leaf(leaf_payload).hex()
        recorded_leaf_sha = (ex.get('leaf_sha256') or '').lower()
        if recorded_leaf_sha and computed_leaf_sha != recorded_leaf_sha:
            failures.append(f"{ex_code}: leaf_sha256 mismatch")

        proof = ex.get('inclusion_proof')
        if proof is None:
            proof = (merkle_sec.get('proofs_by_exhibit') or {}).get(ex_code, {}).get('inclusion_proof')

        if not MerkleTree.verify_inclusion_proof(leaf_payload, proof, expected_root):
            failures.append(f"{ex_code}: invalid RFC 6962 inclusion proof")

    # Full tree root consistency check
    if len(leaf_payloads) == len(exhibits) and leaf_payloads:
        recomputed_root = MerkleTree(leaf_payloads, algorithm='v2').root_hex
        if recomputed_root != expected_root.lower():
            failures.append("merkle_root does not match recomputed strict RFC 6962 tree root")

    return {
        'applicable': True,
        'valid': len(failures) == 0,
        'checked': len(exhibits),
        'merkle_root': expected_root,
        'algorithm': merkle_sec.get('algorithm', 'rfc6962'),
        'failures': failures
    }


def serialize_canonical_manifest(manifest_dict: Dict[str, Any]) -> Tuple[str, bytes, str]:
    """
    Serializes manifest to deterministic JSON and computes SHA-256 digest.

    Returns:
        (canonical_json_str, canonical_utf8_bytes, sha256_digest_hex)
    """
    normalized = normalize_unicode(manifest_dict)
    # separators=(',', ':') removes whitespace, sort_keys=True ensures key order
    canonical_json_str = json.dumps(
        normalized,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False
    )
    canonical_bytes = canonical_json_str.encode('utf-8')
    sha256_digest = hashlib.sha256(canonical_bytes).hexdigest()
    return canonical_json_str, canonical_bytes, sha256_digest
