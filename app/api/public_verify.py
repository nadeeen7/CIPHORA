"""
CIPHORA Public Judicial Verification REST API.
Every Trace Matters.

Provides unauthenticated public endpoints for judicial authorities, court clerks,
defense counsel, and independent forensic auditors to verify the cryptographic
authenticity of forensic dossiers and exhibits.
Enforces strict PII redaction, decoupled verification modes, and rate limiting.
"""

import os
import re
import logging
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, make_response, current_app

from app.database import db_session
from app.models.dossier import ForensicDossier, DRAFT_DOSSIER_STATUSES
from app.services.public_reference import (
    generate_public_reference,
    validate_public_reference
)
from app.services.public_serialization import serialize_public_dossier_dict
from app.services.public_verification import (
    extract_pdf_manifest_metadata,
    execute_public_5plane_verification,
    MAX_PDF_UPLOAD_BYTES
)
from app.services.judicial_certificate import generate_judicial_certificate_pdf
from app.services.rate_limiter import check_rate_limit, parse_rate_limit
from app.blockchain import BlockchainHelper
from app.config import Config

public_verify_api = Blueprint('public_verify', __name__)


def _check_rate_limit(key_prefix: str, max_requests: int, window_seconds: int = 60):
    """Delegates public verification limits to the shared multi-worker rate limiter."""
    allowed, retry_after, _ = check_rate_limit(f"public_{key_prefix}", max_requests, window_seconds)
    return allowed, retry_after


def _get_lookup_rate_limit() -> int:
    val = current_app.config.get('CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT') or os.environ.get('CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT', '30')
    max_req, _ = parse_rate_limit(str(val), 30, 60)
    return max_req


def _get_upload_rate_limit() -> int:
    val = current_app.config.get('CIPHORA_PUBLIC_UPLOAD_RATE_LIMIT') or os.environ.get('CIPHORA_PUBLIC_UPLOAD_RATE_LIMIT', '10')
    max_req, _ = parse_rate_limit(str(val), 10, 60)
    return max_req


# ===========================================================================
# Endpoints
# ===========================================================================

@public_verify_api.route('/ledger-status', methods=['GET'])
def get_public_ledger_status():
    """
    Returns read-only blockchain ledger reachability and IST sync timestamp
    without exposing internal RPC URLs, contract details, or credentials.
    """
    allowed, retry_after = _check_rate_limit('ledger_status', _get_lookup_rate_limit())
    if not allowed:
        resp = jsonify({
            'error': 'Public ledger status rate limit exceeded. Please retry later.',
            'error_code': 'RATE_LIMIT_EXCEEDED'
        })
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    connected = False
    try:
        bc = BlockchainHelper()
        details = bc.get_health_details(use_cache=True)
        connected = bool(details.get('connected'))
    except Exception:
        connected = False

    return jsonify({
        'connected': connected,
        'status': 'online' if connected else 'offline',
        'checked_at_utc': datetime.now(timezone.utc).isoformat()
    }), 200


@public_verify_api.route('/dossiers/<path:dossier_number>/verify', methods=['GET'])
@public_verify_api.route('/verify/reference/<path:dossier_number>', methods=['GET'])
@public_verify_api.route('/reference/<path:dossier_number>', methods=['GET'])
def verify_dossier_by_number(dossier_number):
    """
    Public judicial inquiry for a registered court dossier by its unique dossier number.
    Executes decoupled 5-plane verification (Mode B - Reference Verification).
    Returns sanitized Option A Judicial Disclosure with embedded signed QR reference.
    """
    allowed, retry_after = _check_rate_limit('lookup', _get_lookup_rate_limit())
    if not allowed:
        resp = jsonify({
            'error': 'Public verification lookup rate limit exceeded. Please retry later.',
            'error_code': 'RATE_LIMIT_EXCEEDED'
        })
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    raw_num = str(dossier_number or '').strip()
    if not raw_num or len(raw_num) > 100 or '..' in raw_num or not re.fullmatch(r'[A-Za-z0-9_\-\s/]+', raw_num):
        return jsonify({
            'error': 'Invalid dossier reference format.',
            'error_code': 'INVALID_REFERENCE'
        }), 400

    clean_dossier_num = raw_num.split('/')[-1].replace(' ', '-')
    if not clean_dossier_num or len(clean_dossier_num) < 3:
        return jsonify({
            'error': 'Dossier reference cannot be empty.',
            'error_code': 'INVALID_REFERENCE'
        }), 400

    upload_folder = current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)

    public_dict = None
    try:
        with db_session() as session:
            dossier = session.query(ForensicDossier).filter_by(dossier_number=clean_dossier_num).first()
            if dossier and (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
                dossier = None
            if dossier:
                verification_res = execute_public_5plane_verification(
                    dossier=dossier,
                    session=session,
                    mode='REFERENCE',
                    upload_folder=upload_folder
                )
                qr_ref = generate_public_reference(dossier.dossier_number, dossier.manifest_sha256)
                public_dict = serialize_public_dossier_dict(
                    dossier=dossier,
                    verification_summary=verification_res,
                    public_reference=qr_ref
                )
    except Exception as db_err:
        current_app.logger.error(f"Public dossier verification storage failure for '{clean_dossier_num}': {db_err}")
        return jsonify({
            'error': 'Public verification registry is temporarily unavailable.',
            'error_code': 'STORAGE_UNAVAILABLE'
        }), 503

    if not public_dict:
        return jsonify({
            'error': f"Forensic dossier '{clean_dossier_num}' was not found in the official registry.",
            'error_code': 'DOSSIER_NOT_FOUND'
        }), 404

    return jsonify(public_dict), 200


@public_verify_api.route('/verify/<path:public_reference>', methods=['GET'])
def verify_by_public_reference(public_reference):
    """
    Public judicial verification using a signed, unguessable HMAC QR reference token.
    Validates HMAC integrity in constant time and checks expiration.
    Returns sanitized Option A Judicial Disclosure.
    """
    allowed, retry_after = _check_rate_limit('lookup', _get_lookup_rate_limit())
    if not allowed:
        resp = jsonify({
            'error': 'Public verification rate limit exceeded. Please retry later.',
            'error_code': 'RATE_LIMIT_EXCEEDED'
        })
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    # Validate reference token
    is_valid, payload, reason = validate_public_reference(public_reference)
    if not is_valid:
        if reason == 'EXPIRED_REFERENCE':
            return jsonify({
                'error': 'The submitted public verification reference has expired.',
                'error_code': 'EXPIRED_REFERENCE'
            }), 410
        return jsonify({
            'error': 'Invalid or tampered public verification reference.',
            'error_code': 'INVALID_REFERENCE',
            'detail': reason
        }), 400

    dossier_number = payload['dossier_number']
    claimed_manifest_sha = payload['manifest_sha256']
    upload_folder = current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_number).first()
        if not dossier or (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': f"Forensic dossier '{dossier_number}' referenced in token was not found in registry.",
                'error_code': 'DOSSIER_NOT_FOUND'
            }), 404

        # Cross-verify manifest digest from token against registry
        if claimed_manifest_sha and dossier.manifest_sha256.lower() != claimed_manifest_sha.lower():
            return jsonify({
                'error': 'Cryptographic digest mismatch between public reference and registry record.',
                'error_code': 'DIGEST_MISMATCH'
            }), 409

        verification_res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='REFERENCE',
            upload_folder=upload_folder
        )

        public_dict = serialize_public_dossier_dict(
            dossier=dossier,
            verification_summary=verification_res,
            public_reference=public_reference
        )

        return jsonify(public_dict), 200


@public_verify_api.route('/dossiers/verify-upload', methods=['POST'])
def verify_uploaded_exhibit():
    """
    Verifies a submitted PDF court exhibit in memory.
    Executes Mode A Decoupled Verification: Plane 4 strictly returns ORIGINAL_FILE_NOT_CHECKED.
    Verifies embedded manifest, digital signature, and PDF byte integrity.
    """
    allowed, retry_after = _check_rate_limit('upload', _get_upload_rate_limit())
    if not allowed:
        resp = jsonify({
            'error': 'Exhibit upload verification rate limit exceeded. Please retry later.',
            'error_code': 'RATE_LIMIT_EXCEEDED'
        })
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    # Enforce pre-flight Content-Length check to reject oversized payloads before buffering
    if request.content_length and request.content_length > MAX_PDF_UPLOAD_BYTES:
        return jsonify({
            'error': f'Submitted exhibit exceeds maximum size limit of {MAX_PDF_UPLOAD_BYTES // (1024 * 1024)} MB.',
            'error_code': 'PAYLOAD_TOO_LARGE'
        }), 413

    # Retrieve uploaded binary payload with bounded read length
    pdf_bytes = None
    if 'file' in request.files:
        pdf_bytes = request.files['file'].read(MAX_PDF_UPLOAD_BYTES + 1)
    elif 'pdf' in request.files:
        pdf_bytes = request.files['pdf'].read(MAX_PDF_UPLOAD_BYTES + 1)
    else:
        pdf_bytes = request.get_data()

    if not pdf_bytes:
        return jsonify({
            'error': 'No file payload provided for exhibit verification.',
            'error_code': 'MISSING_FILE'
        }), 400

    if len(pdf_bytes) > MAX_PDF_UPLOAD_BYTES:
        return jsonify({
            'error': f'Submitted exhibit exceeds maximum size limit of {MAX_PDF_UPLOAD_BYTES // (1024 * 1024)} MB.',
            'error_code': 'PAYLOAD_TOO_LARGE'
        }), 413

    # Extract metadata and validate PDF format
    meta = extract_pdf_manifest_metadata(pdf_bytes)
    if not meta['is_valid_pdf']:
        return jsonify({
            'error': meta['error'] or 'Invalid PDF document',
            'error_code': 'INVALID_PDF'
        }), 400
    if meta.get('is_certificate_not_dossier'):
        return jsonify({
            'error': meta['error'] or 'Verification Certificate cannot be verified as a Court Dossier PDF.',
            'error_code': 'INVALID_DOCUMENT_TYPE'
        }), 422

    submitted_pdf_sha = meta['pdf_sha256']
    extracted_dossier_num = meta['dossier_number']
    param_dossier_num = request.form.get('dossier_number') or request.args.get('dossier_number')

    target_dossier_number = extracted_dossier_num or (param_dossier_num.strip() if param_dossier_num else None)

    upload_folder = current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)

    with db_session() as session:
        dossier = None
        # 1. Lookup by exact PDF SHA-256
        dossier = session.query(ForensicDossier).filter_by(pdf_sha256=submitted_pdf_sha).first()

        # 2. If not matched by exact SHA-256, lookup by dossier number to detect tampered exhibits
        if not dossier and target_dossier_number:
            dossier = session.query(ForensicDossier).filter_by(dossier_number=target_dossier_number).first()

        if not dossier or (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': 'The uploaded PDF exhibit could not be matched to any registered court dossier.',
                'error_code': 'UNKNOWN_EXHIBIT',
                'submitted_pdf_sha256': submitted_pdf_sha
            }), 404

        # Execute Mode A Decoupled Verification
        verification_res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='UPLOADED_PDF',
            uploaded_pdf_bytes=pdf_bytes,
            upload_folder=upload_folder
        )

        qr_ref = generate_public_reference(dossier.dossier_number, dossier.manifest_sha256)

        public_dict = serialize_public_dossier_dict(
            dossier=dossier,
            verification_summary=verification_res,
            public_reference=qr_ref
        )
        public_dict['submitted_pdf_sha256'] = submitted_pdf_sha

        return jsonify(public_dict), 200


@public_verify_api.route('/dossiers/<path:dossier_number>/certificate', methods=['GET', 'POST'])
@public_verify_api.route('/verify/reference/<path:dossier_number>/certificate', methods=['GET', 'POST'])
@public_verify_api.route('/verify/<path:dossier_number>/certificate', methods=['GET', 'POST'])
@public_verify_api.route('/reference/<path:dossier_number>/certificate', methods=['GET', 'POST'])
def download_verification_certificate(dossier_number):
    """
    Generates and streams the official 'CIPHORA Cryptographic Verification Certificate' PDF.
    Accurately reflects verification verdict (VERIFIED, REVOKED, or FAILED).
    Never issues an unqualified positive certificate for revoked or mismatched exhibits.
    """
    allowed, retry_after = _check_rate_limit('lookup', _get_lookup_rate_limit())
    if not allowed:
        resp = jsonify({
            'error': 'Certificate generation rate limit exceeded. Please retry later.',
            'error_code': 'RATE_LIMIT_EXCEEDED'
        })
        resp.headers['Retry-After'] = str(retry_after)
        return resp, 429

    raw_num = str(dossier_number or '').strip()
    if not raw_num or len(raw_num) > 100 or '..' in raw_num or not re.fullmatch(r'[A-Za-z0-9_\-\s/]+', raw_num):
        return jsonify({
            'error': 'Invalid dossier reference format.',
            'error_code': 'INVALID_REFERENCE'
        }), 400

    clean_dossier_num = raw_num.split('/')[-1].replace(' ', '-')
    upload_folder = current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)

    verification_res = None
    public_dict = None

    try:
        with db_session() as session:
            dossier = session.query(ForensicDossier).filter_by(dossier_number=clean_dossier_num).first()
            if dossier and (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
                dossier = None
            if dossier:
                verification_res = execute_public_5plane_verification(
                    dossier=dossier,
                    session=session,
                    mode='REFERENCE',
                    upload_folder=upload_folder
                )
                qr_ref = generate_public_reference(dossier.dossier_number, dossier.manifest_sha256)
                public_dict = serialize_public_dossier_dict(
                    dossier=dossier,
                    verification_summary=verification_res,
                    public_reference=qr_ref
                )
    except Exception as db_err:
        current_app.logger.error(f"Certificate generation storage failure for '{clean_dossier_num}': {db_err}")
        return jsonify({
            'error': 'Public verification registry is temporarily unavailable.',
            'error_code': 'STORAGE_UNAVAILABLE'
        }), 503

    if not public_dict:
        return jsonify({
            'error': f"Forensic dossier '{clean_dossier_num}' was not found in registry.",
            'error_code': 'DOSSIER_NOT_FOUND'
        }), 404

    # Generate official certificate PDF
    cert_pdf_bytes = generate_judicial_certificate_pdf(
        public_dossier=public_dict,
        verification_results=verification_res or {}
    )

    verdict = "VERIFIED" if (verification_res and verification_res.get('overall_authentic')) else (
        "REVOKED" if public_dict.get('is_revoked') else "FAILED"
    )

    safe_filename = f"CIPHORA_Certificate_{clean_dossier_num.replace('/', '_').replace(' ', '_')}.pdf"
    response = make_response(cert_pdf_bytes)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'attachment; filename="{safe_filename}"'
    response.headers['X-CIPHORA-Verdict'] = verdict
    response.headers['X-CIPHORA-Dossier-Number'] = clean_dossier_num
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'

    return response
