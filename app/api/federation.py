"""
CIPHORA Federation, Remote Audit & Legal Export REST API Blueprint.
Every Trace Matters.

Provides REST endpoints for:
- Cross-jurisdictional agency directory & signed requests
- Authenticated remote audit verification & signed receipts
- RFC 6962 Merkle-tree batch notarization & inclusion proof audits
- NIST OSAC-aligned standardized JSON-LD legal exhibit export & verification
"""

import logging
from flask import Blueprint, request, jsonify

from app.database import db_session
from app.models.dossier import ForensicDossier
from app.models.custody import ChainOfCustody
from app.models.audit import AuditLog
from app.api.middleware import jwt_required
from app.services.federation_protocol import (
    FederationAgencyRegistry,
    FederationProtocolService,
    FederationError,
    AgencyUnauthorizedError,
    InvalidFederationSignatureError,
    ReplayAttackError
)
from app.services.remote_audit import RemoteAuditService
from app.services.merkle_tree import MerkleNotarizationService, MerkleTree
from app.services.legal_export import LegalExhibitExportService
from app.services.kms import get_kms_provider
from app.services.rate_limiter import enforce_rate_limit, get_trusted_client_ip

logger = logging.getLogger(__name__)

federation_api = Blueprint('federation_api', __name__)

# Singletons for services
_agency_registry = FederationAgencyRegistry()
_federation_service = FederationProtocolService(registry=_agency_registry)
_remote_audit_service = RemoteAuditService(agency_registry=_agency_registry)
_merkle_service = MerkleNotarizationService()
_export_service = LegalExhibitExportService()


@federation_api.route('/agencies', methods=['GET'])
def list_federation_agencies():
    """Lists registered forensic federation agencies and their public verification attributes."""
    agencies = _agency_registry.list_agencies()
    return jsonify({
        'status': 'success',
        'count': len(agencies),
        'agencies': agencies
    }), 200


@federation_api.route('/requests', methods=['POST'])
def create_or_submit_request():
    """
    Submits a signed federation evidence request.
    Can be an incoming signed request from an external peer agency,
    or initiated by an authenticated internal user.
    """
    data = request.get_json(silent=True) or {}
    client_ip = get_trusted_client_ip()

    ip_limited = enforce_rate_limit(
        'federation_ip',
        'CIPHORA_FEDERATION_IP_RATE_LIMIT',
        '30/60',
        identifier=client_ip,
        message='Too many federation requests from this address. Please wait before retrying.',
    )
    if ip_limited:
        return ip_limited

    # If payload is an incoming signed packet:
    if 'payload' in data and 'sender_signature_hex' in data:
        claimed_agency = ((data.get('payload') or {}).get('sender_agency_id') or 'anon') if isinstance(data.get('payload'), dict) else 'anon'
        ext_limited = enforce_rate_limit(
            'federation_external_req',
            'CIPHORA_FEDERATION_RATE_LIMIT',
            '20/60',
            identifier=f"{client_ip}:{claimed_agency}",
            message='Too many external federation requests. Please wait before retrying.',
        )
        if ext_limited:
            return ext_limited
        try:
            verified_rec = _federation_service.submit_and_verify_incoming_request(data)
            return jsonify({
                'status': 'submitted',
                'message': 'Federation request verified and queued for review',
                'request': verified_rec
            }), 201
        except AgencyUnauthorizedError as e:
            return jsonify({'error': str(e), 'code': 'AGENCY_UNAUTHORIZED'}), 403
        except (InvalidFederationSignatureError, ReplayAttackError, FederationError) as e:
            return jsonify({'error': str(e), 'code': 'INVALID_REQUEST'}), 400

    # Otherwise: internal user initiation requires valid, active JWT + Police/Admin role
    from flask import current_app
    import jwt as pyjwt
    from app.config import get_jwt_secret
    from app.db import DBConnection
    from app.tz import utc_now_naive
    import datetime as _dt

    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return jsonify({'error': 'Authentication required for internal federation requests'}), 401
    token = auth_header.split(' ', 1)[1].strip()
    try:
        user_payload = pyjwt.decode(token, get_jwt_secret(current_app), algorithms=['HS256'])
    except Exception:
        return jsonify({'error': 'Invalid or expired authentication token'}), 401

    login_id = user_payload.get('login_id')
    if not login_id:
        return jsonify({'error': 'Invalid token identity'}), 401

    db = DBConnection()
    user_row = db.execute_query("SELECT login_id, user_name, type, status FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not user_row:
        return jsonify({'error': 'Account not found'}), 401
    if user_row.get('status') in ('deactivated', 'rejected', 'pending'):
        return jsonify({'error': 'Your account is suspended or pending approval.'}), 403
    sess_row = db.execute_query("SELECT expires_at FROM sessions WHERE token = %s", (token,), fetchone=True)
    if sess_row and sess_row.get('expires_at'):
        exp_dt = sess_row['expires_at']
        if isinstance(exp_dt, str):
            try:
                exp_dt = _dt.datetime.fromisoformat(exp_dt)
            except Exception:
                exp_dt = None
        if isinstance(exp_dt, _dt.datetime):
            if exp_dt.tzinfo is not None:
                exp_dt = exp_dt.astimezone(_dt.timezone.utc).replace(tzinfo=None)
            if utc_now_naive() > exp_dt:
                return jsonify({'error': 'Session expired. Please log in again.'}), 401

    effective_role = user_row.get('type') or user_payload.get('role')
    if effective_role not in ('admin', 'police'):
        return jsonify({'error': 'Unauthorized role for internal federation request creation'}), 403

    int_limited = enforce_rate_limit(
        'federation_internal_req',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{client_ip}:user:{login_id}",
        actor_login_id=login_id,
        message='Too many federation requests created by this account. Please wait before retrying.',
    )
    if int_limited:
        return int_limited

    sender_agency = data.get('sender_agency_id') or "CIPHORA-PRIMARY"
    target_agency = data.get('target_agency_id')
    dossier_number = data.get('dossier_number')
    purpose = data.get('purpose')
    transfer_mode = data.get('transfer_mode', 'DOSSIER_EXHIBIT')

    if not target_agency or not dossier_number or not purpose:
        return jsonify({'error': 'Missing required fields: target_agency_id, dossier_number, purpose'}), 400

    req = _federation_service.create_federation_request(
        sender_agency_id=sender_agency,
        target_agency_id=target_agency,
        dossier_number=dossier_number,
        purpose=purpose,
        transfer_mode=transfer_mode
    )

    return jsonify({
        'status': 'created',
        'request': req
    }), 201


@federation_api.route('/requests', methods=['GET'])
@jwt_required()
def list_federation_requests():
    """Lists federation requests, optionally filtered by agency."""
    role = getattr(request, 'user', {}).get('role')
    if role not in ('admin', 'police', 'hospital', 'lab'):
        return jsonify({'error': 'Unauthorized role for federation requests'}), 403
    agency_id = request.args.get('agency_id')
    reqs = _federation_service.list_requests(agency_id=agency_id)
    return jsonify({
        'status': 'success',
        'count': len(reqs),
        'requests': reqs
    }), 200


@federation_api.route('/requests/<request_id>', methods=['GET'])
@jwt_required()
def get_federation_request(request_id):
    """Retrieves a single federation request."""
    role = getattr(request, 'user', {}).get('role')
    if role not in ('admin', 'police', 'hospital', 'lab'):
        return jsonify({'error': 'Unauthorized role for federation request access'}), 403
    req = _federation_service.get_request(request_id)
    if not req:
        return jsonify({'error': f"Request '{request_id}' not found"}), 404
    return jsonify({
        'status': 'success',
        'request': req
    }), 200


@federation_api.route('/requests/<request_id>/approve', methods=['POST'])
@jwt_required(role=['admin', 'police'])
def approve_federation_request(request_id):
    """Approves a federation request and generates the certified Option A transfer package."""
    current_user = getattr(request, 'user', {})
    login_id = current_user.get('login_id')
    rate_limited = enforce_rate_limit(
        'federation_approve',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{get_trusted_client_ip()}:user:{login_id}",
        actor_login_id=login_id,
        message='Too many federation approval attempts. Please wait before retrying.',
    )
    if rate_limited:
        return rate_limited

    req = _federation_service.get_request(request_id)
    if not req:
        return jsonify({'error': f"Request '{request_id}' not found"}), 404

    dossier_number = req['payload'].get('dossier_number')

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_number).first()
        if not dossier:
            return jsonify({'error': f"Dossier '{dossier_number}' not found in registry"}), 404

        try:
            res = _federation_service.approve_federation_request(
                request_id=request_id,
                approving_user=current_user,
                dossier_model=dossier
            )
            return jsonify({
                'status': 'success',
                'approval': res
            }), 200
        except FederationError as e:
            return jsonify({'error': str(e)}), 400


@federation_api.route('/requests/<request_id>/reject', methods=['POST'])
@jwt_required(role=['admin', 'police'])
def reject_federation_request(request_id):
    """Rejects a federation request with mandatory legal justification."""
    current_user = getattr(request, 'user', {})
    login_id = current_user.get('login_id')
    rate_limited = enforce_rate_limit(
        'federation_reject',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{get_trusted_client_ip()}:user:{login_id}",
        actor_login_id=login_id,
        message='Too many federation rejection attempts. Please wait before retrying.',
    )
    if rate_limited:
        return rate_limited

    data = request.get_json(silent=True) or {}
    reason = data.get('reason')
    if not reason:
        return jsonify({'error': 'A legal rejection reason is required'}), 400

    try:
        res = _federation_service.reject_federation_request(
            request_id=request_id,
            rejecting_user=current_user,
            reason=reason
        )
        return jsonify({
            'status': 'success',
            'rejection': res
        }), 200
    except FederationError as e:
        return jsonify({'error': str(e)}), 400


@federation_api.route('/requests/<request_id>/acknowledge', methods=['POST'])
def acknowledge_receipt(request_id):
    """Submits recipient agency signed receipt."""
    data = request.get_json(silent=True) or {}
    recipient_agency_id = data.get('recipient_agency_id')
    received_manifest_sha256 = data.get('received_manifest_sha256')
    signature_hex = data.get('signature_hex')

    client_ip = get_trusted_client_ip()
    ip_limited = enforce_rate_limit(
        'federation_ip',
        'CIPHORA_FEDERATION_IP_RATE_LIMIT',
        '30/60',
        identifier=client_ip,
        message='Too many federation receipt requests from this address. Please wait before retrying.',
    )
    if ip_limited:
        return ip_limited

    ack_limited = enforce_rate_limit(
        'federation_ack',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{client_ip}:{recipient_agency_id or 'anon'}",
        message='Too many receipt acknowledgement attempts. Please wait before retrying.',
    )
    if ack_limited:
        return ack_limited

    if not recipient_agency_id or not received_manifest_sha256 or not signature_hex:
        return jsonify({'error': 'Missing recipient_agency_id, received_manifest_sha256, or signature_hex'}), 400

    req = _federation_service.get_request(request_id)
    if not req:
        return jsonify({'error': f"Request '{request_id}' not found"}), 404

    dossier_number = req['payload'].get('dossier_number')

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_number).first()
        actual_manifest_sha256 = dossier.manifest_sha256 if dossier else None

        try:
            receipt = _federation_service.acknowledge_transfer_receipt(
                request_id=request_id,
                recipient_agency_id=recipient_agency_id,
                received_manifest_sha256=received_manifest_sha256,
                signature_hex=signature_hex,
                actual_manifest_sha256=actual_manifest_sha256
            )
            return jsonify({
                'status': 'acknowledged',
                'receipt': receipt
            }), 200
        except (AgencyUnauthorizedError, InvalidFederationSignatureError) as e:
            return jsonify({'error': str(e)}), 403
        except FederationError as e:
            return jsonify({'error': str(e)}), 400


# =========================================================================
# Remote Audit Verification Endpoints
# =========================================================================

@federation_api.route('/audit/verify', methods=['POST'])
def remote_audit_verify():
    """
    Authenticated remote audit verification endpoint.
    Requires external agency mutual cryptographic authentication headers.
    """
    agency_id = request.headers.get('X-CIPHORA-AGENCY-ID')
    timestamp_str = request.headers.get('X-CIPHORA-TIMESTAMP')
    nonce = request.headers.get('X-CIPHORA-NONCE')
    signature_hex = request.headers.get('X-CIPHORA-SIGNATURE')

    client_ip = get_trusted_client_ip()
    ip_limited = enforce_rate_limit(
        'federation_ip',
        'CIPHORA_FEDERATION_IP_RATE_LIMIT',
        '30/60',
        identifier=client_ip,
        message='Too many remote audit requests from this address. Please wait before retrying.',
    )
    if ip_limited:
        return ip_limited

    audit_limited = enforce_rate_limit(
        'federation_audit',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{client_ip}:{agency_id or 'anon'}",
        message='Too many remote audit verification attempts. Please wait before retrying.',
    )
    if audit_limited:
        return audit_limited

    data = request.get_json(silent=True) or {}
    dossier_number = data.get('dossier_number')
    if not dossier_number:
        return jsonify({'error': 'Field dossier_number is required'}), 400

    # Mutual auth check
    try:
        _remote_audit_service.authenticate_remote_auditor(
            agency_id=agency_id,
            timestamp_str=timestamp_str,
            nonce=nonce,
            signature_hex=signature_hex
        )
    except AgencyUnauthorizedError as e:
        return jsonify({'error': str(e), 'code': 'AUDITOR_UNAUTHORIZED'}), 403
    except InvalidFederationSignatureError as e:
        return jsonify({'error': str(e), 'code': 'INVALID_AUDITOR_SIGNATURE'}), 401

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_number).first()
        if not dossier:
            return jsonify({'error': f"Dossier '{dossier_number}' not found", 'code': 'DOSSIER_NOT_FOUND'}), 404

        kms = None
        try:
            kms = get_kms_provider()
        except Exception:
            pass

        audit_result = _remote_audit_service.execute_remote_audit(
            dossier=dossier,
            auditor_agency_id=agency_id,
            kms_provider=kms
        )

        return jsonify({
            'status': 'success',
            'audit': audit_result
        }), 200


# =========================================================================
# Merkle-Tree Batch Notarization Endpoints
# =========================================================================

@federation_api.route('/merkle/batch', methods=['POST'])
@jwt_required()
def create_merkle_batch():
    """
    Creates an RFC 6962 Merkle tree batch notarization across an array of manifest SHA-256 hashes
    and anchors the root to the blockchain ledger.
    """
    current_user = getattr(request, 'user', {})
    if current_user.get('role') not in ('admin', 'police'):
        return jsonify({'error': 'Only Administrators and Police Stations can create Merkle notarization batches'}), 403

    login_id = current_user.get('login_id')
    batch_limited = enforce_rate_limit(
        'federation_merkle_batch',
        'CIPHORA_FEDERATION_RATE_LIMIT',
        '20/60',
        identifier=f"{get_trusted_client_ip()}:user:{login_id}",
        actor_login_id=login_id,
        message='Too many Merkle batch notarization requests. Please wait before retrying.',
    )
    if batch_limited:
        return batch_limited

    data = request.get_json(silent=True) or {}
    manifest_hashes = data.get('manifest_hashes')
    notes = data.get('notes', '')

    if not manifest_hashes or not isinstance(manifest_hashes, list):
        return jsonify({'error': 'Field manifest_hashes must be a non-empty array of SHA-256 hex strings'}), 400

    try:
        batch_rec = _merkle_service.create_batch_notarization(
            manifest_hashes=manifest_hashes,
            notes=notes,
            algorithm=data.get('algorithm', 'v2'),
            created_by_id=current_user.get('login_id')
        )
        return jsonify({
            'status': 'created',
            'batch': batch_rec
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@federation_api.route('/merkle/batches', methods=['GET'])
@jwt_required()
def list_merkle_batches():
    """Lists all historical Merkle notarization batches."""
    if getattr(request, 'user', {}).get('role') not in ('admin', 'police', 'hospital', 'lab'):
        return jsonify({'error': 'Unauthorized role for Merkle batches'}), 403
    batches = _merkle_service.list_batches()
    return jsonify({
        'status': 'success',
        'count': len(batches),
        'batches': batches
    }), 200


@federation_api.route('/merkle/batches/<batch_id>', methods=['GET'])
@jwt_required()
def get_merkle_batch(batch_id):
    """Retrieves full details and inclusion proofs for a specific Merkle batch."""
    if getattr(request, 'user', {}).get('role') not in ('admin', 'police', 'hospital', 'lab'):
        return jsonify({'error': 'Unauthorized role for Merkle batch access'}), 403
    batch = _merkle_service.get_batch(batch_id)
    if not batch:
        return jsonify({'error': f"Batch '{batch_id}' not found"}), 404
    return jsonify({
        'status': 'success',
        'batch': batch
    }), 200


@federation_api.route('/merkle/verify-proof', methods=['POST'])
def verify_merkle_proof():
    """
    Independently verifies that a given manifest hash is included in a Merkle root
    using an RFC 6962 inclusion proof.
    """
    limited = enforce_rate_limit(
        'federation_export',
        'CIPHORA_FEDERATION_EXPORT_RATE_LIMIT',
        '30/60',
        identifier=get_trusted_client_ip(),
        message='Too many Merkle verification requests. Please wait before retrying.',
    )
    if limited:
        return limited

    data = request.get_json(silent=True) or {}
    manifest_hash = data.get('manifest_hash')
    proof = data.get('proof')
    expected_root = data.get('expected_root')

    if not manifest_hash or proof is None or not expected_root:
        return jsonify({'error': 'Fields manifest_hash, proof, and expected_root are required'}), 400

    is_valid = MerkleTree.verify_inclusion_proof(
        leaf_data=manifest_hash,
        proof=proof,
        expected_root=expected_root
    )

    return jsonify({
        'status': 'verified' if is_valid else 'invalid',
        'is_valid': is_valid,
        'manifest_hash': manifest_hash,
        'expected_root': expected_root
    }), 200 if is_valid else 400


# =========================================================================
# Legal Exhibit Export Endpoints (JSON-LD / NIST OSAC)
# =========================================================================

@federation_api.route('/export/<dossier_number>', methods=['GET'])
def export_legal_exhibit(dossier_number):
    """
    Generates a standardized JSON-LD legal exhibit export package aligning with NIST OSAC standards,
    enforcing Option A public PII redaction.
    """
    limited = enforce_rate_limit(
        'federation_export',
        'CIPHORA_FEDERATION_EXPORT_RATE_LIMIT',
        '30/60',
        identifier=get_trusted_client_ip(),
        message='Too many legal exhibit export requests. Please wait before retrying.',
    )
    if limited:
        return limited

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_number).first()
        if not dossier:
            return jsonify({'error': f"Dossier '{dossier_number}' not found"}), 404

        # Fetch custody events across all exhibits (supports CASE_BUNDLE & SINGLE_EXHIBIT)
        report_ids = [ex.report_id for ex in (dossier.exhibits or []) if ex.report_id is not None]
        if not report_ids and dossier.report_id is not None:
            report_ids = [dossier.report_id]

        custody_events = (
            session.query(ChainOfCustody)
            .filter(ChainOfCustody.report_id.in_(report_ids))
            .order_by(ChainOfCustody.event_timestamp.asc())
            .all()
        ) if report_ids else []

        # Check DB + memory batches for manifest inclusion
        merkle_data = None
        for summary in _merkle_service.list_batches():
            full_batch = _merkle_service.get_batch(summary['batch_id'])
            if full_batch and dossier.manifest_sha256 in full_batch.get('manifest_proofs', {}):
                pinfo = full_batch['manifest_proofs'][dossier.manifest_sha256]
                merkle_data = {
                    'included': True,
                    'batch_id': full_batch['batch_id'],
                    'merkle_root': full_batch['merkle_root'],
                    'algorithm': full_batch.get('algorithm', 'rfc6962'),
                    'leaf_index': pinfo['leaf_index'],
                    'proof': pinfo['proof']
                }
                break

        package = _export_service.generate_legal_export_package(
            dossier_model=dossier,
            custody_events=custody_events,
            merkle_proof_data=merkle_data,
            redact_for_public=True
        )

        return jsonify(package), 200


@federation_api.route('/export/verify', methods=['POST'])
def verify_legal_export():
    """
    Validates a submitted JSON-LD legal exhibit export package against schema and signature.
    """
    limited = enforce_rate_limit(
        'federation_export',
        'CIPHORA_FEDERATION_EXPORT_RATE_LIMIT',
        '30/60',
        identifier=get_trusted_client_ip(),
        message='Too many legal export verification requests. Please wait before retrying.',
    )
    if limited:
        return limited

    package = request.get_json(silent=True) or {}
    is_valid, details = _export_service.verify_legal_export_package(package)

    if not is_valid:
        return jsonify({
            'status': 'invalid',
            'details': details
        }), 400

    return jsonify({
        'status': 'verified',
        'details': details
    }), 200
