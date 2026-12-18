import os
import io
import json
import uuid
import hashlib
import logging
from flask import Blueprint, jsonify, request, send_file, make_response, current_app
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from app.api.middleware import jwt_required
from app.config import Config
from app.database import db_session
from app.models import (
    Report, Crime, PoliceStation, Hospital, Doctor, Lab,
    AllocatedReport, ForensicReportRequest, Login, AuditLog,
    Notification, ChainOfCustody, CustodyTransfer, Anomaly, AnomalyReview,
    ForensicDossier, ForensicDossierExhibit
)
from app.models.dossier import (
    DOSSIER_STATUS_DRAFT,
    DOSSIER_STATUS_NEW_VERSION_DRAFT,
    DOSSIER_STATUS_ISSUED,
    DOSSIER_STATUS_ACTIVE,
    DOSSIER_STATUS_CORRECTION_REQUIRED,
    DOSSIER_STATUS_REVOKED,
    DOSSIER_STATUS_SUPERSEDED,
    ISSUED_DOSSIER_STATUSES,
    DRAFT_DOSSIER_STATUSES,
    compute_exhibit_signature,
    fetch_dossier_v11_meta,
    has_dossier_0011_columns,
    update_dossier_v11_columns,
)
from app.services.audit_service import record_audit_event
from app.services.integrity_checker import calculate_sha256, is_safe_path
from app.services.notification_service import notify_admins_in_session
from app.blockchain import BlockchainHelper
from app.services.manifest_generator import (
    build_canonical_manifest,
    build_multi_exhibit_manifest,
    serialize_canonical_manifest,
)
from app.services.dossier_signer import (
    DossierSigner,
    PublicKeyRegistry,
    UnknownKeyIdError,
    DEFAULT_KEY_ID,
    get_default_signing_key_id,
)
from app.services.public_reference import generate_public_reference
from app.services.public_verification import execute_public_5plane_verification
from app.services.legal_export import LegalExhibitExportService
from app.services.kms import (
    get_kms_provider,
    get_agency_router,
    KmsAuthorizationError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsRateLimitError,
    KmsAuthenticationError,
    KmsKeyNotFoundError,
    KmsConfigurationError
)
from app.services.dossier_pdf import generate_dossier_pdf, generate_dossier_qr_svg
from app.services.dossier_storage import (
    save_dossier_pdf,
    get_dossier_pdf_bytes,
    verify_dossier_artifact_on_disk,
    resolve_dossier_filepath,
    DossierTamperedError,
    DossierStorageError
)
from app.services.custody_handshake import (
    CustodyHandshakeService,
    CustodyHandshakeError,
    TransferNotFoundError,
    TransferNotPendingError,
    TransferExpiredError,
    InvalidHandshakeTokenError,
    UnauthorizedTransferError,
    EvidenceIntegrityError,
    EvidenceMissingError
)
from app.services.custody_recovery import (
    CustodyRecoveryService,
    RecoveryRequestNotFoundError,
    RecoveryRequestNotPendingError,
    DuplicateRecoveryRequestError
)
# pyrefly: ignore[missing-import]
from app.tz import ensure_utc_iso, utc_now, utc_now_naive, serialize_custody_event_iso


logger = logging.getLogger(__name__)

evidence_api = Blueprint('evidence_api', __name__)

def check_report_authorization(report: Report, user: dict, session) -> tuple[bool, str]:
    """
    Verify whether the authenticated user has legitimate role/case access to this report.
    Returns (authorized: bool, reason: str).
    """
    role = user.get('role')
    login_id = user.get('login_id')

    if role == 'admin':
        return True, "Authorized as Administrator"

    if role == 'lab':
        lab = session.query(Lab).filter_by(login_id=login_id).first()
        if lab and report.lab_id == lab.lab_id:
            return True, f"Authorized as owning Lab #{lab.lab_id}"
        return False, "Lab is not assigned to this evidence report"

    if role == 'police':
        station = session.query(PoliceStation).filter_by(login_id=login_id).first()
        if station and report.crime and report.crime.station_id == station.station_id:
            return True, f"Authorized as Police Station #{station.station_id}"
        return False, "Police station is not responsible for this crime case"

    if role == 'hospital':
        hospital = session.query(Hospital).filter_by(login_id=login_id).first()
        if not hospital:
            return False, "Hospital profile not found"
        
        # Check if hospital is the current custodian of the evidence
        if report.current_custodian_id == login_id:
            return True, f"Authorized as current custodian Hospital #{hospital.hospital_id}"

        # Check if hospital has an accepted or completed custody transfer
        accepted_trf = session.query(CustodyTransfer).filter(
            CustodyTransfer.report_id == report.report_id,
            CustodyTransfer.destination_custodian_id == login_id,
            CustodyTransfer.status.in_(['ACCEPTED', 'COMPLETED'])
        ).first()
        if accepted_trf:
            return True, f"Authorized via accepted custody transfer to Hospital #{hospital.hospital_id}"

        # Check if hospital requested forensic report for this crime
        hosp_request = session.query(ForensicReportRequest).filter_by(
            crime_id=report.crime_id,
            hospital_id=hospital.hospital_id
        ).first()
        if hosp_request:
            return True, f"Authorized as requesting Hospital #{hospital.hospital_id}"

        # Or if the lab that produced this report belongs to this hospital
        if report.lab and report.lab.hospital_id == hospital.hospital_id:
            return True, f"Authorized as parent Hospital #{hospital.hospital_id} of Lab #{report.lab_id}"

        return False, "Hospital is not authorized for this case or report"

    if role == 'doctor':
        doctor = session.query(Doctor).filter_by(login_id=login_id).first()
        if not doctor:
            return False, "Doctor profile not found"

        # Check if report was allocated to this doctor
        allocation = session.query(AllocatedReport).filter_by(
            report_id=report.report_id,
            doctor_id=doctor.doctor_id
        ).first()
        if allocation:
            return True, f"Authorized as assigned Doctor #{doctor.doctor_id}"

        return False, "Evidence report has not been allocated to this doctor"

    return False, f"Role '{role}' is not authorized for evidence access"


def check_dossier_authorization(dossier: ForensicDossier, user: dict, session) -> tuple[bool, str]:
    """Authorizes access to single-exhibit and multi-exhibit CASE_BUNDLE dossiers."""
    role = user.get('role')
    login_id = user.get('login_id')
    if role == 'admin':
        return True, "Authorized as Administrator"
    if role == 'police':
        record_audit_event(
            login_id,
            f"Blocked Police Court Dossier access attempt on dossier #{getattr(dossier, 'dossier_number', '')}",
            category='SECURITY',
            severity='WARNING',
        )
        return False, "Court Dossier management is restricted to Administrators"
    if dossier.report is not None:
        return check_report_authorization(dossier.report, user, session)

    for ex in (dossier.exhibits or []):
        if ex.report is not None:
            ok, reason = check_report_authorization(ex.report, user, session)
            if ok:
                return True, reason

    return False, "User is not authorized to access this multi-exhibit court dossier"


def _resolve_signing_key_alias(authorized_key_id: str, requested_key_id: str | None) -> str:
    """
    When LocalEd25519Provider is active in non-pytest local mode without per-station key files,
    map derived station/court IDs onto the configured persistent default platform key ID after
    AgencyKeyRouter has already enforced anti-spoofing and jurisdictional authorization.
    """
    if requested_key_id:
        return authorized_key_id
    try:
        from app.services.kms import get_kms_provider
        from app.services.kms.local_provider import LocalEd25519Provider
        provider = get_kms_provider()
        if isinstance(provider, LocalEd25519Provider):
            keys_dir = provider.keys_dir
            derived_file = os.path.join(keys_dir, f"{authorized_key_id}.key")
            default_kid = get_default_signing_key_id()
            default_file = os.path.join(keys_dir, f"{default_kid}.key")
            if not os.path.exists(derived_file) and os.path.exists(default_file):
                return default_kid
    except Exception:
        pass
    return authorized_key_id


@evidence_api.route('/download/<int:report_id>', methods=['GET'])
@jwt_required()
def download_evidence(report_id):
    """
    Secure evidence download with:
    1. Role and case authorization checks
    2. Path traversal protection
    3. File existence verification
    4. On-the-fly cryptographic SHA-256 recalculation
    5. Tamper detection and audit alert generation
    6. Delivery prevention on tamper (never overwriting stored baseline hash)
    7. Chain of custody access tracking
    """
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        # 1. Authorization check
        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        # 2. Path traversal validation
        if not report.file_name or not is_safe_path(upload_folder, report.file_name):
            logger.error(f"Unsafe path detected for report #{report_id}: {report.file_name}")
            return jsonify({'error': 'Invalid evidence file path'}), 400

        filepath = os.path.join(upload_folder, report.file_name)

        # 3. Missing file check
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            if report.status != 'missing':
                report.status = 'missing'
                notify_admins_in_session(
                    session,
                    f"CRITICAL: Evidence file missing on disk for Report #{report_id} ({report.file_name})",
                    fallback_login_id=request.user.get('login_id'),
                )
                session.add(AuditLog(
                    login_id=request.user['login_id'],
                    action=f"INTEGRITY_ALERT: Missing evidence file on download attempt for Report #{report_id}"
                ))
                session.add(ChainOfCustody(
                    report_id=report_id,
                    crime_id=report.crime_id,
                    actor_id=request.user['login_id'],
                    action_type='TAMPER_DETECTED',
                    transfer_status='COMPLETED',
                    integrity_status='COMPROMISED',
                    notes=f"Evidence file missing from disk when download attempted by user #{request.user['login_id']}"
                ))
                session.commit()
            return jsonify({
                'error': 'Evidence file is missing from secure storage',
                'report_id': report_id,
                'status': 'missing'
            }), 404

        # 4. Baseline hash existence check
        if not report.sha256_hash:
            return jsonify({
                'error': 'Evidence record lacks a baseline SHA-256 hash. Cannot verify integrity.',
                'report_id': report_id
            }), 422

        # 5. Cryptographic hash recalculation
        try:
            actual_hash = calculate_sha256(filepath)
        except Exception as e:
            logger.error(f"Failed to calculate hash for report #{report_id}: {e}")
            return jsonify({'error': f'I/O error calculating evidence hash: {str(e)}'}), 500

        # 6. Tamper Detection: Content hash comparison
        if actual_hash.lower() != report.sha256_hash.lower():
            # Tamper detected! DO NOT overwrite stored hash!
            report.status = 'tampered'
            notify_admins_in_session(
                session,
                f"TAMPER ALERT: Evidence integrity compromised for Report #{report_id}!",
                fallback_login_id=request.user.get('login_id'),
            )
            session.add(AuditLog(
                login_id=request.user['login_id'],
                action=f"INTEGRITY_VIOLATION_TAMPER: Hash mismatch on download for Report #{report_id}. Expected: {report.sha256_hash}, Calculated: {actual_hash}"
            ))
            session.add(ChainOfCustody(
                report_id=report_id,
                crime_id=report.crime_id,
                actor_id=request.user['login_id'],
                action_type='TAMPER_DETECTED',
                transfer_status='COMPLETED',
                integrity_status='COMPROMISED',
                notes=f"Download denied due to hash mismatch. Expected {report.sha256_hash}, calculated {actual_hash}"
            ))
            try:
                from app.services.anomaly_detector import AnomalyDetector
                AnomalyDetector.check_tamper_burst(session)
            except Exception as ad_err:
                logger.error(f"Anomaly detector tamper burst hook error: {ad_err}")
            session.commit()

            return jsonify({
                'error': 'Evidence integrity violation: File hash mismatch detected. Delivery denied.',
                'report_id': report_id,
                'expected_hash': report.sha256_hash,
                'calculated_hash': actual_hash,
                'status': 'tampered'
            }), 409

        # 7. Hash is verified! Record access in Chain of Custody & Audit Log
        user_name = request.user.get('user_name', request.user.get('username', 'user'))
        role_name = request.user.get('role', 'unknown')

        session.add(ChainOfCustody(
            report_id=report_id,
            crime_id=report.crime_id,
            actor_id=request.user['login_id'],
            source_custodian_id=report.current_custodian_id,
            destination_custodian_id=request.user['login_id'],
            action_type='CHECK_OUT',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=f"Evidence downloaded and verified by {user_name} ({role_name})"
        ))
        session.add(AuditLog(
            login_id=request.user['login_id'],
            action=f"DOWNLOAD_VERIFIED: Evidence Report #{report_id} downloaded with verified SHA-256 {actual_hash[:16]}..."
        ))
        try:
            from app.services.anomaly_detector import AnomalyDetector
            AnomalyDetector.check_rapid_download(session)
            AnomalyDetector.check_off_hours_access(session)
        except Exception as ad_err:
            logger.error(f"Anomaly detector download check error: {ad_err}")
        session.commit()

        # 8. Deliver file with security and verification headers
        response = send_file(
            filepath,
            as_attachment=True,
            download_name=os.path.basename(report.file_name)
        )
        response.headers['X-Evidence-SHA256'] = actual_hash
        response.headers['X-Integrity-Status'] = 'VERIFIED'
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        return response


@evidence_api.route('/<int:report_id>/verify', methods=['GET'])
@jwt_required()
def verify_evidence(report_id):
    """
    On-demand comprehensive integrity verification check:
    1. Local physical file content vs. database baseline SHA-256
    2. Database baseline SHA-256 vs. on-chain registered SHA-256
    3. Live blockchain transaction status, block number, and connectivity
    Distinguishes: file tampered, on-chain mismatch, unanchored local file, and offline state.
    Never treats blockchain unavailability alone as tampering!
    """
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if not report.file_name or not is_safe_path(upload_folder, report.file_name):
            return jsonify({'error': 'Invalid evidence file path'}), 400

        filepath = os.path.join(upload_folder, report.file_name)
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return jsonify({
                'report_id': report_id,
                'status': 'missing',
                'verified': False,
                'error': 'File not found on storage'
            }), 404

        if not report.sha256_hash:
            return jsonify({
                'report_id': report_id,
                'status': 'no_baseline_hash',
                'verified': False,
                'error': 'Report lacks baseline SHA-256 hash'
            }), 422

        # 1. Local disk vs DB baseline verification
        actual_hash = calculate_sha256(filepath)
        file_matches_db = (actual_hash.lower() == report.sha256_hash.lower())

        if not file_matches_db:
            if report.status != 'tampered':
                report.status = 'tampered'
                notify_admins_in_session(
                    session,
                    f"TAMPER ALERT: Evidence integrity compromised for Report #{report_id}!",
                    fallback_login_id=request.user.get('login_id'),
                )
                session.add(AuditLog(
                    login_id=request.user['login_id'],
                    action=f"INTEGRITY_CHECK_ALERT: On-demand hash mismatch for Report #{report_id}. Expected: {report.sha256_hash}, Calculated: {actual_hash}"
                ))
                session.commit()

        # 2. Blockchain on-chain verification
        bc = BlockchainHelper()
        bc_info = {
            'connected': False,
            'status': report.blockchain_status or 'pending',
            'anchored': False,
            'matched': False,
            'registered_hash': None,
            'block_number': report.blockchain_block_number,
            'tx_hash': report.blockchain_tx_hash
        }

        if bc.is_connected():
            chain_res = bc.verify_evidence_on_chain(report_id, report.sha256_hash)
            bc_info['connected'] = True
            bc_info['anchored'] = chain_res.get('anchored', False)
            bc_info['matched'] = chain_res.get('matched', False)
            bc_info['registered_hash'] = chain_res.get('registered_hash')
            if chain_res.get('block_number'):
                bc_info['block_number'] = chain_res['block_number']
                if not report.blockchain_block_number:
                    report.blockchain_block_number = chain_res['block_number']
            if bc_info['anchored']:
                bc_info['status'] = 'confirmed'
                if report.blockchain_status != 'confirmed':
                    report.blockchain_status = 'confirmed'
            else:
                bc_info['status'] = 'not_anchored'

            # Discrepancy between DB baseline and immutable on-chain record!
            if bc_info['anchored'] and not bc_info['matched']:
                session.add(AuditLog(
                    login_id=request.user['login_id'],
                    action=f"BLOCKCHAIN_INTEGRITY_ALERT: On-chain registered hash ({bc_info['registered_hash']}) differs from database baseline ({report.sha256_hash}) for Report #{report_id}!"
                ))
                session.commit()
        else:
            bc_info['status'] = 'offline'

        # 3. Overall Verdict Classification
        if not file_matches_db:
            overall_verdict = 'FILE_TAMPERED'
            status_code = 409
        elif bc_info['anchored'] and not bc_info['matched']:
            overall_verdict = 'CHAIN_MISMATCH'
            status_code = 409
        elif file_matches_db and bc_info['anchored'] and bc_info['matched']:
            overall_verdict = 'VERIFIED_AUTHENTIC'
            status_code = 200
        elif file_matches_db and not bc_info['connected']:
            overall_verdict = 'OFFLINE_VERIFIED'
            status_code = 200
        else:
            overall_verdict = 'UNANCHORED_LOCAL_ONLY'
            status_code = 200

        is_verified = (file_matches_db and (not bc_info['anchored'] or bc_info['matched']))

        return jsonify({
            'report_id': report_id,
            'status': overall_verdict.lower(),
            'verified': is_verified,
            'sha256_hash': actual_hash,
            'expected_hash': report.sha256_hash,
            'match': file_matches_db,
            'tripartite_verification': {
                'file_vs_db': {
                    'matched': file_matches_db,
                    'disk_hash': actual_hash,
                    'db_baseline_hash': report.sha256_hash
                },
                'db_vs_chain': {
                    'matched': (bc_info['matched'] if bc_info['anchored'] else None),
                    'db_baseline_hash': report.sha256_hash,
                    'on_chain_hash': bc_info['registered_hash'],
                    'status': 'MATCH' if (bc_info['anchored'] and bc_info['matched']) else (
                        'MISMATCH' if bc_info['anchored'] else (
                            'BLOCKCHAIN_OFFLINE' if not bc_info['connected'] else 'NOT_ANCHORED'
                        )
                    )
                },
                'blockchain': bc_info,
                'overall_verdict': overall_verdict
            }
        }), status_code


@evidence_api.route('/<int:report_id>/anchor', methods=['POST'])
@jwt_required()
def anchor_evidence_route(report_id):
    """
    Anchor evidence record to the blockchain.
    Enforces authorization, pre-flight file integrity check, explicit receipt verification,
    updates report blockchain reference, and records ChainOfCustody event.
    """
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        # Only admin, owning lab, or current custodian can anchor evidence
        role = request.user.get('role')
        login_id = request.user.get('login_id')
        can_anchor = (role == 'admin' or report.current_custodian_id == login_id)
        if not can_anchor and role == 'lab':
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            if lab and report.lab_id == lab.lab_id:
                can_anchor = True

        if not can_anchor:
            return jsonify({'error': 'Access denied: Only the evidence custodian, laboratory, or an administrator can anchor this record'}), 403

        # Pre-flight local file integrity check
        filepath = os.path.join(upload_folder, report.file_name)
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return jsonify({'error': 'Cannot anchor: evidence file missing from storage'}), 404

        actual_hash = calculate_sha256(filepath)
        if actual_hash.lower() != report.sha256_hash.lower():
            return jsonify({'error': 'Cannot anchor: file integrity mismatch detected'}), 409

        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain is currently offline. Cannot anchor evidence.', 'status': 'offline'}), 503

        success, result = bc.anchor_evidence(
            report_id=report.report_id,
            sha256_hash=report.sha256_hash,
            case_ref=report.crime.fir_no if report.crime else "",
            filename=report.file_name
        )

        if not success:
            err_msg = result.get('error', 'Blockchain transaction failed')
            return jsonify({'error': err_msg, 'details': result}), 400

        # Update report on success
        tx_hash = result.get('tx_hash')
        block_num = result.get('block_number')
        if tx_hash:
            report.blockchain_tx_hash = tx_hash
        if block_num:
            report.blockchain_block_number = block_num
        report.blockchain_status = 'confirmed'

        # Record ChainOfCustody event
        session.add(ChainOfCustody(
            report_id=report.report_id,
            crime_id=report.crime_id,
            actor_id=request.user['login_id'],
            source_custodian_id=report.current_custodian_id,
            destination_custodian_id=report.current_custodian_id,
            action_type='BLOCKCHAIN_ANCHORED',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=f"Evidence SHA-256 anchored on blockchain. Tx: {tx_hash or 'idempotent'}, Block: {block_num or 'N/A'}"
        ))

        session.add(AuditLog(
            login_id=request.user['login_id'],
            action=f"BLOCKCHAIN_ANCHORED: Report #{report_id} anchored on-chain with SHA-256 {report.sha256_hash[:16]}..."
        ))

        session.commit()

        return jsonify({
            'message': 'Evidence successfully anchored on blockchain',
            'report_id': report_id,
            'sha256_hash': report.sha256_hash,
            'blockchain_status': 'confirmed',
            'tx_hash': tx_hash,
            'block_number': block_num,
            'idempotent': result.get('idempotent', False)
        }), 200


@evidence_api.route('/<int:report_id>/custody', methods=['GET'])
@jwt_required()
def get_custody_history(report_id):
    """
    Retrieve complete chronological chain of custody history for an evidence report.
    """
    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        events = session.query(ChainOfCustody).filter_by(
            report_id=report_id
        ).order_by(ChainOfCustody.custody_id.asc()).all()

        current_custodian = None
        if report.current_custodian:
            current_custodian = {
                'login_id': report.current_custodian.login_id,
                'user_name': report.current_custodian.user_name,
                'role': report.current_custodian.type
            }

        return jsonify({
            'report_id': report_id,
            'crime_id': report.crime_id,
            'file_name': report.file_name,
            'sha256_hash': report.sha256_hash,
            'status': report.status,
            'current_custodian': current_custodian,
            'custody_events': [e.to_dict() for e in events]
        }), 200


@evidence_api.route('/<int:report_id>/custody/transfer', methods=['POST'])
@jwt_required()
def initiate_custody_transfer(report_id):
    """
    Initiate evidence custody transfer to an approved recipient user.
    Enforces that only the current custodian or admin can initiate transfer.
    Verifies evidence file integrity prior to transfer initiation.
    """
    data = request.get_json() or {}
    to_login_id = data.get('destination_login_id') or data.get('to_login_id')
    notes = data.get('notes', 'Custody transfer initiated')

    if not to_login_id:
        return jsonify({'error': 'destination_login_id is required'}), 400

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        # Verify initiator permissions (Admin or current custodian)
        user_login_id = request.user['login_id']
        is_admin = (request.user.get('role') == 'admin')
        is_custodian = (report.current_custodian_id == user_login_id)

        if not (is_admin or is_custodian):
            return jsonify({'error': 'Only the current custodian or an administrator can initiate a custody transfer'}), 403

        # Validate destination user
        recipient = session.query(Login).filter_by(login_id=to_login_id).first()
        if not recipient:
            return jsonify({'error': 'Destination user not found'}), 404

        if recipient.status != 'approved':
            return jsonify({'error': 'Destination custodian must be an approved user'}), 400

        # Check evidence integrity before allowing transfer
        filepath = os.path.join(upload_folder, report.file_name)
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return jsonify({'error': 'Cannot initiate transfer: evidence file missing from storage'}), 409

        if report.sha256_hash:
            actual_hash = calculate_sha256(filepath)
            if actual_hash.lower() != report.sha256_hash.lower():
                return jsonify({'error': 'Cannot initiate transfer: evidence file failed integrity verification'}), 409

        # Create transfer record
        custody_event = ChainOfCustody(
            report_id=report_id,
            crime_id=report.crime_id,
            actor_id=user_login_id,
            source_custodian_id=report.current_custodian_id or user_login_id,
            destination_custodian_id=recipient.login_id,
            action_type='TRANSFER_INITIATED',
            transfer_status='PENDING',
            integrity_status='VERIFIED',
            notes=notes
        )
        session.add(custody_event)

        # Notify recipient
        session.add(Notification(
            login_id=recipient.login_id,
            message=f"Custody transfer initiated for Report #{report_id} by {request.user.get('user_name', 'custodian')}"
        ))

        session.add(AuditLog(
            login_id=user_login_id,
            action=f"CUSTODY_TRANSFER_INITIATED: Report #{report_id} transfer to user #{recipient.login_id} ({recipient.user_name})"
        ))

        session.commit()

        return jsonify({
            'message': 'Custody transfer initiated successfully',
            'report_id': report_id,
            'custody_id': custody_event.custody_id,
            'transfer_status': 'PENDING'
        }), 201


@evidence_api.route('/<int:report_id>/custody/accept', methods=['POST'])
@jwt_required()
def accept_custody_transfer(report_id):
    """
    Accept pending custody transfer by the designated recipient or admin.
    Updates current custodian and records completion event.
    """
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        # Find latest pending transfer
        pending = session.query(ChainOfCustody).filter_by(
            report_id=report_id,
            transfer_status='PENDING'
        ).order_by(ChainOfCustody.custody_id.desc()).first()

        if not pending:
            return jsonify({'error': 'No pending custody transfer found for this report'}), 400

        user_login_id = request.user['login_id']
        is_admin = (request.user.get('role') == 'admin')
        is_recipient = (pending.destination_custodian_id == user_login_id)

        if not (is_admin or is_recipient):
            return jsonify({'error': 'Only the designated recipient or an administrator can accept this transfer'}), 403

        # Verify evidence integrity on acceptance
        filepath = os.path.join(upload_folder, report.file_name)
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            return jsonify({'error': 'Cannot accept transfer: evidence file missing from storage'}), 409

        if report.sha256_hash:
            actual_hash = calculate_sha256(filepath)
            if actual_hash.lower() != report.sha256_hash.lower():
                return jsonify({'error': 'Cannot accept transfer: evidence file failed integrity check'}), 409

        # Update pending event status
        pending.transfer_status = 'COMPLETED'

        # Update report current custodian
        report.current_custodian_id = user_login_id
        if request.user.get('role') == 'lab':
            lab = session.query(Lab).filter_by(login_id=user_login_id).first()
            if lab:
                report.lab_id = lab.lab_id

        # Record acceptance event
        accept_event = ChainOfCustody(
            report_id=report_id,
            crime_id=report.crime_id,
            actor_id=user_login_id,
            source_custodian_id=pending.source_custodian_id,
            destination_custodian_id=user_login_id,
            action_type='TRANSFER_ACCEPTED',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=f"Custody accepted by {request.user.get('user_name', 'user')}"
        )
        session.add(accept_event)

        session.add(AuditLog(
            login_id=user_login_id,
            action=f"CUSTODY_TRANSFER_ACCEPTED: Report #{report_id} accepted by user #{user_login_id}"
        ))

        session.commit()

        return jsonify({
            'message': 'Custody transfer accepted successfully',
            'report_id': report_id,
            'current_custodian_id': user_login_id,
            'transfer_status': 'COMPLETED'
        }), 200


@evidence_api.route('/<int:report_id>/custody/reject', methods=['POST'])
@jwt_required()
def reject_custody_transfer(report_id):
    """
    Reject pending custody transfer with a reason.
    """
    data = request.get_json() or {}
    reason = data.get('reason', 'Transfer rejected by recipient')

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        pending = session.query(ChainOfCustody).filter_by(
            report_id=report_id,
            transfer_status='PENDING'
        ).order_by(ChainOfCustody.custody_id.desc()).first()

        if not pending:
            return jsonify({'error': 'No pending custody transfer found for this report'}), 400

        user_login_id = request.user['login_id']
        is_admin = (request.user.get('role') == 'admin')
        is_recipient = (pending.destination_custodian_id == user_login_id)

        if not (is_admin or is_recipient):
            return jsonify({'error': 'Only the designated recipient or an administrator can reject this transfer'}), 403

        pending.transfer_status = 'REJECTED'

        reject_event = ChainOfCustody(
            report_id=report_id,
            crime_id=report.crime_id,
            actor_id=user_login_id,
            source_custodian_id=pending.source_custodian_id,
            destination_custodian_id=user_login_id,
            action_type='TRANSFER_REJECTED',
            transfer_status='REJECTED',
            integrity_status='VERIFIED',
            notes=reason
        )
        session.add(reject_event)

        session.add(AuditLog(
            login_id=user_login_id,
            action=f"CUSTODY_TRANSFER_REJECTED: Report #{report_id} transfer rejected by user #{user_login_id}: {reason}"
        ))

        session.commit()

        return jsonify({
            'message': 'Custody transfer rejected',
            'report_id': report_id,
            'transfer_status': 'REJECTED'
        }), 200


@evidence_api.route('/<int:report_id>/custody/handshake/initiate', methods=['POST'])
@jwt_required()
def initiate_custody_handshake(report_id):
    """
    Initiate a dual-authorization custody handshake transfer.
    Generates time-limited bearer token and QR payload. Pre-verifies physical evidence SHA-256.
    """
    data = request.get_json() or {}
    dest_login_id_raw = data.get('destination_login_id') or data.get('to_login_id')
    dest_station_id_raw = data.get('destination_station_id')
    dest_station_type = data.get('destination_station_type')
    expires_in_minutes = data.get('expires_in_minutes', 30)
    notes = data.get('notes')

    dest_login_id = None
    if dest_login_id_raw is not None and str(dest_login_id_raw).strip():
        try:
            dest_login_id = int(dest_login_id_raw)
        except (ValueError, TypeError):
            return jsonify({'error': 'destination_login_id must be a valid integer'}), 400

    dest_station_id = None
    if dest_station_id_raw is not None and str(dest_station_id_raw).strip():
        try:
            dest_station_id = int(dest_station_id_raw)
        except (ValueError, TypeError):
            return jsonify({'error': 'destination_station_id must be a valid integer'}), 400

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    try:
        with db_session() as session:
            result = CustodyHandshakeService.initiate_handshake(
                session=session,
                report_id=report_id,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                upload_folder=upload_folder,
                destination_login_id=dest_login_id,
                destination_station_id=dest_station_id,
                destination_station_type=dest_station_type,
                expires_in_minutes=expires_in_minutes,
                notes=notes,
                recovery_request_id=data.get('recovery_request_id')
            )
            return jsonify({
                'message': 'Custody handshake transfer initiated successfully',
                'data': result
            }), 201
    except EvidenceMissingError as eme:
        return jsonify({'error': str(eme)}), 404
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except EvidenceIntegrityError as eie:
        return jsonify({'error': str(eie)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Unexpected error initiating custody handshake: {e}", exc_info=True)
        return jsonify({'error': f"Failed to initiate handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshake/<transfer_identifier>/accept', methods=['POST'])
@jwt_required()
def accept_custody_handshake(transfer_identifier):
    """
    Secure One-Click Custody Acceptance:
    Authorized destination recipient reviews incoming transfer and accepts custody
    without needing to manually copy-paste the cryptographic bearer token.
    Server validates session authentication, recipient and station authorization,
    server-side transfer cryptographic binding & token/proof validity,
    re-verifies physical evidence SHA-256 integrity on disk, and completes atomic handover.
    """
    data = request.get_json() or {}
    notes = data.get('notes')
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    try:
        with db_session() as session:
            result = CustodyHandshakeService.acknowledge_handshake(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                raw_token=None,
                upload_folder=upload_folder,
                notes=notes,
                is_one_click=True
            )
            return jsonify({
                'message': 'Custody handshake completed successfully. Evidence custody transferred.',
                'data': result
            }), 200
    except TransferNotFoundError as tnfe:
        return jsonify({'error': str(tnfe)}), 404
    except TransferNotPendingError as tnpe:
        return jsonify({'error': str(tnpe)}), 400
    except TransferExpiredError as tee:
        return jsonify({'error': str(tee)}), 410
    except InvalidHandshakeTokenError as ihte:
        return jsonify({'error': str(ihte)}), 401
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except EvidenceMissingError as eme:
        return jsonify({'error': str(eme)}), 404
    except EvidenceIntegrityError as eie:
        return jsonify({'error': str(eie)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Unexpected error accepting custody handshake: {e}", exc_info=True)
        return jsonify({'error': f"Failed to accept handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshake/<transfer_identifier>/acknowledge', methods=['POST'])
@jwt_required()
def acknowledge_custody_handshake(transfer_identifier):
    """
    Acknowledge and receive custody via dual-authorization token.
    Validates token, enforces single-use, verifies disk SHA-256, and completes atomic handover.
    """
    data = request.get_json() or {}
    token = data.get('token') or data.get('raw_token')
    notes = data.get('notes')

    if not token:
        return jsonify({'error': 'Token is required to acknowledge custody transfer'}), 400

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    try:
        with db_session() as session:
            result = CustodyHandshakeService.acknowledge_handshake(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                raw_token=token,
                upload_folder=upload_folder,
                notes=notes
            )
            return jsonify({
                'message': 'Custody handshake completed successfully. Evidence custody transferred.',
                'data': result
            }), 200
    except TransferNotFoundError as tnfe:
        return jsonify({'error': str(tnfe)}), 404
    except TransferNotPendingError as tnpe:
        return jsonify({'error': str(tnpe)}), 400
    except TransferExpiredError as tee:
        return jsonify({'error': str(tee)}), 410
    except InvalidHandshakeTokenError as ihte:
        return jsonify({'error': str(ihte)}), 401
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except EvidenceMissingError as eme:
        return jsonify({'error': str(eme)}), 404
    except EvidenceIntegrityError as eie:
        return jsonify({'error': str(eie)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Unexpected error acknowledging custody handshake: {e}", exc_info=True)
        return jsonify({'error': f"Failed to acknowledge handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshake/<transfer_identifier>/reject', methods=['POST'])
@jwt_required()
def reject_custody_handshake(transfer_identifier):
    """
    Reject a pending custody transfer. Requires explicit reason.
    """
    data = request.get_json() or {}
    reason = data.get('reason') or data.get('rejection_reason')

    if not reason or len(reason.strip()) < 5:
        return jsonify({'error': 'A valid rejection reason (minimum 5 characters) is required'}), 400

    try:
        with db_session() as session:
            result = CustodyHandshakeService.reject_handshake(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                rejection_reason=reason
            )
            return jsonify({
                'message': 'Custody transfer rejected',
                'data': result
            }), 200
    except TransferNotFoundError as tnfe:
        return jsonify({'error': str(tnfe)}), 404
    except TransferNotPendingError as tnpe:
        return jsonify({'error': str(tnpe)}), 400
    except TransferExpiredError as tee:
        return jsonify({'error': str(tee)}), 410
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Unexpected error rejecting custody handshake: {e}", exc_info=True)
        return jsonify({'error': f"Failed to reject handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshake/<transfer_identifier>/cancel', methods=['POST'])
@jwt_required()
def cancel_custody_handshake(transfer_identifier):
    """
    Cancel a pending custody transfer. Allowed for initiator or source custodian.
    """
    data = request.get_json() or {}
    reason = data.get('reason')

    try:
        with db_session() as session:
            result = CustodyHandshakeService.cancel_handshake(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                reason=reason
            )
            return jsonify({
                'message': 'Custody transfer cancelled',
                'data': result
            }), 200
    except TransferNotFoundError as tnfe:
        return jsonify({'error': str(tnfe)}), 404
    except TransferNotPendingError as tnpe:
        return jsonify({'error': str(tnpe)}), 400
    except TransferExpiredError as tee:
        return jsonify({'error': str(tee)}), 410
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Unexpected error cancelling custody handshake: {e}", exc_info=True)
        return jsonify({'error': f"Failed to cancel handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshake/<transfer_identifier>', methods=['GET'])
@jwt_required()
def get_custody_handshake(transfer_identifier):
    """
    Get custody handshake status and details.
    """
    with db_session() as session:
        try:
            result = CustodyHandshakeService.get_handshake_detail(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown')
            )
            return jsonify({
                'data': result
            }), 200
        except TransferNotFoundError as tnfe:
            return jsonify({'error': str(tnfe)}), 404
        except UnauthorizedTransferError as ute:
            return jsonify({'error': str(ute)}), 403
        except Exception as e:
            logger.error(f"Error fetching custody handshake detail: {e}")
            return jsonify({'error': f"Failed to get handshake: {str(e)}"}), 500


@evidence_api.route('/custody/handshakes', methods=['GET'])
@jwt_required()
def list_custody_handshakes():
    """
    List custody transfers filtered by role and optional status/report_id/direction.
    """
    status_filter = request.args.get('status')
    report_id = request.args.get('report_id', type=int)
    direction = request.args.get('direction') or request.args.get('category')

    with db_session() as session:
        try:
            results = CustodyHandshakeService.list_transfers(
                session=session,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                status_filter=status_filter,
                report_id=report_id,
                direction=direction
            )
            return jsonify({
                'transfers': results,
                'count': len(results)
            }), 200
        except Exception as e:
            logger.error(f"Error listing custody handshakes: {e}")
            return jsonify({'error': f"Failed to list handshakes: {str(e)}"}), 500


@evidence_api.route('/custody/transfers/<transfer_identifier>/request-recovery', methods=['POST'])
@jwt_required(role=['police', 'admin'])
def request_custody_recovery(transfer_identifier):
    """
    Submit a formal recovery/reinstatement request for an accidentally cancelled custody transfer.
    """
    data = request.get_json() or {}
    recovery_reason = data.get('recovery_reason') or data.get('reason')
    if not recovery_reason:
        return jsonify({'error': 'Reason for requesting transfer recovery is mandatory'}), 400

    intended_agency = data.get('intended_destination_agency')
    intended_station_id = data.get('intended_destination_station_id')
    intended_station_type = data.get('intended_destination_station_type')
    intended_recipient_id = data.get('intended_recipient_id')
    notes = data.get('notes')

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    try:
        with db_session() as session:
            req_data = CustodyRecoveryService.request_recovery(
                session=session,
                transfer_identifier=transfer_identifier,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                recovery_reason=recovery_reason,
                intended_destination_agency=intended_agency,
                intended_destination_station_id=intended_station_id,
                intended_destination_station_type=intended_station_type,
                intended_recipient_id=intended_recipient_id,
                notes=notes
            )
            return jsonify({
                'message': 'Transfer reinstatement request submitted successfully and queued for administrator review',
                'data': req_data
            }), 201
    except TransferNotFoundError as tnfe:
        return jsonify({'error': str(tnfe)}), 404
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except DuplicateRecoveryRequestError as drre:
        return jsonify({'error': str(drre)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Error submitting custody recovery request: {e}", exc_info=True)
        return jsonify({'error': f"Failed to submit recovery request: {str(e)}"}), 500


@evidence_api.route('/custody/recovery-requests', methods=['GET'])
@jwt_required()
def list_recovery_requests():
    """
    List custody recovery requests for the caller.
    """
    status_filter = request.args.get('status')
    report_id = request.args.get('report_id', type=int)

    try:
        with db_session() as session:
            results = CustodyRecoveryService.list_requests(
                session=session,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown'),
                status_filter=status_filter,
                report_id=report_id
            )
            return jsonify({
                'requests': results,
                'count': len(results)
            }), 200
    except Exception as e:
        logger.error(f"Error listing custody recovery requests: {e}", exc_info=True)
        return jsonify({'error': f"Failed to list recovery requests: {str(e)}"}), 500


@evidence_api.route('/custody/recovery-requests/<int:request_id>', methods=['GET'])
@jwt_required()
def get_recovery_request(request_id):
    """
    Get detailed audit and provenance history for a recovery request.
    """
    try:
        with db_session() as session:
            result = CustodyRecoveryService.get_request_detail(
                session=session,
                request_id=request_id,
                actor_id=request.user['login_id'],
                actor_role=request.user.get('role', 'unknown')
            )
            return jsonify({'data': result}), 200
    except RecoveryRequestNotFoundError as rnfe:
        return jsonify({'error': str(rnfe)}), 404
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except Exception as e:
        logger.error(f"Error fetching recovery request detail: {e}", exc_info=True)
        return jsonify({'error': f"Failed to get recovery request: {str(e)}"}), 500


@evidence_api.route('/recipients', methods=['GET'])
@jwt_required()
def get_evidence_recipients():
    """
    Returns registered and approved facilities and stations for custody transfer destination selection.
    Doctors are strictly restricted to returning custody to their own assigning Hospital only.
    """
    from app.db import DBConnection
    db = DBConnection()
    current_login_id = request.user.get('login_id')
    role = (request.user.get('role') or '').lower()

    if role == 'doctor':
        doc = db.execute_query("SELECT hospital_id FROM doctor WHERE login_id = %s", (current_login_id,), fetchone=True)
        hospitals = []
        if doc and doc.get('hospital_id'):
            hospitals = db.execute_query("""
                SELECT h.hospital_id, h.name, h.place, h.district, h.phone_no, h.email_id, h.login_id, 'hospital' AS role
                FROM hospital h
                JOIN login log ON h.login_id = log.login_id
                WHERE log.status = 'approved' AND h.hospital_id = %s
            """, (doc['hospital_id'],), fetchall=True) or []
        return jsonify({
            'labs': [],
            'hospitals': hospitals,
            'stations': [],
            'doctors': []
        }), 200

    labs = db.execute_query("""
        SELECT l.lab_id, l.name, l.phone_no, l.email_id, l.login_id, 'lab' AS role, h.name AS facility_parent
        FROM lab l
        JOIN login log ON l.login_id = log.login_id
        LEFT JOIN hospital h ON l.hospital_id = h.hospital_id
        WHERE log.status = 'approved'
        ORDER BY l.name ASC
    """, fetchall=True) or []

    hospitals = db.execute_query("""
        SELECT h.hospital_id, h.name, h.place, h.district, h.phone_no, h.email_id, h.login_id, 'hospital' AS role
        FROM hospital h
        JOIN login log ON h.login_id = log.login_id
        WHERE log.status = 'approved'
        ORDER BY h.name ASC
    """, fetchall=True) or []

    stations = db.execute_query("""
        SELECT ps.station_id, ps.station_name AS name, ps.district, ps.phone_no, ps.email_id, ps.login_id, 'police' AS role
        FROM police_station ps
        JOIN login log ON ps.login_id = log.login_id
        WHERE log.status = 'approved' AND ps.login_id != %s
        ORDER BY ps.station_name ASC
    """, (current_login_id,), fetchall=True) or []

    doctors = []
    if role == 'hospital':
        hp = db.execute_query("SELECT hospital_id FROM hospital WHERE login_id = %s", (current_login_id,), fetchone=True)
        if hp and hp.get('hospital_id'):
            doctors = db.execute_query("""
                SELECT d.doctor_id, d.name, d.department AS district, d.phone_no, d.email_id, d.login_id,
                       d.hospital_id, 'doctor' AS role
                FROM doctor d
                JOIN login log ON d.login_id = log.login_id
                WHERE log.status = 'approved' AND d.hospital_id = %s
                ORDER BY d.name ASC
            """, (hp['hospital_id'],), fetchall=True) or []

    return jsonify({
        'labs': labs,
        'hospitals': hospitals,
        'stations': stations,
        'doctors': doctors
    }), 200




@evidence_api.route('/dossier/public-key', methods=['GET'])
def get_dossier_public_key():
    """
    Public endpoint exposing the platform's Ed25519 signing public key and fingerprint.
    Accepts optional ?key_id=<id> query parameter to query a specific historical or rotated key.
    Permits external courts and independent parties to verify court dossiers.
    """
    key_id = request.args.get('key_id')
    if key_id:
        try:
            key_rec = PublicKeyRegistry.get_public_key(key_id.strip())
            return jsonify({
                'key_id': key_rec['key_id'],
                'algorithm': 'Ed25519',
                'fingerprint': key_rec['fingerprint'],
                'status': key_rec.get('status', 'ACTIVE'),
                'public_key_pem': key_rec.get('public_key_pem')
            }), 200
        except UnknownKeyIdError:
            return jsonify({'error': f"Public key for '{key_id}' not found in registry"}), 404
        except Exception as e:
            return jsonify({'error': f"Failed to retrieve public key: {str(e)}"}), 400

    signer = DossierSigner()
    return jsonify({
        'key_id': signer.key_id,
        'algorithm': 'Ed25519',
        'fingerprint': signer.get_key_fingerprint(),
        'public_key_pem': signer.get_public_key_pem()
    }), 200


@evidence_api.route('/dossier/public-keys', methods=['GET'])
def list_dossier_public_keys():
    """
    Public endpoint listing all trusted public keys in the registry for judicial audit.
    Never exposes any private key material.
    """
    return jsonify({
        'keys': PublicKeyRegistry.list_keys()
    }), 200


@evidence_api.route('/kms/health', methods=['GET'])
def get_kms_health_status():
    """
    Public telemetry endpoint reporting KMS/HSM sovereign provider health and readiness.
    Never exposes keys, credentials, or private secrets.
    """
    try:
        provider = get_kms_provider()
        health = provider.health_check()
        status_code = 200 if health.get('status') == 'HEALTHY' else 503
        return jsonify({
            'status': health.get('status', 'UNKNOWN'),
            'provider': health.get('provider', 'UNKNOWN'),
            'latency_ms': health.get('latency_ms', 0.0),
            'details': health.get('details', {})
        }), status_code
    except Exception as e:
        return jsonify({
            'status': 'UNAVAILABLE',
            'provider': 'UNKNOWN',
            'error': str(e)
        }), 503


@evidence_api.route('/system/health', methods=['GET'])
@jwt_required()
def get_unified_system_health():
    """
    Shared authenticated telemetry endpoint for all dashboard roles (Admin, Police, Hospital, Doctor, Lab).
    Reports live Sovereign KMS health alongside live Ethers.js + Ganache blockchain contract diagnostics
    without exposing keys, tokens, or credentials.
    """
    force_refresh = str(request.args.get('refresh', '')).strip().lower() in ('1', 'true', 'yes')

    kms_status = 'UNAVAILABLE'
    kms_provider = 'UNKNOWN'
    kms_details = {}
    try:
        provider = get_kms_provider()
        kms_health = provider.health_check() or {}
        kms_status = kms_health.get('status', 'UNKNOWN')
        kms_provider = kms_health.get('provider', 'UNKNOWN')
        kms_details = kms_health.get('details', {})
    except Exception as e:
        kms_details = {'error': str(e)}

    bc_details = {
        'connected': False,
        'status': 'offline',
        'state_code': 'GANACHE_RPC_UNREACHABLE',
        'reason': 'Blockchain diagnostics unavailable',
    }
    try:
        bc = BlockchainHelper()
        bc_details = bc.get_health_details(use_cache=not force_refresh)
    except Exception as e:
        bc_details = {
            'connected': False,
            'status': 'offline',
            'state_code': 'ADAPTER_UNAVAILABLE',
            'reason': str(e),
        }

    return jsonify({
        'kms_status': kms_status,
        'kms_provider': kms_provider,
        'kms_details': kms_details,
        'blockchain_status': bc_details.get('status', 'offline'),
        'blockchain_connected': bool(bc_details.get('connected')),
        'blockchain_state_code': bc_details.get('state_code', 'GANACHE_RPC_UNREACHABLE'),
        'blockchain_reason': bc_details.get('reason', ''),
        'blockchain': {
            'connected': bool(bc_details.get('connected')),
            'status': bc_details.get('status', 'offline'),
            'state_code': bc_details.get('state_code', 'GANACHE_RPC_UNREACHABLE'),
            'reason': bc_details.get('reason', ''),
            'adapter_engine': bc_details.get('adapter_engine', 'ethers.js'),
            'adapter_version': bc_details.get('adapter_version'),
            'transport_mode': bc_details.get('transport_mode'),
            'network_id': bc_details.get('network_id'),
            'chain_id': bc_details.get('chain_id'),
            'expected_network_id': bc_details.get('expected_network_id'),
            'block_number': bc_details.get('block_number'),
            'contract_address': bc_details.get('contract_address'),
            'rpc_reachable': bool(bc_details.get('rpc_reachable')),
            'contract_deployed': bool(bc_details.get('contract_deployed')),
            'contract_reachable': bool(bc_details.get('contract_reachable')),
            'can_transact': bool(bc_details.get('can_transact')),
        },
    }), 200


def _collect_report_dossier_context(
    report: Report,
    upload_folder: str,
    session,
    blockchain_status_ctx: tuple | None = None,
) -> dict:
    """
    Extracts all contextual records (metadata, baselines, disk state, blockchain, custody, anomalies)
    for dossier construction.
    """
    crime = report.crime
    station_name = "N/A"
    station_id = None
    if crime:
        station_id = crime.station_id
        if crime.police_station:
            station_name = crime.police_station.station_name

    case_metadata = {
        'crime_id': crime.crime_id if crime else None,
        'fir_no': crime.fir_no if crime else 'CASE-UNKNOWN',
        'crime_type': crime.crime_type if crime else 'N/A',
        'date_of_crime': crime.date_of_crime if crime else None,
        'station_id': station_id,
        'station_name': station_name
    }

    evidence_baseline = {
        'report_id': report.report_id,
        'file_name': report.file_name,
        'sha256_hash': report.sha256_hash,
        'md5_hash': report.md5_hash,
        'lab_id': report.lab_id
    }

    filepath = os.path.join(upload_folder, report.file_name) if report.file_name else None
    disk_verif = {
        'file_missing': False,
        'file_tampered': False,
        'file_verified': False,
        'actual_disk_sha256': None
    }
    if not filepath or not os.path.exists(filepath) or not os.path.isfile(filepath):
        disk_verif['file_missing'] = True
    else:
        try:
            actual_hash = calculate_sha256(filepath)
            disk_verif['actual_disk_sha256'] = actual_hash
            if report.sha256_hash and actual_hash.lower() == report.sha256_hash.lower():
                disk_verif['file_verified'] = True
            else:
                disk_verif['file_tampered'] = True
        except Exception as e:
            logger.error(f"Error calculating disk hash for dossier report #{report.report_id}: {e}")
            disk_verif['file_missing'] = True

    resolved_contract = current_app.config.get('CONTRACT_ADDRESS') or Config.CONTRACT_ADDRESS or None
    bc_info = {
        'status': report.blockchain_status or 'unanchored',
        'tx_hash': report.blockchain_tx_hash,
        'block_number': report.blockchain_block_number,
        'contract_address': resolved_contract,
        'registered_hash': None
    }
    try:
        if blockchain_status_ctx is not None:
            bc, bc_connected = blockchain_status_ctx
        else:
            bc = BlockchainHelper()
            bc_connected = bc.is_connected()
        if not bc_info['contract_address'] and bc is not None:
            try:
                bc_info['contract_address'] = bc.get_health_details(use_cache=True).get('contract_address')
            except Exception:
                pass
        if bc_connected and report.sha256_hash:
            on_chain = bc.verify_evidence_on_chain(report.report_id, report.sha256_hash)
            if on_chain.get('contract_address'):
                bc_info['contract_address'] = on_chain.get('contract_address')
            if on_chain.get('anchored'):
                bc_info['registered_hash'] = on_chain.get('registered_hash')
                bc_info['status'] = 'confirmed' if on_chain.get('matched') else 'mismatch'
    except Exception as bc_err:
        logger.warning(f"Blockchain check for dossier #{report.report_id} encountered: {bc_err}")

    custody_rows = session.query(ChainOfCustody).filter_by(
        report_id=report.report_id
    ).order_by(ChainOfCustody.custody_id.asc()).all()

    custody_events = []
    for c in custody_rows:
        custody_events.append({
            'custody_id': c.custody_id,
            'action_type': c.action_type,
            'actor_name': c.actor.user_name if c.actor else None,
            'source_custodian_name': c.source_custodian.user_name if c.source_custodian else None,
            'destination_custodian_name': c.destination_custodian.user_name if c.destination_custodian else None,
            'event_timestamp': serialize_custody_event_iso(
                c.event_timestamp,
                action_type=c.action_type,
                custody_id=c.custody_id
            ),
            'transfer_status': c.transfer_status,
            'integrity_status': c.integrity_status,
            'notes': c.notes
        })

    if report.crime_id:
        anom_filter = (Anomaly.report_id == report.report_id) | (Anomaly.crime_id == report.crime_id)
    else:
        anom_filter = (Anomaly.report_id == report.report_id)
    anomalies_rows = session.query(Anomaly).filter(anom_filter).order_by(Anomaly.anomaly_id.asc()).all()

    anomalies_list = []
    for a in anomalies_rows:
        reviews_list = []
        for r in a.reviews:
            reviews_list.append({
                'review_id': r.review_id,
                'reviewer_name': r.reviewer_name or (r.reviewer.user_name if r.reviewer else "Unknown"),
                'previous_status': r.previous_status,
                'new_status': r.new_status,
                'review_notes': r.review_notes,
                'created_at': ensure_utc_iso(r.created_at)
            })

        anomalies_list.append({
            'anomaly_id': a.anomaly_id,
            'anomaly_type': a.anomaly_type,
            'severity': a.severity,
            'risk_score': a.risk_score,
            'status': a.status,
            'title': a.title,
            'detected_at': ensure_utc_iso(a.detected_at),
            'occurrence_count': a.occurrence_count,
            'reviews': reviews_list
        })

    return {
        'case_metadata': case_metadata,
        'evidence_baseline': evidence_baseline,
        'disk_verif': disk_verif,
        'bc_info': bc_info,
        'custody_events': custody_events,
        'anomalies_list': anomalies_list
    }


@evidence_api.route('/<int:report_id>/dossier', methods=['GET'])
@jwt_required()
def generate_court_dossier(report_id):
    """
    Generates a certified Forensic Court Dossier for an authorized evidence record.
    Supports ?format=pdf (default binary attachment) and ?format=json (canonical manifest payload).
    """
    if request.user.get('role') == 'police':
        record_audit_event(
            request.user.get('login_id'),
            f"Blocked Police access to restricted dossier route /api/evidence/{report_id}/dossier",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Court Dossier access is restricted to Administrators'}), 403
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))
    output_format = request.args.get('format', 'pdf').lower()

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        # 1. Authorization check
        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        ctx = _collect_report_dossier_context(report, upload_folder, session)
        case_metadata = ctx['case_metadata']
        evidence_baseline = ctx['evidence_baseline']
        disk_verif = ctx['disk_verif']
        bc_info = ctx['bc_info']
        custody_events = ctx['custody_events']
        anomalies_list = ctx['anomalies_list']

        # Build Canonical Manifest & Sign
        now_iso = ensure_utc_iso(utc_now())
        issuing_username = request.user.get('user_name', request.user.get('username', 'investigator'))

        manifest_dict = build_canonical_manifest(
            report_id=report_id,
            evidence_baseline=evidence_baseline,
            case_metadata=case_metadata,
            custody_events=custody_events,
            blockchain_info=bc_info,
            anomalies=anomalies_list,
            issuing_user=issuing_username,
            issuance_timestamp_utc=now_iso
        )

        canonical_json, canonical_bytes, manifest_sha256 = serialize_canonical_manifest(manifest_dict)

        # Multi-agency key resolution and authorization
        router = get_agency_router()
        req_data = request.get_json(silent=True) or {}
        requested_key_id = request.args.get('signing_key_id') or req_data.get('signing_key_id')
        try:
            authorized_key_id = router.resolve_signing_key_id(
                user=request.user,
                report=report,
                requested_key_id=requested_key_id
            )
            authorized_key_id = _resolve_signing_key_alias(authorized_key_id, requested_key_id)
        except KmsAuthorizationError as auth_err:
            return jsonify({'error': str(auth_err), 'error_code': 'KMS_UNAUTHORIZED'}), 403

        # Sign manifest via sovereign KMS provider with fail-closed semantics
        signer = DossierSigner(key_id=authorized_key_id)
        try:
            sig_meta = signer.sign_manifest_bytes(
                canonical_bytes,
                context={'user': request.user, 'report_id': report_id}
            )
        except (KmsConnectionError, KmsUnavailableError) as kms_down:
            logger.error(f"KMS provider unavailable during dossier generation for Report #{report_id}: {kms_down}")
            return jsonify({
                'error': 'Cryptographic Key Management Service is temporarily unavailable. Dossier generation aborted.',
                'error_code': 'KMS_UNAVAILABLE',
                'provider': getattr(signer._provider, 'provider_type', 'UNKNOWN')
            }), 503
        except KmsRateLimitError as rle:
            return jsonify({'error': 'KMS rate limit exceeded. Please retry later.', 'error_code': 'KMS_RATE_LIMIT'}), 429
        except (KmsAuthenticationError, KmsKeyNotFoundError, KmsConfigurationError) as kms_cfg:
            logger.error(f"KMS configuration or credential error: {kms_cfg}")
            return jsonify({'error': 'Cryptographic signing service misconfigured or key missing.', 'error_code': 'KMS_CONFIG_ERROR'}), 500

        # Log generation event
        session.add(AuditLog(
            login_id=request.user.get('login_id'),
            action=f"DOSSIER_GENERATED: Issued court dossier for Report #{report_id} (FIR: {case_metadata['fir_no']}). Key: {authorized_key_id}. Manifest SHA: {manifest_sha256[:16]}...",
            ip_address=request.remote_addr
        ))
        session.commit()

        if output_format == 'json':
            return jsonify({
                'manifest': manifest_dict,
                'manifest_sha256': manifest_sha256,
                'signature': sig_meta,
                'disk_verification': disk_verif
            }), 200

        # Generate Binary PDF Exhibit
        pdf_bytes = generate_dossier_pdf(
            manifest_dict=manifest_dict,
            manifest_sha256=manifest_sha256,
            signature_meta=sig_meta,
            disk_verification=disk_verif
        )

        fir_slug = case_metadata['fir_no'].replace('/', '_').replace('\\', '_').replace(' ', '_')
        safe_filename = f"EXHIBIT_{fir_slug}_R{report_id}.pdf"

        response = make_response(pdf_bytes)
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename="{safe_filename}"'
        response.headers['X-Dossier-Manifest-SHA256'] = manifest_sha256
        response.headers['X-Dossier-Signed'] = str(sig_meta.get('is_signed', False))
        response.headers['X-Dossier-Key-ID'] = sig_meta.get('key_id', 'unsigned')
        if sig_meta.get('signature_hex'):
            response.headers['X-Dossier-Signature-Hex'] = sig_meta['signature_hex']
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        return response


@evidence_api.route('/<int:report_id>/dossier/verify-manifest', methods=['POST'])
@jwt_required()
def verify_court_dossier_manifest(report_id):
    """
    Multi-plane verification of a court dossier exhibit:
    Plane 1: Digital signature verification (Ed25519)
    Plane 2: Manifest SHA-256 digest integrity
    Plane 3: Current database synchronization & drift
    Plane 4: Live physical evidence file check
    Plane 5: Blockchain anchoring consensus
    """
    if request.user.get('role') == 'police':
        record_audit_event(
            request.user.get('login_id'),
            f"Blocked Police access to restricted dossier route /api/evidence/{report_id}/dossier/verify-manifest",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Court Dossier access is restricted to Administrators'}), 403
    data = request.get_json() or {}
    manifest = data.get('manifest')
    sig_hex = data.get('signature_hex')
    claimed_sha = data.get('manifest_sha256')

    if not manifest:
        return jsonify({'error': 'Missing manifest dictionary in request body'}), 400

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        # 1. Canonical re-serialization
        try:
            canonical_json, canonical_bytes, calculated_sha = serialize_canonical_manifest(manifest)
        except Exception as se:
            return jsonify({'error': f'Failed to serialize manifest: {str(se)}'}), 400

        # Plane 1: Digital signature verification via Trusted Public Key Registry
        explicit_key = data.get('signing_key_id') or manifest.get('metadata', {}).get('signing_key_id')
        expected_fp = data.get('public_key_fingerprint')

        candidate_keys = []
        if explicit_key:
            candidate_keys.append(explicit_key)
        else:
            try:
                router = get_agency_router()
                agency_key = router.resolve_signing_key_id(user=request.user, report=report)
                if agency_key:
                    candidate_keys.append(agency_key)
            except Exception:
                pass
            if DEFAULT_KEY_ID not in candidate_keys:
                candidate_keys.append(DEFAULT_KEY_ID)

        is_sig_valid = False
        sig_msg = "Cryptographic signature verification failed: signature does not match canonical manifest content or key"
        error_code = "INVALID_SIGNATURE"
        key_id = candidate_keys[0] if candidate_keys else DEFAULT_KEY_ID

        for candidate in candidate_keys:
            valid, msg, code = DossierSigner.verify_dossier_signature(
                canonical_bytes=canonical_bytes,
                signature_hex=sig_hex,
                key_id=candidate,
                expected_fingerprint=expected_fp
            )
            key_id = candidate
            sig_msg = msg
            error_code = code
            if valid:
                is_sig_valid = True
                break

        plane1_sig = {
            'verified': is_sig_valid,
            'reason': sig_msg,
            'status_code': error_code,
            'algorithm': 'Ed25519',
            'key_id': key_id,
            'fingerprint': expected_fp
        }

        # Plane 2: Digest Integrity
        plane2_digest = {
            'calculated_sha256': calculated_sha,
            'claimed_sha256': claimed_sha,
            'matched': (calculated_sha.lower() == claimed_sha.lower()) if claimed_sha else True
        }

        # Plane 3: Current Database State Drift
        live_coc_count = session.query(ChainOfCustody).filter_by(report_id=report_id).count()
        snapshot_coc_count = len(manifest.get('custody_ledger', []))
        drift_events = live_coc_count - snapshot_coc_count

        plane3_sync = {
            'snapshot_custody_events': snapshot_coc_count,
            'current_db_custody_events': live_coc_count,
            'state_drift_detected': (drift_events != 0),
            'status': 'STATE_IDENTICAL' if drift_events == 0 else f"STATE_ADVANCED (+{drift_events} events)"
        }

        # Plane 4: Physical File Check
        plane4_file = {
            'status': 'UNKNOWN',
            'disk_sha256': None,
            'baseline_sha256': report.sha256_hash
        }
        filepath = os.path.join(upload_folder, report.file_name) if report.file_name else None
        if filepath and os.path.exists(filepath) and os.path.isfile(filepath):
            try:
                actual_hash = calculate_sha256(filepath)
                plane4_file['disk_sha256'] = actual_hash
                if report.sha256_hash and actual_hash.lower() == report.sha256_hash.lower():
                    plane4_file['status'] = 'VERIFIED_AUTHENTIC'
                else:
                    plane4_file['status'] = 'TAMPERED'
            except Exception as e:
                plane4_file['status'] = f'IO_ERROR: {str(e)}'
        else:
            plane4_file['status'] = 'FILE_MISSING'

        # Plane 5: Blockchain Check
        plane5_chain = {
            'node_connected': False,
            'on_chain_matched': None,
            'status': 'OFFLINE'
        }
        try:
            bc = BlockchainHelper()
            connected = bc.is_connected()
            plane5_chain['node_connected'] = connected
            if connected and report.sha256_hash:
                on_chain = bc.verify_evidence_on_chain(report.report_id, report.sha256_hash)
                if not on_chain.get('anchored'):
                    plane5_chain['on_chain_matched'] = None
                    plane5_chain['status'] = 'NOT_ANCHORED'
                elif on_chain.get('matched'):
                    plane5_chain['on_chain_matched'] = True
                    plane5_chain['status'] = 'MATCH'
                else:
                    plane5_chain['on_chain_matched'] = False
                    plane5_chain['status'] = 'MISMATCH'
            else:
                plane5_chain['status'] = 'BLOCKCHAIN_OFFLINE'
        except Exception:
            plane5_chain['status'] = 'BLOCKCHAIN_OFFLINE'

        # Overall synthesis
        overall_valid = (
            plane1_sig['verified'] and
            plane2_digest['matched'] and
            (plane4_file['status'] == 'VERIFIED_AUTHENTIC') and
            plane5_chain['status'] != 'MISMATCH'
        )

        return jsonify({
            'report_id': report_id,
            'overall_authentic': overall_valid,
            'plane_1_digital_signature': plane1_sig,
            'plane_2_manifest_digest': plane2_digest,
            'plane_3_database_sync': plane3_sync,
            'plane_4_evidence_file': plane4_file,
            'plane_5_blockchain': plane5_chain
        }), 200


def _lock_query_for_update(query):
    """Applies SELECT ... FOR UPDATE on PostgreSQL to serialize concurrent dossier transitions."""
    try:
        bind = query.session.get_bind()
        if bind and bind.dialect and bind.dialect.name == 'postgresql':
            return query.with_for_update()
    except Exception:
        pass
    return query


def _dossier_report_ids(dossier: ForensicDossier) -> list[int]:
    """Extracts deterministic sorted report IDs bound to an issued or draft dossier."""
    ids = [ex.report_id for ex in (dossier.exhibits or []) if ex.report_id is not None]
    if not ids and dossier.report_id is not None:
        ids = [dossier.report_id]
    if not ids:
        manifest = dossier.get_manifest_dict()
        if isinstance(manifest, dict) and isinstance(manifest.get('report_ids'), list):
            ids = [int(r) for r in manifest['report_ids'] if r is not None]
    return sorted({int(r) for r in ids})


def _find_matching_dossier(
    session,
    crime_id: int,
    exhibit_signature: str,
    dossier_scope: str,
    clean_ids: list[int],
    statuses,
    exclude_dossier_ids: set[int] | None = None,
):
    """Finds an existing dossier for the same case/scope/exhibits across both 0011 and 0008 schemas."""
    exclude = exclude_dossier_ids or set()
    target_scope = (dossier_scope or 'SINGLE_EXHIBIT').strip().upper()
    target_ids = sorted({int(r) for r in clean_ids})

    candidates = (
        session.query(ForensicDossier)
        .filter(
            ForensicDossier.crime_id == crime_id,
            ForensicDossier.status.in_(list(statuses)),
        )
        .order_by(ForensicDossier.dossier_id.desc())
        .all()
    )
    if not candidates:
        return None

    v11_map = fetch_dossier_v11_meta(session, [d.dossier_id for d in candidates])
    for d in candidates:
        if d.dossier_id in exclude:
            continue
        meta = d.get_lifecycle_meta(v11_meta=v11_map.get(d.dossier_id), session=session)
        if meta.get('exhibit_signature') and meta['exhibit_signature'] == exhibit_signature:
            return d
        d_scope = (d.dossier_scope or 'SINGLE_EXHIBIT').strip().upper()
        if d_scope == target_scope and _dossier_report_ids(d) == target_ids:
            return d
    return None


def _conflict_for_existing_dossier(existing: ForensicDossier, session, message: str, error_code: str):
    """Returns standardized HTTP 409 payload referencing the existing dossier."""
    existing_dict = existing.to_dict(session=session)
    return jsonify({
        'error': message,
        'error_code': error_code,
        'existing_dossier_id': existing.dossier_id,
        'existing_dossier_number': existing.dossier_number,
        'existing_dossier': existing_dict,
    }), 409


def _collect_lineage_chain(session, dossier: ForensicDossier) -> list[dict]:
    """Resolves the ordered version history chain for a dossier across 0011 and 0008 schemas."""
    all_case_dossiers = (
        session.query(ForensicDossier)
        .filter(ForensicDossier.crime_id == dossier.crime_id)
        .order_by(ForensicDossier.dossier_id.asc())
        .all()
    )
    if not all_case_dossiers:
        return []
    v11_map = fetch_dossier_v11_meta(session, [d.dossier_id for d in all_case_dossiers])
    metas = {
        d.dossier_id: d.get_lifecycle_meta(v11_meta=v11_map.get(d.dossier_id), session=session)
        for d in all_case_dossiers
    }
    target_meta = metas.get(dossier.dossier_id, {})
    target_root = target_meta.get('root_dossier_id')

    if target_root:
        chain = [
            d for d in all_case_dossiers
            if d.dossier_id == target_root or metas[d.dossier_id].get('root_dossier_id') == target_root
        ]
    else:
        # Also traverse superseded_by_id / parent_dossier_id links when root_dossier_id is unset (e.g. v1 before v2)
        by_id = {d.dossier_id: d for d in all_case_dossiers}
        connected = {dossier.dossier_id}
        changed = True
        while changed:
            changed = False
            for d in all_case_dossiers:
                m = metas[d.dossier_id]
                links = {d.dossier_id, d.superseded_by_id, m.get('parent_dossier_id'), m.get('root_dossier_id')}
                links.discard(None)
                if links & connected and not links.issubset(connected):
                    connected.update(links)
                    changed = True
        chain = [by_id[did] for did in sorted(connected) if did in by_id]

    chain.sort(key=lambda d: (metas[d.dossier_id].get('version', 1), d.dossier_id))
    return [
        {
            'dossier_id': d.dossier_id,
            'dossier_number': d.dossier_number,
            'version': metas[d.dossier_id].get('version', 1),
            'status': d.status,
            'generated_at': ensure_utc_iso(d.generated_at),
            'issued_at': metas[d.dossier_id].get('issued_at'),
            'correction_reason': metas[d.dossier_id].get('correction_reason'),
            'parent_dossier_id': metas[d.dossier_id].get('parent_dossier_id'),
            'superseded_by_id': d.superseded_by_id,
            'revoked_at': ensure_utc_iso(d.revoked_at),
            'revocation_reason': d.revocation_reason,
            'revoked_by_name': d.revoked_by.user_name if d.revoked_by else None,
        }
        for d in chain
    ]


def _validate_admin_case_selection(session, crime_id: int, report_ids_raw, user_ctx):
    """Locks the parent FIR/Crime row and validates exhibit ownership, baselines, and uniqueness."""
    if not isinstance(report_ids_raw, list) or len(report_ids_raw) == 0:
        return None, (jsonify({'error': 'report_ids must be a non-empty list of evidence report IDs'}), 400)
    try:
        clean_ids = [int(rid) for rid in report_ids_raw]
    except (TypeError, ValueError):
        return None, (jsonify({'error': 'report_ids must contain valid integer IDs'}), 400)
    if len(set(clean_ids)) != len(clean_ids):
        return None, (jsonify({'error': 'Duplicate exhibit selections are not allowed in a dossier'}), 400)

    crime = _lock_query_for_update(session.query(Crime).filter_by(crime_id=crime_id)).first()
    if not crime:
        return None, (jsonify({'error': 'FIR / Case record not found'}), 404)

    reports = session.query(Report).filter(Report.report_id.in_(clean_ids)).all()
    by_id = {r.report_id: r for r in reports}
    missing = [rid for rid in clean_ids if rid not in by_id]
    if missing:
        return None, (jsonify({'error': f'Evidence report(s) not found: {missing}'}), 404)

    ordered_reports = [by_id[rid] for rid in clean_ids]
    for r in ordered_reports:
        if r.crime_id != crime_id:
            return None, (jsonify({'error': f'Evidence Report #{r.report_id} belongs to a different FIR/case'}), 400)
        if not r.sha256_hash:
            return None, (jsonify({'error': f'Evidence Report #{r.report_id} lacks a registered SHA-256 integrity baseline'}), 400)
        auth_ok, auth_reason = check_report_authorization(r, user_ctx, session)
        if not auth_ok:
            return None, (jsonify({'error': f'Access denied on Report #{r.report_id}: {auth_reason}'}), 403)

    return (crime, ordered_reports, clean_ids), None


def _finalize_and_issue_dossier(
    session,
    *,
    crime: Crime,
    ordered_reports: list[Report],
    dossier_scope: str,
    exhibit_signature: str,
    dossier_number: str,
    upload_folder: str,
    login_id: int,
    user_ctx: dict,
    requested_key_id: str | None,
    existing_draft: ForensicDossier | None = None,
    parent_dossier: ForensicDossier | None = None,
    version: int = 1,
    root_dossier_id: int | None = None,
    correction_reason: str | None = None,
    use_legacy_single_manifest: bool = False,
):
    """
    Shared fail-closed cryptographic signing, PDF+QR generation, exhibit registration,
    and transactional persistence routine for all dossier issuance flows.
    """
    shared_bc = BlockchainHelper()
    shared_bc_connected = False
    try:
        shared_bc_connected = shared_bc.is_connected()
    except Exception as bc_conn_err:
        logger.warning(f"Shared blockchain connectivity check skipped: {bc_conn_err}")
    bc_ctx = (shared_bc, shared_bc_connected)

    contexts = [
        _collect_report_dossier_context(r, upload_folder, session, blockchain_status_ctx=bc_ctx)
        for r in ordered_reports
    ]
    case_metadata = contexts[0]['case_metadata']
    user_obj = session.query(Login).filter_by(login_id=login_id).first()
    issuing_display = user_obj.user_name if user_obj else user_ctx.get('user_name', 'Authorized Officer')

    now = utc_now()
    now_naive = utc_now_naive()
    now_iso = ensure_utc_iso(now)

    if use_legacy_single_manifest and len(ordered_reports) == 1:
        rep = ordered_reports[0]
        ctx = contexts[0]
        manifest_dict = build_canonical_manifest(
            report_id=rep.report_id,
            evidence_baseline=ctx['evidence_baseline'],
            case_metadata=case_metadata,
            custody_events=ctx['custody_events'],
            blockchain_info=ctx['bc_info'],
            anomalies=ctx['anomalies_list'],
            issuing_user=issuing_display,
            issuance_timestamp_utc=now_iso,
            dossier_number=dossier_number,
        )
        manifest_version = '1.0'
        merkle_root = None
    else:
        exhibits_input = []
        for idx, (rep, ctx) in enumerate(zip(ordered_reports, contexts)):
            exhibits_input.append({
                'exhibit_order': idx + 1,
                'exhibit_code': f"EXH-{idx + 1:02d}",
                'report_id': rep.report_id,
                'file_name': rep.file_name,
                'sha256_hash': rep.sha256_hash,
                'md5_hash': rep.md5_hash,
                'lab_id': rep.lab_id,
                'blockchain_info': ctx['bc_info'],
                'custody_events': ctx['custody_events'],
                'anomalies': ctx['anomalies_list'],
            })

        manifest_dict = build_multi_exhibit_manifest(
            exhibits_data=exhibits_input,
            case_metadata=case_metadata,
            issuing_user=issuing_display,
            issuance_timestamp_utc=now_iso,
            dossier_number=dossier_number,
            dossier_scope=dossier_scope,
        )
        if version > 1 or correction_reason or (parent_dossier is not None):
            manifest_dict['version_lineage'] = {
                'version': int(version),
                'parent_dossier_number': parent_dossier.dossier_number if parent_dossier else None,
                'correction_reason': correction_reason,
            }
        manifest_version = '1.1'
        merkle_root = (manifest_dict.get('merkle_notarization') or {}).get('merkle_root')

    canonical_json, canonical_bytes, manifest_sha256 = serialize_canonical_manifest(manifest_dict)

    router = get_agency_router()
    try:
        authorized_key_id = router.resolve_signing_key_id(
            user=user_ctx,
            report=ordered_reports[0],
            requested_key_id=requested_key_id,
        )
        authorized_key_id = _resolve_signing_key_alias(authorized_key_id, requested_key_id)
    except KmsAuthorizationError as auth_err:
        session.add(AuditLog(
            login_id=login_id,
            action=f"DOSSIER_SIGNING_DENIED: Unauthorized key access on Case #{crime.crime_id}: {auth_err}",
            ip_address=request.remote_addr,
        ))
        session.commit()
        return jsonify({'error': str(auth_err), 'error_code': 'KMS_UNAUTHORIZED'}), 403

    signer = DossierSigner(key_id=authorized_key_id)
    try:
        sig_meta = signer.sign_manifest_bytes(
            canonical_bytes,
            context={'user': user_ctx, 'crime_id': crime.crime_id, 'report_ids': [r.report_id for r in ordered_reports]},
        )
    except (KmsConnectionError, KmsUnavailableError):
        session.add(AuditLog(
            login_id=login_id,
            action=f"DOSSIER_SIGNING_FAILED: KMS unavailable for Case #{crime.crime_id}",
            ip_address=request.remote_addr,
        ))
        session.commit()
        return jsonify({'error': 'Cryptographic Key Management Service is temporarily unavailable.', 'error_code': 'KMS_UNAVAILABLE'}), 503
    except KmsRateLimitError:
        return jsonify({'error': 'KMS rate limit exceeded.', 'error_code': 'KMS_RATE_LIMIT'}), 429
    except (KmsAuthenticationError, KmsKeyNotFoundError, KmsConfigurationError) as kms_cfg:
        logger.error(f"KMS configuration error for Case #{crime.crime_id}: {kms_cfg}")
        return jsonify({'error': 'Cryptographic signing service misconfigured or key missing.', 'error_code': 'KMS_CONFIG_ERROR'}), 500

    if not sig_meta.get('is_signed') or not sig_meta.get('signature_hex'):
        return jsonify({'error': 'Failed to cryptographically sign court dossier with Ed25519'}), 500

    qr_ref = generate_public_reference(dossier_number, manifest_sha256)
    qr_path = f"/verify-exhibit?ref={qr_ref}"
    qr_svg = generate_dossier_qr_svg(qr_path)

    disk_summary = (
        contexts[0]['disk_verif']
        if (use_legacy_single_manifest and len(ordered_reports) == 1)
        else {
            'file_missing': any(c['disk_verif'].get('file_missing') for c in contexts),
            'file_tampered': any(c['disk_verif'].get('file_tampered') for c in contexts),
            'file_verified': all(c['disk_verif'].get('file_verified') for c in contexts),
        }
    )

    try:
        pdf_bytes = generate_dossier_pdf(
            manifest_dict=manifest_dict,
            manifest_sha256=manifest_sha256,
            signature_meta=sig_meta,
            disk_verification=disk_summary,
            qr_payload=qr_path,
        )
        prefix = f"dossier_r{ordered_reports[0].report_id}" if (use_legacy_single_manifest and len(ordered_reports) == 1) else f"dossier_c{crime.crime_id}"
        rel_file_path, pdf_sha256 = save_dossier_pdf(pdf_bytes, filename_prefix=prefix)
    except Exception as e:
        logger.error(f"Failed to generate or persist court dossier PDF artifact: {e}")
        return jsonify({'error': f'Failed to generate/store court dossier PDF artifact: {str(e)}'}), 500

    try:
        # Transition parent dossier BEFORE setting new version to ISSUED so partial unique index passes cleanly
        if parent_dossier is not None:
            if (parent_dossier.status or '').upper() != DOSSIER_STATUS_REVOKED:
                parent_dossier.status = DOSSIER_STATUS_SUPERSEDED
            parent_dossier.superseded_by_id = existing_draft.dossier_id if existing_draft else None
            session.flush()

        target_report_id = None if dossier_scope == 'CASE_BUNDLE' else ordered_reports[0].report_id

        if existing_draft is not None:
            dossier = existing_draft
            dossier.report_id = target_report_id
            dossier.station_id = case_metadata.get('station_id')
            dossier.dossier_scope = dossier_scope
            dossier.exhibit_count = len(ordered_reports)
            dossier.merkle_root = merkle_root
            dossier.merkle_algorithm = 'rfc6962'
            dossier.generated_by_id = login_id
            dossier.issuing_officer_name = issuing_display
            dossier.generated_at = now_naive
            dossier.manifest_version = manifest_version
            dossier.manifest_payload = canonical_json
            dossier.manifest_sha256 = manifest_sha256
            dossier.pdf_sha256 = pdf_sha256
            dossier.pdf_file_path = rel_file_path
            dossier.signing_algorithm = 'Ed25519'
            dossier.signing_key_id = signer.key_id
            dossier.public_key_fingerprint = signer.get_key_fingerprint()
            dossier.signature_hex = sig_meta.get('signature_hex')
            dossier.status = DOSSIER_STATUS_ISSUED

            # Replace draft placeholder exhibits cleanly before issuing
            session.query(ForensicDossierExhibit).filter_by(dossier_id=dossier.dossier_id).delete(synchronize_session=False)
            session.flush()
        else:
            dossier = ForensicDossier(
                dossier_number=dossier_number,
                report_id=target_report_id,
                crime_id=crime.crime_id,
                station_id=case_metadata.get('station_id'),
                dossier_scope=dossier_scope,
                exhibit_count=len(ordered_reports),
                merkle_root=merkle_root,
                merkle_algorithm='rfc6962',
                generated_by_id=login_id,
                issuing_officer_name=issuing_display,
                generated_at=now_naive,
                manifest_version=manifest_version,
                manifest_payload=canonical_json,
                manifest_sha256=manifest_sha256,
                pdf_sha256=pdf_sha256,
                pdf_file_path=rel_file_path,
                signing_algorithm='Ed25519',
                signing_key_id=signer.key_id,
                public_key_fingerprint=signer.get_key_fingerprint(),
                signature_hex=sig_meta.get('signature_hex'),
                status=DOSSIER_STATUS_ISSUED,
                version=version,
                parent_dossier_id=parent_dossier.dossier_id if parent_dossier else None,
                root_dossier_id=root_dossier_id,
                correction_reason=correction_reason,
                issued_at=now_naive,
                updated_at=now_naive,
                exhibit_signature=exhibit_signature,
            )
            session.add(dossier)
            session.flush()

        if parent_dossier is not None and parent_dossier.superseded_by_id != dossier.dossier_id:
            parent_dossier.superseded_by_id = dossier.dossier_id

        if use_legacy_single_manifest and len(ordered_reports) == 1:
            rep = ordered_reports[0]
            ctx = contexts[0]
            session.add(ForensicDossierExhibit(
                dossier_id=dossier.dossier_id,
                report_id=rep.report_id,
                exhibit_order=1,
                exhibit_code='EXH-01',
                logical_filename=rep.file_name,
                baseline_sha256=rep.sha256_hash.lower(),
                md5_hash=rep.md5_hash.lower() if rep.md5_hash else None,
                leaf_index=0,
                leaf_sha256=manifest_sha256,
                inclusion_proof_json='[]',
                custody_snapshot_json=json.dumps(ctx['custody_events']),
                blockchain_status=ctx['bc_info'].get('status', 'unanchored'),
                blockchain_tx_hash=ctx['bc_info'].get('tx_hash'),
                blockchain_block_number=ctx['bc_info'].get('block_number'),
            ))
        else:
            for ex, ctx in zip(manifest_dict['exhibits'], contexts):
                bc = ex.get('blockchain_anchor') or {}
                session.add(ForensicDossierExhibit(
                    dossier_id=dossier.dossier_id,
                    report_id=ex['report_id'],
                    exhibit_order=ex['exhibit_order'],
                    exhibit_code=ex['exhibit_code'],
                    logical_filename=ex['file_name'],
                    baseline_sha256=ex['baseline_sha256'],
                    md5_hash=ex.get('md5_hash'),
                    leaf_index=ex['leaf_index'],
                    leaf_sha256=ex['leaf_sha256'],
                    inclusion_proof_json=json.dumps(ex.get('inclusion_proof') or []),
                    custody_snapshot_json=json.dumps(ctx['custody_events']),
                    blockchain_status=bc.get('status', 'unanchored'),
                    blockchain_tx_hash=bc.get('tx_hash'),
                    blockchain_block_number=bc.get('block_number'),
                ))

        update_dossier_v11_columns(
            session,
            dossier.dossier_id,
            version=version,
            parent_dossier_id=parent_dossier.dossier_id if parent_dossier else None,
            root_dossier_id=root_dossier_id,
            correction_reason=correction_reason,
            issued_at=now_naive,
            updated_at=now_naive,
            exhibit_signature=exhibit_signature,
        )

        action_label = 'CASE_DOSSIER_ISSUED' if not (use_legacy_single_manifest and len(ordered_reports) == 1) else 'DOSSIER_ISSUED'
        ver_suffix = f" (v{version})" if version > 1 else ""
        session.add(AuditLog(
            login_id=login_id,
            action=f"{action_label}: {dossier_number}{ver_suffix} for FIR {case_metadata['fir_no']} ({len(ordered_reports)} exhibit(s)). Manifest SHA: {manifest_sha256[:16]}...",
            ip_address=request.remote_addr,
        ))
        notify_admins_in_session(
            session,
            f"Court Dossier {dossier_number}{ver_suffix} ({len(ordered_reports)} exhibit(s)) issued for FIR {case_metadata['fir_no']}",
            fallback_login_id=login_id,
        )
        session.commit()
    except IntegrityError as ie:
        session.rollback()
        try:
            abs_del = resolve_dossier_filepath(rel_file_path)
            if os.path.exists(abs_del):
                os.remove(abs_del)
        except Exception:
            pass
        logger.warning(f"Concurrent dossier issuance conflict prevented for {dossier_number}: {ie}")
        return jsonify({
            'error': 'A court dossier for this scope and version has already been issued by a concurrent request.',
            'error_code': 'DOSSIER_ALREADY_ISSUED',
        }), 409
    except Exception as persist_err:
        session.rollback()
        try:
            abs_del = resolve_dossier_filepath(rel_file_path)
            if os.path.exists(abs_del):
                os.remove(abs_del)
        except Exception:
            pass
        logger.error(f"Failed to persist court dossier {dossier_number}: {persist_err}")
        return jsonify({'error': f'Failed to persist issued court dossier: {str(persist_err)}'}), 500

    out_dict = dossier.to_dict(session=session)
    out_dict['public_reference'] = qr_ref
    out_dict['qr_verify_path'] = qr_path
    out_dict['qr_svg'] = qr_svg
    return jsonify(out_dict), 201 if existing_draft is None else 200


@evidence_api.route('/<int:report_id>/dossier/issue', methods=['POST'])
@jwt_required()
def issue_court_dossier(report_id):
    """
    Formally issues a single-exhibit Court Dossier (Administrator-only).
    Enforces strict duplicate issuance protection (HTTP 409 Conflict) and row locking.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')

    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to issue court dossier on Report #{report_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators are authorized to formally issue court dossiers'}), 403

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))
    req_data = request.get_json(silent=True) or {}
    requested_key_id = req_data.get('signing_key_id') or request.args.get('signing_key_id')

    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            return jsonify({'error': 'Evidence report not found'}), 404

        authorized, reason = check_report_authorization(report, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if not report.sha256_hash:
            return jsonify({'error': 'Evidence report has no baseline cryptographic hash registered'}), 400

        crime = _lock_query_for_update(session.query(Crime).filter_by(crime_id=report.crime_id)).first()
        if not crime:
            return jsonify({'error': 'Parent FIR / Case record not found'}), 404

        exhibit_signature = compute_exhibit_signature('SINGLE_EXHIBIT', [report.report_id])
        existing_live = _find_matching_dossier(
            session,
            report.crime_id,
            exhibit_signature,
            'SINGLE_EXHIBIT',
            [report.report_id],
            ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED},
        )
        if existing_live:
            return _conflict_for_existing_dossier(
                existing_live,
                session,
                f"Dossier {existing_live.dossier_number} has already been issued for Report #{report.report_id}. Use the correction / new version workflow to revise an issued dossier.",
                'DOSSIER_ALREADY_ISSUED',
            )

        existing_draft = _find_matching_dossier(
            session,
            report.crime_id,
            exhibit_signature,
            'SINGLE_EXHIBIT',
            [report.report_id],
            DRAFT_DOSSIER_STATUSES,
        )
        if existing_draft:
            return _conflict_for_existing_dossier(
                existing_draft,
                session,
                f"An unissued draft ({existing_draft.dossier_number}) already exists for Report #{report.report_id}. Issue or edit the existing draft instead.",
                'DRAFT_ALREADY_EXISTS',
            )

        date_str = utc_now().strftime('%Y%m%d')
        dossier_number = f"DOS-{date_str}-R{report.report_id}-{uuid.uuid4().hex[:8].upper()}"

        return _finalize_and_issue_dossier(
            session,
            crime=crime,
            ordered_reports=[report],
            dossier_scope='SINGLE_EXHIBIT',
            exhibit_signature=exhibit_signature,
            dossier_number=dossier_number,
            upload_folder=upload_folder,
            login_id=login_id,
            user_ctx=request.user,
            requested_key_id=requested_key_id,
            version=1,
            use_legacy_single_manifest=True,
        )


@evidence_api.route('/cases/<int:crime_id>/dossier/issue', methods=['POST'])
@jwt_required()
def issue_case_court_dossier(crime_id):
    """
    Formally issues a multi-exhibit CASE_BUNDLE (or single-exhibit) Court Dossier for a FIR/case.
    Enforces strict row locking and HTTP 409 Conflict duplicate issuance protection.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to issue case court dossier on Crime #{crime_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators are authorized to issue case court dossiers'}), 403

    req_data = request.get_json(silent=True) or {}
    report_ids = req_data.get('report_ids')
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))
    requested_key_id = req_data.get('signing_key_id') or request.args.get('signing_key_id')

    with db_session() as session:
        validated, err_resp = _validate_admin_case_selection(session, crime_id, report_ids, request.user)
        if err_resp:
            return err_resp
        crime, ordered_reports, clean_ids = validated

        dossier_scope = 'CASE_BUNDLE' if len(ordered_reports) > 1 else str(req_data.get('dossier_scope') or 'CASE_BUNDLE')
        exhibit_signature = compute_exhibit_signature(dossier_scope, clean_ids)

        existing_live = _find_matching_dossier(
            session,
            crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED},
        )
        if existing_live:
            return _conflict_for_existing_dossier(
                existing_live,
                session,
                f"Dossier {existing_live.dossier_number} has already been issued for this case and exhibit selection. Create a corrected new version if revisions are required.",
                'DOSSIER_ALREADY_ISSUED',
            )

        existing_draft = _find_matching_dossier(
            session,
            crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            DRAFT_DOSSIER_STATUSES,
        )
        if existing_draft:
            return _conflict_for_existing_dossier(
                existing_draft,
                session,
                f"An unissued draft ({existing_draft.dossier_number}) already exists for this selection. Issue the existing draft instead of creating a duplicate.",
                'DRAFT_ALREADY_EXISTS',
            )

        date_str = utc_now().strftime('%Y%m%d')
        dossier_number = f"DOS-{date_str}-C{crime_id}-{uuid.uuid4().hex[:8].upper()}"

        return _finalize_and_issue_dossier(
            session,
            crime=crime,
            ordered_reports=ordered_reports,
            dossier_scope=dossier_scope,
            exhibit_signature=exhibit_signature,
            dossier_number=dossier_number,
            upload_folder=upload_folder,
            login_id=login_id,
            user_ctx=request.user,
            requested_key_id=requested_key_id,
            version=1,
            use_legacy_single_manifest=False,
        )


@evidence_api.route('/dossiers', methods=['POST'])
@jwt_required()
def create_court_dossier_draft():
    """Creates an editable DRAFT Court Dossier without generating cryptographic signatures or PDFs."""
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to create court dossier draft",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators are authorized to create court dossier drafts'}), 403

    req_data = request.get_json(silent=True) or {}
    try:
        crime_id = int(req_data.get('crime_id'))
    except (TypeError, ValueError):
        return jsonify({'error': 'Valid crime_id is required'}), 400

    report_ids = req_data.get('report_ids')
    notes = (req_data.get('notes') or '').strip()

    with db_session() as session:
        validated, err_resp = _validate_admin_case_selection(session, crime_id, report_ids, request.user)
        if err_resp:
            return err_resp
        crime, ordered_reports, clean_ids = validated

        dossier_scope = 'CASE_BUNDLE' if len(ordered_reports) > 1 else str(req_data.get('dossier_scope') or 'CASE_BUNDLE')
        exhibit_signature = compute_exhibit_signature(dossier_scope, clean_ids)

        existing_live = _find_matching_dossier(
            session,
            crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED},
        )
        if existing_live:
            return _conflict_for_existing_dossier(
                existing_live,
                session,
                f"Dossier {existing_live.dossier_number} is already issued for these exhibits. Use Create New Version instead.",
                'DOSSIER_ALREADY_ISSUED',
            )

        existing_draft = _find_matching_dossier(
            session,
            crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            DRAFT_DOSSIER_STATUSES,
        )
        if existing_draft:
            return _conflict_for_existing_dossier(
                existing_draft,
                session,
                f"Draft {existing_draft.dossier_number} already exists for these exhibits.",
                'DRAFT_ALREADY_EXISTS',
            )

        user_obj = session.query(Login).filter_by(login_id=login_id).first()
        issuing_display = user_obj.user_name if user_obj else request.user.get('user_name', 'Authorized Officer')
        now_naive = utc_now_naive()
        date_str = utc_now().strftime('%Y%m%d')
        dossier_number = f"DOS-{date_str}-C{crime_id}-{uuid.uuid4().hex[:8].upper()}"

        draft_manifest = json.dumps({
            'draft': True,
            'dossier_number': dossier_number,
            'dossier_scope': dossier_scope,
            'report_ids': clean_ids,
            'notes': notes,
            'lifecycle_meta': {
                'version': 1,
                'parent_dossier_id': None,
                'root_dossier_id': None,
                'correction_reason': None,
                'exhibit_signature': exhibit_signature,
            },
        })
        draft_sha = hashlib.sha256(draft_manifest.encode('utf-8')).hexdigest()

        try:
            draft = ForensicDossier(
                dossier_number=dossier_number,
                report_id=None if dossier_scope == 'CASE_BUNDLE' else ordered_reports[0].report_id,
                crime_id=crime_id,
                station_id=crime.station_id,
                dossier_scope=dossier_scope,
                exhibit_count=len(ordered_reports),
                merkle_root=None,
                merkle_algorithm='rfc6962',
                generated_by_id=login_id,
                issuing_officer_name=issuing_display,
                generated_at=now_naive,
                manifest_version='1.1',
                manifest_payload=draft_manifest,
                manifest_sha256=draft_sha,
                pdf_sha256='0' * 64,
                pdf_file_path=None,
                signing_algorithm='Ed25519',
                signing_key_id=get_default_signing_key_id(),
                public_key_fingerprint=None,
                signature_hex=None,
                status=DOSSIER_STATUS_DRAFT,
                version=1,
                updated_at=now_naive,
                exhibit_signature=exhibit_signature,
            )
            session.add(draft)
            session.flush()

            for idx, rep in enumerate(ordered_reports):
                session.add(ForensicDossierExhibit(
                    dossier_id=draft.dossier_id,
                    report_id=rep.report_id,
                    exhibit_order=idx + 1,
                    exhibit_code=f"EXH-{idx + 1:02d}",
                    logical_filename=rep.file_name,
                    baseline_sha256=rep.sha256_hash.lower(),
                    md5_hash=rep.md5_hash.lower() if rep.md5_hash else None,
                    leaf_index=idx,
                    leaf_sha256='0' * 64,
                    inclusion_proof_json='[]',
                    custody_snapshot_json=None,
                    blockchain_status='unanchored',
                ))

            session.add(AuditLog(
                login_id=login_id,
                action=f"DOSSIER_DRAFT_CREATED: Created draft {dossier_number} for FIR {crime.fir_no} ({len(ordered_reports)} exhibit(s))",
                ip_address=request.remote_addr,
            ))
            session.commit()
        except IntegrityError:
            session.rollback()
            return jsonify({'error': 'A draft or issued dossier already exists for this exhibit selection.', 'error_code': 'DRAFT_ALREADY_EXISTS'}), 409

        return jsonify(draft.to_dict(session=session)), 201


@evidence_api.route('/dossiers/<int:dossier_id>', methods=['PATCH', 'PUT'])
@jwt_required()
def update_court_dossier_draft(dossier_id):
    """Updates an unissued DRAFT or NEW_VERSION_DRAFT dossier. Issued/Revoked/Superseded dossiers return 409."""
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to edit court dossier #{dossier_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators are authorized to edit dossier drafts'}), 403

    req_data = request.get_json(silent=True) or {}

    with db_session() as session:
        dossier = _lock_query_for_update(session.query(ForensicDossier).filter_by(dossier_id=dossier_id)).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        if (dossier.status or '').upper() not in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} is {dossier.status} and is cryptographically immutable.",
                'error_code': 'DOSSIER_IMMUTABLE',
            }), 409

        meta = dossier.get_lifecycle_meta(session=session)
        existing_manifest = dossier.get_manifest_dict() if isinstance(dossier.get_manifest_dict(), dict) else {}
        report_ids = req_data.get('report_ids')
        if report_ids is None:
            report_ids = _dossier_report_ids(dossier)

        validated, err_resp = _validate_admin_case_selection(session, dossier.crime_id, report_ids, request.user)
        if err_resp:
            return err_resp
        crime, ordered_reports, clean_ids = validated

        dossier_scope = 'CASE_BUNDLE' if len(ordered_reports) > 1 else str(req_data.get('dossier_scope') or dossier.dossier_scope or 'CASE_BUNDLE')
        exhibit_signature = compute_exhibit_signature(dossier_scope, clean_ids)
        notes = (req_data['notes'].strip() if 'notes' in req_data and req_data['notes'] is not None else (existing_manifest.get('notes') or ''))

        correction_reason = meta.get('correction_reason')
        if 'correction_reason' in req_data:
            cand_reason = (req_data.get('correction_reason') or '').strip()
            if (dossier.status or '').upper() == DOSSIER_STATUS_NEW_VERSION_DRAFT and len(cand_reason) < 5:
                return jsonify({'error': 'Correction reason must be at least 5 characters for a new version draft'}), 400
            correction_reason = cand_reason or None

        exclude_ids = {dossier.dossier_id}
        if meta.get('parent_dossier_id'):
            exclude_ids.add(int(meta['parent_dossier_id']))

        colliding_live = _find_matching_dossier(
            session,
            dossier.crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED},
            exclude_dossier_ids=exclude_ids,
        )
        if colliding_live:
            return _conflict_for_existing_dossier(
                colliding_live,
                session,
                f"Another issued dossier ({colliding_live.dossier_number}) already covers this exhibit selection.",
                'DOSSIER_ALREADY_ISSUED',
            )

        colliding_draft = _find_matching_dossier(
            session,
            dossier.crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            DRAFT_DOSSIER_STATUSES,
            exclude_dossier_ids={dossier.dossier_id},
        )
        if colliding_draft:
            return _conflict_for_existing_dossier(
                colliding_draft,
                session,
                f"Another draft ({colliding_draft.dossier_number}) already covers this exhibit selection.",
                'DRAFT_ALREADY_EXISTS',
            )

        now_naive = utc_now_naive()
        draft_manifest = json.dumps({
            'draft': True,
            'dossier_number': dossier.dossier_number,
            'dossier_scope': dossier_scope,
            'report_ids': clean_ids,
            'notes': notes,
            'lifecycle_meta': {
                'version': meta.get('version', 1),
                'parent_dossier_id': meta.get('parent_dossier_id'),
                'root_dossier_id': meta.get('root_dossier_id'),
                'correction_reason': correction_reason,
                'exhibit_signature': exhibit_signature,
            },
        })

        try:
            dossier.report_id = None if dossier_scope == 'CASE_BUNDLE' else ordered_reports[0].report_id
            dossier.dossier_scope = dossier_scope
            dossier.exhibit_count = len(ordered_reports)
            dossier.manifest_payload = draft_manifest
            dossier.manifest_sha256 = hashlib.sha256(draft_manifest.encode('utf-8')).hexdigest()

            session.query(ForensicDossierExhibit).filter_by(dossier_id=dossier.dossier_id).delete(synchronize_session=False)
            session.flush()
            for idx, rep in enumerate(ordered_reports):
                session.add(ForensicDossierExhibit(
                    dossier_id=dossier.dossier_id,
                    report_id=rep.report_id,
                    exhibit_order=idx + 1,
                    exhibit_code=f"EXH-{idx + 1:02d}",
                    logical_filename=rep.file_name,
                    baseline_sha256=rep.sha256_hash.lower(),
                    md5_hash=rep.md5_hash.lower() if rep.md5_hash else None,
                    leaf_index=idx,
                    leaf_sha256='0' * 64,
                    inclusion_proof_json='[]',
                    custody_snapshot_json=None,
                    blockchain_status='unanchored',
                ))

            update_dossier_v11_columns(
                session,
                dossier.dossier_id,
                correction_reason=correction_reason,
                updated_at=now_naive,
                exhibit_signature=exhibit_signature,
            )
            session.add(AuditLog(
                login_id=login_id,
                action=f"DOSSIER_DRAFT_UPDATED: Updated {dossier.dossier_number} (v{meta.get('version', 1)}, {len(ordered_reports)} exhibit(s))",
                ip_address=request.remote_addr,
            ))
            session.commit()
        except IntegrityError:
            session.rollback()
            return jsonify({'error': 'Draft exhibit selection conflicts with an existing draft or issued dossier.', 'error_code': 'DRAFT_ALREADY_EXISTS'}), 409

        return jsonify(dossier.to_dict(session=session)), 200


@evidence_api.route('/dossiers/<int:dossier_id>/issue', methods=['POST'])
@jwt_required()
def issue_draft_court_dossier(dossier_id):
    """
    Formally issues an unissued DRAFT or NEW_VERSION_DRAFT court dossier.
    Blocks any re-issuance of already ISSUED / ACTIVE / REVOKED / SUPERSEDED / CORRECTION_REQUIRED dossiers with HTTP 409.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to issue court dossier #{dossier_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators are authorized to formally issue court dossiers'}), 403

    req_data = request.get_json(silent=True) or {}
    requested_key_id = req_data.get('signing_key_id') or request.args.get('signing_key_id')
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        dossier = _lock_query_for_update(session.query(ForensicDossier).filter_by(dossier_id=dossier_id)).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        status_upper = (dossier.status or '').upper()
        if status_upper in ISSUED_DOSSIER_STATUSES:
            return _conflict_for_existing_dossier(
                dossier,
                session,
                f"Court dossier {dossier.dossier_number} is already issued and cannot be issued again.",
                'DOSSIER_ALREADY_ISSUED',
            )
        if status_upper == DOSSIER_STATUS_REVOKED:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} is REVOKED and cannot be re-issued. Use the authorized correction workflow to create a new version.",
                'error_code': 'DOSSIER_REVOKED',
            }), 409
        if status_upper == DOSSIER_STATUS_SUPERSEDED:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} has already been superseded by a newer version.",
                'error_code': 'DOSSIER_SUPERSEDED',
            }), 409
        if status_upper == DOSSIER_STATUS_CORRECTION_REQUIRED:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} is flagged CORRECTION_REQUIRED. Create and issue a new version instead.",
                'error_code': 'CORRECTION_REQUIRED',
            }), 409
        if status_upper not in DRAFT_DOSSIER_STATUSES:
            return jsonify({'error': f"Unsupported dossier state for issuance: {dossier.status}"}), 409

        meta = dossier.get_lifecycle_meta(session=session)
        version = int(meta.get('version') or 1)
        parent_id = meta.get('parent_dossier_id')
        root_id = meta.get('root_dossier_id')
        correction_reason = meta.get('correction_reason')

        report_ids = _dossier_report_ids(dossier)
        validated, err_resp = _validate_admin_case_selection(session, dossier.crime_id, report_ids, request.user)
        if err_resp:
            return err_resp
        crime, ordered_reports, clean_ids = validated

        dossier_scope = dossier.dossier_scope or ('CASE_BUNDLE' if len(ordered_reports) > 1 else 'CASE_BUNDLE')
        exhibit_signature = compute_exhibit_signature(dossier_scope, clean_ids)

        parent_dossier = None
        if parent_id:
            parent_dossier = _lock_query_for_update(
                session.query(ForensicDossier).filter_by(dossier_id=int(parent_id))
            ).first()
            if not parent_dossier:
                return jsonify({'error': 'Referenced parent dossier version no longer exists'}), 404
            if (parent_dossier.status or '').upper() == DOSSIER_STATUS_SUPERSEDED or (
                parent_dossier.superseded_by_id is not None and parent_dossier.superseded_by_id != dossier.dossier_id
            ):
                return jsonify({
                    'error': f"Parent dossier {parent_dossier.dossier_number} has already been superseded by another version.",
                    'error_code': 'PARENT_ALREADY_SUPERSEDED',
                }), 409

        exclude_ids = {dossier.dossier_id}
        if parent_dossier is not None:
            exclude_ids.add(parent_dossier.dossier_id)

        existing_live = _find_matching_dossier(
            session,
            dossier.crime_id,
            exhibit_signature,
            dossier_scope,
            clean_ids,
            ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED},
            exclude_dossier_ids=exclude_ids,
        )
        if existing_live:
            return _conflict_for_existing_dossier(
                existing_live,
                session,
                f"Another issued dossier ({existing_live.dossier_number}) already exists for this scope.",
                'DOSSIER_ALREADY_ISSUED',
            )

        resp, status_code = _finalize_and_issue_dossier(
            session,
            crime=crime,
            ordered_reports=ordered_reports,
            dossier_scope=dossier_scope,
            exhibit_signature=exhibit_signature,
            dossier_number=dossier.dossier_number,
            upload_folder=upload_folder,
            login_id=login_id,
            user_ctx=request.user,
            requested_key_id=requested_key_id,
            existing_draft=dossier,
            parent_dossier=parent_dossier,
            version=version,
            root_dossier_id=root_id,
            correction_reason=correction_reason,
            use_legacy_single_manifest=False,
        )
        return resp, status_code


@evidence_api.route('/dossiers/<int:dossier_id>/request-correction', methods=['POST'])
@jwt_required()
def request_dossier_correction(dossier_id):
    """Flags an issued dossier as CORRECTION_REQUIRED while preserving all historical artifacts intact."""
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to flag correction on dossier #{dossier_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators can mark a court dossier for correction'}), 403

    data = request.get_json(silent=True) or {}
    reason = (data.get('reason') or data.get('correction_reason') or '').strip()
    if len(reason) < 5:
        return jsonify({'error': 'A formal correction reason (at least 5 characters) is mandatory'}), 400

    with db_session() as session:
        dossier = _lock_query_for_update(session.query(ForensicDossier).filter_by(dossier_id=dossier_id)).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        status_upper = (dossier.status or '').upper()
        if status_upper == DOSSIER_STATUS_CORRECTION_REQUIRED:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} is already marked CORRECTION_REQUIRED.",
                'error_code': 'ALREADY_CORRECTION_REQUIRED',
                'dossier': dossier.to_dict(session=session),
            }), 409
        if status_upper not in ISSUED_DOSSIER_STATUSES:
            return jsonify({
                'error': f"Only an issued dossier can be flagged for correction (current status: {dossier.status}).",
                'error_code': 'INVALID_LIFECYCLE_TRANSITION',
            }), 409

        dossier.status = DOSSIER_STATUS_CORRECTION_REQUIRED
        update_dossier_v11_columns(
            session,
            dossier.dossier_id,
            correction_reason=reason,
            updated_at=utc_now_naive(),
        )
        session.add(AuditLog(
            login_id=login_id,
            action=f"DOSSIER_CORRECTION_REQUIRED: Dossier {dossier.dossier_number} marked for correction by {request.user.get('user_name')}. Reason: {reason}",
            ip_address=request.remote_addr,
        ))
        notify_admins_in_session(
            session,
            f"Dossier {dossier.dossier_number} flagged Correction Required: {reason}",
            fallback_login_id=login_id,
        )
        session.commit()
        out = dossier.to_dict(session=session)
        out['correction_reason'] = out.get('correction_reason') or reason
        return jsonify(out), 200


@evidence_api.route('/dossiers/<int:dossier_id>/new-version', methods=['POST'])
@jwt_required()
def create_dossier_new_version(dossier_id):
    """
    Creates a linked NEW_VERSION_DRAFT for a CORRECTION_REQUIRED, ISSUED, ACTIVE, or REVOKED dossier
    with a mandatory correction reason, preserving the original issued/revoked version intact.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to create new version for dossier #{dossier_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators can create a corrected new dossier version'}), 403

    data = request.get_json(silent=True) or {}
    reason = (data.get('reason') or data.get('correction_reason') or '').strip()
    if len(reason) < 5:
        return jsonify({'error': 'A mandatory correction reason (at least 5 characters) is required to create a new version'}), 400

    with db_session() as session:
        parent = _lock_query_for_update(session.query(ForensicDossier).filter_by(dossier_id=dossier_id)).first()
        if not parent:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        status_upper = (parent.status or '').upper()
        if status_upper in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': f"Dossier {parent.dossier_number} is already an unissued draft. Edit and issue it instead.",
                'error_code': 'ALREADY_DRAFT',
            }), 409
        if status_upper == DOSSIER_STATUS_SUPERSEDED:
            return jsonify({
                'error': f"Dossier {parent.dossier_number} has already been superseded. Create a new version from the latest active version instead.",
                'error_code': 'DOSSIER_SUPERSEDED',
            }), 409
        if status_upper not in (ISSUED_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED, DOSSIER_STATUS_REVOKED}):
            return jsonify({'error': f"Cannot create new version from status {parent.status}"}), 409

        crime = _lock_query_for_update(session.query(Crime).filter_by(crime_id=parent.crime_id)).first()
        if not crime:
            return jsonify({'error': 'Parent FIR / Case record not found'}), 404

        parent_meta = parent.get_lifecycle_meta(session=session)
        root_id = int(parent_meta.get('root_dossier_id') or parent.dossier_id)

        # Prevent creating multiple concurrent new-version drafts for the same lineage
        case_dossiers = session.query(ForensicDossier).filter_by(crime_id=parent.crime_id).all()
        v11_map = fetch_dossier_v11_meta(session, [d.dossier_id for d in case_dossiers])
        max_version = int(parent_meta.get('version') or 1)
        for d in case_dossiers:
            dm = d.get_lifecycle_meta(v11_meta=v11_map.get(d.dossier_id), session=session)
            same_lineage = (
                d.dossier_id == root_id
                or dm.get('root_dossier_id') == root_id
                or dm.get('parent_dossier_id') == parent.dossier_id
            )
            if same_lineage:
                max_version = max(max_version, int(dm.get('version') or 1))
                if (d.status or '').upper() in DRAFT_DOSSIER_STATUSES:
                    return _conflict_for_existing_dossier(
                        d,
                        session,
                        f"A draft new version ({d.dossier_number}) already exists for this dossier lineage.",
                        'NEW_VERSION_DRAFT_EXISTS',
                    )

        report_ids = data.get('report_ids') if data.get('report_ids') is not None else _dossier_report_ids(parent)
        validated, err_resp = _validate_admin_case_selection(session, parent.crime_id, report_ids, request.user)
        if err_resp:
            return err_resp
        crime, ordered_reports, clean_ids = validated

        next_version = max_version + 1
        dossier_scope = 'CASE_BUNDLE' if len(ordered_reports) > 1 else (parent.dossier_scope or 'CASE_BUNDLE')
        exhibit_signature = compute_exhibit_signature(dossier_scope, clean_ids)
        notes = (data.get('notes') or '').strip()

        base_root_num = parent.dossier_number.split('-V')[0]
        new_dossier_number = f"{base_root_num}-V{next_version}-{uuid.uuid4().hex[:4].upper()}"
        user_obj = session.query(Login).filter_by(login_id=login_id).first()
        issuing_display = user_obj.user_name if user_obj else request.user.get('user_name', 'Authorized Officer')
        now_naive = utc_now_naive()

        draft_manifest = json.dumps({
            'draft': True,
            'dossier_number': new_dossier_number,
            'dossier_scope': dossier_scope,
            'report_ids': clean_ids,
            'notes': notes,
            'lifecycle_meta': {
                'version': next_version,
                'parent_dossier_id': parent.dossier_id,
                'root_dossier_id': root_id,
                'correction_reason': reason,
                'exhibit_signature': exhibit_signature,
            },
        })

        try:
            new_draft = ForensicDossier(
                dossier_number=new_dossier_number,
                report_id=None if dossier_scope == 'CASE_BUNDLE' else ordered_reports[0].report_id,
                crime_id=parent.crime_id,
                station_id=parent.station_id or crime.station_id,
                dossier_scope=dossier_scope,
                exhibit_count=len(ordered_reports),
                merkle_root=None,
                merkle_algorithm='rfc6962',
                generated_by_id=login_id,
                issuing_officer_name=issuing_display,
                generated_at=now_naive,
                manifest_version='1.1',
                manifest_payload=draft_manifest,
                manifest_sha256=hashlib.sha256(draft_manifest.encode('utf-8')).hexdigest(),
                pdf_sha256='0' * 64,
                pdf_file_path=None,
                signing_algorithm='Ed25519',
                signing_key_id=get_default_signing_key_id(),
                public_key_fingerprint=None,
                signature_hex=None,
                status=DOSSIER_STATUS_NEW_VERSION_DRAFT,
                version=next_version,
                parent_dossier_id=parent.dossier_id,
                root_dossier_id=root_id,
                correction_reason=reason,
                updated_at=now_naive,
                exhibit_signature=exhibit_signature,
            )
            session.add(new_draft)
            session.flush()

            # Set root_dossier_id on original v1 if supported and not yet set
            if not parent_meta.get('root_dossier_id'):
                update_dossier_v11_columns(session, parent.dossier_id, root_dossier_id=root_id)

            for idx, rep in enumerate(ordered_reports):
                session.add(ForensicDossierExhibit(
                    dossier_id=new_draft.dossier_id,
                    report_id=rep.report_id,
                    exhibit_order=idx + 1,
                    exhibit_code=f"EXH-{idx + 1:02d}",
                    logical_filename=rep.file_name,
                    baseline_sha256=rep.sha256_hash.lower(),
                    md5_hash=rep.md5_hash.lower() if rep.md5_hash else None,
                    leaf_index=idx,
                    leaf_sha256='0' * 64,
                    inclusion_proof_json='[]',
                    custody_snapshot_json=None,
                    blockchain_status='unanchored',
                ))

            session.add(AuditLog(
                login_id=login_id,
                action=f"DOSSIER_NEW_VERSION_CREATED: Created v{next_version} draft {new_dossier_number} from {parent.dossier_number}. Reason: {reason}",
                ip_address=request.remote_addr,
            ))
            notify_admins_in_session(
                session,
                f"New Dossier Version Draft {new_dossier_number} (v{next_version}) created from {parent.dossier_number}",
                fallback_login_id=login_id,
            )
            session.commit()
        except IntegrityError:
            session.rollback()
            return jsonify({'error': 'A draft or version conflict prevented creating the new version.', 'error_code': 'NEW_VERSION_DRAFT_EXISTS'}), 409

        out = new_draft.to_dict(session=session)
        out['versions'] = _collect_lineage_chain(session, new_draft)
        return jsonify(out), 201


@evidence_api.route('/dossiers/eligible-cases', methods=['GET'])
@jwt_required()
def list_eligible_dossier_cases():
    """Lists FIR cases, their eligible evidence exhibits, and existing dossier lifecycle states for Administrators."""
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' access to /api/evidence/dossiers/eligible-cases",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators may list dossier-eligible cases'}), 403

    with db_session() as session:
        crimes = session.query(Crime).order_by(Crime.crime_id.desc()).all()
        result = []
        for c in crimes:
            reps = session.query(Report).filter_by(crime_id=c.crime_id).order_by(Report.report_id.asc()).all()
            if not reps:
                continue
            existing = (
                session.query(ForensicDossier)
                .filter(
                    ForensicDossier.crime_id == c.crime_id,
                    ForensicDossier.status.in_(list(
                        ISSUED_DOSSIER_STATUSES | DRAFT_DOSSIER_STATUSES | {DOSSIER_STATUS_CORRECTION_REQUIRED}
                    )),
                )
                .order_by(ForensicDossier.dossier_id.desc())
                .all()
            )
            v11_map = fetch_dossier_v11_meta(session, [d.dossier_id for d in existing])
            existing_summaries = []
            for d in existing:
                dm = d.get_lifecycle_meta(v11_meta=v11_map.get(d.dossier_id), session=session)
                existing_summaries.append({
                    'dossier_id': d.dossier_id,
                    'dossier_number': d.dossier_number,
                    'status': d.status,
                    'version': dm.get('version', 1),
                    'dossier_scope': d.dossier_scope or 'SINGLE_EXHIBIT',
                    'report_ids': _dossier_report_ids(d),
                    'issued_at': dm.get('issued_at'),
                })
            result.append({
                'crime_id': c.crime_id,
                'fir_no': c.fir_no,
                'crime_type': c.crime_type,
                'date_of_crime': str(c.date_of_crime) if c.date_of_crime else None,
                'station_id': c.station_id,
                'station_name': c.police_station.station_name if c.police_station else None,
                'existing_dossiers': existing_summaries,
                'exhibits': [
                    {
                        'report_id': r.report_id,
                        'file_name': r.file_name,
                        'sha256_hash': r.sha256_hash,
                        'has_baseline': bool(r.sha256_hash),
                        'status': r.status,
                        'blockchain_status': r.blockchain_status,
                        'lab_id': r.lab_id,
                    }
                    for r in reps
                ],
            })
        return jsonify({'cases': result}), 200


@evidence_api.route('/dossiers', methods=['GET'])
@jwt_required()
def list_court_dossiers():
    """
    Lists registered court dossiers with pagination, filtering, and role-based scoping.
    Supports both SINGLE_EXHIBIT and CASE_BUNDLE multi-exhibit dossiers.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')
    page = request.args.get('page', 1, type=int)
    per_page = min(request.args.get('per_page', 20, type=int), 100)
    status_filter = request.args.get('status')
    crime_id_filter = request.args.get('crime_id', type=int)
    report_id_filter = request.args.get('report_id', type=int)
    station_id_filter = request.args.get('station_id', type=int)
    search_filter = (request.args.get('search') or request.args.get('fir_no') or '').strip()

    with db_session() as session:
        query = session.query(ForensicDossier)

        if role == 'admin':
            if station_id_filter:
                query = query.filter(ForensicDossier.station_id == station_id_filter)
        elif role == 'police':
            record_audit_event(
                login_id,
                "Blocked Police access to restricted Court Dossier registry /api/evidence/dossiers",
                category='SECURITY',
                severity='WARNING',
            )
            return jsonify({'error': 'Court Dossier management is restricted to Administrators'}), 403
        elif role == 'hospital':
            hospital = session.query(Hospital).filter_by(login_id=login_id).first()
            if not hospital:
                return jsonify({'dossiers': [], 'total': 0, 'page': page, 'per_page': per_page}), 200
            crime_ids = [r.crime_id for r in session.query(ForensicReportRequest).filter_by(hospital_id=hospital.hospital_id).all()]
            lab_ids = [l.lab_id for l in session.query(Lab).filter_by(hospital_id=hospital.hospital_id).all()]
            rep_subq = session.query(Report.report_id).filter(Report.lab_id.in_(lab_ids)) if lab_ids else []
            ex_dossier_ids = (
                session.query(ForensicDossierExhibit.dossier_id).filter(ForensicDossierExhibit.report_id.in_(rep_subq))
                if lab_ids else []
            )
            query = query.outerjoin(Report, ForensicDossier.report_id == Report.report_id).filter(
                or_(
                    ForensicDossier.crime_id.in_(crime_ids),
                    Report.lab_id.in_(lab_ids),
                    ForensicDossier.dossier_id.in_(ex_dossier_ids)
                )
            )
        elif role == 'lab':
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            if not lab:
                return jsonify({'dossiers': [], 'total': 0, 'page': page, 'per_page': per_page}), 200
            lab_rep_ids = session.query(Report.report_id).filter(Report.lab_id == lab.lab_id)
            ex_dossier_ids = session.query(ForensicDossierExhibit.dossier_id).filter(
                ForensicDossierExhibit.report_id.in_(lab_rep_ids)
            )
            query = query.outerjoin(Report, ForensicDossier.report_id == Report.report_id).filter(
                or_(Report.lab_id == lab.lab_id, ForensicDossier.dossier_id.in_(ex_dossier_ids))
            )
        elif role == 'doctor':
            doctor = session.query(Doctor).filter_by(login_id=login_id).first()
            if not doctor:
                return jsonify({'dossiers': [], 'total': 0, 'page': page, 'per_page': per_page}), 200
            rep_ids = [a.report_id for a in session.query(AllocatedReport).filter_by(doctor_id=doctor.doctor_id).all()]
            ex_dossier_ids = session.query(ForensicDossierExhibit.dossier_id).filter(
                ForensicDossierExhibit.report_id.in_(rep_ids)
            ) if rep_ids else []
            query = query.filter(
                or_(
                    ForensicDossier.report_id.in_(rep_ids),
                    ForensicDossier.dossier_id.in_(ex_dossier_ids)
                )
            )
        else:
            return jsonify({'error': 'Unauthorized role for dossier registry access'}), 403

        if status_filter and status_filter.upper() != 'ALL':
            sf = status_filter.upper()
            if sf == 'ISSUED':
                query = query.filter(ForensicDossier.status.in_(list(ISSUED_DOSSIER_STATUSES)))
            else:
                query = query.filter(ForensicDossier.status == sf)
        if crime_id_filter:
            query = query.filter(ForensicDossier.crime_id == crime_id_filter)
        if report_id_filter:
            ex_d_ids = session.query(ForensicDossierExhibit.dossier_id).filter_by(report_id=report_id_filter)
            query = query.filter(
                or_(ForensicDossier.report_id == report_id_filter, ForensicDossier.dossier_id.in_(ex_d_ids))
            )
        if search_filter:
            like_pat = f"%{search_filter}%"
            query = query.outerjoin(Crime, ForensicDossier.crime_id == Crime.crime_id).filter(
                or_(
                    ForensicDossier.dossier_number.ilike(like_pat),
                    Crime.fir_no.ilike(like_pat),
                    Crime.crime_type.ilike(like_pat)
                )
            )

        total = query.count()
        dossiers = (
            query.order_by(ForensicDossier.generated_at.desc(), ForensicDossier.dossier_id.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        v11_map = fetch_dossier_v11_meta(session, [d.dossier_id for d in dossiers])

        return jsonify({
            'dossiers': [d.to_dict(v11_meta=v11_map.get(d.dossier_id), session=session) for d in dossiers],
            'total': total,
            'page': page,
            'per_page': per_page
        }), 200


@evidence_api.route('/dossiers/<int:dossier_id>', methods=['GET'])
@jwt_required()
def get_court_dossier_detail(dossier_id):
    """
    Retrieves full record for a specific court dossier including its canonical manifest,
    version lineage, revocation history, per-exhibit RFC 6962 proofs, and public QR reference.
    """
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        authorized, reason = check_dossier_authorization(dossier, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        dossier_dict = dossier.to_dict(session=session)
        dossier_dict['manifest'] = dossier.get_manifest_dict()
        dossier_dict['versions'] = _collect_lineage_chain(session, dossier)
        dossier_dict['revocation_history'] = [
            {
                'dossier_id': v['dossier_id'],
                'dossier_number': v['dossier_number'],
                'version': v['version'],
                'revoked_at': v['revoked_at'],
                'revocation_reason': v['revocation_reason'],
                'revoked_by_name': v['revoked_by_name'],
            }
            for v in dossier_dict['versions']
            if (v.get('status') or '').upper() == DOSSIER_STATUS_REVOKED
        ]
        if (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            dossier_dict['public_reference'] = None
            dossier_dict['qr_verify_path'] = None
        else:
            try:
                qr_ref = generate_public_reference(dossier.dossier_number, dossier.manifest_sha256)
                dossier_dict['public_reference'] = qr_ref
                dossier_dict['qr_verify_path'] = f"/verify-exhibit?ref={qr_ref}"
            except Exception:
                dossier_dict['public_reference'] = None
                dossier_dict['qr_verify_path'] = f"/verify-exhibit?dossier={dossier.dossier_number}"
        return jsonify(dossier_dict), 200


@evidence_api.route('/dossiers/<int:dossier_id>/qr', methods=['GET'])
@jwt_required()
def get_court_dossier_qr(dossier_id):
    """Generates a scannable SVG QR code bound to an issued dossier's signed CQRF public reference."""
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        authorized, reason = check_dossier_authorization(dossier, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({'error': 'QR verification codes are generated only after formal dossier issuance.', 'error_code': 'DOSSIER_NOT_ISSUED'}), 409

        qr_ref = generate_public_reference(dossier.dossier_number, dossier.manifest_sha256)
        verify_path = f"/verify-exhibit?ref={qr_ref}"
        svg_str = generate_dossier_qr_svg(verify_path)

        return jsonify({
            'dossier_id': dossier.dossier_id,
            'dossier_number': dossier.dossier_number,
            'public_reference': qr_ref,
            'verify_path': verify_path,
            'svg': svg_str
        }), 200


@evidence_api.route('/dossiers/<int:dossier_id>/jsonld', methods=['GET'])
@jwt_required()
def download_court_dossier_jsonld(dossier_id):
    """Downloads a signed NIST OSAC / ISO 27037 JSON-LD legal package for an authorized issued dossier."""
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        authorized, reason = check_dossier_authorization(dossier, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({'error': 'Draft dossier must be formally issued before exporting JSON-LD.', 'error_code': 'DOSSIER_NOT_ISSUED'}), 409

        report_ids = [ex.report_id for ex in (dossier.exhibits or []) if ex.report_id is not None]
        if not report_ids and dossier.report_id is not None:
            report_ids = [dossier.report_id]

        custody_events = (
            session.query(ChainOfCustody)
            .filter(ChainOfCustody.report_id.in_(report_ids))
            .order_by(ChainOfCustody.event_timestamp.asc())
            .all()
        ) if report_ids else []

        export_svc = LegalExhibitExportService()
        pkg = export_svc.generate_legal_export_package(
            dossier_model=dossier,
            custody_events=custody_events,
            redact_for_public=False
        )
        raw_bytes = json.dumps(pkg, indent=2, ensure_ascii=False).encode('utf-8')
        return send_file(
            io.BytesIO(raw_bytes),
            mimetype='application/ld+json',
            as_attachment=True,
            download_name=f"{dossier.dossier_number}.jsonld"
        )


@evidence_api.route('/dossiers/<int:dossier_id>/download', methods=['GET'])
@jwt_required()
def download_court_dossier_pdf(dossier_id):
    """
    Streams the exact registered binary PDF exhibit after cryptographic SHA-256 verification.
    If on-disk tampering or corruption is detected, access is blocked and security alerts are logged.
    """
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        authorized, reason = check_dossier_authorization(dossier, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({'error': 'Draft dossier has no certified PDF until formally issued.', 'error_code': 'DOSSIER_NOT_ISSUED'}), 409

        try:
            pdf_bytes = get_dossier_pdf_bytes(dossier.pdf_file_path, dossier.pdf_sha256)
        except FileNotFoundError:
            notify_admins_in_session(
                session,
                f"CRITICAL: Dossier PDF artifact missing on disk for #{dossier.dossier_number}",
                fallback_login_id=request.user.get('login_id'),
            )
            session.commit()
            return jsonify({'error': 'Dossier PDF artifact not found on server'}), 404
        except DossierTamperedError:
            session.add(AuditLog(
                login_id=request.user.get('login_id'),
                action=f"TAMPER_ALERT: Stored PDF failed hash check for dossier {dossier.dossier_number}",
                ip_address=request.remote_addr
            ))
            notify_admins_in_session(
                session,
                f"SECURITY ALERT: Stored PDF artifact for dossier {dossier.dossier_number} failed SHA-256 verification!",
                fallback_login_id=request.user.get('login_id'),
            )
            session.commit()
            return jsonify({'error': 'Dossier artifact on disk failed cryptographic integrity verification'}), 409
        except Exception as e:
            logger.error(f"Error accessing dossier artifact: {e}")
            return jsonify({'error': f'Failed to retrieve dossier artifact: {str(e)}'}), 500

        session.add(AuditLog(
            login_id=request.user.get('login_id'),
            action=f"DOSSIER_DOWNLOADED: Downloaded certified court PDF for {dossier.dossier_number}",
            ip_address=request.remote_addr
        ))
        session.commit()

        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f"{dossier.dossier_number}.pdf"
        )


@evidence_api.route('/dossiers/<int:dossier_id>/verify', methods=['POST'])
@jwt_required()
def verify_registered_dossier(dossier_id):
    """
    Executes comprehensive 5-plane + RFC 6962 Merkle verification on a registered forensic court dossier
    (supports both SINGLE_EXHIBIT and CASE_BUNDLE multi-exhibit dossiers).
    """
    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        authorized, reason = check_dossier_authorization(dossier, request.user, session)
        if not authorized:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        if (dossier.status or '').upper() in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': f"Dossier {dossier.dossier_number} is an unissued draft and has not been cryptographically signed.",
                'error_code': 'DOSSIER_NOT_ISSUED',
            }), 409

        verification_res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='REFERENCE',
            upload_folder=upload_folder
        )

        p1 = dict(verification_res['plane_1_digital_signature'])
        p1.setdefault('key_id', p1.get('signing_key_id'))
        p1.setdefault('fingerprint', p1.get('public_key_fingerprint'))

        p3 = dict(verification_res['plane_3_database_sync'])
        p3.setdefault('current_db_custody_events', p3.get('current_custody_events', 0))
        drift = p3.get('custody_drift_events', 0)
        p3.setdefault('status', 'REVOKED' if p3.get('is_revoked') else (
            'STATE_IDENTICAL' if drift == 0 else f"STATE_ADVANCED (+{drift} events)"
        ))

        return jsonify({
            'dossier_id': dossier.dossier_id,
            'dossier_number': dossier.dossier_number,
            'dossier_scope': dossier.dossier_scope or 'SINGLE_EXHIBIT',
            'exhibit_count': verification_res.get('exhibit_count', 1),
            'overall_authentic': verification_res['overall_authentic'],
            'verdict': verification_res.get('verdict'),
            'status': dossier.status,
            'plane_1_digital_signature': p1,
            'plane_2_manifest_and_artifact': verification_res['plane_2_manifest_and_artifact'],
            'plane_3_database_sync': p3,
            'plane_4_evidence_file': verification_res['plane_4_physical_evidence'],
            'plane_4_physical_evidence': verification_res['plane_4_physical_evidence'],
            'plane_5_blockchain': verification_res['plane_5_blockchain']
        }), 200


@evidence_api.route('/dossiers/<int:dossier_id>/revoke', methods=['POST'])
@jwt_required()
def revoke_court_dossier(dossier_id):
    """
    Formally revokes a registered court dossier with mandatory audit justification.
    Requires Administrator authority. Blocks revocation of unissued drafts or already-revoked dossiers.
    """
    role = request.user.get('role')
    login_id = request.user.get('login_id')

    if role != 'admin':
        record_audit_event(
            login_id,
            f"Blocked unauthorized role '{role}' attempt to revoke court dossier #{dossier_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Only Administrators can revoke court dossiers'}), 403

    data = request.get_json(silent=True) or {}
    reason = (data.get('reason') or '').strip()
    if len(reason) < 5:
        return jsonify({'error': 'A formal revocation reason (at least 5 characters) is mandatory'}), 400

    with db_session() as session:
        dossier = _lock_query_for_update(session.query(ForensicDossier).filter_by(dossier_id=dossier_id)).first()
        if not dossier:
            return jsonify({'error': 'Forensic dossier not found'}), 404

        status_upper = (dossier.status or '').upper()
        if status_upper in DRAFT_DOSSIER_STATUSES:
            return jsonify({
                'error': 'Unissued draft dossiers cannot be revoked; edit or discard the draft instead.',
                'error_code': 'DOSSIER_NOT_ISSUED',
            }), 409

        if status_upper == DOSSIER_STATUS_REVOKED:
            return jsonify({'error': 'This dossier is already marked as REVOKED'}), 400

        now_naive = utc_now_naive()
        dossier.status = DOSSIER_STATUS_REVOKED
        dossier.revoked_at = now_naive
        dossier.revoked_by_id = login_id
        dossier.revocation_reason = reason
        update_dossier_v11_columns(session, dossier.dossier_id, updated_at=now_naive)

        session.add(AuditLog(
            login_id=login_id,
            action=f"DOSSIER_REVOKED: Dossier {dossier.dossier_number} revoked by {request.user.get('user_name')}. Reason: {reason}",
            ip_address=request.remote_addr
        ))
        notify_admins_in_session(
            session,
            f"Dossier {dossier.dossier_number} REVOKED by {request.user.get('user_name')}: {reason}",
            fallback_login_id=login_id,
        )
        session.commit()

        out = dossier.to_dict(session=session)
        out['versions'] = _collect_lineage_chain(session, dossier)
        return jsonify(out), 200



