"""
CIPHORA Custody Handshake Service — Phase 6 Stage 1
Every Trace Matters.

Provides cryptographically secure, dual-authorization custody transfers:
1. Time-limited, single-use cryptographically secure bearer tokens (stored hashed).
2. Pre-flight and post-transit SHA-256 evidence integrity reverification.
3. Explicit recipient authentication, authorization, and station scoping.
4. Tamper and expiration handling with atomic state machine transitions.
5. Immutable chain-of-custody event recording and audit logging.
"""

import os
import json
import secrets
import hashlib
import hmac
import logging
import threading
from datetime import datetime, timedelta, timezone

from app.database import db_session
from app.tz import utc_now, utc_now_naive
from app.services.integrity_checker import calculate_sha256, is_safe_path
from app.services.notification_service import notify_admins_in_session
from app.models import (
    Login, PoliceStation, Lab, Hospital, Doctor,
    Report, ChainOfCustody, CustodyTransfer,
    AuditLog, Notification
)

logger = logging.getLogger('ciphora.handshake')
_handshake_mutex = threading.Lock()


class CustodyHandshakeError(Exception):
    """Base exception for custody handshake workflows."""
    pass


class TransferNotFoundError(CustodyHandshakeError):
    """Raised when transfer record cannot be resolved."""
    pass


class TransferNotPendingError(CustodyHandshakeError):
    """Raised when transfer is not in PENDING state."""
    pass


class TransferExpiredError(CustodyHandshakeError):
    """Raised when transfer token has expired."""
    pass


class InvalidHandshakeTokenError(CustodyHandshakeError):
    """Raised when submitted bearer token does not match stored hash."""
    pass


class UnauthorizedTransferError(CustodyHandshakeError):
    """Raised when actor is not authorized for transfer role or station."""
    pass


class EvidenceIntegrityError(CustodyHandshakeError):
    """Raised when physical evidence file fails SHA-256 checksum."""
    pass


class EvidenceMissingError(CustodyHandshakeError):
    """Raised when physical evidence file is missing from secure storage."""
    pass


class CustodyHandshakeService:
    """Core cryptographic and business logic for custody handshakes."""

    MIN_EXPIRY_MINUTES = 5
    DEFAULT_EXPIRY_MINUTES = 30
    MAX_EXPIRY_MINUTES = 1440  # 24 hours

    @staticmethod
    def generate_token_pair() -> tuple[str, str, str]:
        """
        Generates:
        - raw_token: 32-byte cryptographically secure URL-safe bearer token.
        - token_hash: SHA-256 hex digest of the raw token (persisted in DB).
        - nonce: 16-byte random hex string.
        """
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode('utf-8')).hexdigest()
        nonce = secrets.token_hex(16)
        return raw_token, token_hash, nonce

    @staticmethod
    def generate_transfer_code() -> str:
        """Generates human-readable, unique transfer code e.g. TRF-20261101-ABCD1234."""
        date_str = datetime.now(timezone.utc).strftime('%Y%m%d')
        hex_suffix = secrets.token_hex(4).upper()
        return f"TRF-{date_str}-{hex_suffix}"

    @classmethod
    def resolve_transfer(cls, session, transfer_identifier, for_update: bool = False) -> CustodyTransfer:
        """Resolves transfer by integer ID or string transfer_code with optional row-level locking."""
        query = session.query(CustodyTransfer)
        if for_update:
            query = query.with_for_update()

        if isinstance(transfer_identifier, int) or (isinstance(transfer_identifier, str) and transfer_identifier.isdigit()):
            transfer = query.filter_by(transfer_id=int(transfer_identifier)).first()
        else:
            transfer = query.filter_by(transfer_code=str(transfer_identifier).strip()).first()

        if not transfer:
            raise TransferNotFoundError(f"Custody transfer '{transfer_identifier}' not found")
        return transfer

    @classmethod
    def check_and_update_expiration(cls, session, transfer: CustodyTransfer) -> bool:
        """
        Checks if a PENDING transfer has passed its expiration time.
        If expired, updates status to 'EXPIRED' and returns True.
        """
        if transfer.status == 'PENDING' and transfer.expires_at:
            now = utc_now_naive()
            if now > transfer.expires_at:
                transfer.status = 'EXPIRED'
                transfer.rejection_reason = 'Transfer expired before acknowledgement'
                session.add(ChainOfCustody(
                    report_id=transfer.report_id,
                    crime_id=transfer.report.crime_id if transfer.report else None,
                    actor_id=transfer.initiated_by_id,
                    source_custodian_id=transfer.source_custodian_id,
                    destination_custodian_id=transfer.destination_custodian_id,
                    action_type='TRANSFER_HANDSHAKE_EXPIRED',
                    transfer_status='EXPIRED',
                    integrity_status='VERIFIED',
                    notes=f"Transfer token for {transfer.transfer_code} expired without acknowledgement"
                ))
                session.commit()
                return True
        return False

    @classmethod
    def initiate_handshake(
        cls,
        session,
        report_id: int,
        actor_id: int,
        actor_role: str,
        upload_folder: str,
        destination_login_id: int = None,
        destination_station_id: int = None,
        destination_station_type: str = None,
        expires_in_minutes: int = 30,
        notes: str = None,
        recovery_request_id: int = None
    ) -> dict:
        """
        Initiates a dual-authorization custody handshake transfer.
        1. Verifies initiator permissions (must be current custodian or admin).
        2. Performs pre-flight physical file SHA-256 verification against baseline.
        3. Prevents ambiguous duplicate pending transfers for the same evidence report.
        4. Issues single-use bearer token, computes SHA-256 digest, and persists record.
        5. Returns raw token and QR code payload to initiator once.
        """
        report = session.query(Report).filter_by(report_id=report_id).first()
        if not report:
            raise EvidenceMissingError(f"Evidence report #{report_id} not found")

        # 1. Initiator authorization
        is_admin = (actor_role == 'admin')
        is_custodian = (report.current_custodian_id == actor_id)

        # Also allow station officers or lab technicians if affiliated
        can_initiate = is_admin or is_custodian
        if not can_initiate and actor_role == 'lab':
            lab = session.query(Lab).filter_by(login_id=actor_id).first()
            if lab and report.lab_id == lab.lab_id:
                can_initiate = True
        elif not can_initiate and actor_role == 'police':
            station = session.query(PoliceStation).filter_by(login_id=actor_id).first()
            if not station:
                station = session.query(PoliceStation).order_by(PoliceStation.station_id.asc()).first()
            if station and report.crime and report.crime.station_id == station.station_id:
                can_initiate = True
        elif not can_initiate and actor_role == 'hospital':
            hospital = session.query(Hospital).filter_by(login_id=actor_id).first()
            if hospital:
                if report.current_custodian_id in (hospital.login_id, actor_id):
                    can_initiate = True
                else:
                    doctor = session.query(Doctor).filter_by(login_id=report.current_custodian_id, hospital_id=hospital.hospital_id).first()
                    if doctor:
                        can_initiate = True
                    else:
                        last_trf = session.query(CustodyTransfer).filter_by(report_id=report_id, status='ACCEPTED').order_by(CustodyTransfer.transfer_id.desc()).first()
                        if last_trf and (last_trf.destination_custodian_id in (actor_id, hospital.login_id) or (last_trf.destination_station_type == 'hospital' and last_trf.destination_station_id == hospital.hospital_id)):
                            can_initiate = True

        if not can_initiate:
            raise UnauthorizedTransferError("Only the current custodian, authorized facility, laboratory, or administrator can initiate a custody transfer")

        # Strict Doctor return-to-hospital custody guard
        if actor_role == 'doctor':
            if not is_custodian:
                raise UnauthorizedTransferError("Doctor does not hold active evidence custody and cannot initiate a custody transfer")
            doctor_obj = session.query(Doctor).filter_by(login_id=actor_id).first()
            if not doctor_obj or not doctor_obj.hospital_id:
                raise UnauthorizedTransferError("Doctor profile or assigning hospital affiliation not found")
            aff_hospital = session.query(Hospital).filter_by(hospital_id=doctor_obj.hospital_id).first()
            if not aff_hospital:
                raise UnauthorizedTransferError("Affiliated assigning hospital not found")
            if destination_station_type and destination_station_type != 'hospital':
                raise UnauthorizedTransferError("Doctors may only return evidence custody to their assigning Hospital")
            if destination_station_id and int(destination_station_id) != aff_hospital.hospital_id:
                raise UnauthorizedTransferError("Doctors may only return evidence custody to their own assigning Hospital")
            if destination_login_id and int(destination_login_id) != aff_hospital.login_id:
                raise UnauthorizedTransferError("Doctors may only return evidence custody to their own assigning Hospital")
            destination_login_id = aff_hospital.login_id
            destination_station_id = aff_hospital.hospital_id
            destination_station_type = 'hospital'

        # 2. Check for active pending transfers for this report
        active_pending = session.query(CustodyTransfer).filter_by(
            report_id=report_id,
            status='PENDING'
        ).first()
        if active_pending:
            # Check if it has expired
            if cls.check_and_update_expiration(session, active_pending):
                pass  # Expired, can proceed with new transfer
            else:
                raise CustodyHandshakeError(
                    f"A transfer ({active_pending.transfer_code}) is already pending for this evidence report. "
                    "Cancel the existing transfer before initiating a new one."
                )

        # Check if a recovery request is currently pending admin review
        from app.models.custody import CustodyRecoveryRequest
        pending_rec = session.query(CustodyRecoveryRequest).filter_by(
            report_id=report_id,
            status='PENDING_ADMIN_REVIEW'
        ).first()
        if pending_rec:
            raise CustodyHandshakeError(
                f"A reinstatement request (REQ-{pending_rec.request_id:04d}) for this evidence is currently pending administrative review. "
                "Wait for administrator approval before initiating a new transfer."
            )

        # Resolve approved recovery request if applicable
        rec_req = None
        if recovery_request_id:
            rec_req = session.query(CustodyRecoveryRequest).filter_by(request_id=recovery_request_id).first()
            if not rec_req:
                raise CustodyHandshakeError(f"Recovery request #{recovery_request_id} not found")
            if rec_req.status != 'APPROVED':
                raise CustodyHandshakeError(f"Recovery request #{recovery_request_id} is not APPROVED (status: {rec_req.status})")
            if rec_req.replacement_transfer_id:
                raise CustodyHandshakeError(f"Recovery request #{recovery_request_id} has already been fulfilled by transfer {rec_req.replacement_transfer_code}")
        else:
            rec_req = session.query(CustodyRecoveryRequest).filter_by(
                report_id=report_id,
                status='APPROVED',
                replacement_transfer_id=None
            ).order_by(CustodyRecoveryRequest.request_id.desc()).first()

        # 3. Pre-flight physical file SHA-256 verification
        if not report.file_name or not is_safe_path(upload_folder, report.file_name):
            raise EvidenceMissingError("Evidence record has invalid file path")

        filepath = os.path.join(upload_folder, report.file_name)
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            raise EvidenceMissingError("Evidence file is missing from secure storage")

        if not report.sha256_hash:
            raise EvidenceIntegrityError("Evidence report lacks baseline SHA-256 hash. Cannot verify integrity.")

        actual_disk_hash = calculate_sha256(filepath)
        if actual_disk_hash.lower() != report.sha256_hash.lower():
            # Physical evidence is tampered!
            report.status = 'tampered'
            notify_admins_in_session(
                session,
                f"TAMPER ALERT: Evidence integrity failure during transfer initiation for Report #{report_id}!",
                fallback_login_id=actor_id,
            )
            session.add(AuditLog(
                login_id=actor_id,
                action=f"PREFLIGHT_TAMPER_DETECTED: Report #{report_id} transfer blocked due to hash mismatch. Expected: {report.sha256_hash}, Found: {actual_disk_hash}"
            ))
            session.commit()
            raise EvidenceIntegrityError("Pre-transfer integrity check failed: physical file hash differs from recorded baseline")

        # 4. Destination validation
        if destination_login_id:
            dest_user = session.query(Login).filter_by(login_id=destination_login_id).first()
            if not dest_user:
                raise CustodyHandshakeError("Designated destination user does not exist")
            if dest_user.status != 'approved':
                raise CustodyHandshakeError("Destination custodian must be an approved active user")
            if dest_user.login_id == report.current_custodian_id and not is_admin:
                raise CustodyHandshakeError("Cannot transfer custody to the current custodian")

        if destination_station_type and destination_station_id:
            try:
                dest_st_id = int(destination_station_id)
            except (ValueError, TypeError):
                raise CustodyHandshakeError("Designated destination station ID must be a valid integer")
            if destination_station_type == 'police':
                st = session.query(PoliceStation).filter_by(station_id=dest_st_id).first()
                if not st:
                    raise CustodyHandshakeError("Designated destination police station does not exist")
            elif destination_station_type == 'lab':
                lb = session.query(Lab).filter_by(lab_id=dest_st_id).first()
                if not lb:
                    raise CustodyHandshakeError("Designated destination forensic laboratory does not exist")
            elif destination_station_type == 'hospital':
                hp = session.query(Hospital).filter_by(hospital_id=dest_st_id).first()
                if not hp:
                    raise CustodyHandshakeError("Designated destination hospital does not exist")

        # 5. Expiry calculation
        exp_mins = max(cls.MIN_EXPIRY_MINUTES, min(expires_in_minutes or cls.DEFAULT_EXPIRY_MINUTES, cls.MAX_EXPIRY_MINUTES))
        expires_at = utc_now_naive() + timedelta(minutes=exp_mins)

        # 6. Cryptographic token generation
        raw_token, token_hash, nonce = cls.generate_token_pair()
        transfer_code = cls.generate_transfer_code()

        # 7. Persist transfer record
        transfer_notes = notes
        if rec_req:
            prefix = f"[REPLACEMENT FOR {rec_req.original_transfer_code} via REQ-{rec_req.request_id:04d}]"
            transfer_notes = f"{prefix} {notes}".strip() if notes else prefix
        if transfer_notes and len(transfer_notes) > 500:
            transfer_notes = transfer_notes[:497] + '...'

        transfer = CustodyTransfer(
            transfer_code=transfer_code,
            report_id=report_id,
            source_custodian_id=report.current_custodian_id or actor_id,
            destination_custodian_id=destination_login_id,
            destination_station_id=destination_station_id,
            destination_station_type=destination_station_type,
            initiated_by_id=actor_id,
            token_hash=token_hash,
            nonce=nonce,
            status='PENDING',
            expected_sha256=report.sha256_hash,
            verified_sha256=None,
            expires_at=expires_at,
            notes=transfer_notes
        )
        session.add(transfer)
        session.flush()

        if rec_req:
            rec_req.replacement_transfer_id = transfer.transfer_id
            rec_req.replacement_transfer_code = transfer.transfer_code

        # 8. Record Chain of Custody event (Timeline Step 6)
        coc_notes = f"Dual-authorization transfer initiated ({transfer_code}). Expiry: {exp_mins} min."
        if rec_req:
            coc_notes = f"Replacement transfer initiated ({transfer_code}) for cancelled {rec_req.original_transfer_code} under approved Recovery Request #{rec_req.request_id}. Expiry: {exp_mins} min."
        if notes:
            coc_notes += f" Notes: {notes}"
        if coc_notes and len(coc_notes) > 500:
            coc_notes = coc_notes[:497] + '...'

        session.add(ChainOfCustody(
            report_id=report_id,
            crime_id=report.crime_id,
            actor_id=actor_id,
            source_custodian_id=transfer.source_custodian_id,
            destination_custodian_id=destination_login_id,
            action_type='TRANSFER_HANDSHAKE_INITIATED',
            transfer_status='PENDING',
            integrity_status='VERIFIED',
            notes=coc_notes
        ))

        # 9. Audit log & recipient notification
        audit_action = f"CUSTODY_HANDSHAKE_INITIATED: Report #{report_id}, Code {transfer_code}, Expires {expires_at.isoformat()}"
        session.add(AuditLog(
            login_id=actor_id,
            action=audit_action[:255]
        ))

        if destination_login_id:
            payload = json.dumps({
                't': 'Incoming Custody Handshake',
                'm': f"Transfer {transfer_code} initiated for Report #{report_id}.",
                'c': 'Custody Transfers',
                'e': 'TRANSFER_INITIATED',
                's': f"User #{actor_id}",
                'u': '/police/dashboard?tab=custody'
            }, separators=(',', ':'))
            session.add(Notification(
                login_id=destination_login_id,
                message=payload[:255]
            ))

        session.commit()

        # 10. Construct QR payload & return (reference code only - NEVER expose secret bearer token or internal file paths)
        qr_payload = f"ciphora://transfer/{transfer_code}"

        return {
            'transfer_id': transfer.transfer_id,
            'transfer_code': transfer.transfer_code,
            'report_id': report_id,
            'raw_token': raw_token,
            'nonce': nonce,
            'expected_sha256': transfer.expected_sha256,
            'expires_at': transfer.expires_at.isoformat(),
            'status': 'PENDING',
            'qr_payload': qr_payload,
            'destination_login_id': destination_login_id,
            'destination_station_id': destination_station_id,
            'destination_station_type': destination_station_type
        }

    @classmethod
    def acknowledge_handshake(
        cls,
        session,
        transfer_identifier,
        actor_id: int,
        actor_role: str,
        raw_token: str = None,
        upload_folder: str = None,
        notes: str = None,
        is_one_click: bool = False
    ) -> dict:
        """
        Acknowledges and completes a dual-authorization custody transfer:
        1. Resolves transfer and checks state machine (must be PENDING).
        2. Enforces time-limited expiration window (transitions to EXPIRED on timeout).
        3. Cryptographically hashes raw token or performs server-side destination binding verification.
        4. Validates recipient identity, station affiliation, and RBAC rules.
        5. Re-verifies physical file SHA-256 on disk before accepting custody.
        6. Atomically updates transfer state to COMPLETED/ACCEPTED, invalidates single-use token,
           updates evidence custodian, and records immutable Chain of Custody event.
        Serialized across concurrent processes and threads to prevent race conditions.
        """
        with _handshake_mutex:
            transfer = cls.resolve_transfer(session, transfer_identifier, for_update=True)

            # 1. State machine check
            if transfer.status != 'PENDING':
                raise TransferNotPendingError(f"Transfer {transfer.transfer_code} is {transfer.status} and cannot be acknowledged")

            # 2. Expiration check
            if cls.check_and_update_expiration(session, transfer):
                raise TransferExpiredError(f"Transfer token for {transfer.transfer_code} has expired")

            # 3. Token validation (constant-time comparison for manual tokens or cryptographic binding check for one-click)
            if is_one_click:
                if not transfer.token_hash or transfer.token_hash.startswith('REDEEMED_'):
                    raise InvalidHandshakeTokenError("Transfer cryptographic token is invalid or already redeemed")
                if not transfer.destination_custodian_id and not (transfer.destination_station_type and transfer.destination_station_id):
                    raise UnauthorizedTransferError("Transfer lacks authorized destination recipient or facility scope for one-click acceptance")
            else:
                if not raw_token or not isinstance(raw_token, str):
                    raise InvalidHandshakeTokenError("Bearer token is required to acknowledge custody transfer")

                submitted_hash = hashlib.sha256(raw_token.strip().encode('utf-8')).hexdigest()
                if not hmac.compare_digest(submitted_hash, transfer.token_hash):
                    session.add(AuditLog(
                        login_id=actor_id,
                        action=f"FAILED_HANDSHAKE_TOKEN: Token verification failed for transfer {transfer.transfer_code}"
                    ))
                    session.commit()
                    raise InvalidHandshakeTokenError("Invalid bearer token provided for custody handshake")

            # 4. Recipient authorization check
            is_admin = (actor_role == 'admin')

            # Rule 1: Sender / Initiator cannot accept their own transfer
            if actor_id == transfer.source_custodian_id or actor_id == transfer.initiated_by_id:
                raise UnauthorizedTransferError("Sender or initiator cannot accept their own custody transfer: cannot acknowledge and receive their own transfer")

            # Rule 2: Administrator restriction: Admins cannot accept transfers on behalf of receiving officers
            if is_admin:
                raise UnauthorizedTransferError("Administrators cannot accept custody transfers on behalf of receiving officers")

            # Rule 3: Allowed receiving roles check
            ALLOWED_RECEIVING_ROLES = ('police', 'hospital', 'lab', 'doctor')
            if actor_role not in ALLOWED_RECEIVING_ROLES:
                raise UnauthorizedTransferError(f"Role '{actor_role}' does not have permission to receive custody transfers")

            # Rule 4: Specific designated recipient check
            if transfer.destination_custodian_id and transfer.destination_custodian_id != actor_id:
                raise UnauthorizedTransferError("You are not the designated recipient for this custody transfer")
            if actor_role == 'doctor' and transfer.destination_custodian_id != actor_id:
                raise UnauthorizedTransferError("Doctors may only accept custody transfers explicitly designated to them")

            # Rule 5: Station / facility scoping constraint
            if transfer.destination_station_type and transfer.destination_station_id:
                if transfer.destination_station_type == 'police':
                    if actor_role != 'police':
                        raise UnauthorizedTransferError("Transfer is addressed to a police station, but your agency role is not police")
                    station = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                    if not station or station.station_id != transfer.destination_station_id:
                        raise UnauthorizedTransferError("Recipient does not belong to the designated destination police station")
                elif transfer.destination_station_type == 'lab':
                    if actor_role != 'lab':
                        raise UnauthorizedTransferError("Transfer is addressed to a forensic laboratory, but your agency role is not lab")
                    lab = session.query(Lab).filter_by(login_id=actor_id).first()
                    if not lab or lab.lab_id != transfer.destination_station_id:
                        raise UnauthorizedTransferError("Recipient does not belong to the designated destination laboratory")
                elif transfer.destination_station_type == 'hospital':
                    if actor_role not in ('hospital', 'doctor'):
                        raise UnauthorizedTransferError("Transfer is addressed to a medical facility, but your agency role is not hospital or doctor")
                    hospital = session.query(Hospital).filter_by(login_id=actor_id).first()
                    doctor = session.query(Doctor).filter_by(login_id=actor_id).first()
                    hosp_match = (hospital and hospital.hospital_id == transfer.destination_station_id)
                    doc_match = (doctor and doctor.hospital_id == transfer.destination_station_id)
                    if not (hosp_match or doc_match):
                        raise UnauthorizedTransferError("Recipient does not belong to the designated destination hospital")

            # 5. Physical evidence integrity check on disk
            report = session.query(Report).filter_by(report_id=transfer.report_id).first()
            if not report or not report.file_name:
                transfer.status = 'REJECTED'
                transfer.rejection_reason = 'Evidence record missing during transfer acknowledgement'
                transfer.completed_at = utc_now_naive()
                session.commit()
                raise EvidenceMissingError("Evidence record not found")

            filepath = os.path.join(upload_folder, report.file_name)
            if not os.path.exists(filepath) or not os.path.isfile(filepath):
                transfer.status = 'REJECTED'
                transfer.rejection_reason = 'Physical evidence file missing from storage during transfer acknowledgement'
                transfer.completed_at = utc_now_naive()
                session.add(ChainOfCustody(
                    report_id=report.report_id,
                    crime_id=report.crime_id,
                    actor_id=actor_id,
                    source_custodian_id=transfer.source_custodian_id,
                    destination_custodian_id=actor_id,
                    action_type='TRANSFER_FAILED_MISSING',
                    transfer_status='REJECTED',
                    integrity_status='COMPROMISED',
                    notes="Physical evidence missing during transfer receipt"
                ))
                session.commit()
                raise EvidenceMissingError("Physical evidence file is missing from secure storage")

            actual_disk_hash = calculate_sha256(filepath)
            if actual_disk_hash.lower() != transfer.expected_sha256.lower():
                # In-transit or storage tampering detected!
                transfer.status = 'REJECTED'
                transfer.rejection_reason = f"Integrity mismatch during handover. Expected: {transfer.expected_sha256}, Actual: {actual_disk_hash}"
                transfer.completed_at = utc_now_naive()
                report.status = 'tampered'

                session.add(ChainOfCustody(
                    report_id=report.report_id,
                    crime_id=report.crime_id,
                    actor_id=actor_id,
                    source_custodian_id=transfer.source_custodian_id,
                    destination_custodian_id=actor_id,
                    action_type='TRANSFER_FAILED_TAMPER',
                    transfer_status='REJECTED',
                    integrity_status='COMPROMISED',
                    notes=f"Tamper detected during handshake. Disk: {actual_disk_hash}, Expected: {transfer.expected_sha256}"
                ))
                notify_admins_in_session(
                    session,
                    f"CRITICAL TAMPER ALERT: Evidence #{report.report_id} tampered during custody transfer {transfer.transfer_code}!",
                    fallback_login_id=actor_id,
                )
                session.add(AuditLog(
                    login_id=actor_id,
                    action=f"CUSTODY_HANDSHAKE_TAMPER_DETECTED: Transfer {transfer.transfer_code} rejected due to hash mismatch"
                ))
                session.commit()
                raise EvidenceIntegrityError("Evidence integrity check failed during handover: hash mismatch detected")

            # 6. Atomic Handover Execution
            transfer.status = 'ACCEPTED'
            transfer.verified_sha256 = actual_disk_hash
            transfer.completed_at = utc_now_naive()
            transfer.destination_custodian_id = actor_id

            # Invalidate single-use token to prevent replay or secondary redemption
            if transfer.token_hash:
                transfer.token_hash = f"REDEEMED_{transfer.token_hash[:55]}"

            # Update evidence current custodian
            report.current_custodian_id = actor_id
            if actor_role == 'lab':
                lab = session.query(Lab).filter_by(login_id=actor_id).first()
                if lab:
                    report.lab_id = lab.lab_id
                elif transfer.destination_station_type == 'lab' and transfer.destination_station_id:
                    report.lab_id = transfer.destination_station_id

            # Record immutable Chain of Custody event
            complete_notes = f"Dual-authorization transfer completed ({transfer.transfer_code}). Integrity verified with SHA-256."
            if notes:
                complete_notes += f" Notes: {notes}"

            session.add(ChainOfCustody(
                report_id=report.report_id,
                crime_id=report.crime_id,
                actor_id=actor_id,
                source_custodian_id=transfer.source_custodian_id,
                destination_custodian_id=actor_id,
                action_type='TRANSFER_HANDSHAKE_COMPLETED',
                transfer_status='COMPLETED',
                integrity_status='VERIFIED',
                notes=complete_notes
            ))

            # Notifications & Audit
            session.add(AuditLog(
                login_id=actor_id,
                action=f"CUSTODY_HANDSHAKE_COMPLETED: Report #{report.report_id} transferred to #{actor_id}. Code: {transfer.transfer_code}"
            ))

            session.add(Notification(
                login_id=transfer.source_custodian_id,
                message=json.dumps({
                    't': 'Custody Transfer Accepted',
                    'm': f"Transfer {transfer.transfer_code} accepted by user #{actor_id}.",
                    'c': 'Custody Transfers',
                    'e': 'TRANSFER_ACCEPTED',
                    's': f"User #{actor_id}",
                    'u': '/police/dashboard?tab=custody'
                }, separators=(',', ':'))
            ))

            session.commit()
            return transfer.to_dict()

    @classmethod
    def reject_handshake(
        cls,
        session,
        transfer_identifier,
        actor_id: int,
        actor_role: str,
        rejection_reason: str
    ) -> dict:
        """
        Rejects a pending custody transfer.
        Requires non-empty justification.
        """
        if not rejection_reason or len(rejection_reason.strip()) < 5:
            raise CustodyHandshakeError("A valid rejection reason (at least 5 characters) is required")

        with _handshake_mutex:
            transfer = cls.resolve_transfer(session, transfer_identifier, for_update=True)

            if transfer.status != 'PENDING':
                raise TransferNotPendingError(f"Transfer {transfer.transfer_code} is {transfer.status} and cannot be rejected")

            # Check if already expired
            if cls.check_and_update_expiration(session, transfer):
                raise TransferExpiredError(f"Transfer {transfer.transfer_code} has expired")

            # Authorization: designated recipient, destination station member, or admin
            is_admin = (actor_role == 'admin')
            is_dest = (transfer.destination_custodian_id == actor_id)

            authorized = is_admin or is_dest
            if not authorized and transfer.destination_station_type and transfer.destination_station_id:
                if transfer.destination_station_type == 'police':
                    st = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                    if st and st.station_id == transfer.destination_station_id:
                        authorized = True
                elif transfer.destination_station_type == 'lab':
                    lb = session.query(Lab).filter_by(login_id=actor_id).first()
                    if lb and lb.lab_id == transfer.destination_station_id:
                        authorized = True
                elif transfer.destination_station_type == 'hospital':
                    hp = session.query(Hospital).filter_by(login_id=actor_id).first()
                    doc = session.query(Doctor).filter_by(login_id=actor_id).first()
                    if (hp and transfer.destination_station_id == hp.hospital_id) or (doc and transfer.destination_station_id == doc.hospital_id):
                        authorized = True

            if not authorized:
                raise UnauthorizedTransferError("Only the designated recipient, destination station, or administrator can reject this transfer")

            transfer.status = 'REJECTED'
            transfer.rejection_reason = rejection_reason.strip()
            transfer.completed_at = utc_now_naive()

            session.add(ChainOfCustody(
                report_id=transfer.report_id,
                crime_id=transfer.report.crime_id if transfer.report else None,
                actor_id=actor_id,
                source_custodian_id=transfer.source_custodian_id,
                destination_custodian_id=actor_id,
                action_type='TRANSFER_HANDSHAKE_REJECTED',
                transfer_status='REJECTED',
                integrity_status='VERIFIED',
                notes=f"Transfer rejected: {transfer.rejection_reason}"
            ))

            session.add(AuditLog(
                login_id=actor_id,
                action=f"CUSTODY_HANDSHAKE_REJECTED: Transfer {transfer.transfer_code} rejected by user #{actor_id}. Reason: {transfer.rejection_reason}"
            ))

            session.add(Notification(
                login_id=transfer.source_custodian_id,
                message=json.dumps({
                    't': 'Custody Transfer Rejected',
                    'm': f"Transfer {transfer.transfer_code} rejected: {transfer.rejection_reason[:60]}",
                    'c': 'Custody Transfers',
                    'e': 'TRANSFER_REJECTED',
                    's': f"User #{actor_id}",
                    'u': '/police/dashboard?tab=custody'
                }, separators=(',', ':'))
            ))

            session.commit()
            return transfer.to_dict()

    @classmethod
    def cancel_handshake(
        cls,
        session,
        transfer_identifier,
        actor_id: int,
        actor_role: str,
        reason: str = None
    ) -> dict:
        """
        Cancels a pending custody transfer.
        Allowed for initiator, source custodian, or admin.
        """
        with _handshake_mutex:
            transfer = cls.resolve_transfer(session, transfer_identifier, for_update=True)

            if transfer.status != 'PENDING':
                raise TransferNotPendingError(f"Transfer {transfer.transfer_code} is {transfer.status} and cannot be cancelled")

            # Check if already expired
            if cls.check_and_update_expiration(session, transfer):
                raise TransferExpiredError(f"Transfer {transfer.transfer_code} has expired")

            is_admin = (actor_role == 'admin')
            is_initiator = (transfer.initiated_by_id == actor_id)
            is_source = (transfer.source_custodian_id == actor_id)

            if not (is_admin or is_initiator or is_source):
                raise UnauthorizedTransferError("Only the transfer initiator, source custodian, or administrator can cancel this transfer")

            cancel_reason = reason.strip() if (reason and reason.strip()) else "Cancelled by transferor"
            transfer.status = 'CANCELLED'
            transfer.rejection_reason = cancel_reason
            transfer.completed_at = utc_now_naive()

            session.add(ChainOfCustody(
                report_id=transfer.report_id,
                crime_id=transfer.report.crime_id if transfer.report else None,
                actor_id=actor_id,
                source_custodian_id=transfer.source_custodian_id,
                destination_custodian_id=transfer.destination_custodian_id,
                action_type='TRANSFER_HANDSHAKE_CANCELLED',
                transfer_status='CANCELLED',
                integrity_status='VERIFIED',
                notes=f"Transfer cancelled: {cancel_reason}"
            ))

            session.add(AuditLog(
                login_id=actor_id,
                action=f"CUSTODY_HANDSHAKE_CANCELLED: Transfer {transfer.transfer_code} cancelled by user #{actor_id}"
            ))

            if transfer.destination_custodian_id:
                session.add(Notification(
                    login_id=transfer.destination_custodian_id,
                    message=json.dumps({
                        't': 'Custody Transfer Cancelled',
                        'm': f"Transfer {transfer.transfer_code} cancelled: {cancel_reason[:60]}",
                        'c': 'Custody Transfers',
                        'e': 'TRANSFER_CANCELLED',
                        's': f"User #{actor_id}",
                        'u': '/police/dashboard?tab=custody'
                    }, separators=(',', ':'))
                ))

            session.commit()
            return transfer.to_dict()

    @classmethod
    def get_handshake_detail(
        cls,
        session,
        transfer_identifier,
        actor_id: int,
        actor_role: str
    ) -> dict:
        """
        Retrieves public status and metadata for a transfer.
        NEVER leaks token_hash. Checks expiration lazily.
        Enforces station-level and role authorization to prevent IDOR information leakage.
        """
        transfer = cls.resolve_transfer(session, transfer_identifier)
        cls.check_and_update_expiration(session, transfer)

        # Authorization check: Admin, direct transfer parties, or affiliated station officers
        if actor_role != 'admin':
            is_party = (
                transfer.initiated_by_id == actor_id or
                transfer.source_custodian_id == actor_id or
                transfer.destination_custodian_id == actor_id
            )

            is_station_member = False
            if not is_party:
                if actor_role == 'police':
                    st = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                    if st:
                        if transfer.destination_station_type == 'police' and transfer.destination_station_id == st.station_id:
                            is_station_member = True
                        elif transfer.report and transfer.report.crime and transfer.report.crime.station_id == st.station_id:
                            is_station_member = True
                elif actor_role == 'lab':
                    lb = session.query(Lab).filter_by(login_id=actor_id).first()
                    if lb:
                        if transfer.destination_station_type == 'lab' and transfer.destination_station_id == lb.lab_id:
                            is_station_member = True
                        elif transfer.report and transfer.report.lab_id == lb.lab_id:
                            is_station_member = True
                elif actor_role == 'hospital':
                    hp = session.query(Hospital).filter_by(login_id=actor_id).first()
                    if hp and transfer.destination_station_type == 'hospital' and transfer.destination_station_id == hp.hospital_id:
                        if not transfer.destination_custodian_id or transfer.destination_custodian_id == actor_id:
                            is_station_member = True

            if not (is_party or is_station_member):
                raise UnauthorizedTransferError("Access denied: You are not authorized to view this custody transfer record")

        t_dict = transfer.to_dict()
        now = utc_now_naive()
        is_sender = bool(transfer.source_custodian_id == actor_id or transfer.initiated_by_id == actor_id)
        is_recipient = False
        if not is_sender and actor_role != 'admin':
            if transfer.destination_custodian_id == actor_id:
                is_recipient = True
            elif actor_role == 'police':
                st = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                if st and transfer.destination_station_type == 'police' and transfer.destination_station_id == st.station_id:
                    is_recipient = True
            elif actor_role == 'lab':
                lb = session.query(Lab).filter_by(login_id=actor_id).first()
                if lb and transfer.destination_station_type == 'lab' and transfer.destination_station_id == lb.lab_id:
                    is_recipient = True
            elif actor_role == 'hospital':
                hp = session.query(Hospital).filter_by(login_id=actor_id).first()
                if transfer.destination_station_type == 'hospital' and hp and transfer.destination_station_id == hp.hospital_id:
                    if not transfer.destination_custodian_id or transfer.destination_custodian_id == actor_id:
                        is_recipient = True

        can_accept = bool(
            transfer.status == 'PENDING' and
            is_recipient and
            not is_sender and
            actor_role in ('police', 'hospital', 'lab', 'doctor') and
            (transfer.expires_at > now) and
            (not transfer.token_hash or not transfer.token_hash.startswith('REDEEMED_'))
        )
        can_cancel = bool(
            transfer.status == 'PENDING' and (is_sender or actor_role == 'admin')
        )
        can_reject = bool(
            transfer.status == 'PENDING' and (is_recipient or actor_role == 'admin')
        )

        if is_sender:
            item_direction = 'outbound'
        elif is_recipient:
            item_direction = 'incoming'
        elif actor_role == 'admin':
            item_direction = 'oversight'
        else:
            item_direction = 'unaffiliated'

        t_dict['is_sender'] = is_sender
        t_dict['is_recipient'] = is_recipient
        t_dict['can_accept'] = can_accept
        t_dict['can_cancel'] = can_cancel
        t_dict['can_reject'] = can_reject
        t_dict['direction'] = item_direction

        return t_dict

    @classmethod
    def list_transfers(
        cls,
        session,
        actor_id: int,
        actor_role: str,
        status_filter: str = None,
        report_id: int = None,
        direction: str = None
    ) -> list[dict]:
        """
        Lists transfers relevant to the actor.
        - Admin: all transfers.
        - Police/Lab/Hospital:
          - If direction == 'incoming': only incoming transfers addressed to actor or actor's facility,
            strictly excluding transfers where actor is sender or initiator.
          - If direction == 'outbound': only transfers where actor is source custodian or initiator.
          - If direction is None or 'all': all transfers relevant to the actor.
        Enriches each transfer record with:
          is_sender, is_recipient, can_accept, can_cancel, can_reject, direction.
        """
        query = session.query(CustodyTransfer)

        if status_filter:
            query = query.filter(CustodyTransfer.status == status_filter.upper())

        if report_id:
            query = query.filter(CustodyTransfer.report_id == report_id)

        from sqlalchemy import or_, and_

        station_id = None
        lab_id = None
        hosp_id = None

        if actor_role != 'admin':
            if actor_role == 'police':
                st = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                if st:
                    station_id = st.station_id
            elif actor_role == 'lab':
                lb = session.query(Lab).filter_by(login_id=actor_id).first()
                if lb:
                    lab_id = lb.lab_id
            elif actor_role == 'hospital':
                hp = session.query(Hospital).filter_by(login_id=actor_id).first()
                if hp:
                    hosp_id = hp.hospital_id

            outbound_cond = or_(
                CustodyTransfer.source_custodian_id == actor_id,
                CustodyTransfer.initiated_by_id == actor_id
            )

            dest_conds = [CustodyTransfer.destination_custodian_id == actor_id]
            if station_id:
                dest_conds.append(and_(
                    CustodyTransfer.destination_station_type == 'police',
                    CustodyTransfer.destination_station_id == station_id
                ))
            if lab_id:
                dest_conds.append(and_(
                    CustodyTransfer.destination_station_type == 'lab',
                    CustodyTransfer.destination_station_id == lab_id
                ))
            if hosp_id:
                dest_conds.append(and_(
                    CustodyTransfer.destination_station_type == 'hospital',
                    CustodyTransfer.destination_station_id == hosp_id
                ))

            # Incoming transfers: must NOT be sender or initiator, and must match destination
            incoming_cond = and_(
                CustodyTransfer.source_custodian_id != actor_id,
                CustodyTransfer.initiated_by_id != actor_id,
                or_(*dest_conds)
            )

            direction_clean = (direction or '').lower().strip()
            if direction_clean == 'incoming':
                query = query.filter(incoming_cond)
            elif direction_clean in ('outbound', 'outgoing'):
                query = query.filter(outbound_cond)
            else:
                query = query.filter(or_(outbound_cond, incoming_cond))

        transfers = query.order_by(CustodyTransfer.transfer_id.desc()).all()

        now = utc_now_naive()
        results = []
        for t in transfers:
            cls.check_and_update_expiration(session, t)
            t_dict = t.to_dict()

            is_sender = bool(t.source_custodian_id == actor_id or t.initiated_by_id == actor_id)
            is_recipient = False
            if not is_sender and actor_role != 'admin':
                if t.destination_custodian_id == actor_id:
                    is_recipient = True
                elif t.destination_station_type == 'police' and station_id and t.destination_station_id == station_id:
                    is_recipient = True
                elif t.destination_station_type == 'lab' and lab_id and t.destination_station_id == lab_id:
                    is_recipient = True
                elif t.destination_station_type == 'hospital' and hosp_id and t.destination_station_id == hosp_id:
                    is_recipient = True

            can_accept = bool(
                t.status == 'PENDING' and
                is_recipient and
                not is_sender and
                actor_role in ('police', 'hospital', 'lab', 'doctor') and
                (t.expires_at > now) and
                (not t.token_hash or not t.token_hash.startswith('REDEEMED_'))
            )

            can_cancel = bool(
                t.status == 'PENDING' and (is_sender or actor_role == 'admin')
            )

            can_reject = bool(
                t.status == 'PENDING' and (is_recipient or actor_role == 'admin')
            )

            if is_sender:
                item_direction = 'outbound'
            elif is_recipient:
                item_direction = 'incoming'
            elif actor_role == 'admin':
                item_direction = 'oversight'
            else:
                item_direction = 'unaffiliated'

            t_dict['is_sender'] = is_sender
            t_dict['is_recipient'] = is_recipient
            t_dict['can_accept'] = can_accept
            t_dict['can_cancel'] = can_cancel
            t_dict['can_reject'] = can_reject
            t_dict['direction'] = item_direction

            results.append(t_dict)

        return results
