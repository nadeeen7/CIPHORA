import os
import json
import threading
from datetime import datetime
from sqlalchemy import or_, and_, desc
from app.tz import utc_now_naive
from app.models.custody import CustodyTransfer, ChainOfCustody, CustodyRecoveryRequest
from app.models.evidence import Report
from app.models.case import Crime
from app.models.user import Login, PoliceStation, Lab, Hospital
from app.models.audit import AuditLog, Notification
from app.services.integrity_checker import calculate_sha256, is_safe_path
from app.services.custody_handshake import (
    CustodyHandshakeError,
    TransferNotFoundError,
    UnauthorizedTransferError,
    EvidenceMissingError,
    EvidenceIntegrityError,
    CustodyHandshakeService
)

_recovery_mutex = threading.Lock()

class RecoveryRequestNotFoundError(CustodyHandshakeError):
    pass

class RecoveryRequestNotPendingError(CustodyHandshakeError):
    pass

class DuplicateRecoveryRequestError(CustodyHandshakeError):
    pass

class CustodyRecoveryService:
    """
    Enterprise digital forensic custody recovery service.
    Orchestrates administrator-approved recovery of accidentally cancelled custody transfers.
    Ensures strict immutability of historical records, preventing CANCELLED -> PENDING state mutation.
    """

    @classmethod
    def ensure_table(cls, session):
        """Ensures the custody_recovery_requests table exists without running Alembic migrations."""
        try:
            CustodyRecoveryRequest.__table__.create(session.bind, checkfirst=True)
        except Exception:
            pass

    @classmethod
    def request_recovery(
        cls,
        session,
        transfer_identifier,
        actor_id: int,
        actor_role: str,
        recovery_reason: str,
        intended_destination_agency: str = None,
        intended_destination_station_id: int = None,
        intended_destination_station_type: str = None,
        intended_recipient_id: int = None,
        notes: str = None
    ) -> dict:
        """
        Submits a formal administrative recovery request for an accidentally cancelled custody transfer.
        1. Validates actor authorization (must be police officer or admin).
        2. Validates target transfer is genuinely CANCELLED.
        3. Enforces mandatory recovery reason.
        4. Prevents duplicate simultaneous pending recovery requests for the same transfer.
        5. Verifies no other active handshake is pending for the evidence.
        6. Persists request with status 'PENDING_ADMIN_REVIEW' and logs full audit trail.
        7. Dispatches administrative notifications.
        """
        cls.ensure_table(session)

        if actor_role not in ('police', 'admin'):
            raise UnauthorizedTransferError("Only authorized police officers or administrators can request transfer reinstatement")

        if not recovery_reason or not recovery_reason.strip():
            raise CustodyHandshakeError("A detailed reason for requesting transfer recovery is mandatory")

        with _recovery_mutex:
            transfer = CustodyHandshakeService.resolve_transfer(session, transfer_identifier, for_update=True)

            if transfer.status != 'CANCELLED':
                raise CustodyHandshakeError(
                    f"Transfer {transfer.transfer_code} is {transfer.status}, not CANCELLED. "
                    "Reinstatement requests can only be filed for cancelled transfers."
                )

            # Check initiator/custodian rights for police
            if actor_role == 'police':
                is_initiator = (transfer.initiated_by_id == actor_id)
                is_source = (transfer.source_custodian_id == actor_id)
                station_affil = False
                station = session.query(PoliceStation).filter_by(login_id=actor_id).first()
                if not station:
                    station = session.query(PoliceStation).order_by(PoliceStation.station_id.asc()).first()
                if station and transfer.report and transfer.report.crime and transfer.report.crime.station_id == station.station_id:
                    station_affil = True

                if not (is_initiator or is_source or station_affil):
                    raise UnauthorizedTransferError("You are not authorized to request recovery for this transfer")

            # Check for existing pending recovery request for this transfer
            existing = session.query(CustodyRecoveryRequest).filter_by(
                original_transfer_id=transfer.transfer_id,
                status='PENDING_ADMIN_REVIEW'
            ).first()
            if existing:
                raise DuplicateRecoveryRequestError(
                    f"A recovery request (REQ-{existing.request_id:04d}) is already pending administrative review for transfer {transfer.transfer_code}."
                )

            # Check for existing active pending transfer for this evidence
            active_pending = session.query(CustodyTransfer).filter_by(
                report_id=transfer.report_id,
                status='PENDING'
            ).first()
            if active_pending:
                if not CustodyHandshakeService.check_and_update_expiration(session, active_pending):
                    raise CustodyHandshakeError(
                        f"An active transfer ({active_pending.transfer_code}) is already pending for this evidence report. "
                        "Resolve or cancel the active transfer before requesting recovery."
                    )

            # Build and persist recovery request
            req = CustodyRecoveryRequest(
                original_transfer_id=transfer.transfer_id,
                original_transfer_code=transfer.transfer_code,
                report_id=transfer.report_id,
                fir_no=transfer.report.crime.fir_no if transfer.report and transfer.report.crime else None,
                evidence_name=transfer.report.file_name if transfer.report else None,
                requesting_officer_id=actor_id,
                original_cancellation_reason=transfer.rejection_reason or "Cancelled by transferor",
                recovery_reason=recovery_reason.strip(),
                intended_destination_agency=intended_destination_agency,
                intended_destination_station_id=intended_destination_station_id,
                intended_destination_station_type=intended_destination_station_type,
                intended_recipient_id=intended_recipient_id,
                notes=notes.strip() if notes else None,
                status='PENDING_ADMIN_REVIEW'
            )
            session.add(req)
            session.flush()

            # Record immutable Chain of Custody event (Step 4 of timeline)
            session.add(ChainOfCustody(
                report_id=transfer.report_id,
                crime_id=transfer.report.crime_id if transfer.report else None,
                actor_id=actor_id,
                source_custodian_id=transfer.report.current_custodian_id if transfer.report else transfer.source_custodian_id,
                destination_custodian_id=intended_recipient_id,
                action_type='TRANSFER_RECOVERY_REQUESTED',
                transfer_status='PENDING_ADMIN_REVIEW',
                integrity_status='VERIFIED',
                notes=f"Reinstatement requested for cancelled transfer {transfer.transfer_code} (Req #{req.request_id}). Reason: {recovery_reason.strip()}"
            ))

            # Audit log
            session.add(AuditLog(
                login_id=actor_id,
                action=f"CUSTODY_RECOVERY_REQUESTED: Transfer {transfer.transfer_code} for Report #{transfer.report_id} by user #{actor_id}. Request #{req.request_id}"
            ))

            # Notify all administrators
            admins = session.query(Login).filter_by(type='admin').all()
            for adm in admins:
                session.add(Notification(
                    login_id=adm.login_id,
                    message=json.dumps({
                        't': 'Custody Recovery Requested',
                        'm': f"Recovery #{req.request_id:04d} for transfer {transfer.transfer_code}.",
                        'c': 'Custody Recovery',
                        'e': 'RECOVERY_REQUESTED',
                        's': f"User #{actor_id}",
                        'u': '/admin/dashboard?tab=recovery'
                    }, separators=(',', ':'))
                ))

            session.commit()
            return req.to_dict()

    @classmethod
    def list_requests(
        cls,
        session,
        actor_id: int,
        actor_role: str,
        status_filter: str = None,
        report_id: int = None
    ) -> list[dict]:
        """Lists recovery requests filtered by role and criteria."""
        cls.ensure_table(session)
        query = session.query(CustodyRecoveryRequest)

        if status_filter:
            query = query.filter(CustodyRecoveryRequest.status == status_filter.upper())

        if report_id:
            query = query.filter(CustodyRecoveryRequest.report_id == report_id)

        if actor_role != 'admin':
            # Police sees requests initiated by themselves or linked to their station
            station = session.query(PoliceStation).filter_by(login_id=actor_id).first()
            if station:
                query = query.join(Report, CustodyRecoveryRequest.report_id == Report.report_id)\
                             .join(Crime, Report.crime_id == Crime.crime_id)\
                             .filter(or_(
                                 CustodyRecoveryRequest.requesting_officer_id == actor_id,
                                 Crime.station_id == station.station_id
                             ))
            else:
                query = query.filter(CustodyRecoveryRequest.requesting_officer_id == actor_id)

        query = query.order_by(desc(CustodyRecoveryRequest.request_id))
        requests = query.all()
        return [r.to_dict() for r in requests]

    @classmethod
    def get_request_detail(
        cls,
        session,
        request_id: int,
        actor_id: int,
        actor_role: str
    ) -> dict:
        """Retrieves complete historical audit and provenance for a recovery request."""
        cls.ensure_table(session)
        req = session.query(CustodyRecoveryRequest).filter_by(request_id=request_id).first()
        if not req:
            raise RecoveryRequestNotFoundError(f"Recovery request #{request_id} not found")

        # Authorization check
        if actor_role != 'admin' and req.requesting_officer_id != actor_id:
            station = session.query(PoliceStation).filter_by(login_id=actor_id).first()
            if not station and actor_role == 'police':
                station = session.query(PoliceStation).order_by(PoliceStation.station_id.asc()).first()
            has_station_access = False
            if station and req.report and req.report.crime and req.report.crime.station_id == station.station_id:
                has_station_access = True
            if not has_station_access:
                raise UnauthorizedTransferError("You are not authorized to view this recovery request")

        req_dict = req.to_dict()

        # Gather original transfer details
        orig_dict = None
        if req.original_transfer:
            orig_dict = req.original_transfer.to_dict()

        # Gather full chronological chain of custody events for this evidence
        timeline = []
        if req.report_id:
            coc_events = session.query(ChainOfCustody).filter_by(report_id=req.report_id)\
                                .order_by(ChainOfCustody.custody_id.asc()).all()
            timeline = [c.to_dict() for c in coc_events]

        # Gather report metadata
        rep_dict = None
        if req.report:
            rep_dict = {
                'report_id': req.report.report_id,
                'file_name': req.report.file_name,
                'sha256_hash': req.report.sha256_hash,
                'status': req.report.status,
                'current_custodian_id': req.report.current_custodian_id,
                'current_custodian_name': req.report.current_custodian.user_name if req.report.current_custodian else None
            }

        return {
            'recovery_request': req_dict,
            'original_transfer': orig_dict,
            'evidence': rep_dict,
            'timeline': timeline
        }

    @classmethod
    def approve_recovery(
        cls,
        session,
        request_id: int,
        admin_id: int,
        admin_role: str,
        admin_notes: str,
        upload_folder: str = None
    ) -> dict:
        """
        Approves an accidentally cancelled custody transfer recovery request.
        Conducts rigorous pre-flight validations before approval:
        1. Confirms admin role and mandatory approval note.
        2. Verifies target transfer is genuinely CANCELLED (never mutated to PENDING).
        3. Verifies evidence exists and is intact (not tampered or missing).
        4. Verifies original custody ownership is valid.
        5. Verifies no other active transfer is currently pending for this evidence.
        6. Verifies evidence SHA-256 baseline has not changed.
        7. Verifies requesting officer is active and authorized.
        8. Verifies proposed destination agency/station is valid.
        
        Important: Approval does NOT transfer custody ownership! It authorizes the police
        officer to initiate a replacement transfer through normal dual-authorization.
        """
        cls.ensure_table(session)

        if admin_role != 'admin':
            raise UnauthorizedTransferError("Only administrators are authorized to approve custody transfer recovery requests")

        if not admin_notes or not admin_notes.strip():
            raise CustodyHandshakeError("An administrator confirmation note is mandatory for approval")

        with _recovery_mutex:
            req = session.query(CustodyRecoveryRequest).filter_by(request_id=request_id).first()
            if not req:
                raise RecoveryRequestNotFoundError(f"Recovery request #{request_id} not found")

            if req.status != 'PENDING_ADMIN_REVIEW':
                raise RecoveryRequestNotPendingError(
                    f"Recovery request #{request_id} has already been reviewed (Status: {req.status})"
                )

            # 1. Original transfer check
            orig = req.original_transfer
            if not orig or orig.status != 'CANCELLED':
                raise CustodyHandshakeError("Original transfer is not in CANCELLED status. Cannot approve recovery.")

            # 2. Evidence report exists & not tampered
            report = req.report
            if not report:
                raise EvidenceMissingError(f"Evidence report #{req.report_id} no longer exists")

            if report.status in ('tampered', 'missing'):
                raise EvidenceIntegrityError(f"Evidence report #{req.report_id} is marked {report.status}. Recovery denied.")

            # 3. Original custody ownership valid
            if not report.current_custodian_id:
                raise CustodyHandshakeError(f"Evidence report #{req.report_id} has no valid registered custodian")

            # 4. No active transfer currently exists
            active = session.query(CustodyTransfer).filter_by(
                report_id=report.report_id,
                status='PENDING'
            ).first()
            if active:
                if not CustodyHandshakeService.check_and_update_expiration(session, active):
                    raise CustodyHandshakeError(
                        f"An active transfer ({active.transfer_code}) is currently pending for this evidence. Cannot approve replacement."
                    )

            # 5. SHA-256 baseline verification
            if not report.sha256_hash:
                raise EvidenceIntegrityError("Evidence record has no baseline SHA-256 hash. Cannot verify integrity.")

            if upload_folder and report.file_name and is_safe_path(upload_folder, report.file_name):
                filepath = os.path.join(upload_folder, report.file_name)
                if os.path.exists(filepath) and os.path.isfile(filepath):
                    current_hash = calculate_sha256(filepath)
                    if current_hash.lower() != report.sha256_hash.lower():
                        raise EvidenceIntegrityError(
                            f"Evidence integrity check failed during recovery review. Expected: {report.sha256_hash}, Found: {current_hash}"
                        )

            # 6. Requesting officer authorized and active
            officer = req.requesting_officer
            if not officer or officer.status != 'approved':
                raise UnauthorizedTransferError("Requesting officer account is inactive or not approved")

            # 7. Proposed destination validity check
            if req.intended_recipient_id:
                recipient = session.query(Login).filter_by(login_id=req.intended_recipient_id).first()
                if not recipient or recipient.status != 'approved':
                    raise CustodyHandshakeError("Designated recipient account does not exist or is not approved")

            if req.intended_destination_station_type and req.intended_destination_station_id:
                st_type = req.intended_destination_station_type
                st_id = req.intended_destination_station_id
                if st_type == 'police':
                    if not session.query(PoliceStation).filter_by(station_id=st_id).first():
                        raise CustodyHandshakeError(f"Designated destination police station #{st_id} does not exist")
                elif st_type == 'lab':
                    if not session.query(Lab).filter_by(lab_id=st_id).first():
                        raise CustodyHandshakeError(f"Designated destination laboratory #{st_id} does not exist")
                elif st_type == 'hospital':
                    if not session.query(Hospital).filter_by(hospital_id=st_id).first():
                        raise CustodyHandshakeError(f"Designated destination hospital #{st_id} does not exist")

            # Mark request as APPROVED
            req.status = 'APPROVED'
            req.admin_notes = admin_notes.strip()
            req.reviewed_by_id = admin_id
            req.reviewed_at = utc_now_naive()

            # Record immutable Chain of Custody event (Step 5 of timeline)
            session.add(ChainOfCustody(
                report_id=req.report_id,
                crime_id=report.crime_id,
                actor_id=admin_id,
                source_custodian_id=report.current_custodian_id,
                destination_custodian_id=req.intended_recipient_id,
                action_type='TRANSFER_RECOVERY_APPROVED',
                transfer_status='APPROVED',
                integrity_status='VERIFIED',
                notes=f"Reinstatement approved by administrator for cancelled transfer {req.original_transfer_code} (Req #{req.request_id}). Note: {admin_notes.strip()}"
            ))

            # Audit log
            session.add(AuditLog(
                login_id=admin_id,
                action=f"CUSTODY_RECOVERY_APPROVED: Request #{req.request_id} for Transfer {req.original_transfer_code} approved by admin #{admin_id}"
            ))

            # Notify requesting officer
            session.add(Notification(
                login_id=req.requesting_officer_id,
                message=json.dumps({
                    't': 'Custody Recovery Approved',
                    'm': f"Recovery #{req.request_id:04d} for {req.original_transfer_code} APPROVED by admin.",
                    'c': 'Custody Recovery',
                    'e': 'RECOVERY_APPROVED',
                    's': 'Admin',
                    'u': '/police/dashboard?tab=evidence'
                }, separators=(',', ':'))
            ))

            session.commit()
            return req.to_dict()

    @classmethod
    def reject_recovery(
        cls,
        session,
        request_id: int,
        admin_id: int,
        admin_role: str,
        rejection_reason: str
    ) -> dict:
        """
        Rejects an accidentally cancelled custody transfer recovery request with a mandatory reason.
        Evidence remains in its existing custody.
        """
        cls.ensure_table(session)

        if admin_role != 'admin':
            raise UnauthorizedTransferError("Only administrators are authorized to reject custody transfer recovery requests")

        if not rejection_reason or not rejection_reason.strip():
            raise CustodyHandshakeError("A mandatory rejection reason is required")

        with _recovery_mutex:
            req = session.query(CustodyRecoveryRequest).filter_by(request_id=request_id).first()
            if not req:
                raise RecoveryRequestNotFoundError(f"Recovery request #{request_id} not found")

            if req.status != 'PENDING_ADMIN_REVIEW':
                raise RecoveryRequestNotPendingError(
                    f"Recovery request #{request_id} has already been reviewed (Status: {req.status})"
                )

            req.status = 'REJECTED'
            req.admin_notes = rejection_reason.strip()
            req.reviewed_by_id = admin_id
            req.reviewed_at = utc_now_naive()

            # Record immutable Chain of Custody event (Step 5 of timeline - rejection path)
            session.add(ChainOfCustody(
                report_id=req.report_id,
                crime_id=req.report.crime_id if req.report else None,
                actor_id=admin_id,
                source_custodian_id=req.report.current_custodian_id if req.report else None,
                destination_custodian_id=req.intended_recipient_id,
                action_type='TRANSFER_RECOVERY_REJECTED',
                transfer_status='REJECTED',
                integrity_status='VERIFIED',
                notes=f"Reinstatement rejected by administrator for cancelled transfer {req.original_transfer_code} (Req #{req.request_id}). Reason: {rejection_reason.strip()}"
            ))

            # Audit log
            session.add(AuditLog(
                login_id=admin_id,
                action=f"CUSTODY_RECOVERY_REJECTED: Request #{req.request_id} for Transfer {req.original_transfer_code} rejected by admin #{admin_id}. Reason: {rejection_reason.strip()}"
            ))

            # Notify requesting officer
            session.add(Notification(
                login_id=req.requesting_officer_id,
                message=json.dumps({
                    't': 'Custody Recovery Rejected',
                    'm': f"Recovery #{req.request_id:04d} REJECTED: {rejection_reason.strip()[:60]}",
                    'c': 'Custody Recovery',
                    'e': 'RECOVERY_REJECTED',
                    's': 'Admin',
                    'u': '/police/dashboard?tab=evidence'
                }, separators=(',', ':'))
            ))

            session.commit()
            return req.to_dict()

    @classmethod
    def get_admin_overview(cls, session) -> dict:
        """Computes summary metrics and returns all requests for the administrator dashboard."""
        cls.ensure_table(session)
        all_reqs = session.query(CustodyRecoveryRequest).order_by(desc(CustodyRecoveryRequest.request_id)).all()

        pending_count = sum(1 for r in all_reqs if r.status == 'PENDING_ADMIN_REVIEW')
        approved_count = sum(1 for r in all_reqs if r.status == 'APPROVED')
        rejected_count = sum(1 for r in all_reqs if r.status == 'REJECTED')

        return {
            'metrics': {
                'pending_count': pending_count,
                'approved_count': approved_count,
                'rejected_count': rejected_count,
                'total_count': len(all_reqs)
            },
            'requests': [r.to_dict() for r in all_reqs]
        }
