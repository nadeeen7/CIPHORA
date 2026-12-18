import os
import hashlib
import logging
from datetime import datetime
from sqlalchemy import select
from app.config import Config
from app.database import db_session
from app.models import Report, Notification, AuditLog, ChainOfCustody
from app.tz import utc_now_naive

logger = logging.getLogger(__name__)

def calculate_sha256(filepath: str, chunk_size: int = 65536) -> str:
    """Calculate SHA-256 hash of a file reading in chunks to prevent memory exhaustion."""
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()

def is_safe_path(base_dir: str, path: str) -> bool:
    """Ensure path resolves strictly inside base_dir to prevent path traversal."""
    try:
        base_dir = os.path.abspath(base_dir)
        target = os.path.abspath(os.path.join(base_dir, path))
        return os.path.commonpath([base_dir, target]) == base_dir
    except Exception:
        return False

class IntegrityChecker:
    def __init__(self, storage_dir: str = None, batch_size: int = 50):
        self.storage_dir = os.path.abspath(storage_dir or Config.UPLOAD_FOLDER)
        self.batch_size = max(1, batch_size)

    def check_single_report(self, report: Report, session) -> dict:
        """Verify integrity of a single report record against filesystem content."""
        report_id = report.report_id
        file_name = report.file_name
        expected_hash = report.sha256_hash

        if not file_name or not is_safe_path(self.storage_dir, file_name):
            logger.error(f"Unsafe filename detected for Report #{report_id}: {file_name}")
            return {
                "report_id": report_id,
                "status": "UNSAFE_PATH",
                "message": "File path is unsafe or traversal attempted"
            }

        file_path = os.path.join(self.storage_dir, file_name)

        # 1. Missing File Detection
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            # Check if already marked as missing to prevent duplicate alert storms
            if report.status != 'missing':
                report.status = 'missing'
                
                # Create notification for admins
                from app.services.notification_service import notify_admins_in_session
                notify_admins_in_session(
                    session,
                    f"CRITICAL: Evidence file missing on disk for Report #{report_id} ({file_name})",
                )
                # Create audit log
                session.add(AuditLog(
                    login_id=None,
                    action=f"INTEGRITY_SCAN_ALERT: Missing evidence file on storage for Report #{report_id}"
                ))
                # Append to chain of custody
                session.add(ChainOfCustody(
                    report_id=report_id,
                    crime_id=report.crime_id,
                    actor_id=None,
                    action_type='TAMPER_DETECTED',
                    transfer_status='COMPLETED',
                    integrity_status='COMPROMISED',
                    notes=f"Evidence file '{file_name}' missing from storage during integrity audit"
                ))

            return {
                "report_id": report_id,
                "status": "MISSING_FILE",
                "message": f"File '{file_name}' does not exist on storage"
            }

        # 2. Check if Baseline Hash exists
        if not expected_hash:
            return {
                "report_id": report_id,
                "status": "NO_BASELINE_HASH",
                "message": "Report has no registered baseline SHA-256 hash"
            }

        # 3. Calculate and Compare Content Hash
        try:
            actual_hash = calculate_sha256(file_path)
        except Exception as e:
            logger.error(f"I/O error calculating hash for Report #{report_id}: {e}")
            return {
                "report_id": report_id,
                "status": "IO_ERROR",
                "message": str(e)
            }

        # Compare hashes (case-insensitive)
        if actual_hash.lower() != expected_hash.lower():
            # Tamper detected! Never overwrite the stored expected hash!
            if report.status != 'tampered':
                report.status = 'tampered'
                
                # Create notification
                from app.services.notification_service import notify_admins_in_session
                notify_admins_in_session(
                    session,
                    f"TAMPER ALERT: Hash mismatch for Report #{report_id}! Expected {expected_hash[:16]}..., Calculated {actual_hash[:16]}...",
                )
                # Create audit log
                session.add(AuditLog(
                    login_id=None,
                    action=f"INTEGRITY_SCAN_ALERT: Content tampering detected for Report #{report_id}. Expected: {expected_hash}, Actual: {actual_hash}"
                ))
                # Record in Chain of Custody
                session.add(ChainOfCustody(
                    report_id=report_id,
                    crime_id=report.crime_id,
                    actor_id=None,
                    action_type='TAMPER_DETECTED',
                    transfer_status='COMPLETED',
                    integrity_status='COMPROMISED',
                    notes=f"Cryptographic hash mismatch. Expected {expected_hash}, calculated {actual_hash}"
                ))

            return {
                "report_id": report_id,
                "status": "TAMPERED",
                "expected_hash": expected_hash,
                "actual_hash": actual_hash,
                "message": "Content hash does not match registered baseline SHA-256"
            }
        else:
            # Hash matches perfectly. If report was previously flagged as missing/tampered and now fixed, resolve it.
            if report.status in ('tampered', 'missing'):
                report.status = 'verified'
                session.add(AuditLog(
                    login_id=None,
                    action=f"INTEGRITY_SCAN: Report #{report_id} content restored and integrity verified."
                ))
            return {
                "report_id": report_id,
                "status": "VERIFIED",
                "sha256": actual_hash
            }

    def run_audit(self) -> dict:
        """Run batch integrity audit across all registered reports."""
        os.makedirs(self.storage_dir, exist_ok=True)
        summary = {
            "timestamp": utc_now_naive().isoformat() + 'Z',
            "scanned": 0,
            "verified": 0,
            "tampered": 0,
            "missing": 0,
            "no_baseline": 0,
            "errors": 0,
            "incidents": []
        }

        with db_session() as session:
            offset = 0
            while True:
                reports = session.query(Report).order_by(Report.report_id).offset(offset).limit(self.batch_size).all()
                if not reports:
                    break

                for report in reports:
                    summary["scanned"] += 1
                    result = self.check_single_report(report, session)
                    status = result.get("status")

                    if status == "VERIFIED":
                        summary["verified"] += 1
                    elif status == "TAMPERED":
                        summary["tampered"] += 1
                        summary["incidents"].append(result)
                    elif status == "MISSING_FILE":
                        summary["missing"] += 1
                        summary["incidents"].append(result)
                    elif status == "NO_BASELINE_HASH":
                        summary["no_baseline"] += 1
                    else:
                        summary["errors"] += 1
                        summary["incidents"].append(result)

                offset += len(reports)

        return summary

