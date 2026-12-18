"""
CIPHORA Scan Concurrency & Cooldown Coordinator.
Every Trace Matters.

Provides cross-worker mutual exclusion and rate-limiting cooldown protection
for anomaly detection scans across PostgreSQL and SQLite testing environments.
"""

import logging
import threading
from datetime import datetime, timedelta
from typing import Dict, Any, Callable, Optional, Tuple
from sqlalchemy import text
from app.models import AuditLog
# pyrefly: ignore[missing-import]
from app.tz import utc_now_naive

logger = logging.getLogger(__name__)

# Deterministic 32-bit lock key for PostgreSQL advisory lock
SCAN_ADVISORY_LOCK_KEY = 948271
DEFAULT_COOLDOWN_SECONDS = 30

# In-memory thread lock used for SQLite and process-level coordination
_process_scan_lock = threading.Lock()
_scan_in_progress = False


def attempt_scan_execution(
    session,
    user_id: Optional[int],
    station_id: Optional[int],
    ip_address: Optional[str],
    run_scan_fn: Callable[[Any, Optional[int]], Dict[str, Any]],
    cooldown_seconds: int = DEFAULT_COOLDOWN_SECONDS
) -> Tuple[Dict[str, Any], int, Dict[str, str]]:
    """
    Executes a scan with strict concurrency protection and cooldown enforcement.

    Returns:
        (response_body: dict, http_status_code: int, headers: dict)
    """
    global _scan_in_progress

    # 1. Evaluate Cooldown via persistent AuditLog
    now = utc_now_naive()
    cooldown_cutoff = now - timedelta(seconds=cooldown_seconds)

    try:
        last_scan_record = session.query(AuditLog.created_at).filter(
            AuditLog.action.like('FORENSIC_INTELLIGENCE_SCAN%')
        ).order_by(AuditLog.created_at.desc()).first()

        if last_scan_record and last_scan_record[0]:
            last_scan_time = last_scan_record[0]
            # Handle if last_scan_time has timezone info
            if last_scan_time.tzinfo is not None:
                last_scan_time = last_scan_time.replace(tzinfo=None)

            if last_scan_time > cooldown_cutoff:
                elapsed = (now - last_scan_time).total_seconds()
                remaining = max(1, int(cooldown_seconds - elapsed))
                logger.warning(
                    f"Scan attempt throttled: cooldown active for another {remaining}s (User #{user_id})"
                )
                return {
                    'error': f'Scan rate limit active. Please wait {remaining} seconds before scanning again.',
                    'status': 'COOLDOWN_ACTIVE',
                    'retry_after_seconds': remaining
                }, 429, {'Retry-After': str(remaining)}
    except Exception as e:
        logger.error(f"Error checking scan cooldown in audit logs: {e}")

    # 2. Concurrency Lock Acquisition
    dialect = session.bind.dialect.name if session.bind else 'sqlite'
    is_postgres = (dialect == 'postgresql')

    acquired_process_lock = _process_scan_lock.acquire(blocking=False)
    if not acquired_process_lock or _scan_in_progress:
        if acquired_process_lock:
            _process_scan_lock.release()
        logger.warning(f"Scan attempt rejected: scan already in progress (User #{user_id})")
        return {
            'error': 'An anomaly detection scan is currently executing. Please wait for completion.',
            'status': 'CONCURRENT_SCAN_BLOCKED'
        }, 409, {}

    _scan_in_progress = True

    try:
        if is_postgres:
            # PostgreSQL transaction-level advisory lock
            # Automatically released when transaction finishes (commit or rollback)
            locked = session.execute(
                text("SELECT pg_try_advisory_xact_lock(:key)"),
                {'key': SCAN_ADVISORY_LOCK_KEY}
            ).scalar()

            if not locked:
                logger.warning(f"PostgreSQL advisory lock contention on scan (User #{user_id})")
                return {
                    'error': 'An anomaly detection scan is currently executing across another worker process.',
                    'status': 'CONCURRENT_SCAN_BLOCKED'
                }, 409, {}

        # 3. Execute Detection Scan
        logger.info(f"Executing protected anomaly scan (User #{user_id}, Station: {station_id})")
        # pyrefly: ignore[unexpected-keyword]
        scan_results = run_scan_fn(session, station_id=station_id)

        # 4. Audit Log Execution
        session.add(AuditLog(
            login_id=user_id,
            action=f"FORENSIC_INTELLIGENCE_SCAN: Completed successfully. Anomalies detected: {scan_results.get('total_anomalies_detected', 0)}",
            ip_address=ip_address,
            created_at=utc_now_naive()
        ))
        session.commit()

        return {
            'message': 'Forensic anomaly detection scan completed',
            'summary': scan_results,
            'status': 'SUCCESS'
        }, 200, {}

    except Exception as e:
        session.rollback()
        logger.exception(f"Unhandled error during anomaly detection scan: {e}")
        return {
            'error': f'Anomaly scan failed during execution: {str(e)}',
            'status': 'EXECUTION_ERROR'
        }, 500, {}
    finally:
        _scan_in_progress = False
        _process_scan_lock.release()
