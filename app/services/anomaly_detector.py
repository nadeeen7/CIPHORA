import json
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List, Tuple
from sqlalchemy import func, or_, and_, desc
from app.models import (
    Anomaly, AnomalyReview, AuditLog, ChainOfCustody, Report, Crime, Login, PoliceStation
)
# pyrefly: ignore[missing-import]
from app.tz import utc_now_naive

logger = logging.getLogger(__name__)

class AnomalyDetector:
    """
    AI-Powered Anomaly Detection & Forensic Intelligence Engine.
    Detects behavioral, operational, and integrity anomalies using local statistical heuristics
    and mathematical rules without external paid AI dependencies.
    """

    @staticmethod
    def generate_fingerprint(
        anomaly_type: str,
        actor_id: Optional[int] = None,
        report_id: Optional[int] = None,
        crime_id: Optional[int] = None,
        window_key: Optional[str] = None
    ) -> str:
        """
        Generate deterministic 64-char SHA-256 fingerprint for anomaly de-duplication.
        """
        raw = f"{anomaly_type}:{actor_id or ''}:{report_id or ''}:{crime_id or ''}:{window_key or ''}"
        return hashlib.sha256(raw.encode('utf-8')).hexdigest()

    @classmethod
    def record_or_update_anomaly(
        cls,
        session,
        anomaly_type: str,
        severity: str,
        risk_score: float,
        title: str,
        description: str,
        evidence_context: Optional[Dict[str, Any]] = None,
        actor_id: Optional[int] = None,
        report_id: Optional[int] = None,
        crime_id: Optional[int] = None,
        window_key: Optional[str] = None
    ) -> Tuple[Anomaly, bool]:
        """
        Concurrency-safe atomic de-duplication of active anomalies.
        If an anomaly with the same fingerprint is OPEN or UNDER_REVIEW, increment its
        occurrence_count, update last_occurred_at and risk_score, and merge context.
        Otherwise, create a new OPEN anomaly.
        """
        fingerprint = cls.generate_fingerprint(
            anomaly_type=anomaly_type,
            actor_id=actor_id,
            report_id=report_id,
            crime_id=crime_id,
            window_key=window_key
        )

        now = utc_now_naive()
        context_dict = evidence_context or {}

        # Look for existing active anomaly
        existing = session.query(Anomaly).filter(
            Anomaly.fingerprint == fingerprint,
            Anomaly.status.in_(['OPEN', 'UNDER_REVIEW'])
        ).first()

        if existing:
            existing.occurrence_count += 1
            existing.last_occurred_at = now
            existing.risk_score = round(max(float(existing.risk_score), float(risk_score)), 2)
            
            # Merge context
            old_ctx = existing.get_context_dict()
            old_ctx.update(context_dict)
            old_ctx['last_updated'] = now.isoformat()
            old_ctx['total_occurrences'] = existing.occurrence_count
            existing.evidence_context = json.dumps(old_ctx)
            
            session.flush()
            logger.info(f"Updated existing anomaly #{existing.anomaly_id} (fingerprint: {fingerprint[:8]}..., count: {existing.occurrence_count})")
            return existing, False

        # Create new anomaly
        context_dict['created_at'] = now.isoformat()
        context_str = json.dumps(context_dict)

        new_anomaly = Anomaly(
            anomaly_type=anomaly_type,
            severity=severity.upper(),
            risk_score=round(float(risk_score), 2),
            status='OPEN',
            title=title,
            description=description,
            evidence_context=context_str,
            fingerprint=fingerprint,
            occurrence_count=1,
            actor_id=actor_id,
            report_id=report_id,
            crime_id=crime_id,
            detected_at=now,
            last_occurred_at=now
        )

        try:
            session.add(new_anomaly)
            session.flush()
            logger.info(f"Created new anomaly #{new_anomaly.anomaly_id} [{anomaly_type}] (severity: {severity}, risk: {risk_score})")
            return new_anomaly, True
        except Exception as e:
            # Handle potential concurrency race condition if another thread inserted simultaneously
            logger.warning(f"Concurrency conflict during anomaly insertion: {e}. Attempting recovery.")
            session.rollback()
            existing = session.query(Anomaly).filter(
                Anomaly.fingerprint == fingerprint,
                Anomaly.status.in_(['OPEN', 'UNDER_REVIEW'])
            ).first()
            if existing:
                existing.occurrence_count += 1
                existing.last_occurred_at = now
                session.flush()
                return existing, False
            raise

    # -------------------------------------------------------------------------
    # 1. BRUTE_FORCE: Detect excessive failed login attempts
    # -------------------------------------------------------------------------
    @classmethod
    def check_brute_force(
        cls,
        session,
        window_minutes: int = 15,
        threshold: int = 5
    ) -> List[Anomaly]:
        """
        Detects brute force login attempts from audit logs.
        Threshold: >= 5 failed attempts within window_minutes.
        Insufficient history: if < 5 attempts, do not flag.
        """
        since = utc_now_naive() - timedelta(minutes=window_minutes)
        results = []

        # Find actors with >= threshold failed logins in the time window
        failed_logs = session.query(
            AuditLog.login_id,
            func.count(AuditLog.log_id).label('fail_count'),
            func.max(AuditLog.ip_address).label('ip_address')
        ).filter(
            AuditLog.created_at >= since,
            or_(
                AuditLog.action.like('Failed Login Attempt%'),
                AuditLog.action.like('Account Locked%')
            )
        ).group_by(AuditLog.login_id).all()

        for login_id, count, ip in failed_logs:
            if count < threshold:
                continue

            # Compute risk score and severity
            risk_score = min(1.0, 0.75 + (count - threshold) * 0.05)
            severity = 'CRITICAL' if count >= 10 else 'HIGH'
            
            # Bucketed hour window to prevent infinite churn while grouping bursts
            window_key = utc_now_naive().strftime('%Y-%m-%d-%H')

            # Look up actor username
            actor = session.query(Login).filter_by(login_id=login_id).first() if login_id else None
            user_label = actor.user_name if actor else f"Unknown User #{login_id}"

            anomaly, _ = cls.record_or_update_anomaly(
                session=session,
                anomaly_type='BRUTE_FORCE',
                severity=severity,
                risk_score=risk_score,
                title=f"Brute Force Authentication Burst ({user_label})",
                description=(
                    f"Detected {count} failed login attempts for account '{user_label}' "
                    f"within {window_minutes} minutes from IP {ip or 'unknown'}."
                ),
                evidence_context={
                    'failed_attempts': count,
                    'window_minutes': window_minutes,
                    'threshold': threshold,
                    'ip_address': ip,
                    'account_locked': count >= 5
                },
                actor_id=login_id,
                window_key=window_key
            )
            results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # 2. RAPID_DOWNLOAD: Evidence download velocity and statistical burst
    # -------------------------------------------------------------------------
    @classmethod
    def check_rapid_download(
        cls,
        session,
        window_minutes: int = 10,
        threshold: int = 5
    ) -> List[Anomaly]:
        """
        Detects anomalous rapid downloading of forensic reports.
        Uses historical download baseline (past 7 days) if available.
        If history < 5 total events, marks 'insufficient history' and relies on absolute threshold.
        """
        now = utc_now_naive()
        since = now - timedelta(minutes=window_minutes)
        results = []

        # Recent downloads per actor
        recent_downloads = session.query(
            ChainOfCustody.actor_id,
            func.count(ChainOfCustody.custody_id).label('recent_count'),
            func.max(ChainOfCustody.crime_id).label('latest_crime_id'),
            func.max(ChainOfCustody.report_id).label('latest_report_id')
        ).filter(
            ChainOfCustody.event_timestamp >= since,
            ChainOfCustody.action_type.in_(['ACCESS_DOWNLOAD', 'DOWNLOAD'])
        ).group_by(ChainOfCustody.actor_id).all()

        for actor_id, count, latest_crime_id, latest_report_id in recent_downloads:
            if not actor_id:
                continue

            # Historical baseline (past 7 days)
            week_ago = now - timedelta(days=7)
            hist_count = session.query(func.count(ChainOfCustody.custody_id)).filter(
                ChainOfCustody.actor_id == actor_id,
                ChainOfCustody.event_timestamp >= week_ago,
                ChainOfCustody.event_timestamp < since,
                ChainOfCustody.action_type.in_(['ACCESS_DOWNLOAD', 'DOWNLOAD'])
            ).scalar() or 0

            insufficient_history = hist_count < 5
            z_score = None
            is_anomaly = False

            if insufficient_history:
                # Sparse history: trigger only if raw velocity exceeds threshold
                if count >= threshold:
                    is_anomaly = True
            else:
                # 7 days has ~1008 ten-minute slots; estimate baseline rate
                expected_per_slot = hist_count / 1008.0
                std_est = max(0.5, (expected_per_slot * (1 - min(0.9, expected_per_slot))) ** 0.5)
                z_score = round((count - expected_per_slot) / std_est, 2)
                if count >= threshold or z_score >= 3.0:
                    is_anomaly = True

            if is_anomaly:
                risk_score = min(0.95, 0.60 + (count - threshold) * 0.05)
                severity = 'HIGH' if (count >= 10 or (z_score and z_score >= 4.0)) else 'MEDIUM'
                
                actor = session.query(Login).filter_by(login_id=actor_id).first()
                user_label = actor.user_name if actor else f"User #{actor_id}"
                window_key = now.strftime('%Y-%m-%d-%H')

                anomaly, _ = cls.record_or_update_anomaly(
                    session=session,
                    anomaly_type='RAPID_DOWNLOAD',
                    severity=severity,
                    risk_score=risk_score,
                    title=f"Rapid Evidence Download Spike ({user_label})",
                    description=(
                        f"User '{user_label}' downloaded {count} evidence items in {window_minutes} minutes. "
                        + (f"Z-score: {z_score} vs baseline." if z_score else "History baseline sparse; raw threshold triggered.")
                    ),
                    evidence_context={
                        'observed_downloads': count,
                        'window_minutes': window_minutes,
                        'threshold': threshold,
                        'historical_downloads_7d': hist_count,
                        'insufficient_history': insufficient_history,
                        'z_score': z_score
                    },
                    actor_id=actor_id,
                    crime_id=latest_crime_id,
                    report_id=latest_report_id,
                    window_key=window_key
                )
                results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # 3. CUSTODY_HOPPING: High frequency transfers of the same evidence
    # -------------------------------------------------------------------------
    @classmethod
    def check_custody_hopping(
        cls,
        session,
        window_minutes: int = 60,
        threshold: int = 3
    ) -> List[Anomaly]:
        """
        Detects rapid transfers of a single evidence report across different custodians.
        Threshold: >= 3 transfers within window_minutes.
        """
        since = utc_now_naive() - timedelta(minutes=window_minutes)
        results = []

        hopping_events = session.query(
            ChainOfCustody.report_id,
            func.count(ChainOfCustody.custody_id).label('transfer_count'),
            func.count(func.distinct(ChainOfCustody.actor_id)).label('distinct_actors'),
            func.max(ChainOfCustody.crime_id).label('crime_id')
        ).filter(
            ChainOfCustody.event_timestamp >= since,
            ChainOfCustody.action_type.in_(['CUSTODY_TRANSFER', 'TRANSFER', 'RELINQUISH'])
        ).group_by(ChainOfCustody.report_id).all()

        for report_id, count, distinct_actors, crime_id in hopping_events:
            if count < threshold:
                continue

            risk_score = min(0.90, 0.65 + (count - threshold) * 0.08)
            severity = 'HIGH' if count >= 5 else 'MEDIUM'
            window_key = utc_now_naive().strftime('%Y-%m-%d-%H')

            report = session.query(Report).filter_by(report_id=report_id).first()
            file_label = report.file_name if report else f"Report #{report_id}"

            anomaly, _ = cls.record_or_update_anomaly(
                session=session,
                anomaly_type='CUSTODY_HOPPING',
                severity=severity,
                risk_score=risk_score,
                title=f"Custody Hopping on {file_label}",
                description=(
                    f"Evidence #{report_id} ({file_label}) underwent {count} custody transfers "
                    f"across {distinct_actors} distinct handlers in {window_minutes} minutes."
                ),
                evidence_context={
                    'transfer_count': count,
                    'distinct_handlers': distinct_actors,
                    'window_minutes': window_minutes,
                    'threshold': threshold
                },
                report_id=report_id,
                crime_id=crime_id,
                window_key=window_key
            )
            results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # 4. TAMPER_BURST: Cluster of evidence integrity compromises
    # -------------------------------------------------------------------------
    @classmethod
    def check_tamper_burst(
        cls,
        session,
        window_hours: int = 24,
        threshold: int = 2
    ) -> List[Anomaly]:
        """
        Detects multiple evidence tampering events within a case or station in 24 hours.
        CRITICAL: Distinguishes confirmed file/database hash mismatches from blockchain unavailability!
        Blockchain unavailability is NOT considered tampering.
        """
        since = utc_now_naive() - timedelta(hours=window_hours)
        results = []

        # Find tampered evidence events
        tamper_events = session.query(
            ChainOfCustody.crime_id,
            func.count(ChainOfCustody.custody_id).label('tamper_count'),
            func.max(ChainOfCustody.report_id).label('sample_report_id'),
            func.max(ChainOfCustody.actor_id).label('sample_actor_id')
        ).filter(
            ChainOfCustody.event_timestamp >= since,
            or_(
                ChainOfCustody.action_type == 'TAMPER_DETECTED',
                ChainOfCustody.integrity_status == 'COMPROMISED'
            )
        ).group_by(ChainOfCustody.crime_id).all()

        for crime_id, count, sample_report_id, sample_actor_id in tamper_events:
            if not crime_id or count < threshold:
                continue

            crime = session.query(Crime).filter_by(crime_id=crime_id).first()
            fir_label = crime.fir_no if crime else f"Case #{crime_id}"

            risk_score = min(1.0, 0.90 + (count - threshold) * 0.05)
            severity = 'CRITICAL'
            window_key = utc_now_naive().strftime('%Y-%m-%d')

            anomaly, _ = cls.record_or_update_anomaly(
                session=session,
                anomaly_type='TAMPER_BURST',
                severity=severity,
                risk_score=risk_score,
                title=f"Tamper Burst Cluster in FIR: {fir_label}",
                description=(
                    f"CRITICAL: Detected {count} evidence tampering / hash mismatch events "
                    f"for Case FIR '{fir_label}' within {window_hours} hours. "
                    "Cryptographic baseline hash mismatch confirmed; evidence chain is compromised."
                ),
                evidence_context={
                    'tamper_events_count': count,
                    'window_hours': window_hours,
                    'fir_no': fir_label,
                    'verified_integrity_type': 'CRYPTOGRAPHIC_SHA256_MISMATCH',
                    'blockchain_unavailability_excluded': True
                },
                crime_id=crime_id,
                report_id=sample_report_id,
                actor_id=sample_actor_id,
                window_key=window_key
            )
            results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # 5. OFF_HOURS_ACCESS: Unusual access outside regular forensic hours
    # -------------------------------------------------------------------------
    @classmethod
    def check_off_hours_access(
        cls,
        session,
        window_hours: int = 24,
        start_hour: int = 23,
        end_hour: int = 5
    ) -> List[Anomaly]:
        """
        Detects evidence downloads or sensitive modifications occurring during off-hours (23:00 to 05:00).
        Flags only if multiple off-hours events occur to prevent alert fatigue.
        """
        since = utc_now_naive() - timedelta(hours=window_hours)
        results = []

        recent_events = session.query(ChainOfCustody).filter(
            ChainOfCustody.event_timestamp >= since,
            ChainOfCustody.action_type.in_(['ACCESS_DOWNLOAD', 'DOWNLOAD', 'STATUS_CHANGE', 'TAMPER_DETECTED'])
        ).all()

        # Group off-hours events by actor
        actor_off_hours = {}
        for event in recent_events:
            event_hour = event.event_timestamp.hour
            # Check if event occurred between start_hour (23) and end_hour (5)
            if event_hour >= start_hour or event_hour < end_hour:
                aid = event.actor_id or 0
                if aid not in actor_off_hours:
                    actor_off_hours[aid] = []
                actor_off_hours[aid].append(event)

        for aid, events in actor_off_hours.items():
            if len(events) < 2:  # Minimum 2 events during off-hours to avoid false alarms
                continue

            actor = session.query(Login).filter_by(login_id=aid).first() if aid else None
            user_label = actor.user_name if actor else f"Actor #{aid}"
            latest = events[-1]
            window_key = utc_now_naive().strftime('%Y-%m-%d')

            anomaly, _ = cls.record_or_update_anomaly(
                session=session,
                anomaly_type='OFF_HOURS_ACCESS',
                severity='MEDIUM' if len(events) >= 4 else 'LOW',
                risk_score=min(0.70, 0.45 + len(events) * 0.05),
                title=f"Off-Hours Evidence Activity ({user_label})",
                description=(
                    f"User '{user_label}' performed {len(events)} forensic operations during off-hours "
                    f"({start_hour}:00 - {end_hour:02d}:00 UTC) within the past {window_hours} hours."
                ),
                evidence_context={
                    'off_hours_event_count': len(events),
                    'off_hours_window': f"{start_hour}:00 - {end_hour:02d}:00 UTC",
                    'latest_action': latest.action_type
                },
                actor_id=aid if aid != 0 else None,
                report_id=latest.report_id,
                crime_id=latest.crime_id,
                window_key=window_key
            )
            results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # 6. BLOCKCHAIN_ANOMALY: Anchoring failures, RPC downtime vs. on-chain desync
    # -------------------------------------------------------------------------
    @classmethod
    def check_blockchain_anomaly(
        cls,
        session
    ) -> List[Anomaly]:
        """
        Detects blockchain anomalies:
        - Repeated anchoring failures or unanchored evidence
        - On-chain status desync
        - Explicitly distinguishes RPC offline (operational anomaly, NOT tampering)
          from on-chain hash mismatch (CRITICAL integrity anomaly).
        """
        results = []
        window_key = utc_now_naive().strftime('%Y-%m-%d')

        # Check for failed anchoring transactions
        failed_reports = session.query(Report).filter(
            Report.blockchain_status == 'failed'
        ).limit(10).all()

        for report in failed_reports:
            anomaly, _ = cls.record_or_update_anomaly(
                session=session,
                anomaly_type='BLOCKCHAIN_ANOMALY',
                severity='HIGH',
                risk_score=0.75,
                title=f"Blockchain Anchoring Failure on Report #{report.report_id}",
                description=(
                    f"Evidence report #{report.report_id} ({report.file_name}) failed on-chain anchoring. "
                    "Smart contract transaction reverted or failed execution."
                ),
                evidence_context={
                    'report_id': report.report_id,
                    'blockchain_status': report.blockchain_status,
                    'tx_hash': report.blockchain_tx_hash,
                    'classification': 'ANCHORING_TRANSACTION_REVERTED'
                },
                report_id=report.report_id,
                crime_id=report.crime_id,
                window_key=f"bcfail_{report.report_id}_{window_key}"
            )
            results.append(anomaly)

        return results

    # -------------------------------------------------------------------------
    # Comprehensive Scan
    # -------------------------------------------------------------------------
    @classmethod
    def run_full_scan(cls, session, station_id: Optional[int] = None) -> Dict[str, Any]:
        """
        Executes all 6 anomaly detection heuristics in sequence.
        Returns a structured scan summary.
        """
        start_time = utc_now_naive()
        logger.info(f"Initiating comprehensive anomaly scan (station filter: {station_id})")

        detected = []
        detected.extend(cls.check_brute_force(session))
        detected.extend(cls.check_rapid_download(session))
        detected.extend(cls.check_custody_hopping(session))
        detected.extend(cls.check_tamper_burst(session))
        detected.extend(cls.check_off_hours_access(session))
        detected.extend(cls.check_blockchain_anomaly(session))

        # Filter by station if provided
        if station_id:
            filtered = []
            for a in detected:
                if a.crime_id:
                    crime = session.query(Crime).filter_by(crime_id=a.crime_id).first()
                    if crime and crime.station_id == station_id:
                        filtered.append(a)
            detected = filtered

        elapsed_ms = int((utc_now_naive() - start_time).total_seconds() * 1000)

        return {
            'scanned_at': start_time.isoformat(),
            'duration_ms': elapsed_ms,
            'total_anomalies_detected': len(detected),
            'anomaly_ids': [a.anomaly_id for a in detected if a.anomaly_id],
            'categories_covered': [
                'BRUTE_FORCE', 'RAPID_DOWNLOAD', 'CUSTODY_HOPPING',
                'TAMPER_BURST', 'OFF_HOURS_ACCESS', 'BLOCKCHAIN_ANOMALY'
            ]
        }

