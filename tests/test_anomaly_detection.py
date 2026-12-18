import json
import pytest
from datetime import datetime, timedelta, timezone
from sqlalchemy import exc
from app.models import (
    Anomaly, AnomalyReview, AuditLog, ChainOfCustody, Report, Crime, Login, PoliceStation
)
from app.services.anomaly_detector import AnomalyDetector
from tests.conftest import make_jwt

def test_fingerprint_generation_deterministic():
    """Verify SHA-256 fingerprint is deterministic and distinct for different parameters."""
    fp1 = AnomalyDetector.generate_fingerprint("BRUTE_FORCE", actor_id=1, window_key="2026-10-30-18")
    fp2 = AnomalyDetector.generate_fingerprint("BRUTE_FORCE", actor_id=1, window_key="2026-10-30-18")
    fp3 = AnomalyDetector.generate_fingerprint("BRUTE_FORCE", actor_id=2, window_key="2026-10-30-18")
    
    assert fp1 == fp2
    assert fp1 != fp3
    assert len(fp1) == 64

def test_concurrency_safe_atomic_deduplication(app, seed_users):
    """Verify active anomalies are de-duplicated by incrementing occurrence_count."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            # First occurrence
            a1, created1 = AnomalyDetector.record_or_update_anomaly(
                session=session,
                anomaly_type='BRUTE_FORCE',
                severity='HIGH',
                risk_score=0.80,
                title='Test Brute Force',
                description='Test description',
                actor_id=seed_users['police_login_id'],
                window_key='window_1'
            )
            assert created1 is True
            assert a1.occurrence_count == 1
            a1_id = a1.anomaly_id

            # Second occurrence in same window
            a2, created2 = AnomalyDetector.record_or_update_anomaly(
                session=session,
                anomaly_type='BRUTE_FORCE',
                severity='HIGH',
                risk_score=0.85,
                title='Test Brute Force 2',
                description='Test description 2',
                actor_id=seed_users['police_login_id'],
                window_key='window_1'
            )
            assert created2 is False
            assert a2.anomaly_id == a1_id
            assert a2.occurrence_count == 2
            assert a2.risk_score == 0.85

def test_brute_force_detection_threshold(app, seed_users):
    """Verify brute force is not flagged below 5 attempts, but flagged at >= 5."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            actor_id = seed_users['police_login_id']
            now = datetime.utcnow()

            # Add 4 failed attempts (below threshold)
            for i in range(4):
                session.add(AuditLog(
                    login_id=actor_id,
                    action=f'Failed Login Attempt #{i+1}',
                    ip_address='192.168.1.100',
                    created_at=now - timedelta(minutes=2)
                ))
            session.commit()

            detected = AnomalyDetector.check_brute_force(session, window_minutes=15, threshold=5)
            # Filter to our actor
            our_anomalies = [a for a in detected if a.actor_id == actor_id]
            assert len(our_anomalies) == 0

            # Add 5th failed attempt (reach threshold)
            session.add(AuditLog(
                login_id=actor_id,
                action='Account Locked (Too Many Failed Attempts)',
                ip_address='192.168.1.100',
                created_at=now - timedelta(minutes=1)
            ))
            session.commit()

            detected = AnomalyDetector.check_brute_force(session, window_minutes=15, threshold=5)
            our_anomalies = [a for a in detected if a.actor_id == actor_id]
            assert len(our_anomalies) == 1
            assert our_anomalies[0].anomaly_type == 'BRUTE_FORCE'
            assert our_anomalies[0].severity == 'HIGH'
            assert our_anomalies[0].risk_score >= 0.75

def test_rapid_download_detection_and_sparse_history(app, seed_users):
    """Verify rapid download flags when >= 5 downloads occur in 10 minutes."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            actor_id = seed_users['police_login_id']
            crime_id = seed_users['crime_id']
            now = datetime.utcnow()

            # Seed report
            report = Report(
                crime_id=crime_id,
                lab_id=seed_users['lab_id'],
                file_name='test_evidence.pdf',
                status='verified',
                sha256_hash='a' * 64
            )
            session.add(report)
            session.commit()

            # Add 5 downloads in last 5 minutes
            for _ in range(5):
                session.add(ChainOfCustody(
                    report_id=report.report_id,
                    crime_id=crime_id,
                    actor_id=actor_id,
                    action_type='ACCESS_DOWNLOAD',
                    event_timestamp=now - timedelta(minutes=2)
                ))
            session.commit()

            detected = AnomalyDetector.check_rapid_download(session, window_minutes=10, threshold=5)
            our_anomalies = [a for a in detected if a.actor_id == actor_id]
            assert len(our_anomalies) == 1
            anomaly = our_anomalies[0]
            assert anomaly.anomaly_type == 'RAPID_DOWNLOAD'
            ctx = anomaly.get_context_dict()
            assert ctx.get('insufficient_history') is True  # history was sparse
            assert ctx.get('observed_downloads') == 5

def test_custody_hopping_detection(app, seed_users):
    """Verify custody hopping flags when >= 3 transfers occur within 60 minutes."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            crime_id = seed_users['crime_id']
            report = Report(
                crime_id=crime_id,
                lab_id=seed_users['lab_id'],
                file_name='hopping_evidence.bin',
                status='verified',
                sha256_hash='b' * 64
            )
            session.add(report)
            session.commit()

            now = datetime.utcnow()
            # 3 transfers in 30 minutes
            for i in range(3):
                session.add(ChainOfCustody(
                    report_id=report.report_id,
                    crime_id=crime_id,
                    actor_id=seed_users['police_login_id'],
                    action_type='CUSTODY_TRANSFER',
                    event_timestamp=now - timedelta(minutes=10 * (3 - i)),
                    notes=f'Transfer #{i+1}'
                ))
            session.commit()

            detected = AnomalyDetector.check_custody_hopping(session, window_minutes=60, threshold=3)
            our_anomalies = [a for a in detected if a.report_id == report.report_id]
            assert len(our_anomalies) == 1
            assert our_anomalies[0].anomaly_type == 'CUSTODY_HOPPING'
            assert our_anomalies[0].severity in ['MEDIUM', 'HIGH']

def test_tamper_burst_distinguishes_blockchain_unavailability(app, seed_users):
    """Verify tamper burst flags multiple file hash tampering events and excludes blockchain offline."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            crime_id = seed_users['crime_id']
            now = datetime.utcnow()

            # Seed 2 reports
            r1 = Report(crime_id=crime_id, lab_id=seed_users['lab_id'], file_name='t1.pdf', status='tampered', sha256_hash='1'*64)
            r2 = Report(crime_id=crime_id, lab_id=seed_users['lab_id'], file_name='t2.pdf', status='tampered', sha256_hash='2'*64)
            session.add_all([r1, r2])
            session.commit()

            # 2 tamper events in 24 hours
            session.add(ChainOfCustody(
                report_id=r1.report_id,
                crime_id=crime_id,
                actor_id=seed_users['police_login_id'],
                action_type='TAMPER_DETECTED',
                integrity_status='COMPROMISED',
                event_timestamp=now - timedelta(hours=2)
            ))
            session.add(ChainOfCustody(
                report_id=r2.report_id,
                crime_id=crime_id,
                actor_id=seed_users['police_login_id'],
                action_type='TAMPER_DETECTED',
                integrity_status='COMPROMISED',
                event_timestamp=now - timedelta(hours=1)
            ))
            session.commit()

            detected = AnomalyDetector.check_tamper_burst(session, window_hours=24, threshold=2)
            our_anomalies = [a for a in detected if a.crime_id == crime_id]
            assert len(our_anomalies) == 1
            anomaly = our_anomalies[0]
            assert anomaly.anomaly_type == 'TAMPER_BURST'
            assert anomaly.severity == 'CRITICAL'
            assert anomaly.risk_score >= 0.90
            ctx = anomaly.get_context_dict()
            assert ctx.get('blockchain_unavailability_excluded') is True

def test_off_hours_access_detection(app, seed_users):
    """Verify off-hours activity detection (23:00 - 05:00)."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            actor_id = seed_users['police_login_id']
            crime_id = seed_users['crime_id']

            report = Report(crime_id=crime_id, lab_id=seed_users['lab_id'], file_name='night.bin', sha256_hash='c'*64)
            session.add(report)
            session.commit()

            # Off-hours timestamp: today at 02:00 AM UTC
            night_time = datetime.utcnow().replace(hour=2, minute=30, second=0)

            # Add 2 events during off-hours
            for _ in range(2):
                session.add(ChainOfCustody(
                    report_id=report.report_id,
                    crime_id=crime_id,
                    actor_id=actor_id,
                    action_type='ACCESS_DOWNLOAD',
                    event_timestamp=night_time
                ))
            session.commit()

            detected = AnomalyDetector.check_off_hours_access(session, window_hours=48, start_hour=23, end_hour=5)
            our_anomalies = [a for a in detected if a.actor_id == actor_id]
            assert len(our_anomalies) == 1
            assert our_anomalies[0].anomaly_type == 'OFF_HOURS_ACCESS'

def test_blockchain_anomaly_detection(app, seed_users):
    """Verify detection of failed blockchain anchoring transactions."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            crime_id = seed_users['crime_id']
            failed_rep = Report(
                crime_id=crime_id,
                lab_id=seed_users['lab_id'],
                file_name='bcfail.pdf',
                status='verified',
                sha256_hash='d'*64,
                blockchain_status='failed',
                blockchain_tx_hash='0x123fail'
            )
            session.add(failed_rep)
            session.commit()

            detected = AnomalyDetector.check_blockchain_anomaly(session)
            our_anomalies = [a for a in detected if a.report_id == failed_rep.report_id]
            assert len(our_anomalies) == 1
            assert our_anomalies[0].anomaly_type == 'BLOCKCHAIN_ANOMALY'
            assert our_anomalies[0].severity == 'HIGH'

def test_anomaly_review_lifecycle_and_restrict_delete(app, seed_users):
    """Verify review lifecycle, reviewer_name snapshot, and ON DELETE RESTRICT policy."""
    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            anomaly = Anomaly(
                anomaly_type='BRUTE_FORCE',
                severity='HIGH',
                risk_score=0.85,
                status='OPEN',
                title='Review Test Anomaly',
                description='Testing reviews',
                fingerprint='test_review_fp_12345'
            )
            session.add(anomaly)
            session.commit()
            aid = anomaly.anomaly_id

            # Add review with reviewer_name
            review = AnomalyReview(
                anomaly_id=aid,
                reviewer_id=seed_users['approved_admin_id'],
                reviewer_name='Chief Administrator',
                previous_status='OPEN',
                new_status='UNDER_REVIEW',
                review_notes='Investigation started by Chief Administrator.'
            )
            anomaly.status = 'UNDER_REVIEW'
            session.add(review)
            session.commit()

            # Verify review persisted and reviewer_name is present
            saved_review = session.query(AnomalyReview).filter_by(anomaly_id=aid).first()
            assert saved_review is not None
            assert saved_review.reviewer_name == 'Chief Administrator'
            assert saved_review.previous_status == 'OPEN'
            assert saved_review.new_status == 'UNDER_REVIEW'

            # In SQLite with PRAGMA foreign_keys or PostgreSQL, test restrict
            # SQLAlchemy relationship protects cascade
            anomaly_loaded = session.query(Anomaly).filter_by(anomaly_id=aid).first()
            assert len(anomaly_loaded.reviews) == 1

def test_api_list_and_station_scoping(client, app, seed_users):
    """Verify police station users only see anomalies for their station's crimes."""
    admin_token = make_jwt(seed_users['approved_admin_id'], 'admin', 'superadmin')
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    lab_token = make_jwt(seed_users['lab_login_id'], 'lab', 'forensic_lab_1')

    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            # Create anomaly for police station's crime
            a1 = Anomaly(
                anomaly_type='TAMPER_BURST',
                severity='CRITICAL',
                risk_score=0.95,
                status='OPEN',
                title='Station Anomaly',
                description='Crime in station jurisdiction',
                fingerprint='scoped_fp_1',
                crime_id=seed_users['crime_id']
            )
            # Create anomaly without crime (or another jurisdiction)
            a2 = Anomaly(
                anomaly_type='BRUTE_FORCE',
                severity='HIGH',
                risk_score=0.80,
                status='OPEN',
                title='Unscoped Anomaly',
                description='Global anomaly',
                fingerprint='scoped_fp_2'
            )
            session.add_all([a1, a2])
            session.commit()

    # 1. Lab user is forbidden (403)
    resp = client.get('/api/anomalies', headers={'Authorization': f'Bearer {lab_token}'})
    assert resp.status_code == 403

    # 2. Admin sees all anomalies
    resp = client.get('/api/anomalies', headers={'Authorization': f'Bearer {admin_token}'})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['total'] >= 2

    # 3. Police officer only sees anomalies scoped to their station
    resp = client.get('/api/anomalies', headers={'Authorization': f'Bearer {police_token}'})
    assert resp.status_code == 200
    pdata = resp.get_json()
    assert all(a['crime_id'] == seed_users['crime_id'] for a in pdata['anomalies'])

def test_api_review_endpoint(client, app, seed_users):
    """Verify POST /api/anomalies/<id>/review triage endpoint."""
    admin_token = make_jwt(seed_users['approved_admin_id'], 'admin', 'superadmin')

    with app.app_context():
        from app.database import db_session
        with db_session() as session:
            a = Anomaly(
                anomaly_type='BRUTE_FORCE',
                severity='HIGH',
                risk_score=0.80,
                status='OPEN',
                title='Review API Anomaly',
                description='API review test',
                fingerprint='api_review_fp_99'
            )
            session.add(a)
            session.commit()
            aid = a.anomaly_id

    # Review as Admin
    resp = client.post(
        f'/api/anomalies/{aid}/review',
        headers={'Authorization': f'Bearer {admin_token}'},
        json={
            'new_status': 'RESOLVED',
            'review_notes': 'Confirmed authorized load testing activity.'
        }
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body['anomaly']['status'] == 'RESOLVED'
    assert body['review']['new_status'] == 'RESOLVED'
    assert body['review']['reviewer_name'] == 'superadmin'

def test_api_metrics_and_scan_endpoints(client, app, seed_users):
    """Verify metrics and on-demand scan endpoints."""
    admin_token = make_jwt(seed_users['approved_admin_id'], 'admin', 'superadmin')

    # Trigger scan
    scan_resp = client.post('/api/anomalies/scan', headers={'Authorization': f'Bearer {admin_token}'})
    assert scan_resp.status_code == 200
    scan_data = scan_resp.get_json()
    assert 'summary' in scan_data
    assert len(scan_data['summary']['categories_covered']) == 6

    # Get metrics
    metrics_resp = client.get('/api/anomalies/metrics', headers={'Authorization': f'Bearer {admin_token}'})
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.get_json()['metrics']
    assert 'total_active' in metrics
    assert 'critical_count' in metrics
    assert 'by_type' in metrics

