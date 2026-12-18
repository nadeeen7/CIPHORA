"""
CIPHORA Phase 7 Feature Two Tests — Evidence Continuity & Gap Detection Engine.
Every Trace Matters.

Verifies:
1. Multi-source chronological timeline synthesis.
2. 7-vector gap detection: missing acks, sequence jumps, timestamp inversions,
   unapproved roles, unsigned records, anomalous patterns, incomplete records.
3. 5-tier explainable risk classification and non-tampering judicial disclaimer.
4. Anomaly registry deduplication and review history persistence.
5. REST API endpoints, role-based authorization, and review workflow.
"""

import os
import json
import jwt
from datetime import datetime, date, timedelta, timezone
import pytest
from app.database import db_session
from app.models import (
    Report, Crime, Lab, Login, PoliceStation, ChainOfCustody,
    CustodyTransfer, Anomaly, AnomalyReview
)
from app.services.continuity_service import (
    EvidenceContinuityService,
    ContinuityReportNotFoundError,
    ContinuityFindingNotFoundError,
    ContinuityServiceError,
    NON_TAMPERING_DISCLAIMER
)
from tests.conftest import TEST_SECRET_KEY


def make_jwt(login_id: int, role: str, username: str, secret: str = TEST_SECRET_KEY) -> str:
    payload = {
        'login_id': login_id,
        'role': role,
        'user_name': username,
        'exp': datetime.now(timezone.utc) + timedelta(hours=2)
    }
    return jwt.encode(payload, secret, algorithm='HS256')


@pytest.fixture
def continuity_test_env(app):
    """Sets up database baseline for continuity gap testing."""
    with db_session() as session:
        officer1 = Login(user_name='officer_alice_7', password='pw', type='police', status='approved')
        officer2 = Login(user_name='officer_bob_7', password='pw', type='police', status='approved')
        lab_user = Login(user_name='analyst_carol_7', password='pw', type='lab', status='approved')
        admin_user = Login(user_name='chief_dan_7', password='pw', type='admin', status='approved')
        guest_user = Login(user_name='guest_eve_7', password='pw', type='doctor', status='approved')
        session.add_all([officer1, officer2, lab_user, admin_user, guest_user])
        session.flush()

        station = PoliceStation(
            station_name="Precinct 7", place="Metro", post="Metro", pin=123456,
            district="Metro", state="State", phone_no="555-0700",
            email_id="p7@police.gov", login_id=officer1.login_id
        )
        session.add(station)
        session.flush()

        crime = Crime(
            crime_type="Evidence Custody Audit", station_id=station.station_id,
            date_of_crime=date.today(), description="Continuity audit case",
            fir_no="FIR-CONT-2026-001", venue_place="Storage", venue_city="Metro", venue_state="State"
        )
        session.add(crime)
        session.flush()

        lab = Lab(name="Forensic Lab 7", phone_no="555-0701", email_id="lab7@gov.org", login_id=lab_user.login_id)
        session.add(lab)
        session.flush()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name="evidence_device.raw",
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            status='registered',
            current_custodian_id=officer1.login_id
        )
        session.add(report)
        session.commit()

        return {
            'report_id': report.report_id,
            'officer1_id': officer1.login_id,
            'officer2_id': officer2.login_id,
            'lab_user_id': lab_user.login_id,
            'admin_id': admin_user.login_id,
            'guest_id': guest_user.login_id,
            'crime_id': crime.crime_id
        }


def test_timeline_synthesis(app, continuity_test_env):
    """Verifies chronological synthesis of chain of custody and transfer events."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    o2 = continuity_test_env['officer2_id']
    base_time = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)

    with db_session() as session:
        # Event 1: Initial Collection at 10:00
        coc1 = ChainOfCustody(
            report_id=rid, crime_id=continuity_test_env['crime_id'], actor_id=o1,
            action_type='COLLECTION', event_timestamp=base_time,
            source_custodian_id=None, destination_custodian_id=o1,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='Initial scene acquisition'
        )
        # Event 2: Transfer to officer 2 at 11:00
        coc2 = ChainOfCustody(
            report_id=rid, crime_id=continuity_test_env['crime_id'], actor_id=o1,
            action_type='TRANSFER', event_timestamp=base_time + timedelta(hours=1),
            source_custodian_id=o1, destination_custodian_id=o2,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='Transfer to evidence vault'
        )
        session.add_all([coc1, coc2])
        session.commit()

        timeline = EvidenceContinuityService.build_evidence_timeline(session, rid)
        assert len(timeline) == 2
        assert timeline[0]['action_type'] == 'COLLECTION'
        assert timeline[1]['action_type'] == 'TRANSFER'
        assert timeline[0]['destination_custodian_id'] == o1
        assert timeline[1]['source_custodian_id'] == o1
        assert timeline[1]['destination_custodian_id'] == o2


def test_gap_detection_custody_sequence_jump(app, continuity_test_env):
    """Verifies detection of unexplained sequence gaps when a source custodian doesn't match previous holder."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    o2 = continuity_test_env['officer2_id']
    lab = continuity_test_env['lab_user_id']
    base_time = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)

    with db_session() as session:
        # Event 1: Received by o1
        coc1 = ChainOfCustody(
            report_id=rid, actor_id=o1, action_type='COLLECTION', event_timestamp=base_time,
            source_custodian_id=None, destination_custodian_id=o1,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='Collection'
        )
        # Event 2: Transferred by lab (who never received it from o1!) to o2
        coc2 = ChainOfCustody(
            report_id=rid, actor_id=lab, action_type='TRANSFER', event_timestamp=base_time + timedelta(hours=2),
            source_custodian_id=lab, destination_custodian_id=o2,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='Vault dispatch'
        )
        session.add_all([coc1, coc2])
        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        assert scan['findings_count'] >= 1
        gap_types = [f['gap_type'] for f in scan['findings']]
        assert 'CUSTODY_SEQUENCE_GAP' in gap_types

        gap = next(f for f in scan['findings'] if f['gap_type'] == 'CUSTODY_SEQUENCE_GAP')
        assert gap['severity'] == 'HIGH'
        assert "does not match the previous recorded custodian" in gap['explanation']
        assert scan['disclaimer'] == NON_TAMPERING_DISCLAIMER


def test_gap_detection_timestamp_inversion(app, continuity_test_env):
    """Verifies detection of reversed timestamps (event 2 has timestamp earlier than event 1)."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    o2 = continuity_test_env['officer2_id']
    t1 = datetime(2026, 11, 2, 14, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 2, 12, 0, 0, tzinfo=timezone.utc)  # Inverted (earlier than t1!)

    with db_session() as session:
        coc1 = ChainOfCustody(
            report_id=rid, actor_id=o1, action_type='TRANSFER', event_timestamp=t1,
            source_custodian_id=o1, destination_custodian_id=o2,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='First step'
        )
        coc2 = ChainOfCustody(
            report_id=rid, actor_id=o2, action_type='STORAGE', event_timestamp=t2,
            source_custodian_id=o2, destination_custodian_id=o2,
            transfer_status='COMPLETED', integrity_status='VERIFIED', notes='Second step inverted'
        )
        session.add_all([coc1, coc2])
        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        gap_types = [f['gap_type'] for f in scan['findings']]
        assert 'TIMESTAMP_INCONSISTENCY' in gap_types


def test_gap_detection_incomplete_record_and_missing_signature(app, continuity_test_env):
    """Verifies detection of unverified integrity status and null actor references."""
    rid = continuity_test_env['report_id']
    with db_session() as session:
        # Incomplete record: null actor_id and UNVERIFIED integrity
        coc = ChainOfCustody(
            report_id=rid, actor_id=None, action_type='TRANSFER',
            event_timestamp=datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc),
            source_custodian_id=None, destination_custodian_id=None,
            transfer_status='COMPLETED', integrity_status='UNVERIFIED', notes=None
        )
        session.add(coc)
        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        gap_types = [f['gap_type'] for f in scan['findings']]
        assert 'MISSING_SIGNATURE' in gap_types
        assert 'INCOMPLETE_CUSTODY_RECORD' in gap_types


def test_human_review_workflow(app, continuity_test_env):
    """Verifies authorized human review of gap findings with notes and status changes."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    admin = continuity_test_env['admin_id']

    with db_session() as session:
        # Trigger finding
        coc = ChainOfCustody(
            report_id=rid, actor_id=None, action_type='STORAGE',
            event_timestamp=datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc),
            transfer_status='COMPLETED', integrity_status='UNVERIFIED', notes=None
        )
        session.add(coc)
        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        assert len(scan['findings']) >= 1
        finding_id = scan['findings'][0]['anomaly_id']

        # 1. Review finding to UNDER_REVIEW
        res1 = EvidenceContinuityService.review_finding(
            session=session,
            anomaly_id=finding_id,
            reviewer_id=admin,
            new_status='UNDER_REVIEW',
            notes='Initial review: Contacted precinct supervisor to verify missing badge number.'
        )
        assert res1['previous_status'] == 'OPEN'
        assert res1['new_status'] == 'UNDER_REVIEW'

        # 2. Review finding to RESOLVED
        res2 = EvidenceContinuityService.review_finding(
            session=session,
            anomaly_id=finding_id,
            reviewer_id=admin,
            new_status='RESOLVED',
            notes='Verified physical custody logbook page 42; badge confirmed as Officer 701.'
        )
        assert res2['previous_status'] == 'UNDER_REVIEW'
        assert res2['new_status'] == 'RESOLVED'

        # Verify historical reviews in database
        reviews = session.query(AnomalyReview).filter(
            AnomalyReview.anomaly_id == finding_id
        ).all()
        assert len(reviews) == 2


def test_rest_api_continuity_lifecycle(client, continuity_test_env):
    """Verifies complete REST API lifecycle for timeline and gap detection."""
    rid = continuity_test_env['report_id']
    jwt_admin = make_jwt(login_id=continuity_test_env['admin_id'], role='admin', username='chief_dan_7')
    headers_admin = {'Authorization': f"Bearer {jwt_admin}", 'Content-Type': 'application/json'}

    # 1. GET /api/continuity/timeline/<report_id>
    res = client.get(f"/api/continuity/timeline/{rid}", headers=headers_admin)
    assert res.status_code == 200
    assert 'timeline' in res.get_json()

    # 2. POST /api/continuity/scan/<report_id>
    res = client.post(f"/api/continuity/scan/{rid}", headers=headers_admin)
    assert res.status_code == 200
    assert 'scan_report' in res.get_json()

    # 3. GET /api/continuity/findings
    res = client.get(f"/api/continuity/findings?report_id={rid}", headers=headers_admin)
    assert res.status_code == 200
    findings = res.get_json()['findings']

    if findings:
        fid = findings[0]['anomaly_id']
        # 4. GET /api/continuity/findings/<id>
        res = client.get(f"/api/continuity/findings/{fid}", headers=headers_admin)
        assert res.status_code == 200
        assert res.get_json()['anomaly_id'] == fid

        # 5. POST /api/continuity/findings/<id>/review
        rev_payload = {
            'status': 'RESOLVED',
            'notes': 'Administrative audit confirmed physical custody maintained without defect.'
        }
        res = client.post(f"/api/continuity/findings/{fid}/review", headers=headers_admin, data=json.dumps(rev_payload))
        assert res.status_code == 200
        assert res.get_json()['review']['new_status'] == 'RESOLVED'


def test_rest_api_continuity_unauthorized_access(client, continuity_test_env):
    """Verifies that unauthorized roles (doctor/guest) cannot execute scans or reviews."""
    rid = continuity_test_env['report_id']
    jwt_guest = make_jwt(login_id=continuity_test_env['guest_id'], role='doctor', username='guest_eve')
    headers_guest = {'Authorization': f"Bearer {jwt_guest}", 'Content-Type': 'application/json'}

    res = client.post(f"/api/continuity/scan/{rid}", headers=headers_guest)
    assert res.status_code == 403
    assert 'Unauthorized' in res.get_json()['error']


def test_gap_detection_missing_acknowledgement_and_premature_handling(app, continuity_test_env):
    """Verifies Vector 1: Missing acknowledgement and premature handling before transfer is completed."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    o2 = continuity_test_env['officer2_id']
    t0 = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)

    with db_session() as session:
        # Create a pending custody handshake
        trf = CustodyTransfer(
            report_id=rid,
            source_custodian_id=o1,
            destination_custodian_id=o2,
            initiated_by_id=o1,
            transfer_code="TRF-CONT-TEST-001",
            token_hash="a" * 64,
            nonce="nonce_test_1234567890",
            status="PENDING",
            expected_sha256="b" * 64,
            initiated_at=t0,
            expires_at=t0 + timedelta(hours=24)
        )
        session.add(trf)
        session.flush()

        # Subsequent handling event while transfer is still PENDING
        coc = ChainOfCustody(
            report_id=rid,
            actor_id=o2,
            action_type="ANALYSIS",
            event_timestamp=t0 + timedelta(hours=2),
            source_custodian_id=o2,
            destination_custodian_id=o2,
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Premature examination before transfer handshake accepted"
        )
        session.add(coc)
        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        gap_types = [f['gap_type'] for f in scan['findings']]
        assert 'MISSING_ACKNOWLEDGEMENT' in gap_types


def test_gap_detection_unauthorized_transfer_and_rapid_hopping(app, continuity_test_env):
    """Verifies Vector 4 (Missing approval) and Vector 6 (Unexpected patterns: rapid hopping and off-hours)."""
    rid = continuity_test_env['report_id']
    o1 = continuity_test_env['officer1_id']
    guest = continuity_test_env['guest_id']
    t_base = datetime(2026, 11, 2, 3, 0, 0, tzinfo=timezone.utc)  # 03:00 UTC (off-hours)

    with db_session() as session:
        # 1. Transfer by unauthorized guest/doctor role
        coc_unauth = ChainOfCustody(
            report_id=rid,
            actor_id=guest,
            action_type="TRANSFER",
            event_timestamp=t_base,
            source_custodian_id=guest,
            destination_custodian_id=o1,
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Unauthorized transfer dispatch by non-officer"
        )
        session.add(coc_unauth)

        # 2. Rapid hopping: 3 transfers within 30 minutes
        for i in range(3):
            c_hop = ChainOfCustody(
                report_id=rid,
                actor_id=o1,
                action_type="TRANSFER",
                event_timestamp=t_base + timedelta(minutes=10 * (i + 1)),
                source_custodian_id=o1,
                destination_custodian_id=o1,
                transfer_status="COMPLETED",
                integrity_status="VERIFIED",
                notes=f"Hop {i + 1}"
            )
            session.add(c_hop)

        session.commit()

        scan = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        gap_types = [f['gap_type'] for f in scan['findings']]
        assert 'MISSING_TRANSFER_APPROVAL' in gap_types
        assert 'UNEXPECTED_TRANSFER_PATTERN' in gap_types


def test_continuity_scan_deduplication_and_review_validation(app, continuity_test_env):
    """Verifies that repeat scans are deduplicated and review notes <10 chars are rejected."""
    rid = continuity_test_env['report_id']
    admin = continuity_test_env['admin_id']

    with db_session() as session:
        # Cause an incomplete record finding
        coc = ChainOfCustody(
            report_id=rid,
            actor_id=None,
            action_type="STORAGE",
            event_timestamp=datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc),
            transfer_status="COMPLETED",
            integrity_status="UNVERIFIED",
            notes=None
        )
        session.add(coc)
        session.commit()

        # First scan
        scan1 = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        count1 = scan1['findings_count']
        assert count1 >= 1
        anom_id = scan1['findings'][0]['anomaly_id']

        # Second scan -> must not duplicate rows
        scan2 = EvidenceContinuityService.scan_evidence_continuity(session, rid)
        anom = session.query(Anomaly).filter(Anomaly.anomaly_id == anom_id).first()
        assert anom.occurrence_count >= 2

        # Review with <10 characters must be rejected
        with pytest.raises(ContinuityServiceError) as exc_info:
            EvidenceContinuityService.review_finding(
                session=session,
                anomaly_id=anom_id,
                reviewer_id=admin,
                new_status="RESOLVED",
                notes="Too short"
            )
        assert "at least 10 characters" in str(exc_info.value)


