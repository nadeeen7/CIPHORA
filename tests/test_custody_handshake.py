"""
CIPHORA Phase 6 Stage 1 Test Suite — Dual-Authorization Custody Handshake
Every Trace Matters.

Validates:
1. Transfer initiation with single-use cryptographic bearer token & QR payload.
2. Pre-flight and post-transit SHA-256 evidence integrity verification.
3. Strict authorization and multi-station isolation enforcement.
4. Token hashing, constant-time validation, and replay protection.
5. Time-limited expiration handling and atomic state transitions.
6. In-transit tampering detection during handover.
7. Rejection, cancellation, and audit trail generation.
"""

import os
import hashlib
import json
import pytest
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor

from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report,
    ChainOfCustody, CustodyTransfer, AuditLog
)
from app.tz import utc_now, utc_now_naive
from tests.conftest import make_jwt


@pytest.fixture
def handshake_setup(app, seed_users):
    """
    Sets up an authentic evidence report with disk file,
    an owning police officer, a destination police officer, and an unaffiliated officer.
    """
    upload_dir = app.config['UPLOAD_FOLDER']
    with db_session() as session:
        # Transferor (Precinct 1 Officer)
        u1 = Login(user_name='hs_officer_src', password='pbkdf2:sha256:260000$test$hash', type='police', status='approved')
        session.add(u1)
        session.flush()

        st1 = PoliceStation(
            station_name="Alpha Station",
            phone_no="555-0101",
            email_id="alpha@police.gov",
            login_id=u1.login_id
        )
        session.add(st1)
        session.flush()

        # Recipient (Precinct 2 Officer)
        u2 = Login(user_name='hs_officer_dst', password='pbkdf2:sha256:260000$test$hash', type='police', status='approved')
        session.add(u2)
        session.flush()

        st2 = PoliceStation(
            station_name="Bravo Station",
            phone_no="555-0202",
            email_id="bravo@police.gov",
            login_id=u2.login_id
        )
        session.add(st2)
        session.flush()

        # Unaffiliated 3rd Party Officer (Precinct 3 Officer)
        u3 = Login(user_name='hs_officer_eavesdropper', password='pbkdf2:sha256:260000$test$hash', type='police', status='approved')
        session.add(u3)
        session.flush()

        st3 = PoliceStation(
            station_name="Charlie Station",
            phone_no="555-0303",
            email_id="charlie@police.gov",
            login_id=u3.login_id
        )
        session.add(st3)
        session.flush()

        # Crime and Report
        crime = Crime(
            crime_type="Narcotics Seizure",
            station_id=st1.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description="Phase 6 Stage 1 Handshake Test Case",
            fir_no="FIR-P6-001",
            venue_place="Sector 9",
            venue_city="Metro",
            venue_state="Central"
        )
        session.add(crime)
        session.flush()

        content = b"CRITICAL FORENSIC EVIDENCE SPECIMEN - PHASE 6 HANDSHAKE VALIDATION"
        file_sha256 = hashlib.sha256(content).hexdigest()
        filename = f"handshake_specimen_{u1.login_id}.dat"
        filepath = os.path.join(upload_dir, filename)

        with open(filepath, 'wb') as f:
            f.write(content)

        report = Report(
            crime_id=crime.crime_id,
            lab_id=seed_users['lab_id'],
            file_name=filename,
            status='pending',
            sha256_hash=file_sha256,
            md5_hash=hashlib.md5(content).hexdigest(),
            current_custodian_id=u1.login_id
        )
        session.add(report)
        session.commit()

        return {
            'src_officer_id': u1.login_id,
            'src_station_id': st1.station_id,
            'dst_officer_id': u2.login_id,
            'dst_station_id': st2.station_id,
            'third_officer_id': u3.login_id,
            'third_station_id': st3.station_id,
            'admin_id': seed_users['approved_admin_id'],
            'report_id': report.report_id,
            'crime_id': crime.crime_id,
            'filepath': filepath,
            'sha256': file_sha256,
            'filename': filename
        }


def test_handshake_initiation_success_and_single_use_token(client, handshake_setup):
    """
    1. Valid transferor initiates custody handshake.
    2. Receives transfer_code, raw_token, QR payload, and expected SHA-256.
    3. Database persists token_hash (NOT raw token) and records ChainOfCustody event.
    """
    token = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')

    res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={
            'destination_login_id': handshake_setup['dst_officer_id'],
            'destination_station_id': handshake_setup['dst_station_id'],
            'destination_station_type': 'police',
            'expires_in_minutes': 45,
            'notes': 'Secure forensic evidence transfer to Bravo Station'
        }
    )

    assert res.status_code == 201
    body = res.get_json()
    data = body['data']

    assert 'transfer_code' in data
    assert data['transfer_code'].startswith('TRF-')
    assert 'raw_token' in data
    assert len(data['raw_token']) > 20
    assert data['status'] == 'PENDING'
    assert data['expected_sha256'] == handshake_setup['sha256']
    assert 'ciphora://transfer/' in data['qr_payload']
    assert data['transfer_code'] in data['qr_payload']
    assert data['raw_token'] not in data['qr_payload']
    assert 'token=' not in data['qr_payload']
    assert 'report=' not in data['qr_payload']

    # Verify DB state
    with db_session() as session:
        transfer = session.query(CustodyTransfer).filter_by(transfer_code=data['transfer_code']).first()
        assert transfer is not None
        assert transfer.status == 'PENDING'
        # The stored token_hash must be SHA-256 of raw_token
        expected_hash = hashlib.sha256(data['raw_token'].encode('utf-8')).hexdigest()
        assert transfer.token_hash == expected_hash
        assert transfer.token_hash != data['raw_token']

        # Verify Chain of Custody event recorded
        coc = session.query(ChainOfCustody).filter_by(
            report_id=handshake_setup['report_id'],
            action_type='TRANSFER_HANDSHAKE_INITIATED'
        ).first()
        assert coc is not None
        assert coc.transfer_status == 'PENDING'
        assert coc.integrity_status == 'VERIFIED'


def test_handshake_preflight_tamper_denial(client, handshake_setup):
    """
    Tampering physical evidence on disk BEFORE initiation causes preflight check
    to fail with 409, marks report tampered, and aborts handshake creation.
    """
    # Tamper file on disk
    with open(handshake_setup['filepath'], 'wb') as f:
        f.write(b"TAMPERED EVIDENCE PRE-TRANSFER")

    token = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')

    res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )

    assert res.status_code == 409
    assert 'pre-transfer integrity check failed' in res.get_json()['error'].lower()

    # Report marked tampered
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=handshake_setup['report_id']).first()
        assert rep.status == 'tampered'

        # No pending transfer created
        pending = session.query(CustodyTransfer).filter_by(report_id=handshake_setup['report_id']).all()
        assert len(pending) == 0


def test_handshake_preflight_missing_file(client, handshake_setup):
    """Missing evidence file returns 404 on initiation."""
    if os.path.exists(handshake_setup['filepath']):
        os.remove(handshake_setup['filepath'])

    token = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')

    res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )

    assert res.status_code == 404
    assert 'missing' in res.get_json()['error'].lower()


def test_handshake_unauthorized_initiation_denied(client, handshake_setup):
    """An unaffiliated officer cannot initiate transfer for evidence held by another officer."""
    token = make_jwt(handshake_setup['third_officer_id'], 'police', 'hs_officer_eavesdropper')

    res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )

    assert res.status_code == 403
    assert 'only the current custodian' in res.get_json()['error'].lower()


def test_handshake_duplicate_pending_conflict(client, handshake_setup):
    """Cannot initiate a second transfer if a transfer is already pending for this report."""
    token = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')

    # First initiation succeeds
    res1 = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    assert res1.status_code == 201

    # Second initiation rejected
    res2 = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    assert res2.status_code == 400
    assert 'already pending' in res2.get_json()['error'].lower()


def test_handshake_acknowledgement_success(client, handshake_setup):
    """
    1. Transfer initiated.
    2. Recipient acknowledges with valid raw bearer token.
    3. Server verifies SHA-256 on disk, transitions status to COMPLETED,
       and atomically updates evidence report custodian.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={
            'destination_login_id': handshake_setup['dst_officer_id'],
            'destination_station_id': handshake_setup['dst_station_id'],
            'destination_station_type': 'police'
        }
    )
    assert init_res.status_code == 201
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    # Recipient acknowledges
    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={
            'token': raw_token,
            'notes': 'Evidence specimen received in sealed integrity container'
        }
    )

    assert ack_res.status_code == 200
    ack_data = ack_res.get_json()['data']
    assert ack_data['status'] in ('COMPLETED', 'ACCEPTED')
    assert ack_data['verified_sha256'] == handshake_setup['sha256']
    assert ack_data['destination_custodian_id'] == handshake_setup['dst_officer_id']

    # Verify report custodian in DB
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=handshake_setup['report_id']).first()
        assert rep.current_custodian_id == handshake_setup['dst_officer_id']

        coc = session.query(ChainOfCustody).filter_by(
            report_id=handshake_setup['report_id'],
            action_type='TRANSFER_HANDSHAKE_COMPLETED'
        ).first()
        assert coc is not None
        assert coc.transfer_status == 'COMPLETED'
        assert coc.integrity_status == 'VERIFIED'
        assert coc.destination_custodian_id == handshake_setup['dst_officer_id']


def test_handshake_acknowledgement_token_mismatch_denied(client, handshake_setup):
    """Submitting an invalid or tampered token returns 401 Unauthorized."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    init_data = init_res.get_json()['data']
    transfer_code = init_data['transfer_code']

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'token': 'INVALID_TOKEN_FORGED_VALUE'}
    )

    assert ack_res.status_code == 401
    assert 'invalid bearer token' in ack_res.get_json()['error'].lower()

    # Transfer remains PENDING
    with db_session() as session:
        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert t.status == 'PENDING'


def test_handshake_acknowledgement_replay_protection(client, handshake_setup):
    """A completed transfer cannot be acknowledged a second time (single-use enforcement)."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')

    # First use succeeds
    res1 = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'token': raw_token}
    )
    assert res1.status_code == 200

    # Replay attempt fails
    res2 = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'token': raw_token}
    )
    assert res2.status_code == 400
    assert any(word in res2.get_json()['error'].lower() for word in ('completed', 'accepted'))


def test_handshake_expiration_enforcement(client, handshake_setup):
    """An expired transfer cannot be acknowledged, status transitions to EXPIRED with 410."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    # Manually expire the transfer in the past
    with db_session() as session:
        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        t.expires_at = utc_now_naive() - timedelta(minutes=5)
        session.commit()

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'token': raw_token}
    )

    assert ack_res.status_code == 410
    assert 'expired' in ack_res.get_json()['error'].lower()

    # Verify status changed to EXPIRED
    with db_session() as session:
        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert t.status == 'EXPIRED'


def test_handshake_in_transit_tamper_detected(client, handshake_setup):
    """
    If physical file is altered AFTER initiation but BEFORE receipt acknowledgement,
    acknowledgement detects hash mismatch, flags evidence tampered, sets transfer REJECTED, and returns 409.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    # Tamper the file on disk during transit
    with open(handshake_setup['filepath'], 'wb') as f:
        f.write(b"TAMPERED SPECIMEN CONTENT IN TRANSIT")

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'token': raw_token}
    )

    assert ack_res.status_code == 409
    assert 'integrity check failed' in ack_res.get_json()['error'].lower()

    # Custody did NOT transfer
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=handshake_setup['report_id']).first()
        assert rep.status == 'tampered'
        assert rep.current_custodian_id == handshake_setup['src_officer_id']

        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert t.status == 'REJECTED'
        assert 'Integrity mismatch' in t.rejection_reason

        coc = session.query(ChainOfCustody).filter_by(
            report_id=handshake_setup['report_id'],
            action_type='TRANSFER_FAILED_TAMPER'
        ).first()
        assert coc is not None
        assert coc.integrity_status == 'COMPROMISED'


def test_handshake_rejection_by_recipient(client, handshake_setup):
    """Designated recipient can explicitly reject transfer with a reason."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')

    # Rejection with empty reason fails
    res_empty = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'reason': '   '}
    )
    assert res_empty.status_code == 400

    # Valid rejection succeeds
    res_ok = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        headers={'Authorization': f"Bearer {token_dst}"},
        json={'reason': 'Package arrived damaged with broken seal'}
    )
    assert res_ok.status_code == 200
    assert res_ok.get_json()['data']['status'] == 'REJECTED'

    # Verify DB
    with db_session() as session:
        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert t.status == 'REJECTED'
        assert 'broken seal' in t.rejection_reason


def test_handshake_cancellation_by_initiator(client, handshake_setup):
    """Initiator can cancel pending transfer before it is acknowledged."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # Unaffiliated officer cannot cancel -> 403
    token_third = make_jwt(handshake_setup['third_officer_id'], 'police', 'hs_officer_eavesdropper')
    res_third = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/cancel",
        headers={'Authorization': f"Bearer {token_third}"},
        json={'reason': 'Malicious cancel attempt'}
    )
    assert res_third.status_code == 403

    # Initiator cancels -> 200
    res_cancel = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/cancel",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'reason': 'Court date rescheduled, transfer cancelled'}
    )
    assert res_cancel.status_code == 200
    assert res_cancel.get_json()['data']['status'] == 'CANCELLED'


def test_handshake_station_scoping_isolation(client, handshake_setup):
    """An officer from an unauthorized precinct cannot acknowledge a station-scoped transfer."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={
            'destination_station_id': handshake_setup['dst_station_id'],
            'destination_station_type': 'police'
        }
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    # Officer from Charlie Station (Station 3) attempts to claim it
    token_third = make_jwt(handshake_setup['third_officer_id'], 'police', 'hs_officer_eavesdropper')
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_third}"},
        json={'token': raw_token}
    )

    assert ack_res.status_code == 403
    assert 'does not belong to the designated destination police station' in ack_res.get_json()['error'].lower()


def test_handshake_self_transfer_prevention(client, handshake_setup):
    """Source custodian cannot acknowledge their own transfer unless administrator."""
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'notes': 'Self transfer attempt test'}
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    # Source custodian attempts to acknowledge own transfer
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'token': raw_token}
    )

    assert ack_res.status_code == 403
    assert 'cannot acknowledge and receive their own transfer' in ack_res.get_json()['error'].lower()


def test_handshake_status_and_listing_endpoints(client, handshake_setup):
    """
    Status endpoint returns public metadata and never discloses token_hash.
    Listing endpoint lists pending and historical transfers.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # Detail endpoint
    detail_res = client.get(
        f"/api/evidence/custody/handshake/{transfer_code}",
        headers={'Authorization': f"Bearer {token_src}"}
    )
    assert detail_res.status_code == 200
    detail_data = detail_res.get_json()['data']
    assert detail_data['transfer_code'] == transfer_code
    assert 'token_hash' not in detail_data  # Zero secret leakage!

    # List endpoint
    list_res = client.get(
        f"/api/evidence/custody/handshakes?status=PENDING",
        headers={'Authorization': f"Bearer {token_src}"}
    )
    assert list_res.status_code == 200
    transfers = list_res.get_json()['transfers']
    assert any(t['transfer_code'] == transfer_code for t in transfers)


def test_handshake_simultaneous_acknowledgement_race_condition(client, handshake_setup):
    """
    CONCURRENCY PROTECTION:
    When two simultaneous requests attempt to acknowledge the same pending transfer,
    row-level / mutex locking serializes the requests. Exactly ONE request succeeds (200),
    the other is rejected (400 - already completed), and exactly one COMPLETED event is recorded.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    init_data = init_res.get_json()['data']
    raw_token = init_data['raw_token']
    transfer_code = init_data['transfer_code']

    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')

    def submit_ack():
        return client.post(
            f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
            headers={'Authorization': f"Bearer {token_dst}"},
            json={'token': raw_token}
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        f1 = executor.submit(submit_ack)
        f2 = executor.submit(submit_ack)
        res1 = f1.result()
        res2 = f2.result()

    status_codes = sorted([res1.status_code, res2.status_code])
    assert status_codes == [200, 400], f"Expected exactly one 200 and one 400, got: {status_codes}"

    # Verify only 1 COMPLETED event in ChainOfCustody
    with db_session() as session:
        t = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert t.status in ('COMPLETED', 'ACCEPTED')
        cocs = session.query(ChainOfCustody).filter_by(
            report_id=handshake_setup['report_id'],
            action_type='TRANSFER_HANDSHAKE_COMPLETED'
        ).all()
        assert len(cocs) == 1


def test_handshake_qr_payload_does_not_expose_token_or_filepath(client, handshake_setup):
    """
    QR PAYLOAD SECURITY:
    Ensures that the QR payload contains ONLY the transfer reference code.
    It must NEVER contain the plaintext bearer token, token hash, database report ID,
    or internal storage file paths.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={'destination_login_id': handshake_setup['dst_officer_id']}
    )
    assert init_res.status_code == 201
    data = init_res.get_json()['data']
    qr = data['qr_payload']
    raw_token = data['raw_token']

    assert raw_token not in qr
    assert 'token=' not in qr
    assert 'report=' not in qr
    assert handshake_setup['filename'] not in qr
    assert data['transfer_code'] in qr
    assert qr == f"ciphora://transfer/{data['transfer_code']}"


def test_handshake_status_idor_protection(client, handshake_setup):
    """
    IDOR & JURISDICTIONAL ISOLATION:
    An unaffiliated officer from Station 3 cannot query or view the transfer status
    or notes of a transfer between Station 1 and Station 2. Returns 403 Forbidden.
    """
    token_src = make_jwt(handshake_setup['src_officer_id'], 'police', 'hs_officer_src')
    init_res = client.post(
        f"/api/evidence/{handshake_setup['report_id']}/custody/handshake/initiate",
        headers={'Authorization': f"Bearer {token_src}"},
        json={
            'destination_login_id': handshake_setup['dst_officer_id'],
            'destination_station_id': handshake_setup['dst_station_id'],
            'destination_station_type': 'police',
            'notes': 'Confidential case transfer'
        }
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # Unaffiliated officer from Station 3 queries status
    token_third = make_jwt(handshake_setup['third_officer_id'], 'police', 'hs_officer_eavesdropper')
    res = client.get(
        f"/api/evidence/custody/handshake/{transfer_code}",
        headers={'Authorization': f"Bearer {token_third}"}
    )
    assert res.status_code == 403
    assert 'access denied' in res.get_json()['error'].lower()

    # Legitimate recipient officer from Station 2 CAN query status
    token_dst = make_jwt(handshake_setup['dst_officer_id'], 'police', 'hs_officer_dst')
    res_ok = client.get(
        f"/api/evidence/custody/handshake/{transfer_code}",
        headers={'Authorization': f"Bearer {token_dst}"}
    )
    assert res_ok.status_code == 200
    assert res_ok.get_json()['data']['transfer_code'] == transfer_code


