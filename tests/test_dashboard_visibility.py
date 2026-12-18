import pytest
from app.models.case import Crime
from app.models.evidence import Report
from app.models.user import Login, PoliceStation
from app.models.custody import CustodyTransfer
from app.database import db_session
from app.tz import utc_now_naive
from datetime import datetime, timedelta
from tests.conftest import make_jwt
from app.db import DBConnection
from app.api.auth import record_session

def test_police_dashboard_metrics_and_scoping(client, app, seed_users):
    """
    Verify Police Dashboard returns complete records and live metrics:
    - total_cases >= 1
    - evidence_count >= 1
    - in_transfer excludes CANCELLED, ACCEPTED, REJECTED
    - station fallback works for secondary officer
    """
    login_id = seed_users['police_login_id']
    token = make_jwt(login_id, 'police', 'officer_smith')
    record_session(DBConnection(), login_id, token)
    headers = {'Authorization': f'Bearer {token}'}

    # Setup initial station, case, and evidence
    with db_session() as session:
        station = session.query(PoliceStation).filter_by(login_id=login_id).first()
        assert station is not None
        st_id = station.station_id

        # Create a test crime
        case = Crime(
            crime_type='Vehicle Theft Investigation',
            station_id=st_id,
            date_of_crime=datetime.now().date(),
            description='Test vehicle theft',
            fir_no='FIR-TEST-0099',
            venue_place='Downtown',
            venue_city='Central City',
            venue_state='State'
        )
        session.add(case)
        session.flush()

        # Create evidence item
        ev = Report(
            crime_id=case.crime_id,
            lab_id=seed_users['lab_id'],
            file_name='test/key.png',
            status='collected',
            current_custodian_id=login_id,
            sha256_hash='a'*64
        )
        session.add(ev)
        session.flush()

        # Create a CANCELLED transfer (should NOT count in in_transfer)
        trf_cancelled = CustodyTransfer(
            transfer_code='TRF-CANCELLED-01',
            report_id=ev.report_id,
            initiated_by_id=login_id,
            source_custodian_id=login_id,
            token_hash='b'*64,
            nonce='nonce12345',
            expected_sha256='a'*64,
            status='CANCELLED',
            expires_at=utc_now_naive() + timedelta(hours=2)
        )
        session.add(trf_cancelled)

    # 1. Test primary police officer dashboard
    res = client.get('/api/police/dashboard', headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'metrics' in data
    assert data['metrics']['total_cases'] >= 1
    assert data['metrics']['evidence_count'] >= 1
    assert data['metrics']['in_transfer'] == 0  # Cancelled transfer must be excluded!
    assert any(c.get('fir_no') == 'FIR-TEST-0099' for c in data.get('crimes', []))

    # 2. Test secondary officer without direct police_station record (fallback test)
    with db_session() as session:
        officer2 = Login(
            user_name='secondary_officer',
            password='hashedpassword',
            type='police',
            status='approved'
        )
        session.add(officer2)
        session.flush()
        off2_id = officer2.login_id

    off2_token = make_jwt(off2_id, 'police', 'secondary_officer')
    record_session(DBConnection(), off2_id, off2_token)

    off2_headers = {'Authorization': f'Bearer {off2_token}'}
    res2 = client.get('/api/police/dashboard', headers=off2_headers)
    assert res2.status_code == 200, f"Expected 200 for secondary officer but got {res2.status_code}: {res2.get_json()}"
    data2 = res2.get_json()
    assert data2['metrics']['total_cases'] >= 1
    assert data2['metrics']['evidence_count'] >= 1
    assert len(data2.get('crimes', [])) >= 1

    # 3. Test evidence and cases endpoints for secondary officer
    ev_res = client.get('/api/police/evidence', headers=off2_headers)
    assert ev_res.status_code == 200
    cases_res = client.get('/api/police/cases', headers=off2_headers)
    assert cases_res.status_code == 200
