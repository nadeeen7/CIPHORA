"""
Comprehensive Evidence Lifecycle & Status Synchronization Tests.
Covers all 10 scenarios required to verify separation of Custody Status and
Examination Status across Police, Hospital, Laboratory, and Examinations APIs.
"""

import os
import json
import hashlib
import bcrypt
import pytest

from app.tz import utc_now_naive
from app.database import db_session
from app.models import (
    Login, PoliceStation, Hospital, Lab, Crime,
    Report, CustodyTransfer, ChainOfCustody, ForensicExamination
)
from tests.conftest import make_jwt


@pytest.fixture
def lifecycle_env(app):
    """Seed Police, Hospital, Lab 1, Lab 2, Crime, and two exhibits (EV-68 & EV-69 equivalents)."""
    with db_session() as session:
        pw_hash = bcrypt.hashpw(b'TestPass123!', bcrypt.gensalt()).decode('utf-8')

        police_user = Login(user_name='lc_police1', password=pw_hash, type='police', status='approved')
        hosp_user = Login(user_name='lc_hospital1', password=pw_hash, type='hospital', status='approved')
        lab1_user = Login(user_name='lc_lab1', password=pw_hash, type='lab', status='approved')
        lab2_user = Login(user_name='lc_lab2', password=pw_hash, type='lab', status='approved')
        session.add_all([police_user, hosp_user, lab1_user, lab2_user])
        session.flush()

        station = PoliceStation(
            station_name='Kochi Cyber Precinct',
            phone_no='0484-111222',
            email_id='cyber@police.gov',
            login_id=police_user.login_id,
        )
        hospital = Hospital(
            name='Central Forensic Hospital',
            place='Kochi',
            district='Ernakulam',
            phone_no='0484-333444',
            email_id='hosp@med.gov',
            login_id=hosp_user.login_id,
        )
        session.add_all([station, hospital])
        session.flush()

        lab1 = Lab(
            name='Central Forensic Science Lab',
            hospital_id=hospital.hospital_id,
            phone_no='0484-555666',
            email_id='lab1@fsl.gov',
            login_id=lab1_user.login_id,
        )
        lab2 = Lab(
            name='Regional Toxicology Lab',
            hospital_id=hospital.hospital_id,
            phone_no='0484-777888',
            email_id='lab2@fsl.gov',
            login_id=lab2_user.login_id,
        )
        session.add_all([lab1, lab2])
        session.flush()

        crime = Crime(
            station_id=station.station_id,
            fir_no='FIR-2026-LC01',
            crime_type='Cyber Fraud Investigation',
            description='Lifecycle status synchronization test case.',
            date_of_crime=utc_now_naive().date(),
            venue_place='MG Road',
            venue_city='Kochi',
            venue_state='Kerala',
        )
        session.add(crime)
        session.flush()

        upload_dir = app.config['UPLOAD_FOLDER']
        os.makedirs(upload_dir, exist_ok=True)

        exhibits = []
        for idx, (fname, label) in enumerate([
            ('CYBER001_LAPTOP_TRAINING.txt', 'Synthetic Laptop Evidence Record'),
            ('CYBER001_USB_TRAINING.txt', 'Synthetic USB Evidence Record'),
        ]):
            content = f"FORENSIC_SYNTHETIC_EXHIBIT_{idx}_{label}".encode('utf-8')
            sha = hashlib.sha256(content).hexdigest()
            md5 = hashlib.md5(content).hexdigest()
            with open(os.path.join(upload_dir, fname), 'wb') as f:
                f.write(content)

            rep = Report(
                crime_id=crime.crime_id,
                lab_id=lab1.lab_id,
                file_name=fname,
                status='collected',
                sha256_hash=sha,
                md5_hash=md5,
                current_custodian_id=hosp_user.login_id,
            )
            session.add(rep)
            session.flush()

            # Simulate prior Police -> Hospital accepted transfer
            if idx == 0:
                session.add(ChainOfCustody(
                    report_id=rep.report_id,
                    crime_id=crime.crime_id,
                    actor_id=police_user.login_id,
                    source_custodian_id=None,
                    destination_custodian_id=police_user.login_id,
                    action_type='COLLECTION',
                    transfer_status='COMPLETED',
                    integrity_status='VERIFIED',
                    notes=json.dumps({
                        'evidence_name': label,
                        'evidence_type': 'digital',
                        'condition': 'Sealed & Intact',
                    }),
                ))
            # Note: For idx == 1 (USB), intentionally omit COLLECTION row to verify transfer-manifest fallback naming!
            session.add(CustodyTransfer(
                transfer_code=f'TRF-INIT-HOSP-{rep.report_id}',
                report_id=rep.report_id,
                source_custodian_id=police_user.login_id,
                destination_custodian_id=hosp_user.login_id,
                destination_station_id=hospital.hospital_id,
                destination_station_type='hospital',
                initiated_by_id=police_user.login_id,
                token_hash=f'REDEEMED_init_{rep.report_id}',
                nonce=f'nonce_{rep.report_id}',
                status='ACCEPTED',
                expected_sha256=sha,
                verified_sha256=sha,
                expires_at=utc_now_naive(),
                completed_at=utc_now_naive(),
                notes=f"Transfer of EV-{rep.report_id:04d} ({label}) from Police to Hospital.",
            ))
            exhibits.append({
                'report_id': rep.report_id,
                'label': label,
                'sha256': sha,
                'file_name': fname,
            })

        session.commit()

        return {
            'police': {'login_id': police_user.login_id, 'username': 'lc_police1', 'station_id': station.station_id},
            'hospital': {'login_id': hosp_user.login_id, 'username': 'lc_hospital1', 'hospital_id': hospital.hospital_id},
            'lab1': {'login_id': lab1_user.login_id, 'username': 'lc_lab1', 'lab_id': lab1.lab_id},
            'lab2': {'login_id': lab2_user.login_id, 'username': 'lc_lab2', 'lab_id': lab2.lab_id},
            'crime_id': crime.crime_id,
            'exhibit1': exhibits[0],
            'exhibit2': exhibits[1],
        }


def _transfer_and_accept(client, report_id, src_token, dst_token, dst_role, dst_station_id, dst_login_id):
    init_res = client.post(
        f'/api/evidence/{report_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {src_token}'},
        json={
            'destination_station_type': dst_role,
            'destination_station_id': dst_station_id,
            'destination_login_id': dst_login_id,
            'expires_in_minutes': 30,
        },
    )
    assert init_res.status_code in (200, 201), init_res.get_json()
    tr_code = init_res.get_json()['data']['transfer_code']

    acc_res = client.post(
        f'/api/evidence/custody/handshake/{tr_code}/accept',
        headers={'Authorization': f'Bearer {dst_token}'},
        json={'notes': f'Accepted by {dst_role}'},
    )
    assert acc_res.status_code == 200, acc_res.get_json()
    return tr_code


def test_1_hospital_transfer_initiated_not_acknowledged(client, lifecycle_env):
    """1. Hospital transfer initiated but not acknowledged displays Pending Transfer across dashboards."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])
    pol_tok = make_jwt(lifecycle_env['police']['login_id'], 'police', lifecycle_env['police']['username'])
    rid = lifecycle_env['exhibit1']['report_id']

    init_res = client.post(
        f'/api/evidence/{rid}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {hosp_tok}'},
        json={
            'destination_station_type': 'lab',
            'destination_station_id': lifecycle_env['lab1']['lab_id'],
            'destination_login_id': lifecycle_env['lab1']['login_id'],
        },
    )
    assert init_res.status_code == 201

    lab_item = next(r for r in client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports'] if r['report_id'] == rid)
    hosp_item = next(r for r in client.get('/api/hospital/evidence', headers={'Authorization': f'Bearer {hosp_tok}'}).get_json()['evidence'] if r['report_id'] == rid)
    pol_item = next(r for r in client.get('/api/police/evidence', headers={'Authorization': f'Bearer {pol_tok}'}).get_json()['evidence'] if r['report_id'] == rid)

    assert lab_item['is_pending_transfer'] is True
    assert lab_item['custody_status'] == 'Pending Transfer'
    assert lab_item['examination_status'] == 'Not Started'
    assert hosp_item['is_pending_transfer'] is True
    assert hosp_item['custody_status'] == 'Pending Transfer'
    assert pol_item['is_pending_transfer'] is True
    assert pol_item['custody_status'] == 'Pending Transfer'


def test_2_and_3_both_exhibits_accepted_by_laboratory_consistent(client, lifecycle_env):
    """2 & 3. Hospital transfers for both exhibits accepted by Lab 1 -> both show In Laboratory Custody & proper names."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])

    r1 = lifecycle_env['exhibit1']['report_id']
    r2 = lifecycle_env['exhibit2']['report_id']

    _transfer_and_accept(client, r1, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])
    _transfer_and_accept(client, r2, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])

    reports = client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports']
    item1 = next(r for r in reports if r['report_id'] == r1)
    item2 = next(r for r in reports if r['report_id'] == r2)

    assert item1['custody_status'] == 'In Laboratory Custody'
    assert item2['custody_status'] == 'In Laboratory Custody'
    assert item1['evidence_name'] == 'Synthetic Laptop Evidence Record'
    assert item2['evidence_name'] == 'Synthetic USB Evidence Record'
    assert item1['current_custodian_id'] == lifecycle_env['lab1']['login_id']
    assert item2['current_custodian_id'] == lifecycle_env['lab1']['login_id']
    assert item1['examination_status'] == 'Not Started'
    assert item2['examination_status'] == 'Not Started'


def test_4_and_5_examination_in_progress_and_completed_keeps_lab_custody(client, lifecycle_env):
    """4 & 5. Registering & completing examination must keep evidence in In Laboratory Custody."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])
    pol_tok = make_jwt(lifecycle_env['police']['login_id'], 'police', lifecycle_env['police']['username'])

    r1 = lifecycle_env['exhibit1']['report_id']
    r2 = lifecycle_env['exhibit2']['report_id']
    _transfer_and_accept(client, r1, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])
    _transfer_and_accept(client, r2, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])

    # Register examination on both
    for rid in (r1, r2):
        reg_res = client.post(
            '/api/examinations',
            headers={'Authorization': f'Bearer {lab1_tok}'},
            json={
                'report_id': rid,
                'category': 'Digital Forensics',
                'agency_name': 'Central Forensic Science Lab',
                'purpose': 'Forensic Integrity Verification',
                'methodology': 'NIST SP 800-86',
                'tool_name': 'Autopsy',
                'tool_version': '4.21.0',
                'operating_system': 'Windows 11',
                'configuration_params': {'verify_hash': True},
            },
        )
        assert reg_res.status_code == 201

    # Check In Progress state while still in Lab Custody
    dash_prog = client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports']
    for rid in (r1, r2):
        item = next(r for r in dash_prog if r['report_id'] == rid)
        assert item['custody_status'] == 'In Laboratory Custody'
        assert item['examination_status'] == 'In Progress'
        assert item['examination_status_code'] == 'IN_PROGRESS'

    # Complete both examinations
    exams = client.get('/api/examinations', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['examinations']
    for ex in exams:
        comp_res = client.post(
            f"/api/examinations/{ex['examination_id']}/complete",
            headers={'Authorization': f'Bearer {lab1_tok}'},
            json={'findings': 'Verified baseline integrity and artifact structure.', 'output_artifacts': []},
        )
        assert comp_res.status_code == 200
        comp_exam = comp_res.get_json()['examination']
        assert comp_exam['status'] == 'COMPLETED'
        assert comp_exam['custody_status'] == 'In Laboratory Custody'

    # Verify both remain IN LABORATORY CUSTODY while Examination is COMPLETED
    dash_comp = client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports']
    pol_comp = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {pol_tok}'}).get_json()['evidence']
    for rid in (r1, r2):
        lab_item = next(r for r in dash_comp if r['report_id'] == rid)
        pol_item = next(r for r in pol_comp if r['report_id'] == rid)
        assert lab_item['custody_status'] == 'In Laboratory Custody'
        assert lab_item['canonical_custody_status'] == 'In Laboratory Custody'
        assert lab_item['examination_status'] == 'Completed'
        assert lab_item['current_custodian_id'] == lifecycle_env['lab1']['login_id']
        assert pol_item['canonical_custody_status'] == 'In Laboratory Custody'
        assert pol_item['examination_status'] == 'Completed'


def test_6_evidence_returned_to_police_after_examination(client, lifecycle_env):
    """6. Evidence returned to Police after examination shows Returned to Police and keeps Exam Completed."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])
    pol_tok = make_jwt(lifecycle_env['police']['login_id'], 'police', lifecycle_env['police']['username'])

    rid = lifecycle_env['exhibit1']['report_id']
    _transfer_and_accept(client, rid, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])

    reg = client.post(
        '/api/examinations',
        headers={'Authorization': f'Bearer {lab1_tok}'},
        json={
            'report_id': rid,
            'tool_name': 'Autopsy',
            'tool_version': '4.21.0',
            'operating_system': 'Windows 11',
        },
    )
    exam_id = reg.get_json()['examination']['examination_id']
    client.post(f'/api/examinations/{exam_id}/complete', headers={'Authorization': f'Bearer {lab1_tok}'}, json={'findings': 'Done'})

    # Lab returns evidence to Police
    _transfer_and_accept(client, rid, lab1_tok, pol_tok, 'police', lifecycle_env['police']['station_id'], lifecycle_env['police']['login_id'])

    lab_item = next(r for r in client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports'] if r['report_id'] == rid)
    pol_item = next(r for r in client.get('/api/police/evidence', headers={'Authorization': f'Bearer {pol_tok}'}).get_json()['evidence'] if r['report_id'] == rid)

    assert lab_item['custody_status'] == 'Returned to Police'
    assert lab_item['canonical_custody_status'] == 'Returned to Police'
    assert lab_item['examination_status'] == 'Completed'
    assert lab_item['can_initiate_transfer'] is False

    assert pol_item['custody_status'] == 'In Station Custody'
    assert pol_item['canonical_custody_status'] == 'Returned to Police'
    assert pol_item['examination_status'] == 'Completed'
    assert pol_item['can_initiate_transfer'] is True


def test_7_evidence_transferred_to_another_custodian(client, lifecycle_env):
    """7. Evidence transferred from Lab 1 to Lab 2 updates Lab 1 to Transferred to Another Custodian."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])
    lab2_tok = make_jwt(lifecycle_env['lab2']['login_id'], 'lab', lifecycle_env['lab2']['username'])

    rid = lifecycle_env['exhibit1']['report_id']
    _transfer_and_accept(client, rid, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])
    _transfer_and_accept(client, rid, lab1_tok, lab2_tok, 'lab', lifecycle_env['lab2']['lab_id'], lifecycle_env['lab2']['login_id'])

    lab1_item = next(r for r in client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports'] if r['report_id'] == rid)
    lab2_item = next(r for r in client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab2_tok}'}).get_json()['reports'] if r['report_id'] == rid)

    assert lab1_item['custody_status'] == 'Transferred to Another Custodian'
    assert lab1_item['can_initiate_transfer'] is False
    assert lab2_item['custody_status'] == 'In Laboratory Custody'
    assert lab2_item['can_initiate_transfer'] is True


def test_8_and_9_refresh_consistency_and_timeline_immutability(client, lifecycle_env):
    """8 & 9. Refresh yields consistent statuses and preserves historical timeline & SHA-256 baseline."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab1_tok = make_jwt(lifecycle_env['lab1']['login_id'], 'lab', lifecycle_env['lab1']['username'])
    rid = lifecycle_env['exhibit1']['report_id']

    _transfer_and_accept(client, rid, hosp_tok, lab1_tok, 'lab', lifecycle_env['lab1']['lab_id'], lifecycle_env['lab1']['login_id'])
    tl_before = client.get(f'/api/continuity/timeline/{rid}', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['timeline']

    # Register & complete examination
    reg = client.post(
        '/api/examinations',
        headers={'Authorization': f'Bearer {lab1_tok}'},
        json={'report_id': rid, 'tool_name': 'Autopsy', 'tool_version': '4.21.0', 'operating_system': 'Windows 11'},
    )
    exam_id = reg.get_json()['examination']['examination_id']
    client.post(f'/api/examinations/{exam_id}/complete', headers={'Authorization': f'Bearer {lab1_tok}'}, json={'findings': 'Hash verified'})

    # Repeat refresh queries
    for _ in range(3):
        dash = client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['reports']
        search = client.get('/api/lab/search?status=Completed', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['results']
        item_d = next(r for r in dash if r['report_id'] == rid)
        item_s = next(r for r in search if r['report_id'] == rid)
        assert item_d['custody_status'] == 'In Laboratory Custody'
        assert item_s['custody_status'] == 'In Laboratory Custody'
        assert item_d['examination_status'] == 'Completed'
        assert item_s['examination_status'] == 'Completed'
        assert item_d['sha256_hash'] == lifecycle_env['exhibit1']['sha256']

    tl_after = client.get(f'/api/continuity/timeline/{rid}', headers={'Authorization': f'Bearer {lab1_tok}'}).get_json()['timeline']
    custody_before = [e for e in tl_before if e['source'] in ('CHAIN_OF_CUSTODY', 'CUSTODY_HANDSHAKE')]
    custody_after = [e for e in tl_after if e['source'] in ('CHAIN_OF_CUSTODY', 'CUSTODY_HANDSHAKE')]
    assert [e['event_id'] for e in custody_after] == [e['event_id'] for e in custody_before]
    assert [e['action_type'] for e in custody_after] == [e['action_type'] for e in custody_before]


def test_10_unauthorized_users_cannot_alter_custody_status(client, lifecycle_env):
    """10. Unauthorized users cannot initiate or accept custody transfers or alter custody status."""
    hosp_tok = make_jwt(lifecycle_env['hospital']['login_id'], 'hospital', lifecycle_env['hospital']['username'])
    lab2_tok = make_jwt(lifecycle_env['lab2']['login_id'], 'lab', lifecycle_env['lab2']['username'])
    pol_tok = make_jwt(lifecycle_env['police']['login_id'], 'police', lifecycle_env['police']['username'])

    rid = lifecycle_env['exhibit1']['report_id']

    # Lab 2 cannot initiate transfer for Hospital-held evidence
    unauth_init = client.post(
        f'/api/evidence/{rid}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {lab2_tok}'},
        json={'destination_station_type': 'lab', 'destination_station_id': lifecycle_env['lab2']['lab_id']},
    )
    assert unauth_init.status_code == 403

    # Hospital initiates transfer specifically to Lab 1
    init_res = client.post(
        f'/api/evidence/{rid}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {hosp_tok}'},
        json={
            'destination_station_type': 'lab',
            'destination_station_id': lifecycle_env['lab1']['lab_id'],
            'destination_login_id': lifecycle_env['lab1']['login_id'],
        },
    )
    assert init_res.status_code == 201
    tr_code = init_res.get_json()['data']['transfer_code']

    # Police and Lab 2 cannot accept transfer addressed to Lab 1
    assert client.post(f'/api/evidence/custody/handshake/{tr_code}/accept', headers={'Authorization': f'Bearer {pol_tok}'}, json={}).status_code == 403
    assert client.post(f'/api/evidence/custody/handshake/{tr_code}/accept', headers={'Authorization': f'Bearer {lab2_tok}'}, json={}).status_code == 403
    # Hospital (sender) cannot accept own transfer
    assert client.post(f'/api/evidence/custody/handshake/{tr_code}/accept', headers={'Authorization': f'Bearer {hosp_tok}'}, json={}).status_code == 403

    # Custody remains with Hospital while transfer is still PENDING
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=rid).first()
        assert rep.current_custodian_id == lifecycle_env['hospital']['login_id']
