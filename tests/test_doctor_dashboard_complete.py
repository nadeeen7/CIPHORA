"""
Comprehensive End-to-End Verification Suite for CIPHORA Doctor Dashboard.
Covers:
1. Strict Doctor Identity & Cross-Doctor Authorization Isolation
2. Dashboard Metrics, Pending Actions & Recent Activity
3. Assignment Lifecycle (Accept, Duplicate Guard, Decline with Mandatory Reason, Start)
4. Evidence Review Workspace & Custody Timeline (No Auto Custody Transfer)
5. Clinical Examination Drafts, Explicit Verification, Return to Draft & Immutability
6. Ed25519 Digital Signing, Signature Verification & Hospital Submission
7. Hospital Review (Acknowledge & Return for Correction)
8. Conditional Custody Receipt & Hospital-Only Return Restrictions
9. Examination History Search & Filters
"""

import os
import hashlib
import pytest

from app.database import db_session
from app.models import (
    Login, Hospital, Doctor, Lab, PoliceStation, Crime,
    Report, AllocatedReport, ChainOfCustody, CustodyTransfer,
    ForensicReportRequest, ForensicExamination
)
from tests.conftest import make_jwt


@pytest.fixture
def doctor_env(app, seed_users):
    upload_dir = app.config['UPLOAD_FOLDER']
    os.makedirs(upload_dir, exist_ok=True)

    with db_session() as session:
        # 1. Primary Hospital & Police Station
        hosp_login = Login(user_name='metro_hosp', password='Password123!', type='hospital', status='approved')
        other_hosp_login = Login(user_name='east_hosp', password='Password123!', type='hospital', status='approved')
        doc1_login = Login(user_name='dr_house', password='Password123!', type='doctor', status='approved')
        doc2_login = Login(user_name='dr_cuddy', password='Password123!', type='doctor', status='approved')
        unlinked_doc_login = Login(user_name='dr_orphan', password='Password123!', type='doctor', status='approved')
        session.add_all([hosp_login, other_hosp_login, doc1_login, doc2_login, unlinked_doc_login])
        session.flush()

        hosp = Hospital(
            name='Metro General Hospital',
            phone_no='555-1100',
            email_id='admin@metro.org',
            login_id=hosp_login.login_id,
        )
        other_hosp = Hospital(
            name='Eastside Medical Center',
            phone_no='555-1199',
            email_id='admin@east.org',
            login_id=other_hosp_login.login_id,
        )
        session.add_all([hosp, other_hosp])
        session.flush()

        doc1 = Doctor(
            name='Dr. Gregory House',
            department='Forensic Pathology',
            qualification='MD, DFM',
            phone_no='555-1101',
            email_id='house@metro.org',
            login_id=doc1_login.login_id,
            hospital_id=hosp.hospital_id,
        )
        doc2 = Doctor(
            name='Dr. Lisa Cuddy',
            department='Clinical Forensics',
            qualification='MD',
            phone_no='555-1102',
            email_id='cuddy@metro.org',
            login_id=doc2_login.login_id,
            hospital_id=hosp.hospital_id,
        )
        session.add_all([doc1, doc2])
        session.flush()

        ps = session.query(PoliceStation).filter_by(login_id=seed_users['police_login_id']).first()
        frr = ForensicReportRequest(
            station_id=ps.station_id,
            crime_id=seed_users['crime_id'],
            hospital_id=hosp.hospital_id,
            status='approved',
        )
        session.add(frr)

        # 2. Evidence file held in Hospital custody
        payload = b"MLC CLINICAL SWAB & TOXICOLOGY SPECIMEN #901"
        sha = hashlib.sha256(payload).hexdigest()
        fname = "mlc_specimen_901.txt"
        with open(os.path.join(upload_dir, fname), 'wb') as f:
            f.write(payload)

        rep = Report(
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=fname,
            status='collected',
            sha256_hash=sha,
            md5_hash=hashlib.md5(payload).hexdigest(),
            current_custodian_id=hosp_login.login_id,
        )
        session.add(rep)
        session.flush()

        # Add a completed Lab examination on the same report to verify read-only Lab context display
        lab_exam = ForensicExamination(
            examination_id='EXAM-20261208-LAB00001',
            report_id=rep.report_id,
            examiner_id=seed_users['lab_login_id'],
            agency_name='Central Forensic Lab',
            purpose='Toxicology GC-MS Screening',
            methodology='SWGTOX Guidelines',
            tool_name='Agilent 7890B GC-MS',
            tool_version='ChemStation E.02.02',
            operating_system='Windows 10 Enterprise',
            configuration_params='{"category":"Chemical / Toxicological Examination"}',
            input_sha256=sha,
            output_artifacts='[]',
            findings='Negative for ethanol; trace metabolite noted.',
            status='COMPLETED',
        )
        session.add(lab_exam)
        session.commit()

        return {
            'hospital_login_id': hosp_login.login_id,
            'hospital_id': hosp.hospital_id,
            'other_hosp_login_id': other_hosp_login.login_id,
            'other_hosp_id': other_hosp.hospital_id,
            'lab_login_id': seed_users['lab_login_id'],
            'lab_id': seed_users['lab_id'],
            'police_login_id': seed_users['police_login_id'],
            'station_id': ps.station_id,
            'doc1_login_id': doc1_login.login_id,
            'doc1_id': doc1.doctor_id,
            'doc2_login_id': doc2_login.login_id,
            'doc2_id': doc2.doctor_id,
            'orphan_doc_login_id': unlinked_doc_login.login_id,
            'report_id': rep.report_id,
            'sha256': sha,
        }


def test_strict_doctor_identity_no_cross_fallback(client, doctor_env):
    """A doctor login without a doctor profile row must receive 404, never another doctor's cases."""
    tok = make_jwt(doctor_env['orphan_doc_login_id'], 'doctor', 'dr_orphan')
    res = client.get('/api/doctor/dashboard', headers={'Authorization': f"Bearer {tok}"})
    assert res.status_code == 404


def test_complete_doctor_workflow_end_to_end(client, doctor_env):
    """Tests Allocation -> Accept -> Review -> Draft -> Verify -> Finalize -> Sign -> Submit -> Hospital Acknowledge."""
    hosp_tok = make_jwt(doctor_env['hospital_login_id'], 'hospital', 'metro_hosp')
    doc1_tok = make_jwt(doctor_env['doc1_login_id'], 'doctor', 'dr_house')
    doc2_tok = make_jwt(doctor_env['doc2_login_id'], 'doctor', 'dr_cuddy')

    # 1. Hospital allocates report to Doc 1 with instructions
    alloc_res = client.post(
        '/api/hospital/allocate-doctor',
        json={
            'report_id': doctor_env['report_id'],
            'doctor_id': doctor_env['doc1_id'],
            'examination_type': 'Medico-Legal Certificate (MLC)',
            'instructions': 'Assess specimen correlation and sign clinical report',
        },
        headers={'Authorization': f"Bearer {hosp_tok}"},
    )
    assert alloc_res.status_code == 201
    alloc_id = alloc_res.get_json()['allocated_report_id']

    # 2. Dashboard reflects accurate initial counts (1 pending, 0 custody)
    dash = client.get('/api/doctor/dashboard', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert dash.status_code == 200
    djson = dash.get_json()
    assert djson['metrics']['total_assigned'] == 1
    assert djson['metrics']['pending_assignments'] == 1
    assert djson['has_custody_responsibilities'] is False

    # 3. Cross-doctor access rejected cleanly
    assert client.get(f'/api/doctor/assignments/{alloc_id}', headers={'Authorization': f"Bearer {doc2_tok}"}).status_code == 404
    assert client.post(f'/api/doctor/assignments/{alloc_id}/accept', headers={'Authorization': f"Bearer {doc2_tok}"}).status_code == 404

    # 4. Accept assignment + prevent duplicate acceptance
    acc = client.post(f'/api/doctor/assignments/{alloc_id}/accept', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert acc.status_code == 200
    assert acc.get_json()['assignment']['assignment_status'] == 'ACCEPTED'

    dup_acc = client.post(f'/api/doctor/assignments/{alloc_id}/accept', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert dup_acc.status_code == 409

    # 5. Evidence Review Workspace & Confirm Review (custody must remain with Hospital)
    rev = client.get(f'/api/doctor/assignments/{alloc_id}/review', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert rev.status_code == 200
    rjson = rev.get_json()
    assert rjson['evidence_information']['sha256_hash'] == doctor_env['sha256']
    assert len(rjson['laboratory_examinations']) == 1
    assert rjson['laboratory_examinations'][0]['examination_id'] == 'EXAM-20261208-LAB00001'
    assert rjson['assignment']['doctor_has_custody'] is False

    conf = client.post(f'/api/doctor/assignments/{alloc_id}/review/confirm', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert conf.status_code == 200
    assert conf.get_json()['assignment']['doctor_has_custody'] is False

    # 6. Start Examination -> Save Draft -> Verify -> Return to Draft -> Verify -> Finalize
    start = client.post(
        f'/api/doctor/assignments/{alloc_id}/start',
        json={'examination_type': 'Medico-Legal Certificate (MLC)'},
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert start.status_code == 200
    exam_id = start.get_json()['examination_id']

    # Verify before saving findings fails with 400
    early_ver = client.post(f'/api/doctor/examinations/{exam_id}/verify', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert early_ver.status_code == 400

    # Cross-doctor draft modification blocked (403)
    assert client.post(
        f'/api/doctor/examinations/{exam_id}/save-draft',
        json={'examination_findings': 'Unauthorized edit'},
        headers={'Authorization': f"Bearer {doc2_tok}"},
    ).status_code == 403

    # Save proper clinical findings draft
    save = client.post(
        f'/api/doctor/examinations/{exam_id}/save-draft',
        json={
            'examination_type': 'Medico-Legal Certificate (MLC)',
            'examination_findings': 'Contusion consistent with blunt impact over left forearm.',
            'clinical_observations': 'Vitals stable; wound edges clean.',
            'injury_observations': '3.5 cm x 1.2 cm superficial abrasion.',
            'test_results': 'Toxicology screening correlated with Lab report negative for ethanol.',
            'examination_limitations': 'Initial baseline only; follow-up scan optional.',
            'conclusions': 'Simple blunt force injury within 12-24 hours prior to clinical presentation.',
        },
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert save.status_code == 200
    assert save.get_json()['assignment']['report_status'] == 'DRAFT'

    # Explicit verification
    ver = client.post(
        f'/api/doctor/examinations/{exam_id}/verify',
        json={'notes': 'Reviewed case, SHA-256 baseline, and clinical findings.'},
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert ver.status_code == 200
    assert ver.get_json()['assignment']['verification_status'] == 'VERIFIED'

    # Return to draft & re-verify
    ret = client.post(f'/api/doctor/examinations/{exam_id}/return-to-draft', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert ret.status_code == 200
    assert ret.get_json()['assignment']['verification_status'] == 'NOT_VERIFIED'

    ver2 = client.post(f'/api/doctor/examinations/{exam_id}/verify', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert ver2.status_code == 200

    # Finalize report
    fin = client.post(f'/api/doctor/reports/{exam_id}/finalize', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert fin.status_code == 200
    assert fin.get_json()['assignment']['report_status'] == 'FINALIZED'

    # Finalized report cannot be edited (409)
    edit_locked = client.post(
        f'/api/doctor/examinations/{exam_id}/save-draft',
        json={'examination_findings': 'Tamper attempt'},
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert edit_locked.status_code == 409

    # 7. Digitally sign with Ed25519 & Verify signature
    sign = client.post(f'/api/doctor/reports/{exam_id}/sign', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert sign.status_code == 200
    assert sign.get_json()['signature']['is_signed'] is True

    vsig = client.get(f'/api/doctor/reports/{exam_id}/verify-signature', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert vsig.status_code == 200
    assert vsig.get_json()['verified'] is True

    # 8. Submit to Hospital + Prevent Duplicate Submission
    sub = client.post(f'/api/doctor/reports/{exam_id}/submit', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert sub.status_code == 200
    assert sub.get_json()['assignment']['report_status'] == 'SUBMITTED'

    dup_sub = client.post(f'/api/doctor/reports/{exam_id}/submit', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert dup_sub.status_code == 409

    # 9. Hospital receives and acknowledges submitted report
    hosp_exams = client.get('/api/hospital/examinations', headers={'Authorization': f"Bearer {hosp_tok}"})
    assert hosp_exams.status_code == 200
    orders = hosp_exams.get_json()['examinations']
    target = next(o for o in orders if o['allocated_report_id'] == alloc_id)
    assert target['doctor_report']['report_status'] == 'SUBMITTED'
    assert target['doctor_report']['is_signed'] is True

    ack = client.post(
        f'/api/hospital/examinations/{alloc_id}/review',
        json={'decision': 'ACKNOWLEDGED', 'comments': 'Accepted into MLC case dossier.'},
        headers={'Authorization': f"Bearer {hosp_tok}"},
    )
    assert ack.status_code == 200

    # Verify custody did NOT falsely move away from Hospital during allocation/review/report submission
    with db_session() as session:
        rep_db = session.query(Report).filter_by(report_id=doctor_env['report_id']).first()
        assert rep_db.current_custodian_id == doctor_env['hospital_login_id']

    # 10. History endpoint filtering
    hist = client.get(f'/api/doctor/history?status=COMPLETED&search={exam_id}', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert hist.status_code == 200
    assert hist.get_json()['count'] == 1


def test_decline_assignment_mandatory_reason(client, doctor_env):
    hosp_tok = make_jwt(doctor_env['hospital_login_id'], 'hospital', 'metro_hosp')
    doc2_tok = make_jwt(doctor_env['doc2_login_id'], 'doctor', 'dr_cuddy')

    alloc = client.post(
        '/api/hospital/allocate-doctor',
        json={'report_id': doctor_env['report_id'], 'doctor_id': doctor_env['doc2_id']},
        headers={'Authorization': f"Bearer {hosp_tok}"},
    )
    alloc_id = alloc.get_json()['allocated_report_id']

    bad = client.post(
        f'/api/doctor/assignments/{alloc_id}/decline',
        json={'reason': 'no'},
        headers={'Authorization': f"Bearer {doc2_tok}"},
    )
    assert bad.status_code == 400

    ok = client.post(
        f'/api/doctor/assignments/{alloc_id}/decline',
        json={'reason': 'Conflict of interest with treating department.'},
        headers={'Authorization': f"Bearer {doc2_tok}"},
    )
    assert ok.status_code == 200
    assert ok.get_json()['assignment']['assignment_status'] == 'CANCELLED'


def test_doctor_custody_receipt_and_hospital_only_return(client, doctor_env):
    """Doctor receives explicit custody transfer, cannot send to lab/police/other hospital, and returns strictly to assigning Hospital."""
    hosp_tok = make_jwt(doctor_env['hospital_login_id'], 'hospital', 'metro_hosp')
    doc1_tok = make_jwt(doctor_env['doc1_login_id'], 'doctor', 'dr_house')
    doc2_tok = make_jwt(doctor_env['doc2_login_id'], 'doctor', 'dr_cuddy')
    rep_id = doctor_env['report_id']

    # Recipients endpoint strictly scopes doctor to assigning Hospital only
    rec = client.get('/api/evidence/recipients', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert rec.status_code == 200
    rdata = rec.get_json()
    assert rdata['labs'] == []
    assert rdata['stations'] == []
    assert len(rdata['hospitals']) == 1
    assert rdata['hospitals'][0]['hospital_id'] == doctor_env['hospital_id']

    # Cannot initiate return before actually holding custody
    no_cust = client.post(f'/api/doctor/custody-return/{rep_id}', headers={'Authorization': f"Bearer {doc1_tok}"})
    assert no_cust.status_code == 403

    # Hospital transfers explicit custody to Doctor 1 via cryptographic handshake
    init = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        json={
            'destination_login_id': doctor_env['doc1_login_id'],
            'destination_station_id': doctor_env['hospital_id'],
            'destination_station_type': 'hospital',
            'notes': 'Transfer biological sample to Dr. House for examination',
        },
        headers={'Authorization': f"Bearer {hosp_tok}"},
    )
    assert init.status_code == 201
    trf = init.get_json()['data']

    # Another doctor cannot see or accept transfer meant for Doctor 1
    doc2_list = client.get('/api/evidence/custody/handshakes', headers={'Authorization': f"Bearer {doc2_tok}"})
    assert doc2_list.status_code == 200
    assert doc2_list.get_json()['count'] == 0

    bad_ack = client.post(
        f"/api/evidence/custody/handshake/{trf['transfer_code']}/acknowledge",
        json={'token': trf['raw_token']},
        headers={'Authorization': f"Bearer {doc2_tok}"},
    )
    assert bad_ack.status_code == 403

    # Doctor 1 acknowledges receipt -> becomes current custodian
    good_ack = client.post(
        f"/api/evidence/custody/handshake/{trf['transfer_code']}/acknowledge",
        json={'token': trf['raw_token']},
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert good_ack.status_code == 200

    # Doctor 1 tries transferring to Lab / Police / Unrelated Hospital -> strictly 403
    to_lab = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        json={
            'destination_login_id': doctor_env['lab_login_id'],
            'destination_station_id': doctor_env['lab_id'],
            'destination_station_type': 'lab',
        },
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert to_lab.status_code == 403

    to_other_hosp = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        json={
            'destination_login_id': doctor_env['other_hosp_login_id'],
            'destination_station_id': doctor_env['other_hosp_id'],
            'destination_station_type': 'hospital',
        },
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert to_other_hosp.status_code == 403

    # Doctor 1 initiates Return Evidence to Assigning Hospital
    ret_init = client.post(
        f'/api/doctor/custody-return/{rep_id}',
        json={'notes': 'Returning specimen after MLC completion'},
        headers={'Authorization': f"Bearer {doc1_tok}"},
    )
    assert ret_init.status_code == 201
    ret_trf = ret_init.get_json()['data']

    # Hospital acknowledges return -> Hospital becomes current custodian again
    hosp_ack = client.post(
        f"/api/evidence/custody/handshake/{ret_trf['transfer_code']}/acknowledge",
        json={'token': ret_trf['raw_token']},
        headers={'Authorization': f"Bearer {hosp_tok}"},
    )
    assert hosp_ack.status_code == 200

    with db_session() as session:
        rep_db = session.query(Report).filter_by(report_id=rep_id).first()
        assert rep_db.current_custodian_id == doctor_env['hospital_login_id']
