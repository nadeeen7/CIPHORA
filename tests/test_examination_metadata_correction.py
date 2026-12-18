"""
CIPHORA Controlled Examination Metadata Correction Test Suite.
Tests verifying:
1. Authorized laboratory metadata correction.
2. Unauthorized user / role rejection (e.g. police).
3. Mandatory correction reason enforcement.
4. Old and new value audit record persistence.
5. Immutable baseline digest protection.
6. Immutable custody and blockchain attributes.
7. Completed examination edit restrictions.
8. Correction history retrieval endpoint.
"""

import pytest
import jwt
import json
from datetime import datetime, timedelta, timezone, date
from app.database import db_session
from app.models import Login, Report, Lab, PoliceStation, Crime, AuditLog
from app.models.examination import ForensicExamination, ExaminationCorrection
from tests.conftest import TEST_SECRET_KEY


def make_test_jwt(login_id: int, role: str, username: str, secret: str = TEST_SECRET_KEY) -> str:
    payload = {
        'login_id': login_id,
        'role': role,
        'user_name': username,
        'exp': datetime.now(timezone.utc) + timedelta(hours=2)
    }
    return jwt.encode(payload, secret, algorithm='HS256')


@pytest.fixture
def correction_test_env(app):
    """Seed test data for examination metadata correction."""
    with db_session() as session:
        examiner = Login(user_name='lab_corr_analyst', password='pw', type='lab', status='approved')
        other_lab = Login(user_name='lab_unauthorized', password='pw', type='lab', status='approved')
        police = Login(user_name='police_corr_user', password='pw', type='police', status='approved')
        session.add_all([examiner, other_lab, police])
        session.flush()

        station = PoliceStation(station_name='Precinct 9', phone_no='111', email_id='p9@test.com', login_id=police.login_id)
        lab1 = Lab(name='Authorized State Forensic Lab', phone_no='222', email_id='lab1@test.com', login_id=examiner.login_id)
        lab2 = Lab(name='Unassigned Regional Lab', phone_no='333', email_id='lab2@test.com', login_id=other_lab.login_id)
        session.add_all([station, lab1, lab2])
        session.flush()

        crime = Crime(
            fir_no='FIR-2026-CORR',
            crime_type='Homicide Investigation',
            station_id=station.station_id,
            date_of_crime=date.today(),
            venue_place='Site A',
            venue_city='Metropolis',
            venue_state='State',
            description='Active investigation.'
        )
        session.add(crime)
        session.flush()

        rep = Report(
            crime_id=crime.crime_id,
            file_name='EV_TEST_EXHIBIT.bin',
            sha256_hash='aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
            status='registered',
            current_custodian_id=examiner.login_id,
            lab_id=lab1.lab_id
        )
        session.add(rep)
        session.flush()

        # In-Progress examination
        active_exam = ForensicExamination(
            examination_id='EXAM-20261110-CORR001',
            report_id=rep.report_id,
            examiner_id=examiner.login_id,
            agency_name='Authorized State Forensic Lab',
            purpose='Initial Raw Image Acquisition',
            methodology='NIST SP 800-86 Guide',
            tool_name='Autopsy',
            tool_version='4.19.3',
            operating_system='Windows 11 x86_64',
            configuration_params=json.dumps({
                'examination_category': 'Digital Forensics',
                'carve_unallocated': False,
                'threads': 2
            }),
            input_sha256='aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
            status='IN_PROGRESS'
        )

        # Completed examination
        completed_exam = ForensicExamination(
            examination_id='EXAM-20261110-COMP002',
            report_id=rep.report_id,
            examiner_id=examiner.login_id,
            agency_name='Authorized State Forensic Lab',
            purpose='Completed Analysis',
            methodology='ISO 17025 Procedure',
            tool_name='FTK Imager',
            tool_version='4.7.1',
            operating_system='Windows 10',
            configuration_params=json.dumps({'examination_category': 'Digital Forensics'}),
            input_sha256='aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
            status='COMPLETED',
            signing_key_id='ED25519-KEY-001',
            signature_hex='abcdef0123456789'
        )

        session.add_all([active_exam, completed_exam])
        session.commit()

        return {
            'examiner_id': examiner.login_id,
            'examiner_name': examiner.user_name,
            'unauth_lab_id': other_lab.login_id,
            'unauth_lab_name': other_lab.user_name,
            'police_id': police.login_id,
            'police_name': police.user_name,
            'active_exam_id': active_exam.examination_id,
            'completed_exam_id': completed_exam.examination_id,
            'baseline_sha256': rep.sha256_hash
        }


def test_authorized_metadata_correction_success(client, correction_test_env):
    """Verify authorized lab analyst can correct metadata with mandatory reason."""
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    payload = {
        'reason': 'Workstation software inventory updated to Autopsy 4.23.1 prior to acquisition run.',
        'tool_version': '4.23.1',
        'purpose': 'Advanced Bit-Stream Ingest & Carving'
    }

    res = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json=payload, headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'examination' in data
    assert data['examination']['tool_version'] == '4.23.1'
    assert data['examination']['purpose'] == 'Advanced Bit-Stream Ingest & Carving'
    assert len(data['changes']) == 2

    # Verify audit records in DB
    with db_session() as session:
        records = session.query(ExaminationCorrection).filter_by(
            examination_id=correction_test_env['active_exam_id']
        ).all()
        assert len(records) == 2
        fields = {r.field_changed: (r.previous_value, r.new_value) for r in records}
        assert 'tool_version' in fields
        assert fields['tool_version'] == ('4.19.3', '4.23.1')
        assert 'purpose' in fields
        assert fields['purpose'] == ('Initial Raw Image Acquisition', 'Advanced Bit-Stream Ingest & Carving')


def test_mandatory_correction_reason_enforced(client, correction_test_env):
    """Verify correction request is rejected when reason is missing or empty."""
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    # 1. Missing reason
    res1 = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json={'tool_version': '4.23.1'}, headers=headers)
    assert res1.status_code == 400
    assert 'reason' in res1.get_json()['error'].lower()

    # 2. Whitespace-only reason
    res2 = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json={'reason': '   ', 'tool_version': '4.23.1'}, headers=headers)
    assert res2.status_code == 400
    assert 'reason' in res2.get_json()['error'].lower()


def test_unauthorized_roles_rejected(client, correction_test_env):
    """Verify non-laboratory users (e.g. police) are rejected with 403."""
    token = make_test_jwt(correction_test_env['police_id'], 'police', correction_test_env['police_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    payload = {
        'reason': 'Police officer attempting metadata edit',
        'tool_version': '4.23.1'
    }
    res = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json=payload, headers=headers)
    assert res.status_code == 403
    assert 'Unauthorized' in res.get_json()['error']


def test_unassigned_laboratory_rejected(client, correction_test_env):
    """Verify an unrelated laboratory cannot edit another lab's examination."""
    token = make_test_jwt(correction_test_env['unauth_lab_id'], 'lab', correction_test_env['unauth_lab_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    payload = {
        'reason': 'Unassigned laboratory attempting metadata edit',
        'tool_version': '4.23.1'
    }
    res = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json=payload, headers=headers)
    assert res.status_code == 403
    assert 'authorized' in res.get_json()['error'].lower()


def test_immutable_hash_and_identifier_protection(client, correction_test_env):
    """Verify attempts to modify input_sha256, report_id, or examination_id are rejected."""
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    # Attempt to alter baseline digest
    payload1 = {
        'reason': 'Malicious attempt to alter baseline digest',
        'input_sha256': '0000000000000000000000000000000000000000000000000000000000000000'
    }
    res1 = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json=payload1, headers=headers)
    assert res1.status_code == 400
    assert 'immutable' in res1.get_json()['error'].lower()

    # Attempt to alter report exhibit binding
    payload2 = {
        'reason': 'Malicious attempt to rebind report exhibit ID',
        'report_id': 9999
    }
    res2 = client.patch(f"/api/examinations/{correction_test_env['active_exam_id']}", json=payload2, headers=headers)
    assert res2.status_code == 400
    assert 'immutable' in res2.get_json()['error'].lower()


def test_completed_examination_locked(client, correction_test_env):
    """Verify completed examinations cannot be edited directly."""
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    payload = {
        'reason': 'Attempting to edit finalized examination',
        'tool_version': '5.0.0'
    }
    res = client.patch(f"/api/examinations/{correction_test_env['completed_exam_id']}", json=payload, headers=headers)
    assert res.status_code == 400
    data = res.get_json()
    assert 'completed' in data['error'].lower() or 'attestation' in data['error'].lower()


def test_correction_history_endpoint(client, correction_test_env):
    """Verify GET /api/examinations/<id>/corrections returns full audit history."""
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    # Apply a correction
    client.patch(
        f"/api/examinations/{correction_test_env['active_exam_id']}",
        json={'reason': 'Operating environment verified on bare metal.', 'operating_system': 'Debian 12 Bookworm (x86_64)'},
        headers=headers
    )

    res = client.get(f"/api/examinations/{correction_test_env['active_exam_id']}/corrections", headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert data['examination_id'] == correction_test_env['active_exam_id']
    assert data['count'] >= 1
    corr = data['corrections'][0]
    assert corr['field_changed'] == 'operating_system'
    assert corr['new_value'] == 'Debian 12 Bookworm (x86_64)'
    assert 'bare metal' in corr['correction_reason']


def test_configuration_params_data_source_added_correction(client, correction_test_env):
    """
    Verify updating examination execution parameters (specifically data_source_added: True)
    persists in configuration_params, creates an immutable audit trail, and keeps input_sha256 intact.
    """
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    # Fetch initial examination configuration
    res_initial = client.get(f"/api/examinations/{correction_test_env['active_exam_id']}", headers=headers)
    assert res_initial.status_code == 200
    initial_exam = res_initial.get_json()['examination']
    orig_sha256 = initial_exam['input_sha256']
    assert initial_exam['status'] == 'IN_PROGRESS'

    # Update configuration_params with data_source_added = True
    new_config = {
        'autopsy_case_created': True,
        'data_source_added': True,
        'evidence_type': 'text_file',
        'examination_category': 'Digital Forensics',
        'examination_type': 'synthetic_sample_validation'
    }
    reason = "Physical verification: Logical files data source ingested into Autopsy with matching SHA-256."

    res_patch = client.patch(
        f"/api/examinations/{correction_test_env['active_exam_id']}",
        json={'reason': reason, 'configuration_params': new_config},
        headers=headers
    )
    assert res_patch.status_code == 200
    patch_data = res_patch.get_json()
    assert patch_data['examination']['configuration_params']['data_source_added'] is True

    # Verify GET reflects the persisted boolean value
    res_get = client.get(f"/api/examinations/{correction_test_env['active_exam_id']}", headers=headers)
    assert res_get.status_code == 200
    retrieved_exam = res_get.get_json()['examination']
    assert retrieved_exam['configuration_params']['data_source_added'] is True
    assert retrieved_exam['status'] == 'IN_PROGRESS'
    assert retrieved_exam['input_sha256'] == orig_sha256

    # Verify audit record in /corrections
    res_corr = client.get(f"/api/examinations/{correction_test_env['active_exam_id']}/corrections", headers=headers)
    assert res_corr.status_code == 200
    corr_list = res_corr.get_json()['corrections']
    config_corrs = [c for c in corr_list if c['field_changed'] == 'configuration_params']
    assert len(config_corrs) == 1
    assert 'data_source_added' in config_corrs[0]['new_value']
    assert 'true' in config_corrs[0]['new_value']
    assert config_corrs[0]['correction_reason'] == reason


def test_document_external_workspace_case_mismatch(client, correction_test_env):
    """
    Verify documenting an external tool workspace mismatch (e.g. Autopsy workspace FIR mismatch)
    records external_workspace_association_status = 'mismatched', discrepancy notes, updates examiner_notes,
    creates immutable audit trail entries, and leaves input_sha256 baseline untouched.
    """
    token = make_test_jwt(correction_test_env['examiner_id'], 'lab', correction_test_env['examiner_name'])
    headers = {'Authorization': f"Bearer {token}", 'Content-Type': 'application/json'}

    mismatch_payload = {
        'reason': 'Forensic audit documentation: Documenting external Autopsy case association mismatch.',
        'examiner_notes': 'Docket Note: Exhibit EV-0061 analyzed in workspace FIR-2026-0151. Hash matches, case mismatched.',
        'configuration_params': {
            'autopsy_case_created': True,
            'data_source_added': True,
            'external_workspace_display_name': 'FIR-2026-0151',
            'external_workspace_case_number': 'FIR-2026-0151',
            'external_workspace_association_status': 'mismatched',
            'external_workspace_discrepancy_note': 'Demonstration exhibit analyzed in local workspace folder FIR-2026-0151'
        }
    }

    res = client.patch(
        f"/api/examinations/{correction_test_env['active_exam_id']}",
        json=mismatch_payload,
        headers=headers
    )
    assert res.status_code == 200
    data = res.get_json()
    cfg = data['examination']['configuration_params']
    assert cfg['external_workspace_association_status'] == 'mismatched'
    assert cfg['external_workspace_display_name'] == 'FIR-2026-0151'
    assert data['examination']['examiner_notes'] == mismatch_payload['examiner_notes']
    assert data['examination']['status'] == 'IN_PROGRESS'

    # Verify audit history
    res_corr = client.get(f"/api/examinations/{correction_test_env['active_exam_id']}/corrections", headers=headers)
    assert res_corr.status_code == 200
    corrs = res_corr.get_json()['corrections']
    fields = [c['field_changed'] for c in corrs]
    assert 'configuration_params' in fields
    assert 'examiner_notes' in fields



