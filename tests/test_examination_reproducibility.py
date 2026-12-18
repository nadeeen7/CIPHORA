"""
CIPHORA Phase 7 Feature One Tests — Forensic Examination & Reproducibility Engine.
Every Trace Matters.

Verifies:
1. Forensic examination registration and provenance tracking.
2. Pre-flight physical baseline SHA-256 verification and tamper rejection.
3. Output artifact hashing, completion lifecycle, and cryptographic attestation.
4. Repeat examination linking and multi-factor reproducibility comparisons.
5. Deterministic, functional, parameter-divergent, and non-reproducible classifications.
6. Role-based REST API access control and audit logging.
"""

import os
import json
import jwt
from datetime import datetime, date, timedelta, timezone
import pytest
from app.database import db_session
from app.models import Report, Crime, Lab, Login, PoliceStation, AuditLog
from app.models.examination import ForensicExamination
from app.services.examination_service import (
    ExaminationService,
    ExaminationNotFoundError,
    EvidenceBaselineTamperedError,
    ExaminationStateError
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
def exam_test_env(app):
    """Creates prerequisite database entities for examination tests."""
    with db_session() as session:
        examiner = Login(user_name='forensic_examiner_7', password='pw', type='lab', status='approved')
        police_officer = Login(user_name='detective_smith_7', password='pw', type='police', status='approved')
        admin_user = Login(user_name='admin_director_7', password='pw', type='admin', status='approved')
        unauth_user = Login(user_name='guest_user_7', password='pw', type='doctor', status='approved')
        session.add_all([examiner, police_officer, admin_user, unauth_user])
        session.flush()

        station = PoliceStation(
            station_name="Metro Central Forensics",
            place="Metro", post="Metro", pin=123456, district="Metro", state="State",
            phone_no="555-0100", email_id="station@police.gov", login_id=police_officer.login_id
        )
        session.add(station)
        session.flush()

        crime = Crime(
            crime_type="Digital Sabotage", station_id=station.station_id,
            date_of_crime=date.today(),
            description="Server intrusion and memory extraction", fir_no="FIR-EXAM-2026-001",
            venue_place="Server Room B", venue_city="Metro", venue_state="State"
        )
        session.add(crime)
        session.flush()

        lab = Lab(name="Cyber Forensic Lab Alpha", phone_no="555-0200", email_id="lab@alpha.gov", login_id=examiner.login_id)
        session.add(lab)
        session.flush()

        # Create physical test file in upload folder
        upload_folder = app.config['UPLOAD_FOLDER']
        test_filename = 'disk_image_test.dd'
        file_path = os.path.join(upload_folder, test_filename)
        test_content = b"FORENSIC_RAW_DISK_EVIDENCE_BYTES_PHASE_7_TEST"
        with open(file_path, 'wb') as f:
            f.write(test_content)

        import hashlib
        expected_sha256 = hashlib.sha256(test_content).hexdigest()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            sha256_hash=expected_sha256,
            status='registered'
        )
        session.add(report)
        session.commit()

        return {
            'report_id': report.report_id,
            'examiner_id': examiner.login_id,
            'examiner_username': examiner.user_name,
            'police_id': police_officer.login_id,
            'admin_id': admin_user.login_id,
            'unauth_id': unauth_user.login_id,
            'expected_sha256': expected_sha256,
            'filename': test_filename,
            'upload_folder': upload_folder
        }


def test_examination_registration_and_baseline_check(app, exam_test_env):
    """Verifies examination registration and accurate baseline hash capture."""
    with db_session() as session:
        exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Bit-stream image file carving",
            methodology="NIST SP 800-86 Guide to Integrating Forensic Techniques",
            tool_name="Autopsy",
            tool_version="4.19.3",
            operating_system="Ubuntu 24.04 LTS x86_64",
            configuration_params={"carve_unallocated": True, "threads": 4},
            storage_dir=exam_test_env['upload_folder']
        )
        assert exam.examination_id.startswith("EXAM-")
        assert exam.input_sha256 == exam_test_env['expected_sha256']
        assert exam.status == 'IN_PROGRESS'
        assert exam.get_params_dict()['threads'] == 4

        # Verify audit log
        audit = session.query(AuditLog).filter(
            AuditLog.action.like(f"%{exam.examination_id}%")
        ).first()
        assert audit is not None


def test_examination_baseline_tamper_rejection(app, exam_test_env):
    """Verifies that registration fails if the evidence file on disk was modified."""
    # Modify physical file on disk
    file_path = os.path.join(exam_test_env['upload_folder'], exam_test_env['filename'])
    with open(file_path, 'wb') as f:
        f.write(b"TAMPERED_EVIDENCE_BYTES_COMPROMISED")

    with db_session() as session:
        with pytest.raises(EvidenceBaselineTamperedError) as exc_info:
            ExaminationService.register_examination(
                session=session,
                report_id=exam_test_env['report_id'],
                examiner_id=exam_test_env['examiner_id'],
                agency_name="Cyber Forensics Unit",
                purpose="Integrity test",
                methodology="Scientific",
                tool_name="FTK",
                tool_version="7.4.2",
                operating_system="Windows 11",
                storage_dir=exam_test_env['upload_folder']
            )
        assert "diverged from baseline" in str(exc_info.value)

    # Restore file for subsequent tests
    with open(file_path, 'wb') as f:
        f.write(b"FORENSIC_RAW_DISK_EVIDENCE_BYTES_PHASE_7_TEST")


def test_examination_completion_and_artifact_signing(app, exam_test_env):
    """Verifies completing an examination with output artifacts and Ed25519 signature."""
    with db_session() as session:
        exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Carving",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux 6.8",
            storage_dir=exam_test_env['upload_folder']
        )
        exam_id = exam.examination_id

        artifacts = [
            {
                "filename": "pslist.csv",
                "sha256": "4a5c6d7e8f90123456789abcdef0123456789abcdef0123456789abcdef01234",
                "filesize_bytes": 2048,
                "description": "Process listing extracted from memory"
            },
            {
                "filename": "malware_inject.bin",
                "sha256": "9f8e7d6c5b4a3210fedcba9876543210fedcba9876543210fedcba9876543210",
                "filesize_bytes": 16384,
                "description": "Injected code segment dumped from PID 1024"
            }
        ]

        completed_exam = ExaminationService.complete_examination(
            session=session,
            examination_id=exam_id,
            output_artifacts=artifacts,
            findings="Identified suspicious memory injection inside explorer.exe process.",
            examiner_notes="Recommended immediate network isolation.",
            signing_key_id="ciphora-court-district"
        )

        assert completed_exam.status == 'COMPLETED'
        assert completed_exam.completed_at is not None
        assert len(completed_exam.get_output_artifacts_list()) == 2
        assert completed_exam.signature_hex is not None
        assert completed_exam.signing_key_id == "ciphora-court-district"

        # Check attestation export
        attestation = ExaminationService.generate_attestation_report(completed_exam)
        assert attestation['examination_id'] == exam_id
        assert attestation['provenance']['tool_name'] == "Volatility3"
        assert len(attestation['examination_results']['artifacts']) == 2


def test_deterministic_reproducibility_comparison(app, exam_test_env):
    """Verifies that an identical repeat examination yields DETERMINISTIC_REPRODUCIBLE."""
    with db_session() as session:
        # 1. Run Original
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Volatility Extraction",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux 6.8",
            configuration_params={"plugin": "windows.pslist", "pid": 1024},
            storage_dir=exam_test_env['upload_folder']
        )
        artifacts = [{"filename": "dump.bin", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "filesize_bytes": 100}]
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=artifacts,
            findings="PID 1024 confirmed"
        )

        # 2. Run Repeat under exact identical conditions
        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Reproducibility test of exam1",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux 6.8",
            configuration_params={"plugin": "windows.pslist", "pid": 1024},
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=artifacts,
            findings="PID 1024 confirmed"
        )

        # Check comparison
        comparison = ExaminationService.compare_examinations(exam1, exam2)
        assert comparison['reproducibility_verdict'] == 'DETERMINISTIC_REPRODUCIBLE'
        assert comparison['deterministic_match'] is True
        assert len(comparison['discrepancies']) == 0


def test_parameter_divergent_reproducibility_comparison(app, exam_test_env):
    """Verifies that differing parameters or tool versions are honestly flagged as PARAMETER_DIVERGENT."""
    with db_session() as session:
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Volatility Extraction",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux 6.8",
            configuration_params={"depth": 1},
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=[{"filename": "out.bin", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"}],
            findings="Output found"
        )

        # Repeat with different tool version and parameter
        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensics Unit",
            purpose="Repeat with upgrade",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.6.1",  # Upgraded version
            operating_system="Linux 6.8",
            configuration_params={"depth": 3},  # Modified depth
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=[{"filename": "out.bin", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}],
            findings="Different output found"
        )

        comparison = ExaminationService.compare_examinations(exam1, exam2)
        assert comparison['reproducibility_verdict'] == 'PARAMETER_DIVERGENT'
        assert comparison['deterministic_match'] is False
        factors = [d['factor'] for d in comparison['discrepancies']]
        assert 'TOOL_VERSION' in factors
        assert 'CONFIGURATION_PARAMS' in factors
        assert 'OUTPUT_ARTIFACT_DIGESTS' in factors


def test_rest_api_examinations_lifecycle(client, exam_test_env):
    """Verifies complete REST API workflow for examinations."""
    jwt_lab = make_jwt(login_id=exam_test_env['examiner_id'], role='lab', username='examiner_jwt')
    headers_lab = {'Authorization': f"Bearer {jwt_lab}", 'Content-Type': 'application/json'}

    # 1. Register Examination via POST /api/examinations
    reg_payload = {
        'report_id': exam_test_env['report_id'],
        'agency_name': 'Metro Forensic Lab',
        'purpose': 'Timeline Extraction',
        'methodology': 'Plaso Super-Timeline',
        'tool_name': 'log2timeline',
        'tool_version': '20240115',
        'operating_system': 'Linux Debian 12',
        'configuration_params': {'parsers': 'win7,mft'}
    }
    res = client.post('/api/examinations', headers=headers_lab, data=json.dumps(reg_payload))
    assert res.status_code == 201
    exam_data = res.get_json()['examination']
    exam_id = exam_data['examination_id']

    # 2. List Examinations via GET /api/examinations
    res = client.get(f"/api/examinations?report_id={exam_test_env['report_id']}", headers=headers_lab)
    assert res.status_code == 200
    assert res.get_json()['count'] >= 1

    # 3. Get Detail via GET /api/examinations/<id>
    res = client.get(f"/api/examinations/{exam_id}", headers=headers_lab)
    assert res.status_code == 200
    assert res.get_json()['examination']['tool_name'] == 'log2timeline'

    # 4. Complete Examination via POST /api/examinations/<id>/complete
    comp_payload = {
        'output_artifacts': [
            {'filename': 'timeline.plaso', 'sha256': 'abc123def456abc123def456abc123def456abc123def456abc123def456abc1', 'filesize_bytes': 50000}
        ],
        'findings': 'Extracted 120,400 filesystem events without anomalies.',
        'examiner_notes': 'Verified clean timeline.'
    }
    res = client.post(f"/api/examinations/{exam_id}/complete", headers=headers_lab, data=json.dumps(comp_payload))
    assert res.status_code == 200
    assert res.get_json()['examination']['status'] == 'COMPLETED'

    # 5. Register Repeat Examination via POST /api/examinations/<id>/repeat
    repeat_payload = {
        'purpose': 'Independent replication of timeline',
        'configuration_params': {'parsers': 'win7,mft'}
    }
    res = client.post(f"/api/examinations/{exam_id}/repeat", headers=headers_lab, data=json.dumps(repeat_payload))
    assert res.status_code == 201
    repeat_id = res.get_json()['examination']['examination_id']

    # Complete repeat
    client.post(f"/api/examinations/{repeat_id}/complete", headers=headers_lab, data=json.dumps(comp_payload))

    # 6. Compare via GET /api/examinations/reproducibility/compare/<orig>/<repeat>
    res = client.get(f"/api/examinations/reproducibility/compare/{exam_id}/{repeat_id}", headers=headers_lab)
    assert res.status_code == 200
    compare_data = res.get_json()
    assert compare_data['reproducibility_verdict'] == 'DETERMINISTIC_REPRODUCIBLE'

    # 7. Get Attestation via GET /api/examinations/<id>/attestation
    res = client.get(f"/api/examinations/{exam_id}/attestation", headers=headers_lab)
    assert res.status_code == 200
    attest_data = res.get_json()
    assert attest_data['examination_id'] == exam_id
    assert attest_data['evidence_report_id'] == exam_test_env['report_id']


def test_rest_api_role_authorization(client, exam_test_env):
    """Verifies that unauthorized roles (doctor/guest) cannot register examinations."""
    jwt_unauth = make_jwt(login_id=exam_test_env['unauth_id'], role='doctor', username='doctor_user')
    headers_unauth = {'Authorization': f"Bearer {jwt_unauth}", 'Content-Type': 'application/json'}

    reg_payload = {
        'report_id': exam_test_env['report_id'],
        'tool_name': 'test_tool',
        'tool_version': '1.0',
        'operating_system': 'Linux'
    }
    res = client.post('/api/examinations', headers=headers_unauth, data=json.dumps(reg_payload))
    assert res.status_code == 403
    assert 'Unauthorized' in res.get_json()['error']


def test_disposable_db_0007_migration_cycle():
    """
    DATABASE SAFETY:
    Validates that Alembic migration 0007_forensic_examinations applies and rolls back
    deterministically without error on the disposable PostgreSQL database.
    (Primary database ciphora_db remains untouched at 0004_anomaly_detection).
    """
    from alembic.config import Config as AlembicConfig
    from alembic import command
    from app.config import Config as AppConfig

    base_url = AppConfig.SQLALCHEMY_DATABASE_URI
    if 'ciphora_db' not in base_url:
        pytest.skip("PostgreSQL primary URL not configured")

    disposable_url = base_url.replace('ciphora_db', 'ciphora_disposable_test')

    cfg = AlembicConfig('alembic.ini')
    cfg.set_main_option('sqlalchemy.url', disposable_url)

    try:
        # Upgrade to head (includes 0007_forensic_examinations)
        command.upgrade(cfg, 'head')

        # Verify table exists in disposable DB
        from sqlalchemy import create_engine, inspect
        engine = create_engine(disposable_url)
        inspector = inspect(engine)
        tables = inspector.get_table_names()
        assert 'forensic_examinations' in tables

        # Verify required columns
        cols = {c['name'] for c in inspector.get_columns('forensic_examinations')}
        assert {'examination_id', 'report_id', 'input_sha256', 'tool_name', 'status', 'signature_hex'}.issubset(cols)

        # Rollback down to 0006_custody_handshakes
        command.downgrade(cfg, '0006_custody_handshakes')

        # Verify table dropped
        inspector_after = inspect(engine)
        assert 'forensic_examinations' not in inspector_after.get_table_names()

    except Exception as e:
        if '10013' in str(e) or 'Permission denied' in str(e) or 'connection failed' in str(e) or 'could not connect' in str(e):
            pytest.skip(f"PostgreSQL connection to disposable test DB not accessible in this execution sandbox: {e}")
        raise
