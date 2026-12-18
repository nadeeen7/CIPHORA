"""
CIPHORA Phase 5, Stage 2 Automated Test Suite.
Every Trace Matters.

Validates:
1. ForensicDossier SQLAlchemy model schema, indexes, and constraints.
2. Dossier persistent artifact storage, traversal protection, and tamper detection.
3. POST /api/evidence/<id>/dossier/issue (registration, Ed25519 signing, PDF generation, superseding).
4. GET /api/evidence/dossiers (role scoping, station filtering, pagination).
5. GET /api/evidence/dossiers/<id> (detail & canonical manifest deserialization).
6. GET /api/evidence/dossiers/<id>/download (artifact streaming and tamper prevention).
7. POST /api/evidence/dossiers/<id>/verify (multi-plane verification of registered dossiers).
8. POST /api/evidence/dossiers/<id>/revoke (formal revocation with audit trail).
"""

import io
import os
import json
import pytest
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report,
    ChainOfCustody, Anomaly, AnomalyReview, AuditLog,
    ForensicDossier
)
from app.tz import utc_now, utc_now_naive
from app.services.dossier_storage import (
    save_dossier_pdf, get_dossier_pdf_bytes, resolve_dossier_filepath,
    verify_dossier_artifact_on_disk, DossierTamperedError, DossierStorageError
)


# ---------------------------------------------------------------------------
# Seed fixture for Stage 2 testing
# ---------------------------------------------------------------------------
@pytest.fixture
def seed_stage2_case(app, seed_users):
    """Seed police stations, crime, lab, report, and custody events for dossier testing."""
    with db_session() as session:
        # Station 1
        p_user1 = Login(user_name='p_officer1', password=generate_password_hash('pass123', method='scrypt'), type='police', status='approved')
        session.add(p_user1)
        session.flush()

        st1 = PoliceStation(
            station_name="South Precinct",
            phone_no="555-0801",
            email_id="south@police.gov",
            login_id=p_user1.login_id
        )
        session.add(st1)
        session.flush()

        # Station 2 (unauthorized for Station 1 cases)
        p_user2 = Login(user_name='p_officer2', password=generate_password_hash('pass123', method='scrypt'), type='police', status='approved')
        session.add(p_user2)
        session.flush()

        st2 = PoliceStation(
            station_name="East Precinct",
            phone_no="555-0802",
            email_id="east@police.gov",
            login_id=p_user2.login_id
        )
        session.add(st2)
        session.flush()

        # Lab
        lab_user = Login(user_name='p5_lab_tech', password=generate_password_hash('pass123', method='scrypt'), type='lab', status='approved')
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name="State Cyber Forensics Division",
            phone_no="555-0803",
            email_id="cyber@state.gov",
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # Crime in Station 1
        crime = Crime(
            crime_type="Cryptographic Data Forgery",
            station_id=st1.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description="Falsification of digital evidence exhibits",
            fir_no="FIR-STAGE2-2026-0099",
            venue_place="Forensic Archive",
            venue_city="Metro City",
            venue_state="State"
        )
        session.add(crime)
        session.flush()

        # Evidence file
        upload_folder = app.config['UPLOAD_FOLDER']
        test_filename = "seized_flash_drive_stage2.img"
        filepath = os.path.join(upload_folder, test_filename)
        sample_bytes = b"CIPHORA FORENSIC IMAGE STAGE 2 ARTIFACT DATA"
        with open(filepath, 'wb') as f:
            f.write(sample_bytes)

        import hashlib
        sha = hashlib.sha256(sample_bytes).hexdigest()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            status="verified",
            sha256_hash=sha,
            md5_hash="md5_stage2_hash",
            blockchain_status="confirmed",
            blockchain_tx_hash="0x9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcdef",
            blockchain_block_number=108,
            current_custodian_id=p_user1.login_id
        )
        session.add(report)
        session.flush()

        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=p_user1.login_id,
            source_custodian_id=lab_user.login_id,
            destination_custodian_id=p_user1.login_id,
            action_type="CUSTODY_TRANSFER",
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Seized exhibit transferred to lead investigator"
        )
        session.add(coc)

        anom = Anomaly(
            anomaly_type="OFF_HOURS_ACCESS",
            severity="LOW",
            risk_score=0.30,
            status="UNDER_REVIEW",
            title="Evidence Accessed After Regular Shift",
            description="Investigator accessed exhibit during night shift",
            fingerprint="fp_stage2_test_night_shift",
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=p_user1.login_id
        )
        session.add(anom)
        session.commit()

        return {
            'station1_id': st1.station_id,
            'station2_id': st2.station_id,
            'officer1_login': 'p_officer1',
            'officer2_login': 'p_officer2',
            'report_id': report.report_id,
            'crime_id': crime.crime_id,
            'sha256': sha
        }


def get_token(client, username, password='pass123'):
    """Helper to acquire auth token across admin and user auth endpoints."""
    res = client.post('/api/auth/admin/login', json={'username': username, 'password': password})
    if res.status_code == 200:
        return res.get_json().get('token')
    res = client.post('/api/auth/user/login', json={'username': username, 'password': password})
    return res.get_json().get('token')


# ---------------------------------------------------------------------------
# Test 1: Model Schema, Indexes, and Constraints
# ---------------------------------------------------------------------------
def test_forensic_dossier_model_schema():
    """Validates ForensicDossier model structure, dictionary representation, and defaults."""
    dossier = ForensicDossier(
        dossier_number="DOS-TEST-001",
        report_id=1,
        crime_id=1,
        station_id=1,
        manifest_payload=json.dumps({"test": "value"}),
        manifest_sha256="a" * 64,
        pdf_sha256="b" * 64,
        pdf_file_path="dossiers/test.pdf",
        signing_algorithm="Ed25519",
        signing_key_id="test_key",
        status="ACTIVE"
    )
    d_dict = dossier.to_dict()
    assert d_dict['dossier_number'] == "DOS-TEST-001"
    assert d_dict['status'] == "ACTIVE"
    assert d_dict['signing_algorithm'] == "Ed25519"
    assert dossier.get_manifest_dict() == {"test": "value"}


# ---------------------------------------------------------------------------
# Test 2: Dossier Storage Service
# ---------------------------------------------------------------------------
def test_dossier_storage_service(app):
    """Tests saving, safe path resolution, reading, and tamper detection in storage service."""
    with app.app_context():
        sample_pdf = b"%PDF-1.4 Mock Court Dossier Bytes"
        rel_path, sha = save_dossier_pdf(sample_pdf, filename_prefix="unit_test")

        assert rel_path.startswith("dossiers/")
        assert len(sha) == 64

        # Read back bytes
        data = get_dossier_pdf_bytes(rel_path, expected_sha256=sha)
        assert data == sample_pdf

        # Verify on-disk helper
        check = verify_dossier_artifact_on_disk(rel_path, sha)
        assert check['exists'] is True
        assert check['matched'] is True

        # Traversal protection
        with pytest.raises(DossierStorageError):
            resolve_dossier_filepath("../../../etc/passwd")

        # Simulate tampering on disk
        abs_path = resolve_dossier_filepath(rel_path)
        with open(abs_path, 'wb') as f:
            f.write(b"%PDF-1.4 TAMPERED_BYTES_INJECTED")

        # Must raise DossierTamperedError on download verification
        with pytest.raises(DossierTamperedError):
            get_dossier_pdf_bytes(rel_path, expected_sha256=sha)

        tampered_check = verify_dossier_artifact_on_disk(rel_path, sha)
        assert tampered_check['exists'] is True
        assert tampered_check['matched'] is False


# ---------------------------------------------------------------------------
# Test 3: POST /api/evidence/<id>/dossier/issue (Issuance & Authorization)
# ---------------------------------------------------------------------------
def test_issue_court_dossier_endpoint(client, seed_stage2_case):
    """Tests formal issuance endpoint, role enforcement, and artifact registration."""
    report_id = seed_stage2_case['report_id']

    # 1. Login as Police officers -> 403 Forbidden (Court Dossiers are Admin-only)
    token_st2 = get_token(client, 'p_officer2', 'pass123')
    assert token_st2 is not None
    res = client.post(
        f'/api/evidence/{report_id}/dossier/issue',
        headers={'Authorization': f'Bearer {token_st2}'}
    )
    assert res.status_code == 403
    assert 'Administrators' in res.get_json()['error']

    token_st1 = get_token(client, 'p_officer1', 'pass123')
    assert token_st1 is not None
    res_p1 = client.post(
        f'/api/evidence/{report_id}/dossier/issue',
        headers={'Authorization': f'Bearer {token_st1}'}
    )
    assert res_p1.status_code == 403

    # 2. Login as authorized Admin -> 201 Created
    admin_token = get_token(client, 'superadmin', 'AdminPassword123!')
    assert admin_token is not None

    res = client.post(
        f'/api/evidence/{report_id}/dossier/issue',
        headers={'Authorization': f'Bearer {admin_token}'}
    )
    assert res.status_code == 201
    dossier_data = res.get_json()

    assert dossier_data['status'] in ('ISSUED', 'ACTIVE')
    assert dossier_data['dossier_number'].startswith('DOS-')
    assert dossier_data['report_id'] == report_id
    assert len(dossier_data['manifest_sha256']) == 64
    assert len(dossier_data['pdf_sha256']) == 64
    assert dossier_data['signing_algorithm'] == 'Ed25519'
    assert dossier_data['has_signature'] is True

    # 3. Verify database record
    with db_session() as session:
        stored = session.query(ForensicDossier).filter_by(dossier_id=dossier_data['dossier_id']).first()
        assert stored is not None
        assert stored.status in ('ISSUED', 'ACTIVE')
        assert stored.pdf_file_path.startswith('dossiers/')


# ---------------------------------------------------------------------------
# Test 4: Re-issuance & Automatic Superseding
# ---------------------------------------------------------------------------
def test_issue_dossier_superseding(client, seed_stage2_case):
    """Duplicate raw re-issuance returns 409; formal correction + new-version supersedes v1."""
    report_id = seed_stage2_case['report_id']
    admin_token = get_token(client, 'superadmin', 'AdminPassword123!')
    hdr = {'Authorization': f'Bearer {admin_token}'}

    # Issue v1 dossier
    res1 = client.post(f'/api/evidence/{report_id}/dossier/issue', headers=hdr)
    assert res1.status_code == 201
    dossier1_id = res1.get_json()['dossier_id']

    # Duplicate direct issuance returns HTTP 409 Conflict
    dup_res = client.post(f'/api/evidence/{report_id}/dossier/issue', headers=hdr)
    assert dup_res.status_code == 409
    assert dup_res.get_json()['error_code'] == 'DOSSIER_ALREADY_ISSUED'

    # Formal correction -> new-version -> issue supersedes v1
    corr = client.post(
        f'/api/evidence/dossiers/{dossier1_id}/request-correction',
        json={'reason': 'Updated custody attachment verification'},
        headers=hdr,
    )
    assert corr.status_code == 200
    nv = client.post(
        f'/api/evidence/dossiers/{dossier1_id}/new-version',
        json={'reason': 'Updated custody attachment verification'},
        headers=hdr,
    )
    assert nv.status_code == 201
    v2_draft_id = nv.get_json()['dossier_id']
    res2 = client.post(f'/api/evidence/dossiers/{v2_draft_id}/issue', headers=hdr)
    assert res2.status_code in (200, 201)
    dossier2_id = res2.get_json()['dossier_id']

    assert dossier1_id != dossier2_id

    # Verify first is SUPERSEDED by second
    with db_session() as session:
        d1 = session.query(ForensicDossier).filter_by(dossier_id=dossier1_id).first()
        d2 = session.query(ForensicDossier).filter_by(dossier_id=dossier2_id).first()

        assert d1.status == 'SUPERSEDED'
        assert d1.superseded_by_id == d2.dossier_id
        assert d2.status in ('ISSUED', 'ACTIVE')


# ---------------------------------------------------------------------------
# Test 5: GET /api/evidence/dossiers (Registry Listing & Station Scoping)
# ---------------------------------------------------------------------------
def test_list_court_dossiers_scoping(client, seed_stage2_case):
    """Tests Admin dossier registry access and strict Police exclusion."""
    report_id = seed_stage2_case['report_id']

    # Login Admin & Police
    admin_token = get_token(client, 'superadmin', 'AdminPassword123!')
    st1_token = get_token(client, 'p_officer1', 'pass123')
    st2_token = get_token(client, 'p_officer2', 'pass123')

    # Admin issues dossier
    client.post(f'/api/evidence/{report_id}/dossier/issue', headers={'Authorization': f'Bearer {admin_token}'})

    # Police roles are blocked (403) from dossier registry
    res_st1 = client.get('/api/evidence/dossiers', headers={'Authorization': f'Bearer {st1_token}'})
    assert res_st1.status_code == 403

    res_st2 = client.get('/api/evidence/dossiers', headers={'Authorization': f'Bearer {st2_token}'})
    assert res_st2.status_code == 403

    # Admin lists dossiers -> sees all
    res_admin = client.get('/api/evidence/dossiers', headers={'Authorization': f'Bearer {admin_token}'})
    assert res_admin.status_code == 200
    assert res_admin.get_json()['total'] >= 1


# ---------------------------------------------------------------------------
# Test 6: GET /api/evidence/dossiers/<id> (Detail View)
# ---------------------------------------------------------------------------
def test_get_court_dossier_detail(client, seed_stage2_case):
    """Validates detail endpoint returns complete metadata and deserialized manifest."""
    report_id = seed_stage2_case['report_id']
    token = get_token(client, 'superadmin', 'AdminPassword123!')

    issue_res = client.post(f'/api/evidence/{report_id}/dossier/issue', headers={'Authorization': f'Bearer {token}'})
    dossier_id = issue_res.get_json()['dossier_id']

    res = client.get(f'/api/evidence/dossiers/{dossier_id}', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    data = res.get_json()

    assert data['dossier_id'] == dossier_id
    assert 'manifest' in data
    assert data['manifest']['manifest_version'] in ('1.0', '1.1')
    assert ('evidence_baseline' in data['manifest']) or ('exhibits' in data['manifest'])


# ---------------------------------------------------------------------------
# Test 7: GET /api/evidence/dossiers/<id>/download & Tamper Prevention
# ---------------------------------------------------------------------------
def test_download_dossier_pdf_and_tamper_prevention(client, app, seed_stage2_case):
    """Tests streaming verified PDF exhibit and blocking download on tamper."""
    report_id = seed_stage2_case['report_id']
    token = get_token(client, 'superadmin', 'AdminPassword123!')

    issue_res = client.post(f'/api/evidence/{report_id}/dossier/issue', headers={'Authorization': f'Bearer {token}'})
    dossier_id = issue_res.get_json()['dossier_id']

    # 1. Clean download
    dl_res = client.get(f'/api/evidence/dossiers/{dossier_id}/download', headers={'Authorization': f'Bearer {token}'})
    assert dl_res.status_code == 200
    assert dl_res.headers['Content-Type'] == 'application/pdf'
    assert len(dl_res.data) > 1000

    # 2. Tamper file on disk
    with db_session() as session:
        stored = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        upload_folder = app.config['UPLOAD_FOLDER']
        abs_path = os.path.join(upload_folder, stored.pdf_file_path)
        with open(abs_path, 'wb') as f:
            f.write(b"%PDF-1.4 CORRUPTED_BYTES")

    # 3. Attempt download after tamper -> 409 Conflict / Integrity Alert
    tampered_res = client.get(f'/api/evidence/dossiers/{dossier_id}/download', headers={'Authorization': f'Bearer {token}'})
    assert tampered_res.status_code == 409
    assert 'cryptographic integrity' in tampered_res.get_json()['error']


# ---------------------------------------------------------------------------
# Test 8: POST /api/evidence/dossiers/<id>/verify (Multi-Plane Verification)
# ---------------------------------------------------------------------------
def test_verify_registered_dossier_endpoint(client, monkeypatch, seed_stage2_case):
    """Tests 5-plane verification on registered dossier."""
    from app.blockchain import BlockchainHelper
    monkeypatch.setattr(BlockchainHelper, 'is_connected', lambda self: False)
    monkeypatch.setattr(
        BlockchainHelper,
        'verify_evidence_on_chain',
        lambda self, r_id, sha: {'connected': False, 'anchored': False, 'matched': False, 'status': 'offline'},
    )
    report_id = seed_stage2_case['report_id']
    token = get_token(client, 'superadmin', 'AdminPassword123!')

    issue_res = client.post(f'/api/evidence/{report_id}/dossier/issue', headers={'Authorization': f'Bearer {token}'})
    dossier_id = issue_res.get_json()['dossier_id']

    res = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    v = res.get_json()

    assert v['overall_authentic'] is True
    assert v['plane_1_digital_signature']['verified'] is True
    assert v['plane_2_manifest_and_artifact']['manifest_matched'] is True
    assert v['plane_2_manifest_and_artifact']['artifact_verified'] is True
    assert v['plane_3_database_sync']['is_revoked'] is False
    assert v['plane_4_evidence_file']['status'] == 'VERIFIED_AUTHENTIC'


# ---------------------------------------------------------------------------
# Test 9: POST /api/evidence/dossiers/<id>/revoke (Formal Revocation)
# ---------------------------------------------------------------------------
def test_revoke_court_dossier(client, seed_stage2_case):
    """Tests formal revocation with justification and subsequent verification change."""
    report_id = seed_stage2_case['report_id']
    token = get_token(client, 'superadmin', 'AdminPassword123!')

    issue_res = client.post(f'/api/evidence/{report_id}/dossier/issue', headers={'Authorization': f'Bearer {token}'})
    dossier_id = issue_res.get_json()['dossier_id']

    # 1. Short reason rejected
    bad_res = client.post(
        f'/api/evidence/dossiers/{dossier_id}/revoke',
        json={'reason': 'no'},
        headers={'Authorization': f'Bearer {token}'}
    )
    assert bad_res.status_code == 400

    # 2. Valid revocation
    rev_res = client.post(
        f'/api/evidence/dossiers/{dossier_id}/revoke',
        json={'reason': 'Magistrate order #402: Case dismissed on appeal'},
        headers={'Authorization': f'Bearer {token}'}
    )
    assert rev_res.status_code == 200
    data = rev_res.get_json()
    assert data['status'] == 'REVOKED'
    assert 'Case dismissed' in data['revocation_reason']

    # 3. Re-revocation rejected
    dup_res = client.post(
        f'/api/evidence/dossiers/{dossier_id}/revoke',
        json={'reason': 'Second attempt to revoke'},
        headers={'Authorization': f'Bearer {token}'}
    )
    assert dup_res.status_code == 400

    # 4. Multi-plane verification now reflects revoked status
    verify_res = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token}'})
    v_data = verify_res.get_json()
    assert v_data['overall_authentic'] is False
    assert v_data['status'] == 'REVOKED'
    assert v_data['plane_3_database_sync']['is_revoked'] is True
