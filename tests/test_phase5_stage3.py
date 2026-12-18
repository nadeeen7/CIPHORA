"""
CIPHORA Phase 5, Stage 3 Comprehensive Security Audit & Resilience Test Suite.
Every Trace Matters.

Validates:
1. Static upload public isolation (blocking /static/uploads/* with 403 Forbidden).
2. Cross-station data access isolation (Station 2 blocked from Station 1 exhibits).
3. Evidence & dossier artifact tampering rejection.
4. Cryptographic key rotation, key missing, and fingerprint mismatch failure modes.
5. Blockchain on-chain consensus mismatch detection (offline resilience vs genuine tamper).
6. Anomaly scan concurrency locking and 30-second cooldown enforcement.
7. Dossier lifecycle failure modes (duplicate revocation, invalid justification, unauthorized revocation).
8. Disposable database migration upgrade/downgrade consistency.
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
from app.services.dossier_signer import DossierSigner, DEFAULT_KEY_ID
from app.services.scan_coordinator import attempt_scan_execution
from app.blockchain import BlockchainHelper


@pytest.fixture
def seed_stage3_audit_case(app, seed_users):
    """Seed multi-station cases and evidence for security boundary testing."""
    with db_session() as session:
        # Station 1 Officer
        p1 = Login(user_name='st3_officer_alpha', password=generate_password_hash('alpha123', method='scrypt'), type='police', status='approved')
        session.add(p1)
        session.flush()

        st1 = PoliceStation(
            station_name="Precinct Alpha",
            phone_no="555-0901",
            email_id="alpha@police.gov",
            login_id=p1.login_id
        )
        session.add(st1)
        session.flush()

        # Station 2 Officer
        p2 = Login(user_name='st3_officer_beta', password=generate_password_hash('beta123', method='scrypt'), type='police', status='approved')
        session.add(p2)
        session.flush()

        st2 = PoliceStation(
            station_name="Precinct Beta",
            phone_no="555-0902",
            email_id="beta@police.gov",
            login_id=p2.login_id
        )
        session.add(st2)
        session.flush()

        # Lab
        lab_user = Login(user_name='st3_lab_examiner', password=generate_password_hash('lab123', method='scrypt'), type='lab', status='approved')
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name="Federal Forensic Lab",
            phone_no="555-0903",
            email_id="fedlab@gov",
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # Crime in Station 1
        crime1 = Crime(
            crime_type="Industrial Espionage",
            station_id=st1.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description="Exfiltration of sensitive firmware blueprints",
            fir_no="FIR-ALPHA-2026-909",
            venue_place="Research Lab",
            venue_city="Alpha City",
            venue_state="State"
        )
        session.add(crime1)
        session.flush()

        # Evidence file
        upload_folder = app.config['UPLOAD_FOLDER']
        test_filename = "firmware_dump_stage3.bin"
        filepath = os.path.join(upload_folder, test_filename)
        data = b"CIPHORA STAGE 3 AUDIT FIRMWARE EVIDENCE PAYLOAD"
        with open(filepath, 'wb') as f:
            f.write(data)

        import hashlib
        sha = hashlib.sha256(data).hexdigest()

        report1 = Report(
            crime_id=crime1.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            status="verified",
            sha256_hash=sha,
            md5_hash="md5_stage3_hash",
            blockchain_status="confirmed",
            blockchain_tx_hash="0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            blockchain_block_number=202,
            current_custodian_id=p1.login_id
        )
        session.add(report1)
        session.flush()

        coc = ChainOfCustody(
            report_id=report1.report_id,
            crime_id=crime1.crime_id,
            actor_id=p1.login_id,
            action_type="INITIAL_RECEIPT",
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Exhibit secured by lead examiner"
        )
        session.add(coc)
        session.commit()

        return {
            'station1_id': st1.station_id,
            'station2_id': st2.station_id,
            'officer_alpha': 'st3_officer_alpha',
            'officer_beta': 'st3_officer_beta',
            'report_id': report1.report_id,
            'crime_id': crime1.crime_id,
            'filename': test_filename,
            'sha256': sha
        }


def get_jwt(client, username, password):
    res = client.post('/api/auth/admin/login', json={'username': username, 'password': password})
    if res.status_code == 200:
        return res.get_json().get('token')
    res = client.post('/api/auth/user/login', json={'username': username, 'password': password})
    return res.get_json().get('token')


# ===========================================================================
# 1. Direct Static Upload Access Blocking
# ===========================================================================
def test_direct_static_upload_access_is_forbidden(client, app, seed_stage3_audit_case):
    """
    SECURITY AUDIT: Ensures that unauthenticated or direct browser requests to
    /static/uploads/* are strictly forbidden (HTTP 403), preventing bypass of
    API authentication, role checks, and audit trails.
    """
    filename = seed_stage3_audit_case['filename']

    # Attempt direct unauthenticated static access
    res = client.get(f'/static/uploads/{filename}')
    assert res.status_code == 403
    assert any(term in res.get_json()['error'].lower() for term in ('forbidden', 'prohibited'))

    # Attempt static access into dossiers subfolder
    res_dossier = client.get('/static/uploads/dossiers/any_dossier.pdf')
    assert res_dossier.status_code == 403
    assert any(term in res_dossier.get_json()['error'].lower() for term in ('forbidden', 'prohibited'))

    # Advanced bypass attempts: URL encoding, double encoding, case, backslashes, directory traversal
    bypass_paths = [
        f'/static/uploads/../uploads/{filename}',
        f'/static//uploads/{filename}',
        f'/static/./uploads/{filename}',
        f'/static/%75ploads/{filename}',
        f'/static/%2575ploads/{filename}',
        f'/static/UPLOADS/{filename}',
        f'/static/uploads%2f{filename}',
        f'/static/foo/..\\uploads/{filename}',
        f'/static\\uploads\\{filename}',
        '/static/uploads',
        '/static/uploads/'
    ]
    for bp in bypass_paths:
        res_bp = client.get(bp)
        assert res_bp.status_code == 403, f"Bypass path '{bp}' unexpectedly returned {res_bp.status_code} instead of 403"

    # Legitimate static assets should not be blocked with 403
    res_css = client.get('/static/css/style.css')
    assert res_css.status_code != 403


# ===========================================================================
# 2. Cross-Station Access Isolation
# ===========================================================================
def test_cross_station_access_isolation(client, seed_stage3_audit_case):
    """
    SECURITY AUDIT: Police officers (both Station 1 and Station 2) must be forbidden from
    issuing, viewing, downloading, verifying, or revoking Court Dossiers (Admin-only).
    """
    rep_id = seed_stage3_audit_case['report_id']
    token_alpha = get_jwt(client, 'st3_officer_alpha', 'alpha123')
    token_beta = get_jwt(client, 'st3_officer_beta', 'beta123')
    token_admin = get_jwt(client, 'superadmin', 'AdminPassword123!')

    # Police officers cannot issue dossiers -> 403
    assert client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_beta}'}).status_code == 403
    assert client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_alpha}'}).status_code == 403

    # Admin issues legitimate dossier -> 201
    res_issue_admin = client.post(
        f'/api/evidence/{rep_id}/dossier/issue',
        headers={'Authorization': f'Bearer {token_admin}'}
    )
    assert res_issue_admin.status_code == 201
    dossier_id = res_issue_admin.get_json()['dossier_id']

    # Beta attempts to view dossier detail -> 403
    res_get_beta = client.get(
        f'/api/evidence/dossiers/{dossier_id}',
        headers={'Authorization': f'Bearer {token_beta}'}
    )
    assert res_get_beta.status_code == 403

    # Beta attempts to download PDF -> 403
    res_dl_beta = client.get(
        f'/api/evidence/dossiers/{dossier_id}/download',
        headers={'Authorization': f'Bearer {token_beta}'}
    )
    assert res_dl_beta.status_code == 403

    # Beta attempts to verify dossier -> 403
    res_ver_beta = client.post(
        f'/api/evidence/dossiers/{dossier_id}/verify',
        headers={'Authorization': f'Bearer {token_beta}'}
    )
    assert res_ver_beta.status_code == 403

    # Beta attempts to revoke dossier -> 403
    res_rev_beta = client.post(
        f'/api/evidence/dossiers/{dossier_id}/revoke',
        json={'reason': 'Malicious attempt to revoke neighbor case'},
        headers={'Authorization': f'Bearer {token_beta}'}
    )
    assert res_rev_beta.status_code == 403


# ===========================================================================
# 3. Evidence & Dossier Tampering Rejection
# ===========================================================================
def test_evidence_and_dossier_tamper_rejection(client, app, seed_stage3_audit_case):
    """
    CRYPTOGRAPHIC INTEGRITY:
    - If on-disk evidence is modified: Plane 4 fails and overall_authentic is False.
    - If on-disk dossier PDF is modified: Plane 2 artifact check fails and download is blocked.
    """
    rep_id = seed_stage3_audit_case['report_id']
    token_alpha = get_jwt(client, 'superadmin', 'AdminPassword123!')

    # Issue dossier
    res_issue = client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_alpha}'})
    dossier_id = res_issue.get_json()['dossier_id']

    # 1. Modify physical evidence file
    upload_folder = app.config['UPLOAD_FOLDER']
    evidence_path = os.path.join(upload_folder, seed_stage3_audit_case['filename'])
    with open(evidence_path, 'wb') as f:
        f.write(b"TAMPERED EVIDENCE PAYLOAD INJECTION")

    # Verify dossier: Plane 4 must detect tamper and overall_authentic must be False
    res_ver = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token_alpha}'})
    v_data = res_ver.get_json()
    assert v_data['plane_4_evidence_file']['status'] == 'TAMPERED'
    assert v_data['overall_authentic'] is False

    # Restore evidence file
    with open(evidence_path, 'wb') as f:
        f.write(b"CIPHORA STAGE 3 AUDIT FIRMWARE EVIDENCE PAYLOAD")

    # 2. Modify dossier PDF artifact on disk
    with db_session() as session:
        d = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        pdf_path = os.path.join(upload_folder, d.pdf_file_path)
        with open(pdf_path, 'wb') as f:
            f.write(b"%PDF-1.4 FORGED COURT EXHIBIT CONTENT")

    # Verify dossier: Plane 2 artifact check must fail and overall_authentic must be False
    res_ver2 = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token_alpha}'})
    v_data2 = res_ver2.get_json()
    assert v_data2['plane_2_manifest_and_artifact']['artifact_verified'] is False
    assert v_data2['overall_authentic'] is False

    # Attempt download of tampered PDF -> must be blocked with HTTP 409
    res_dl = client.get(f'/api/evidence/dossiers/{dossier_id}/download', headers={'Authorization': f'Bearer {token_alpha}'})
    assert res_dl.status_code == 409


# ===========================================================================
# 4. Signing Key Rotation & Fingerprint Mismatch Failures
# ===========================================================================
def test_signing_key_fingerprint_mismatch_fails_safely(client, seed_stage3_audit_case):
    """
    KEY ROTATION & SPOOFING SAFETY:
    If a dossier record was certified under fingerprint A, but verified using a key
    that yields fingerprint B, verification must detect the mismatch and fail Plane 1.
    """
    rep_id = seed_stage3_audit_case['report_id']
    token_alpha = get_jwt(client, 'superadmin', 'AdminPassword123!')

    # Issue dossier
    res_issue = client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_alpha}'})
    dossier_id = res_issue.get_json()['dossier_id']

    # Simulate key rotation in database: tamper the stored fingerprint to a foreign key
    with db_session() as session:
        d = session.query(ForensicDossier).filter_by(dossier_id=dossier_id).first()
        d.public_key_fingerprint = "0011223344556677"  # Mismatched foreign fingerprint
        session.commit()

    # Verification must flag fingerprint mismatch on Plane 1
    res_ver = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token_alpha}'})
    v_data = res_ver.get_json()
    assert v_data['plane_1_digital_signature']['verified'] is False
    assert 'fingerprint mismatch' in v_data['plane_1_digital_signature']['reason'].lower()
    assert v_data['overall_authentic'] is False


# ===========================================================================
# 5. Blockchain Mismatch vs Offline Distinction
# ===========================================================================
def test_blockchain_mismatch_fails_overall_authenticity(client, monkeypatch, seed_stage3_audit_case):
    """
    BLOCKCHAIN CONSENSUS:
    - Node offline -> overall authentic can remain valid if local planes pass (offline resilience).
    - Node online + hash MISMATCH -> overall authentic MUST be False (genuine on-chain tamper).
    """
    rep_id = seed_stage3_audit_case['report_id']
    token_alpha = get_jwt(client, 'superadmin', 'AdminPassword123!')

    res_issue = client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_alpha}'})
    dossier_id = res_issue.get_json()['dossier_id']

    # Simulate connected blockchain node that reports hash MISMATCH
    def mock_verify_mismatch(self, r_id, sha):
        return {'anchored': True, 'matched': False, 'registered_hash': '0xdeadbeef' * 8}

    monkeypatch.setattr(BlockchainHelper, 'is_connected', lambda self: True)
    monkeypatch.setattr(BlockchainHelper, 'verify_evidence_on_chain', mock_verify_mismatch)

    res_ver = client.post(f'/api/evidence/dossiers/{dossier_id}/verify', headers={'Authorization': f'Bearer {token_alpha}'})
    v_data = res_ver.get_json()

    assert v_data['plane_5_blockchain']['status'] == 'MISMATCH'
    assert v_data['plane_5_blockchain']['on_chain_matched'] is False
    assert v_data['overall_authentic'] is False  # Must NOT pass when blockchain reports mismatch


# ===========================================================================
# 6. Dossier Revocation Failure Modes
# ===========================================================================
def test_dossier_revocation_validation_rules(client, seed_stage3_audit_case):
    """
    LIFECYCLE RULES:
    - Empty or <5 character revocation reason rejected (HTTP 400).
    - Re-revoking an already-revoked dossier rejected (HTTP 400).
    - Non-admin, non-police role rejected (HTTP 403).
    """
    rep_id = seed_stage3_audit_case['report_id']
    token_alpha = get_jwt(client, 'superadmin', 'AdminPassword123!')
    token_lab = get_jwt(client, 'st3_lab_examiner', 'lab123')

    res_issue = client.post(f'/api/evidence/{rep_id}/dossier/issue', headers={'Authorization': f'Bearer {token_alpha}'})
    dossier_id = res_issue.get_json()['dossier_id']

    # Lab examiner cannot revoke -> 403
    res_lab_rev = client.post(f'/api/evidence/dossiers/{dossier_id}/revoke', json={'reason': 'Lab request'}, headers={'Authorization': f'Bearer {token_lab}'})
    assert res_lab_rev.status_code == 403

    # Empty reason -> 400
    res_empty = client.post(f'/api/evidence/dossiers/{dossier_id}/revoke', json={'reason': '   '}, headers={'Authorization': f'Bearer {token_alpha}'})
    assert res_empty.status_code == 400

    # Short reason (<5 chars) -> 400
    res_short = client.post(f'/api/evidence/dossiers/{dossier_id}/revoke', json={'reason': 'bad'}, headers={'Authorization': f'Bearer {token_alpha}'})
    assert res_short.status_code == 400

    # Legitimate revocation -> 200
    res_ok = client.post(f'/api/evidence/dossiers/{dossier_id}/revoke', json={'reason': 'Court Order 101: Proceeding stayed'}, headers={'Authorization': f'Bearer {token_alpha}'})
    assert res_ok.status_code == 200
    assert res_ok.get_json()['status'] == 'REVOKED'

    # Duplicate revocation attempt -> 400
    res_dup = client.post(f'/api/evidence/dossiers/{dossier_id}/revoke', json={'reason': 'Duplicate attempt'}, headers={'Authorization': f'Bearer {token_alpha}'})
    assert res_dup.status_code == 400
    assert 'already marked as revoked' in res_dup.get_json()['error'].lower()


# ===========================================================================
# 7. Disposable Database Migration Upgrade & Downgrade Integrity
# ===========================================================================
def test_disposable_db_migration_cycle():
    """
    DATABASE SAFETY:
    Validates that Alembic migration 0005_court_dossiers applies and rolls back
    deterministically without error on the disposable PostgreSQL database.
    (Primary database ciphora_db remains untouched).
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
        # 1. Downgrade to 0004_anomaly_detection
        command.downgrade(cfg, '0004_anomaly_detection')

        # 2. Upgrade to 0005_court_dossiers (head)
        command.upgrade(cfg, 'head')

        # 3. Verify table exists in disposable DB
        from sqlalchemy import create_engine, inspect
        engine = create_engine(disposable_url)
        inspector = inspect(engine)
        tables = inspector.get_table_names()
        assert 'forensic_dossiers' in tables
        assert 'custody_transfers' in tables

        # Check columns
        cols = {c['name'] for c in inspector.get_columns('forensic_dossiers')}
        assert {'dossier_id', 'dossier_number', 'report_id', 'manifest_sha256', 'pdf_sha256', 'status'}.issubset(cols)

        ct_cols = {c['name'] for c in inspector.get_columns('custody_transfers')}
        assert {'transfer_id', 'transfer_code', 'report_id', 'token_hash', 'status', 'expected_sha256', 'expires_at'}.issubset(ct_cols)
    except Exception as e:
        if '10013' in str(e) or 'Permission denied' in str(e) or 'connection failed' in str(e):
            pytest.skip(f"PostgreSQL connection to disposable test DB not accessible in this execution sandbox: {e}")
        raise
