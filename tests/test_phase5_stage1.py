"""
CIPHORA Phase 5, Stage 1 Automated Test Suite.
Every Trace Matters.

Validates:
1. Anomaly scan concurrency protection & 30-second cooldown enforcement.
2. Safe UTC datetime modernization, naive/aware comparisons & boundary handling.
3. Canonical JSON manifest serialization, Unicode NFC normalization, and SHA-256 digest determinism.
4. Ed25519 digital signing, public key fingerprinting, and signature verification.
5. Forensic PDF court dossier generation, escaping, safe headers, and role authorization.
6. Multi-plane verification gateway.
"""

import io
import os
import json
import pytest
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash
from app.database import db_session
from app.models import (
    Login, PoliceStation, Hospital, Lab, Crime, Report,
    ChainOfCustody, Anomaly, AnomalyReview, AuditLog
)
from app.tz import utc_now, utc_now_naive, ensure_utc_iso, ensure_aware_utc, ensure_naive_utc
from app.services.manifest_generator import (
    build_canonical_manifest, serialize_canonical_manifest, normalize_unicode
)
from app.services.dossier_signer import DossierSigner, DEFAULT_KEY_ID
from app.services.dossier_pdf import generate_dossier_pdf, safe_text
from app.services.scan_coordinator import attempt_scan_execution


# ---------------------------------------------------------------------------
# Fixture for seeded case and evidence
# ---------------------------------------------------------------------------
@pytest.fixture
def seed_forensic_case(app, seed_users):
    """Seed a full case hierarchy: Station, Crime, Lab, Report, Custody, Anomaly."""
    with db_session() as session:
        # Get users
        admin = session.query(Login).filter_by(user_name='superadmin').first()

        # Station 1
        police_user = Login(user_name='station1_officer', password=generate_password_hash('pw', method='scrypt'), type='police', status='approved')
        session.add(police_user)
        session.flush()

        station1 = PoliceStation(
            station_name="Metro Central Police",
            phone_no="555-0100",
            email_id="central@police.gov",
            login_id=police_user.login_id
        )
        session.add(station1)
        session.flush()

        # Station 2 (for cross-station testing)
        police_user2 = Login(user_name='station2_officer', password=generate_password_hash('pw', method='scrypt'), type='police', status='approved')
        session.add(police_user2)
        session.flush()

        station2 = PoliceStation(
            station_name="North District Police",
            phone_no="555-0200",
            email_id="north@police.gov",
            login_id=police_user2.login_id
        )
        session.add(station2)
        session.flush()

        # Lab
        lab_user = Login(user_name='lab_examiner', password=generate_password_hash('pw', method='scrypt'), type='lab', status='approved')
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name="State Cyber Forensic Lab",
            phone_no="555-0300",
            email_id="cyberlab@state.gov",
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # Crime in Station 1
        crime = Crime(
            crime_type="Forensic Tampering Investigation",
            station_id=station1.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description="Unauthorized data modification test case",
            fir_no="FIR-2026-TEST-0042",
            venue_place="Cyber Cell",
            venue_city="Metro",
            venue_state="State"
        )
        session.add(crime)
        session.flush()

        # Evidence file
        test_sha = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"
        test_filename = "memory_dump_test.raw"
        upload_folder = app.config['UPLOAD_FOLDER']
        filepath = os.path.join(upload_folder, test_filename)
        with open(filepath, 'wb') as f:
            f.write(b"CIPHORA FORENSIC EVIDENCE DUMP TEST DATA 2026")

        import hashlib
        actual_sha = hashlib.sha256(b"CIPHORA FORENSIC EVIDENCE DUMP TEST DATA 2026").hexdigest()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            status="verified",
            sha256_hash=actual_sha,
            md5_hash="test_md5_hash",
            blockchain_status="confirmed",
            blockchain_tx_hash="0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            blockchain_block_number=42,
            current_custodian_id=police_user.login_id
        )
        session.add(report)
        session.flush()

        # Custody event
        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=police_user.login_id,
            action_type="CREATION",
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Initial evidence acquisition"
        )
        session.add(coc)

        # Anomaly with review
        anom = Anomaly(
            anomaly_type="RAPID_DOWNLOAD",
            severity="MEDIUM",
            risk_score=0.65,
            status="FALSE_POSITIVE",
            title="Download Velocity Spike",
            description="Rapid download during forensic extraction",
            fingerprint="test_fingerprint_hash_1234",
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=police_user.login_id
        )
        session.add(anom)
        session.flush()

        rev = AnomalyReview(
            anomaly_id=anom.anomaly_id,
            reviewer_id=admin.login_id,
            reviewer_name="superadmin",
            previous_status="OPEN",
            new_status="FALSE_POSITIVE",
            review_notes="Authorized bulk extraction for magistrate hearing"
        )
        session.add(rev)
        session.commit()

        return {
            'report_id': report.report_id,
            'crime_id': crime.crime_id,
            'station1_id': station1.station_id,
            'station2_id': station2.station_id,
            'police_login_id': police_user.login_id,
            'police2_login_id': police_user2.login_id,
            'admin_login_id': admin.login_id,
            'sha256': actual_sha,
            'filename': test_filename
        }


def get_token(client, username, password='AdminPassword123!'):
    """Helper to acquire auth token."""
    res = client.post('/api/auth/admin/login', json={'username': username, 'password': password})
    if res.status_code == 200:
        return res.get_json().get('token')
    # Try user login
    res = client.post('/api/auth/user/login', json={'username': username, 'password': password})
    return res.get_json().get('token')


# ===========================================================================
# 1. UTC Datetime Modernization Tests
# ===========================================================================
def test_utc_timezone_utilities():
    """Verify UTC aware and naive helpers, formatting, and conversion."""
    now_aware = utc_now()
    assert now_aware.tzinfo is not None
    assert now_aware.tzinfo == timezone.utc

    now_naive = utc_now_naive()
    assert now_naive.tzinfo is None

    # Serialization must end in Z (seconds or microseconds precision)
    iso_str = ensure_utc_iso(now_aware)
    assert iso_str.endswith('Z')
    assert len(iso_str) in (20, 27)  # YYYY-MM-DDTHH:MM:SSZ or .ffffffZ

    # Conversion round-trip
    converted_aware = ensure_aware_utc(now_naive)
    assert converted_aware.tzinfo == timezone.utc
    assert converted_aware.hour == now_naive.hour

    converted_naive = ensure_naive_utc(now_aware)
    assert converted_naive.tzinfo is None


def test_utc_naive_aware_compatibility_across_boundaries():
    """Ensure aware and naive datetimes can be normalized without comparison exceptions."""
    dt_naive = datetime(2026, 12, 31, 23, 59, 59)
    dt_aware = datetime(2027, 1, 1, 0, 0, 1, tzinfo=timezone.utc)

    # Comparing naive and aware directly raises TypeError in Python
    with pytest.raises(TypeError):
        _ = dt_naive < dt_aware

    # Using our helpers guarantees safe comparison
    assert ensure_aware_utc(dt_naive) < dt_aware
    assert dt_naive < ensure_naive_utc(dt_aware)


# ===========================================================================
# 2. Canonical Manifest Determinism & SHA-256 Digest Tests
# ===========================================================================
def test_canonical_manifest_determinism_and_nfc():
    """Verify identical manifest payload produces identical bytes regardless of key insertion order."""
    case_meta = {'fir_no': 'FIR/2026/01', 'crime_id': 1, 'crime_type': 'H\u0061\u0301ck'}  # 'Háck' decomposed
    baseline = {'report_id': 10, 'file_name': 'test.raw', 'sha256_hash': 'ABCD1234'}
    custody = [
        {'custody_id': 2, 'event_timestamp': '2026-10-31T12:00:00Z', 'action_type': 'RELINQUISH'},
        {'custody_id': 1, 'event_timestamp': '2026-10-31T11:00:00Z', 'action_type': 'CREATION'}
    ]
    bc_info = {'status': 'confirmed', 'tx_hash': '0x123', 'block_number': 5}
    anomalies = [{'anomaly_id': 1, 'anomaly_type': 'OFF_HOURS', 'risk_score': 0.70}]

    m1 = build_canonical_manifest(10, baseline, case_meta, custody, bc_info, anomalies, "officer_1", "2026-10-31T12:00:00Z")
    m2 = build_canonical_manifest(10, baseline, case_meta, list(reversed(custody)), bc_info, anomalies, "officer_1", "2026-10-31T12:00:00Z")

    json1, bytes1, sha1 = serialize_canonical_manifest(m1)
    json2, bytes2, sha2 = serialize_canonical_manifest(m2)

    # Must be 100% identical in JSON string, byte representation, and SHA-256 digest
    assert json1 == json2
    assert bytes1 == bytes2
    assert sha1 == sha2
    assert m1['manifest_version'] == "1.0"
    # Ensure custody events are sorted by timestamp and custody_id
    assert m1['custody_ledger'][0]['custody_id'] == 1
    assert m1['custody_ledger'][1]['custody_id'] == 2


def test_manifest_tamper_detection():
    """Modifying any field changes the calculated SHA-256 digest."""
    case_meta = {'fir_no': 'FIR-01', 'crime_id': 1}
    baseline = {'report_id': 5, 'file_name': 'evidence.bin', 'sha256_hash': 'aabbcc'}
    m1 = build_canonical_manifest(5, baseline, case_meta, [], {}, [], "user1", "2026-10-31T10:00:00Z")
    _, _, sha1 = serialize_canonical_manifest(m1)

    # Tamper with file name
    m2 = build_canonical_manifest(5, {'report_id': 5, 'file_name': 'evidence_altered.bin', 'sha256_hash': 'aabbcc'}, case_meta, [], {}, [], "user1", "2026-10-31T10:00:00Z")
    _, _, sha2 = serialize_canonical_manifest(m2)

    assert sha1 != sha2


# ===========================================================================
# 3. Ed25519 Digital Signing & Verification Tests
# ===========================================================================
def test_ed25519_sign_and_verify():
    """Verify Ed25519 signature creation, verification, and tampering rejection."""
    signer = DossierSigner()
    assert signer.is_configured
    assert signer.key_id == DEFAULT_KEY_ID

    fingerprint = signer.get_key_fingerprint()
    assert len(fingerprint) == 16

    data = b"CIPHORA CANONICAL MANIFEST TEST BYTES"
    sig_meta = signer.sign_manifest_bytes(data)

    assert sig_meta['is_signed'] is True
    assert sig_meta['algorithm'] == 'Ed25519'
    assert len(sig_meta['signature_hex']) == 128  # 64 bytes = 128 hex chars

    # Verify authentic
    pub_bytes = signer.get_public_key_bytes()
    is_valid, msg = DossierSigner.verify_signature(data, sig_meta['signature_hex'], pub_bytes)
    assert is_valid is True

    # Tampered data must fail
    tampered_data = b"CIPHORA CANONICAL MANIFEST TEST BYTES (MODIFIED)"
    is_valid_tampered, _ = DossierSigner.verify_signature(tampered_data, sig_meta['signature_hex'], pub_bytes)
    assert is_valid_tampered is False

    # Corrupt signature must fail
    corrupt_sig = sig_meta['signature_hex'][:-4] + "ffff"
    is_valid_corrupt, _ = DossierSigner.verify_signature(data, corrupt_sig, pub_bytes)
    assert is_valid_corrupt is False


def test_ed25519_public_key_endpoint(client):
    """Verify GET /api/evidence/dossier/public-key returns expected PEM and fingerprint."""
    res = client.get('/api/evidence/dossier/public-key')
    assert res.status_code == 200
    data = res.get_json()
    assert data['algorithm'] == 'Ed25519'
    assert 'public_key_pem' in data
    assert 'BEGIN PUBLIC KEY' in data['public_key_pem']
    assert len(data['fingerprint']) == 16


# ===========================================================================
# 4. Anomaly Scan Concurrency & Cooldown Tests
# ===========================================================================
def test_scan_cooldown_enforcement(app, client, seed_forensic_case):
    """Assert rapid repeated scans are rate-limited with HTTP 429 and Retry-After header."""
    admin_token = get_token(client, 'superadmin')
    headers = {'Authorization': f'Bearer {admin_token}'}

    # 1. First scan should succeed
    res1 = client.post('/api/anomalies/scan', headers=headers)
    assert res1.status_code == 200
    assert res1.get_json()['status'] == 'SUCCESS'

    # 2. Immediate second scan must trigger 30s cooldown
    res2 = client.post('/api/anomalies/scan', headers=headers)
    assert res2.status_code == 429
    assert res2.get_json()['status'] == 'COOLDOWN_ACTIVE'
    assert 'Retry-After' in res2.headers
    retry_sec = int(res2.headers['Retry-After'])
    assert 1 <= retry_sec <= 30


def test_scan_concurrency_lock_and_error_cleanup(app):
    """Verify lock blocks concurrent executions and safely releases on error."""
    with db_session() as session:
        # Define a mock scan that raises an exception
        def failing_scan(sess, station_id=None):
            raise ValueError("Simulated scan engine failure")

        # Must return 500 but release lock
        body, code, _ = attempt_scan_execution(
            session=session,
            user_id=1,
            station_id=None,
            ip_address="127.0.0.1",
            run_scan_fn=failing_scan,
            cooldown_seconds=0  # bypass cooldown for test
        )
        assert code == 500
        assert body['status'] == 'EXECUTION_ERROR'

        # Next scan should NOT be blocked by an unreleased lock
        def working_scan(sess, station_id=None):
            return {'total_anomalies_detected': 0}

        body2, code2, _ = attempt_scan_execution(
            session=session,
            user_id=1,
            station_id=None,
            ip_address="127.0.0.1",
            run_scan_fn=working_scan,
            cooldown_seconds=0
        )
        assert code2 == 200
        assert body2['status'] == 'SUCCESS'


# ===========================================================================
# 5. Forensic Court Dossier Generation & Security Tests
# ===========================================================================
def test_dossier_pdf_generation(seed_forensic_case):
    """Verify ReportLab PDF generation renders valid PDF bytes and includes key sections."""
    case_meta = {'fir_no': 'FIR-2026-TEST-0042', 'crime_id': 1, 'crime_type': 'Homicide', 'station_name': 'Central Police'}
    baseline = {'report_id': 1, 'file_name': '<script>alert(1)</script>file.raw', 'sha256_hash': 'abcdef1234567890'}
    coc = [{'custody_id': 1, 'action_type': 'CREATION', 'event_timestamp': '2026-10-31T10:00:00Z', 'notes': 'Acquired from scene'}]
    bc = {'status': 'confirmed', 'tx_hash': '0x123', 'block_number': 10}
    anom = [{'anomaly_id': 1, 'anomaly_type': 'RAPID_DOWNLOAD', 'severity': 'HIGH', 'risk_score': 0.85, 'status': 'RESOLVED', 'detected_at': '2026-10-31T09:00:00Z', 'reviews': []}]

    manifest = build_canonical_manifest(1, baseline, case_meta, coc, bc, anom, "officer_test", "2026-10-31T12:00:00Z")
    _, canonical_bytes, sha = serialize_canonical_manifest(manifest)
    signer = DossierSigner()
    sig_meta = signer.sign_manifest_bytes(canonical_bytes)

    pdf_bytes = generate_dossier_pdf(manifest, sha, sig_meta, {'file_verified': True})

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b'%PDF-')  # Valid PDF header
    assert len(pdf_bytes) > 2000

    # Ensure XSS injection was escaped
    escaped = safe_text('<script>alert(1)</script>')
    assert '&lt;script&gt;' in escaped


def test_dossier_api_endpoints_and_authorization(client, seed_forensic_case):
    """Test GET /api/evidence/<id>/dossier with PDF and JSON formats, and station scoping."""
    report_id = seed_forensic_case['report_id']
    admin_token = get_token(client, 'superadmin')
    admin_headers = {'Authorization': f'Bearer {admin_token}'}

    # 1. Admin generates JSON manifest
    res_json = client.get(f'/api/evidence/{report_id}/dossier?format=json', headers=admin_headers)
    assert res_json.status_code == 200
    data = res_json.get_json()
    assert 'manifest' in data
    assert 'manifest_sha256' in data
    assert 'signature' in data
    assert data['signature']['is_signed'] is True
    assert data['disk_verification']['file_verified'] is True

    # 2. Admin generates PDF exhibit
    res_pdf = client.get(f'/api/evidence/{report_id}/dossier?format=pdf', headers=admin_headers)
    assert res_pdf.status_code == 200
    assert res_pdf.headers['Content-Type'] == 'application/pdf'
    assert 'attachment' in res_pdf.headers['Content-Disposition']
    assert 'X-Dossier-Manifest-SHA256' in res_pdf.headers
    assert res_pdf.data.startswith(b'%PDF-')

    # 3. Unauthorized station officer access denied (Station 2 trying to access Station 1 crime)
    station2_token = get_token(client, 'station2_officer', password='pw')
    station2_headers = {'Authorization': f'Bearer {station2_token}'}
    res_unauth = client.get(f'/api/evidence/{report_id}/dossier', headers=station2_headers)
    assert res_unauth.status_code == 403


def test_multi_plane_dossier_verification_endpoint(client, monkeypatch, seed_forensic_case):
    """Test POST /api/evidence/<id>/dossier/verify-manifest verifies all 5 planes."""
    from app.blockchain import BlockchainHelper
    monkeypatch.setattr(BlockchainHelper, 'is_connected', lambda self: False)
    monkeypatch.setattr(
        BlockchainHelper,
        'verify_evidence_on_chain',
        lambda self, r_id, sha: {'connected': False, 'anchored': False, 'matched': False, 'status': 'offline'},
    )
    report_id = seed_forensic_case['report_id']
    admin_token = get_token(client, 'superadmin')
    headers = {'Authorization': f'Bearer {admin_token}'}

    # 1. Fetch valid manifest and signature
    res = client.get(f'/api/evidence/{report_id}/dossier?format=json', headers=headers)
    assert res.status_code == 200
    payload = res.get_json()

    manifest = payload['manifest']
    sig_hex = payload['signature']['signature_hex']
    sha = payload['manifest_sha256']

    # 2. Verify authentic manifest
    verify_res = client.post(
        f'/api/evidence/{report_id}/dossier/verify-manifest',
        headers=headers,
        json={
            'manifest': manifest,
            'signature_hex': sig_hex,
            'manifest_sha256': sha
        }
    )
    assert verify_res.status_code == 200
    vdata = verify_res.get_json()
    print("VDATA IS:", json.dumps(vdata, indent=2))
    assert vdata['overall_authentic'] is True
    assert vdata['plane_1_digital_signature']['verified'] is True
    assert vdata['plane_2_manifest_digest']['matched'] is True
    assert vdata['plane_3_database_sync']['status'] == 'STATE_IDENTICAL'
    assert vdata['plane_4_evidence_file']['status'] == 'VERIFIED_AUTHENTIC'

    # 3. Tampered manifest fails signature verification
    tampered_manifest = dict(manifest)
    tampered_manifest['case_metadata']['fir_no'] = 'FORGED-FIR-NO'
    verify_tampered = client.post(
        f'/api/evidence/{report_id}/dossier/verify-manifest',
        headers=headers,
        json={
            'manifest': tampered_manifest,
            'signature_hex': sig_hex,
            'manifest_sha256': sha
        }
    )
    assert verify_tampered.status_code == 200
    vt_data = verify_tampered.get_json()
    assert vt_data['overall_authentic'] is False
    assert vt_data['plane_1_digital_signature']['verified'] is False
    assert vt_data['plane_2_manifest_digest']['matched'] is False
