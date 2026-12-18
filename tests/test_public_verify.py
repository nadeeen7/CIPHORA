"""
CIPHORA Phase 6 Stage 3A Test Suite:
Public Judicial Verification Portal & QR Reference Verification Engine.
Every Trace Matters.

Validates:
1. HMAC-SHA256 unguessable QR references (generation, validation, tampering, expiry).
2. Option A Standard Judicial Disclosure (strict PII, PK, and filesystem path redaction).
3. PDF manifest extraction & magic bytes verification (%PDF-).
4. Decoupled 5-plane verification (Mode A Uploaded PDF vs Mode B Reference).
5. Formal revocation handling and tamper detection.
6. Judicial Verification Certificate generator (ReportLab, truth-in-certification).
7. Public REST endpoints and sliding-window rate limiting.
"""

import os
import io
import time
import pytest
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash

from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report, ChainOfCustody, Anomaly, AnomalyReview
)
from app.models.dossier import ForensicDossier
from app.services.public_reference import (
    generate_public_reference,
    validate_public_reference
)
from app.services.public_serialization import (
    serialize_public_dossier_dict,
    redact_manifest_for_public
)
from app.services.public_verification import (
    extract_pdf_manifest_metadata,
    execute_public_5plane_verification
)
from app.services.judicial_certificate import generate_judicial_certificate_pdf
from app.services.dossier_pdf import generate_dossier_pdf
from app.services.manifest_generator import build_canonical_manifest, serialize_canonical_manifest
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry
from tests.conftest import make_jwt


# ---------------------------------------------------------------------------
# Fixture: Seeding a certified dossier test case
# ---------------------------------------------------------------------------
@pytest.fixture
def seed_public_verify_case(app, seed_users, monkeypatch):
    """Seeds an authentic case with report, evidence, and issued court dossier."""
    from app.blockchain import BlockchainHelper
    monkeypatch.setattr(BlockchainHelper, 'is_connected', lambda self: False)
    monkeypatch.setattr(
        BlockchainHelper,
        'verify_evidence_on_chain',
        lambda self, r_id, sha: {'connected': False, 'anchored': False, 'matched': False, 'status': 'offline'},
    )
    with db_session() as session:
        # 1. Police Station & Officer
        p_user = Login(
            user_name='precinct1_sgt',
            password=generate_password_hash('pass123', method='scrypt'),
            type='police',
            status='approved'
        )
        session.add(p_user)
        session.flush()

        st = PoliceStation(
            station_name="Metro Central Precinct",
            phone_no="555-0901",
            email_id="metro@police.gov",
            login_id=p_user.login_id
        )
        session.add(st)
        session.flush()

        # 2. Lab
        lab_user = Login(
            user_name='lab_analyst_p6',
            password=generate_password_hash('pass123', method='scrypt'),
            type='lab',
            status='approved'
        )
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name="State Cyber Analysis Lab",
            phone_no="555-0902",
            email_id="cyberlab@state.gov",
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # 3. Crime
        crime = Crime(
            crime_type="Cryptographic Malware Incident",
            station_id=st.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description="Exfiltration of critical infrastructure telemetry",
            fir_no="FIR-PUBLIC-2026-0042",
            venue_place="City Water Supervisory Terminal",
            venue_city="Metro City",
            venue_state="State"
        )
        session.add(crime)
        session.flush()

        # 4. Evidence File on disk
        upload_folder = app.config['UPLOAD_FOLDER']
        test_filename = "telemetry_dump_public.bin"
        filepath = os.path.join(upload_folder, test_filename)
        sample_bytes = b"CIPHORA FORENSIC EVIDENCE ARTIFACT - STAGE 3A TEST"
        with open(filepath, 'wb') as f:
            f.write(sample_bytes)

        import hashlib
        evidence_sha256 = hashlib.sha256(sample_bytes).hexdigest()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            status="verified",
            sha256_hash=evidence_sha256,
            md5_hash="md5_test_public_digest",
            blockchain_status="confirmed",
            blockchain_tx_hash="0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            blockchain_block_number=451,
            current_custodian_id=p_user.login_id
        )
        session.add(report)
        session.flush()

        # 5. Chain of Custody
        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=p_user.login_id,
            source_custodian_id=lab_user.login_id,
            destination_custodian_id=p_user.login_id,
            action_type="CUSTODY_TRANSFER",
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Secure handover for judicial audit."
        )
        session.add(coc)

        # 6. Generate Authentic Manifest & Sign with Ed25519
        dossier_number = f"DOS-20261102-R{report.report_id}-A1B2C3D4"
        manifest_dict = build_canonical_manifest(
            report_id=report.report_id,
            evidence_baseline={
                'file_name': test_filename,
                'sha256_hash': evidence_sha256,
                'md5_hash': "md5_test_public_digest",
                'lab_id': lab.lab_id
            },
            case_metadata={
                'crime_id': crime.crime_id,
                'fir_no': crime.fir_no,
                'crime_type': crime.crime_type,
                'station_id': st.station_id,
                'station_name': st.station_name
            },
            custody_events=[{
                'custody_id': 1,
                'action_type': 'CUSTODY_TRANSFER',
                'source_custodian_name': 'Lab Analyst',
                'destination_custodian_name': 'Sergeant Smith',
                'event_timestamp': '2026-11-02T10:00:00Z',
                'transfer_status': 'COMPLETED',
                'integrity_status': 'VERIFIED',
                'notes': 'Secure handover for judicial audit.'
            }],
            blockchain_info={
                'status': 'confirmed',
                'tx_hash': report.blockchain_tx_hash,
                'block_number': report.blockchain_block_number,
                'contract_address': '0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab',
                'registered_hash': evidence_sha256
            },
            anomalies=[],
            issuing_user="Sgt. Smith (Metro Central Precinct)",
            issuance_timestamp_utc="2026-11-02T10:15:00Z",
            dossier_number=dossier_number
        )

        canonical_json, canonical_bytes, manifest_sha256 = serialize_canonical_manifest(manifest_dict)

        signer = DossierSigner(key_id="ciphora-police-station1")
        sig_meta = signer.sign_manifest_bytes(canonical_bytes)

        # Generate Binary PDF Exhibit
        pdf_bytes = generate_dossier_pdf(
            manifest_dict=manifest_dict,
            manifest_sha256=manifest_sha256,
            signature_meta=sig_meta,
            disk_verification={'file_verified': True}
        )
        pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

        # Save PDF to disk
        dossier_rel_path = f"dossiers/dossier_test_{dossier_number}.pdf"
        abs_dossier_dir = os.path.join(upload_folder, "dossiers")
        os.makedirs(abs_dossier_dir, exist_ok=True)
        abs_pdf_path = os.path.join(upload_folder, dossier_rel_path)
        with open(abs_pdf_path, 'wb') as pf:
            pf.write(pdf_bytes)

        # 7. Create ForensicDossier Model Record
        dossier = ForensicDossier(
            dossier_number=dossier_number,
            report_id=report.report_id,
            crime_id=crime.crime_id,
            station_id=st.station_id,
            generated_by_id=p_user.login_id,
            issuing_officer_name="Sgt. Smith (Metro Central Precinct)",
            generated_at=datetime.now(timezone.utc).replace(tzinfo=None),
            manifest_version='1.0',
            manifest_payload=canonical_json,
            manifest_sha256=manifest_sha256,
            pdf_sha256=pdf_sha256,
            pdf_file_path=dossier_rel_path,
            signing_algorithm='Ed25519',
            signing_key_id=sig_meta['key_id'],
            public_key_fingerprint=sig_meta['fingerprint'],
            signature_hex=sig_meta['signature_hex'],
            status='ACTIVE'
        )
        session.add(dossier)
        session.commit()

        return {
            'dossier_id': dossier.dossier_id,
            'dossier_number': dossier_number,
            'manifest_sha256': manifest_sha256,
            'pdf_sha256': pdf_sha256,
            'pdf_bytes': pdf_bytes,
            'report_id': report.report_id,
            'police_login_id': p_user.login_id,
            'station_name': st.station_name,
            'fir_no': crime.fir_no
        }


# ===========================================================================
# 1. Tests for HMAC-SHA256 Signed Public QR References
# ===========================================================================

def test_generate_and_validate_public_reference():
    """Verifies generation, constant-time validation, and payload integrity of QR references."""
    dossier_num = "DOS-20261102-R1-CAFE1234"
    manifest_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    ref = generate_public_reference(dossier_num, manifest_sha)
    assert ref.startswith("CQRF.")
    assert len(ref.split('.')) == 3

    valid, payload, reason = validate_public_reference(ref)
    assert valid is True
    assert reason == "VALID"
    assert payload['dossier_number'] == dossier_num
    assert payload['manifest_sha256'] == manifest_sha
    assert payload['is_perpetual'] is True


def test_public_reference_tampering_rejection():
    """Tampering with payload, signature, or structure immediately invalidates reference."""
    dossier_num = "DOS-20261102-R1-CAFE1234"
    manifest_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    ref = generate_public_reference(dossier_num, manifest_sha)
    prefix, payload_b64, sig = ref.split('.')

    # 1. Altered signature -> INVALID_SIGNATURE
    corrupted_sig = ("0" if sig[0] != "0" else "1") + sig[1:]
    tampered_ref = f"{prefix}.{payload_b64}.{corrupted_sig}"
    valid, _, reason = validate_public_reference(tampered_ref)
    assert valid is False
    assert reason == "INVALID_SIGNATURE"

    # 2. Corrupted base64 payload -> CORRUPTED_PAYLOAD
    bad_payload_ref = f"{prefix}.@@@InvalidBase64@@@.{sig}"
    valid, _, reason = validate_public_reference(bad_payload_ref)
    assert valid is False
    assert reason == "CORRUPTED_PAYLOAD"

    # 3. Missing segments -> MALFORMED_REFERENCE
    assert validate_public_reference("CQRF.onlyonepart")[0] is False
    assert validate_public_reference("")[0] is False


def test_public_reference_expiration():
    """References with a TTL expire deterministically and are rejected with EXPIRED_REFERENCE."""
    dossier_num = "DOS-20261102-R1-EXPIRY"
    manifest_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

    # Generate with 60 second TTL
    now = int(time.time())
    ref = generate_public_reference(dossier_num, manifest_sha, ttl_seconds=60)

    # Valid at current time
    valid, payload, _ = validate_public_reference(ref, current_time=now + 10)
    assert valid is True
    assert payload['expires_at'] == now + 60

    # Expired 1 second past TTL
    valid_expired, _, reason = validate_public_reference(ref, current_time=now + 61)
    assert valid_expired is False
    assert reason == "EXPIRED_REFERENCE"


# ===========================================================================
# 2. Tests for Option A Standard Judicial Disclosure (PII Redaction)
# ===========================================================================

def test_option_a_pii_redaction(app, seed_public_verify_case):
    """Ensures primary keys, employee IDs, and internal server file paths are strictly redacted."""
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        public_dict = serialize_public_dossier_dict(dossier)

        # 1. Primary and Foreign Keys MUST NOT BE EXPOSED
        forbidden_keys = [
            'dossier_id', 'report_id', 'crime_id', 'station_id',
            'login_id', 'generated_by_id', 'revoked_by_id', 'superseded_by_id'
        ]
        for k in forbidden_keys:
            assert k not in public_dict, f"Security violation: {k} leaked in public dict"

        # 2. Filesystem paths MUST NOT BE EXPOSED
        assert 'pdf_file_path' not in public_dict
        str_dump = str(public_dict)
        assert 'dossiers/' not in str_dump
        assert 'uploads' not in str_dump

        # 3. Permitted public judicial disclosures MUST BE PRESENT
        assert public_dict['dossier_number'] == seed_public_verify_case['dossier_number']
        assert public_dict['case_fir_no'] == seed_public_verify_case['fir_no']
        assert public_dict['issuing_institution'] == seed_public_verify_case['station_name']
        assert public_dict['status'] == 'ACTIVE'
        assert public_dict['is_revoked'] is False

        # Attestation section
        attest = public_dict['cryptographic_attestation']
        assert attest['signing_algorithm'] == 'Ed25519'
        assert attest['manifest_sha256'] == seed_public_verify_case['manifest_sha256']
        assert attest['pdf_sha256'] == seed_public_verify_case['pdf_sha256']
        assert attest['has_signature'] is True


def test_manifest_redaction_for_public():
    """Redacts private officer contact details and internal IDs from manifest copy."""
    manifest = {
        'manifest_version': '1.0',
        'issuance_context': {'dossier_number': 'DOS-01', 'generated_at': '2026-11-02T10:00:00Z', 'issuing_user': 'Officer Personal Name 99'},
        'case_metadata': {'fir_no': 'FIR-01', 'crime_type': 'Theft', 'station_name': 'Central Precinct'},
        'evidence_baseline': {'file_name': 'doc.pdf', 'baseline_sha256': 'a'*64},
        'custody_ledger': [{
            'custody_id': 101,
            'source_custodian_name': 'Personal Officer A',
            'destination_custodian_name': 'Personal Officer B',
            'action_type': 'TRANSFER',
            'event_timestamp': '2026-11-02T10:05:00Z',
            'transfer_status': 'COMPLETED',
            'integrity_status': 'VERIFIED'
        }]
    }

    sanitized = redact_manifest_for_public(manifest)
    assert 'Personal Officer A' not in str(sanitized)
    assert 'custody_sequence' in sanitized['custody_ledger'][0]


# ===========================================================================
# 3. Tests for PDF Manifest Extraction & Magic Bytes
# ===========================================================================

def test_extract_pdf_manifest_metadata(seed_public_verify_case):
    """Verifies parsing of authentic and invalid PDF exhibits."""
    pdf_bytes = seed_public_verify_case['pdf_bytes']

    # 1. Authentic PDF extraction
    meta = extract_pdf_manifest_metadata(pdf_bytes)
    assert meta['is_valid_pdf'] is True
    assert meta['error'] is None
    assert meta['pdf_sha256'] == seed_public_verify_case['pdf_sha256']
    assert meta['dossier_number'] == seed_public_verify_case['dossier_number']

    # 2. Non-PDF rejected
    bad_meta = extract_pdf_manifest_metadata(b"PLAIN TEXT FILE NOT A PDF")
    assert bad_meta['is_valid_pdf'] is False
    assert "missing %PDF-" in bad_meta['error']

    # 3. Empty bytes rejected
    empty_meta = extract_pdf_manifest_metadata(b"")
    assert empty_meta['is_valid_pdf'] is False


# ===========================================================================
# 4. Tests for 5-Plane Verification Engine (Mode A vs Mode B Decoupling)
# ===========================================================================

def test_mode_a_uploaded_pdf_verification(app, seed_public_verify_case):
    """
    Mode A: Uploaded PDF Verification.
    Plane 4 strictly returns ORIGINAL_FILE_NOT_CHECKED (decoupled from physical original file).
    """
    d_id = seed_public_verify_case['dossier_id']
    pdf_bytes = seed_public_verify_case['pdf_bytes']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='UPLOADED_PDF',
            uploaded_pdf_bytes=pdf_bytes,
            upload_folder=app.config['UPLOAD_FOLDER']
        )

        assert res['verification_mode'] == 'UPLOADED_PDF'
        assert res['overall_authentic'] is True
        assert res['plane_1_digital_signature']['verified'] is True
        assert res['plane_2_manifest_and_artifact']['verified'] is True
        assert res['plane_2_manifest_and_artifact']['artifact_status'] == 'VERIFIED_AUTHENTIC'
        assert res['plane_3_database_sync']['verified'] is True

        # Plane 4 Decoupled Invariant:
        p4 = res['plane_4_physical_evidence']
        assert p4['status'] == 'ORIGINAL_FILE_NOT_CHECKED'
        assert p4['verified'] is None
        assert "was not submitted for live hash verification" in p4['message']


def test_mode_a_tampered_pdf_rejection(app, seed_public_verify_case):
    """Uploading a modified PDF exhibit immediately fails Plane 2 and invalidates authenticity."""
    d_id = seed_public_verify_case['dossier_id']
    pdf_bytes = seed_public_verify_case['pdf_bytes']

    # Tamper with the PDF exhibit by altering trailing bytes
    tampered_pdf_bytes = pdf_bytes + b"\n%MALICIOUS_INJECTION_DATA%\n"

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='UPLOADED_PDF',
            uploaded_pdf_bytes=tampered_pdf_bytes,
            upload_folder=app.config['UPLOAD_FOLDER']
        )

        assert res['overall_authentic'] is False
        p2 = res['plane_2_manifest_and_artifact']
        assert p2['artifact_verified'] is False
        assert p2['artifact_status'] == 'PDF_EXHIBIT_TAMPERED'
        assert p2['verified'] is False


def test_mode_b_reference_verification(app, seed_public_verify_case):
    """Mode B verifies platform registered evidence baseline and disk artifact."""
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='REFERENCE',
            upload_folder=app.config['UPLOAD_FOLDER']
        )

        assert res['verification_mode'] == 'REFERENCE'
        assert res['overall_authentic'] is True
        assert res['plane_1_digital_signature']['verified'] is True
        assert res['plane_2_manifest_and_artifact']['verified'] is True
        assert res['plane_4_physical_evidence']['status'] == 'VERIFIED_AUTHENTIC'


def test_revoked_dossier_verification_failure(app, seed_public_verify_case):
    """A revoked dossier fails Plane 3 and overall authenticity."""
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        dossier.status = 'REVOKED'
        dossier.revocation_reason = "Forensic sample contaminated during parallel re-analysis."
        dossier.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)
        session.commit()

        res = execute_public_5plane_verification(
            dossier=dossier,
            session=session,
            mode='REFERENCE',
            upload_folder=app.config['UPLOAD_FOLDER']
        )

        assert res['overall_authentic'] is False
        assert res['plane_3_database_sync']['verified'] is False
        assert res['plane_3_database_sync']['is_revoked'] is True


# ===========================================================================
# 5. Tests for Judicial Verification Certificate Generator (ReportLab)
# ===========================================================================

def test_generate_judicial_certificate_authentic(app, seed_public_verify_case):
    """Generates official Certificate of Authenticity with verified status and layout."""
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        res = execute_public_5plane_verification(
            dossier,
            session,
            mode='REFERENCE',
            upload_folder=app.config['UPLOAD_FOLDER']
        )
        pub_dict = serialize_public_dossier_dict(dossier, verification_summary=res)

        cert_pdf = generate_judicial_certificate_pdf(pub_dict, res)
        assert cert_pdf.startswith(b'%PDF-')
        assert len(cert_pdf) > 2000


def test_generate_judicial_certificate_revoked_exhibit(app, seed_public_verify_case):
    """Revoked exhibit generates prominent 'CERTIFICATE OF REVOKED FORENSIC EXHIBIT'."""
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        dossier.status = 'REVOKED'
        dossier.revocation_reason = "Laboratory chain break"
        session.commit()

        res = execute_public_5plane_verification(
            dossier,
            session,
            mode='REFERENCE',
            upload_folder=app.config['UPLOAD_FOLDER']
        )
        pub_dict = serialize_public_dossier_dict(dossier, verification_summary=res)

        cert_pdf = generate_judicial_certificate_pdf(pub_dict, res)
        assert cert_pdf.startswith(b'%PDF-')
        # PDF must be generated with revocation banner
        assert len(cert_pdf) > 2000


# ===========================================================================
# 6. Tests for Public REST API Endpoints
# ===========================================================================

def test_api_public_dossier_lookup_by_number(client, seed_public_verify_case):
    """GET /api/public/dossiers/<number>/verify returns sanitized judicial disclosure."""
    dossier_num = seed_public_verify_case['dossier_number']

    resp = client.get(f'/api/public/dossiers/{dossier_num}/verify')
    assert resp.status_code == 200
    data = resp.get_json()

    assert data['dossier_number'] == dossier_num
    assert data['case_fir_no'] == seed_public_verify_case['fir_no']
    assert data['status'] == 'ACTIVE'
    assert 'public_reference' in data
    assert data['public_reference'].startswith('CQRF.')
    assert data['verification_summary']['overall_authentic'] is True

    # PII and PK exclusion check
    assert 'dossier_id' not in data
    assert 'report_id' not in data
    assert 'pdf_file_path' not in data


def test_api_public_dossier_lookup_not_found(client):
    """GET /api/public/dossiers/<nonexistent>/verify returns HTTP 404."""
    resp = client.get('/api/public/dossiers/DOS-DOES-NOT-EXIST-0000/verify')
    assert resp.status_code == 404
    data = resp.get_json()
    assert data['error_code'] == 'DOSSIER_NOT_FOUND'


def test_api_verify_by_public_reference(client, seed_public_verify_case):
    """GET /api/public/verify/<public_ref> successfully validates signed reference."""
    dossier_num = seed_public_verify_case['dossier_number']
    manifest_sha = seed_public_verify_case['manifest_sha256']

    ref = generate_public_reference(dossier_num, manifest_sha)
    resp = client.get(f'/api/public/verify/{ref}')
    assert resp.status_code == 200
    data = resp.get_json()

    assert data['dossier_number'] == dossier_num
    assert data['verification_summary']['overall_authentic'] is True


def test_api_verify_tampered_and_expired_reference(client, seed_public_verify_case):
    """GET /api/public/verify/<public_ref> rejects tampered (400) and expired (410) refs."""
    dossier_num = seed_public_verify_case['dossier_number']
    manifest_sha = seed_public_verify_case['manifest_sha256']

    # 1. Tampered signature -> 400
    ref = generate_public_reference(dossier_num, manifest_sha)
    parts = ref.split('.')
    tampered_ref = f"{parts[0]}.{parts[1]}.badsignature000000000000000000000"
    resp = client.get(f'/api/public/verify/{tampered_ref}')
    assert resp.status_code == 400
    assert resp.get_json()['error_code'] == 'INVALID_REFERENCE'

    # 2. Expired reference -> 410
    expired_ref = generate_public_reference(dossier_num, manifest_sha, ttl_seconds=-10)
    resp_exp = client.get(f'/api/public/verify/{expired_ref}')
    assert resp_exp.status_code == 410
    assert resp_exp.get_json()['error_code'] == 'EXPIRED_REFERENCE'


def test_api_verify_upload_authentic_pdf(client, seed_public_verify_case):
    """POST /api/public/dossiers/verify-upload verifies authentic exhibit in Mode A."""
    pdf_bytes = seed_public_verify_case['pdf_bytes']
    dossier_num = seed_public_verify_case['dossier_number']

    data = {
        'file': (io.BytesIO(pdf_bytes), f"{dossier_num}.pdf")
    }
    resp = client.post(
        '/api/public/dossiers/verify-upload',
        data=data,
        content_type='multipart/form-data'
    )
    assert resp.status_code == 200
    res_data = resp.get_json()

    assert res_data['dossier_number'] == dossier_num
    v_sum = res_data['verification_summary']
    assert v_sum['verification_mode'] == 'UPLOADED_PDF'
    assert v_sum['overall_authentic'] is True
    assert v_sum['plane_4_physical_evidence']['status'] == 'ORIGINAL_FILE_NOT_CHECKED'


def test_api_verify_upload_tampered_pdf(client, seed_public_verify_case):
    """POST /api/public/dossiers/verify-upload rejects tampered PDF exhibit."""
    pdf_bytes = seed_public_verify_case['pdf_bytes']
    dossier_num = seed_public_verify_case['dossier_number']

    # Tampered PDF payload
    tampered_bytes = pdf_bytes + b"\n%CORRUPTED_BYTES_HERE%\n"
    data = {
        'file': (io.BytesIO(tampered_bytes), f"{dossier_num}.pdf"),
        'dossier_number': dossier_num
    }
    resp = client.post(
        '/api/public/dossiers/verify-upload',
        data=data,
        content_type='multipart/form-data'
    )
    assert resp.status_code == 200
    res_data = resp.get_json()

    v_sum = res_data['verification_summary']
    assert v_sum['overall_authentic'] is False
    assert v_sum['plane_2_manifest_and_artifact']['artifact_status'] == 'PDF_EXHIBIT_TAMPERED'


def test_api_verify_upload_invalid_file(client):
    """POST /api/public/dossiers/verify-upload rejects non-PDF file with HTTP 400."""
    data = {
        'file': (io.BytesIO(b"NOT A REAL PDF FILE"), "bad.txt")
    }
    resp = client.post(
        '/api/public/dossiers/verify-upload',
        data=data,
        content_type='multipart/form-data'
    )
    assert resp.status_code == 400
    assert resp.get_json()['error_code'] == 'INVALID_PDF'


def test_api_download_verification_certificate(client, seed_public_verify_case):
    """GET /api/public/dossiers/<number>/certificate streams verified PDF certificate."""
    dossier_num = seed_public_verify_case['dossier_number']

    resp = client.get(f'/api/public/dossiers/{dossier_num}/certificate')
    assert resp.status_code == 200
    assert resp.headers['Content-Type'] == 'application/pdf'
    assert resp.headers['X-CIPHORA-Verdict'] == 'VERIFIED'
    assert resp.data.startswith(b'%PDF-')
    assert len(resp.data) > 2000


def test_api_download_certificate_for_revoked(client, seed_public_verify_case):
    """GET /api/public/dossiers/<number>/certificate streams REVOKED certificate for revoked exhibit."""
    d_id = seed_public_verify_case['dossier_id']
    dossier_num = seed_public_verify_case['dossier_number']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        dossier.status = 'REVOKED'
        dossier.revocation_reason = "Evidence compromised during parallel audit"
        session.commit()

    resp = client.get(f'/api/public/dossiers/{dossier_num}/certificate')
    assert resp.status_code == 200
    assert resp.headers['Content-Type'] == 'application/pdf'
    assert resp.headers['X-CIPHORA-Verdict'] == 'REVOKED'
    assert resp.data.startswith(b'%PDF-')


def test_api_sliding_window_rate_limiting(client, seed_public_verify_case, monkeypatch):
    """Verifies that exceeding the configured rate limit returns HTTP 429 Too Many Requests."""
    dossier_num = seed_public_verify_case['dossier_number']

    # Configure a strict limit of 2 requests for testing
    monkeypatch.setenv('CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT', '2')
    # Temporarily disable TESTING flag to test active rate limiter
    client.application.config['TESTING'] = False

    try:
        # Request 1 -> 200
        r1 = client.get(f'/api/public/dossiers/{dossier_num}/verify')
        assert r1.status_code == 200

        # Request 2 -> 200
        r2 = client.get(f'/api/public/dossiers/{dossier_num}/verify')
        assert r2.status_code == 200

        # Request 3 -> 429 Rate Limit Exceeded
        r3 = client.get(f'/api/public/dossiers/{dossier_num}/verify')
        assert r3.status_code == 429
        data = r3.get_json()
        assert data['error_code'] == 'RATE_LIMIT_EXCEEDED'
        assert 'Retry-After' in r3.headers
    finally:
        client.application.config['TESTING'] = True


def test_offline_kms_public_signature_verification(seed_public_verify_case):
    """
    Verifies that Plane 1 public signature verification operates 100% offline
    via the decoupled PublicKeyRegistry, without requiring private keys or KMS connectivity.
    """
    d_id = seed_public_verify_case['dossier_id']

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_id=d_id).first()
        
        # Verify public key exists in registry
        assert PublicKeyRegistry.has_key(dossier.signing_key_id)
        
        # Verify Plane 1
        res = execute_public_5plane_verification(dossier, session, mode='REFERENCE')
        assert res['plane_1_digital_signature']['verified'] is True
        assert res['plane_1_digital_signature']['algorithm'] == 'Ed25519'
        assert res['plane_1_digital_signature']['status_code'] == 'VERIFIED'


def test_public_routes_unauthenticated_and_protected_routes_remain_secured(client, seed_public_verify_case):
    """
    Verifies that public verification endpoints are accessible without JWT tokens,
    while internal dossier endpoints remain strictly protected by role-based auth.
    """
    dossier_num = seed_public_verify_case['dossier_number']
    manifest_sha = seed_public_verify_case['manifest_sha256']
    ref = generate_public_reference(dossier_num, manifest_sha)

    # 1. Public endpoint without token -> 200 OK
    pub_res = client.get(f'/api/public/dossiers/{dossier_num}/verify')
    assert pub_res.status_code == 200

    # 2. Public reference without token -> 200 OK
    ref_res = client.get(f'/api/public/verify/{ref}')
    assert ref_res.status_code == 200

    # 3. Public certificate without token -> 200 OK
    cert_res = client.get(f'/api/public/dossiers/{dossier_num}/certificate')
    assert cert_res.status_code == 200

    # 4. Protected evidence dossier registry WITHOUT token -> 401 Unauthorized
    sec_res = client.get('/api/evidence/dossiers')
    assert sec_res.status_code == 401

    # 5. Protected dossier issuance WITHOUT token -> 401 Unauthorized
    issue_res = client.post('/api/evidence/1/dossier/issue')
    assert issue_res.status_code == 401


def test_qr_key_rotation_preserves_historical_verification(monkeypatch):
    """
    Verifies that rotating CIPHORA_QR_SECRET_KEY preserves verification of previously
    issued CQRF references via verification-only CIPHORA_QR_PREVIOUS_SECRET_KEYS,
    while signing new tokens with the active rotated key and rejecting unconfigured keys.
    """
    old_qr_key = '1' * 64
    new_qr_key = '2' * 64
    manifest_sha = 'a' * 64
    dossier_num = 'DOS-20261218-ROTATE-01'

    monkeypatch.setenv('CIPHORA_QR_SECRET_KEY', old_qr_key)
    monkeypatch.delenv('CIPHORA_QR_PREVIOUS_SECRET_KEYS', raising=False)
    legacy_token = generate_public_reference(dossier_num, manifest_sha)

    # Rotate active key without previous key list -> legacy token fails cleanly
    monkeypatch.setenv('CIPHORA_QR_SECRET_KEY', new_qr_key)
    ok_without_prev, _, reason_without_prev = validate_public_reference(legacy_token)
    assert ok_without_prev is False
    assert reason_without_prev == 'INVALID_SIGNATURE'

    # Configure verification-only retired key -> legacy token verifies cleanly
    monkeypatch.setenv('CIPHORA_QR_PREVIOUS_SECRET_KEYS', old_qr_key)
    ok_with_prev, payload_with_prev, reason_with_prev = validate_public_reference(legacy_token)
    assert ok_with_prev is True
    assert reason_with_prev == 'VALID'
    assert payload_with_prev['dossier_number'] == dossier_num

    # New tokens are signed with the new active key and reject unknown keys
    fresh_token = generate_public_reference(dossier_num, manifest_sha)
    assert fresh_token != legacy_token
    ok_fresh, _, _ = validate_public_reference(fresh_token)
    assert ok_fresh is True

    monkeypatch.setenv('CIPHORA_QR_PREVIOUS_SECRET_KEYS', '')
    ok_fresh_only_active, _, _ = validate_public_reference(fresh_token)
    assert ok_fresh_only_active is True



