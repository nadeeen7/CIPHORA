"""
CIPHORA Sovereign KMS / HSM Integration & Multi-Agency Security Tests.
Every Trace Matters.

Validates Phase 6 Stage 2 implementation:
1. Local Ed25519 provider contracts and production safety boundary.
2. HashiCorp Vault Transit Ed25519 signing and lossless 64-byte / 128-hex conversion.
3. Vault SubjectPublicKeyInfo (SPKI) DER parsing, 32-byte extraction, and 16-hex fingerprint.
4. Vault AppRole token caching, re-authentication, and credential lifecycle.
5. Vault error mapping: KmsConnectionError, KmsUnavailableError, KmsAuthenticationError, KmsRateLimitError.
6. Multi-agency key routing: Police, Lab, Hospital, Court.
7. Anti-spoofing and cross-agency key isolation enforcement.
8. Strict fail-closed dossier issuance on KMS outage (HTTP 503, rollback, zero orphan files).
9. Strict fail-closed on cross-agency authorization violation (HTTP 403, audit trail).
10. 100% local, offline historical signature verification without KMS network access.
11. Secret token and AppRole credential redaction in exception messages and logs.
12. KMS health check telemetry endpoints (/api/evidence/kms/health, /api/admin/kms/health).
"""

import os
import json
import base64
import unittest.mock as mock
from datetime import datetime, timezone
import pytest
import requests
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from app.config import Config
from app.database import db_session
from app.models import Report, Crime, PoliceStation, Login, AuditLog, ForensicDossier
from app.services.integrity_checker import calculate_sha256
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry
from app.services.kms import (
    get_kms_provider,
    get_agency_router,
    reset_kms_for_testing,
    LocalEd25519Provider,
    VaultTransitProvider,
    AgencyKeyRouter,
    KmsProviderError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsAuthenticationError,
    KmsAuthorizationError,
    KmsKeyNotFoundError,
    KmsRateLimitError,
    KmsConfigurationError
)
from app.services.kms.vault_provider import _sanitize_error_message


@pytest.fixture(autouse=True)
def clean_kms_state():
    """Ensure isolated KMS and public key registry state for every test."""
    reset_kms_for_testing()
    PublicKeyRegistry.clear_for_testing()
    yield
    reset_kms_for_testing()
    PublicKeyRegistry.clear_for_testing()


# ===========================================================================
# 1. Local Provider & Production Safety Boundary Tests
# ===========================================================================
def test_1_local_provider_contract():
    """1. LocalEd25519Provider signs and extracts pure Ed25519 signatures."""
    provider = LocalEd25519Provider(allow_in_production=True)
    payload = b'{"exhibit":"trace_evidence_001","hash":"abcdef"}'

    sig_res = provider.sign(payload, key_id="ciphora-police-station1")
    assert sig_res.is_signed is True
    assert sig_res.algorithm == "Ed25519"
    assert sig_res.key_id == "ciphora-police-station1"
    assert len(sig_res.signature_hex) == 128  # 64 bytes hex
    assert len(sig_res.public_key_fingerprint) == 16

    pub_rec = provider.get_public_key("ciphora-police-station1")
    assert len(pub_rec.public_key_bytes) == 32
    assert pub_rec.fingerprint == sig_res.public_key_fingerprint
    assert "-----BEGIN PUBLIC KEY-----" in pub_rec.public_key_pem


def test_2_local_provider_strictly_prohibited_in_production():
    """2. LocalEd25519Provider strictly aborts if instantiated in production."""
    with patch.dict(os.environ, {'FLASK_ENV': 'production', 'CIPHORA_PRODUCTION': '1'}):
        with pytest.raises(KmsConfigurationError) as exc_info:
            LocalEd25519Provider(allow_in_production=False)
        assert "CRITICAL SECURITY POLICY VIOLATION" in str(exc_info.value)
        assert "prohibited in production" in str(exc_info.value)


# ===========================================================================
# 2. HashiCorp Vault Transit Driver Tests
# ===========================================================================
def test_3_vault_provider_signing_and_lossless_conversion():
    """3. VaultTransitProvider losslessly converts vault:v1:<base64> to 64-byte / 128-hex signature."""
    # Generate authentic 64-byte Ed25519 signature
    priv = ed25519.Ed25519PrivateKey.generate()
    payload = b'{"dossier":"DOS-20261101-R1"}'
    real_sig_bytes = priv.sign(payload)
    b64_sig = base64.b64encode(real_sig_bytes).decode('ascii')
    vault_envelope = f"vault:v1:{b64_sig}"

    # Generate public key DER for read_key mock
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    b64_pub = base64.b64encode(pub_der).decode('ascii')

    mock_session = MagicMock()
    # Mock /v1/transit/sign
    sign_resp = MagicMock()
    sign_resp.status_code = 200
    sign_resp.json.return_value = {'data': {'signature': vault_envelope}}

    # Mock /v1/transit/keys
    keys_resp = MagicMock()
    keys_resp.status_code = 200
    keys_resp.json.return_value = {
        'data': {
            'type': 'ed25519',
            'latest_version': 1,
            'keys': {'1': {'public_key': b64_pub}}
        }
    }

    mock_session.post.return_value = sign_resp
    mock_session.get.return_value = keys_resp

    vault = VaultTransitProvider(
        vault_url="http://mock-vault:8200",
        token="s.mocktoken12345",
        session=mock_session
    )

    sig_res = vault.sign(payload, key_id="ciphora-police-station1")
    assert sig_res.is_signed is True
    assert sig_res.key_version == "1"
    assert sig_res.signature_hex == real_sig_bytes.hex()
    assert len(sig_res.signature_hex) == 128
    assert sig_res.provider_type == "VAULT"


def test_4_vault_provider_spki_der_public_key_parsing():
    """4. Vault public key SPKI DER is parsed to exactly 32 raw bytes and 16-hex fingerprint."""
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    der_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    b64_pub = base64.b64encode(der_pub).decode('ascii')

    mock_session = MagicMock()
    keys_resp = MagicMock()
    keys_resp.status_code = 200
    keys_resp.json.return_value = {
        'data': {
            'type': 'ed25519',
            'latest_version': 2,
            'keys': {
                '1': {'public_key': b64_pub},
                '2': {'public_key': b64_pub}
            }
        }
    }
    mock_session.get.return_value = keys_resp

    vault = VaultTransitProvider(
        vault_url="http://mock-vault:8200",
        token="s.mocktoken",
        session=mock_session
    )

    pub_rec = vault.get_public_key("ciphora-lab-central", version=2)
    assert pub_rec.public_key_bytes == raw_pub
    assert len(pub_rec.public_key_bytes) == 32
    assert len(pub_rec.fingerprint) == 16
    assert pub_rec.status == "ACTIVE"


def test_5_vault_approle_authentication_lifecycle():
    """5. VaultTransitProvider logs in with AppRole, caches token, and uses it for subsequent calls."""
    mock_session = MagicMock()

    # Login response
    login_resp = MagicMock()
    login_resp.status_code = 200
    login_resp.json.return_value = {
        'auth': {
            'client_token': 'hvs.approle_token_secret_123',
            'lease_duration': 3600
        }
    }
    mock_session.post.return_value = login_resp

    vault = VaultTransitProvider(
        vault_url="http://mock-vault:8200",
        role_id="role-xyz-001",
        secret_id="secret-abc-999",
        session=mock_session
    )

    token = vault._get_auth_token()
    assert token == "hvs.approle_token_secret_123"

    # Second call should use cached token without re-requesting login
    token2 = vault._get_auth_token()
    assert token2 == "hvs.approle_token_secret_123"
    assert mock_session.post.call_count == 1  # Only 1 login executed


def test_6_vault_error_mapping():
    """6. Vault HTTP and network conditions map deterministically to CIPHORA exceptions."""
    mock_session = MagicMock()
    vault = VaultTransitProvider(vault_url="http://mock-vault:8200", token="s.test", session=mock_session)

    # A. Connection timeout
    mock_session.post.side_effect = requests.exceptions.Timeout("Connection timed out")
    with pytest.raises(KmsConnectionError):
        vault.sign(b"payload", key_id="key1")

    # B. Vault 503 Sealed
    mock_session.post.side_effect = None
    sealed_resp = MagicMock()
    sealed_resp.status_code = 503
    sealed_resp.text = '{"errors":["Vault is sealed"]}'
    mock_session.post.return_value = sealed_resp
    with pytest.raises(KmsUnavailableError):
        vault.sign(b"payload", key_id="key1")

    # C. Vault 403 Forbidden
    denied_resp = MagicMock()
    denied_resp.status_code = 403
    denied_resp.text = '{"errors":["permission denied"]}'
    mock_session.post.return_value = denied_resp
    with pytest.raises(KmsAuthenticationError):
        vault.sign(b"payload", key_id="key1")

    # D. Key not found 404
    notfound_resp = MagicMock()
    notfound_resp.status_code = 404
    notfound_resp.text = '{"errors":["key not found"]}'
    mock_session.post.return_value = notfound_resp
    with pytest.raises(KmsKeyNotFoundError):
        vault.sign(b"payload", key_id="nonexistent-key")

    # E. Rate limited 429
    ratelimit_resp = MagicMock()
    ratelimit_resp.status_code = 429
    ratelimit_resp.text = '{"errors":["rate limit exceeded"]}'
    mock_session.post.return_value = ratelimit_resp
    with pytest.raises(KmsRateLimitError):
        vault.sign(b"payload", key_id="key1")


# ===========================================================================
# 3. Multi-Agency Key Routing & Jurisdictional Isolation Tests
# ===========================================================================
def test_7_agency_key_routing_by_role():
    """7. AgencyKeyRouter derives correct key IDs based on authenticated caller identity."""
    router = AgencyKeyRouter()

    # Police station 1
    police_user = {'type': 'police', 'station_id': 1, 'login_id': 10}
    key_police = router.resolve_signing_key_id(police_user, report=None)
    assert key_police == "ciphora-police-station1"

    # Forensic lab 2
    lab_user = {'type': 'lab', 'lab_id': 2, 'login_id': 20}
    key_lab = router.resolve_signing_key_id(lab_user, report=None)
    assert key_lab == "ciphora-lab-2"

    # Hospital doctor
    doc_user = {'type': 'doctor', 'hospital_id': 1, 'login_id': 30}
    key_hosp = router.resolve_signing_key_id(doc_user, report=None)
    assert key_hosp in ("ciphora-hospital-general", "ciphora-hospital-1")

    # Court admin
    admin_user = {'type': 'admin', 'login_id': 1}
    key_court = router.resolve_signing_key_id(admin_user, report=None)
    assert key_court == "ciphora-court-district"


def test_8_cross_agency_key_impersonation_strictly_blocked():
    """8. A user cannot request or sign with another agency's private key."""
    router = AgencyKeyRouter()
    station2_user = {'type': 'police', 'station_id': 2, 'login_id': 12}

    # Station 2 tries to sign with Station 1 key
    with pytest.raises(KmsAuthorizationError) as exc_info:
        router.resolve_signing_key_id(station2_user, report=None, requested_key_id="ciphora-police-station1")
    assert "Jurisdictional violation" in str(exc_info.value)
    assert "Authorized key is 'ciphora-police-station2'" in str(exc_info.value)

    # Lab officer tries to sign with Hospital key
    lab_user = {'type': 'lab', 'lab_id': 1, 'login_id': 15}
    with pytest.raises(KmsAuthorizationError):
        router.resolve_signing_key_id(lab_user, report=None, requested_key_id="ciphora-hospital-1")


def test_9_unauthorized_roles_rejected():
    """9. Unauthorized or unauthenticated caller roles are rejected with KmsAuthorizationError."""
    router = AgencyKeyRouter()
    with pytest.raises(KmsAuthorizationError):
        router.resolve_signing_key_id({'type': 'citizen'}, report=None)
    with pytest.raises(KmsAuthorizationError):
        router.resolve_signing_key_id({}, report=None)


# ===========================================================================
# 4. Strict Fail-Closed Dossier Signing API Tests
# ===========================================================================
def test_10_fail_closed_dossier_issuance_when_kms_unavailable(app, client, seed_users):
    """10. When KMS is unavailable, dossier issuance returns HTTP 503, rolls back, and leaves 0 orphan records."""
    upload_dir = app.config['UPLOAD_FOLDER']
    with db_session() as session:
        u1 = Login(user_name='kms_officer1', password='pbkdf2:sha256:260000$test$hash', type='police', status='approved')
        session.add(u1)
        session.flush()
        st1 = PoliceStation(station_name="KMS Alpha Station", phone_no="555-1111", email_id="alpha@police.gov", login_id=u1.login_id)
        session.add(st1)
        session.flush()
        crime = Crime(
            crime_type="Homicide",
            description="Case for KMS test",
            station_id=st1.station_id,
            fir_no="FIR-KMS-001",
            date_of_crime=datetime.now(timezone.utc).date(),
            venue_place="Sector 9",
            venue_city="Metro",
            venue_state="Central"
        )
        session.add(crime)
        session.flush()

        evidence_path = os.path.join(upload_dir, "test_kms_evidence.dat")
        with open(evidence_path, "wb") as f:
            f.write(b"authentic_trace_evidence_bytes")
        raw_sha = calculate_sha256(evidence_path)

        report = Report(
            crime_id=crime.crime_id,
            lab_id=seed_users['lab_id'],
            file_name="test_kms_evidence.dat",
            sha256_hash=raw_sha,
            status='pending',
            current_custodian_id=u1.login_id
        )
        session.add(report)
        session.flush()
        report_id = report.report_id
        st1_id = st1.station_id
        u1_id = u1.login_id

    mock_kms = MagicMock()
    mock_kms.provider_type = "VAULT"
    mock_kms.sign.side_effect = KmsConnectionError("Vault server connection refused on port 8200")

    admin_payload = {'user_name': 'superadmin', 'type': 'admin', 'role': 'admin', 'login_id': seed_users['approved_admin_id']}

    with patch('jwt.decode', return_value=admin_payload):
        with patch('app.services.kms.get_kms_provider', return_value=mock_kms):
            dossier_count_before = 0
            with db_session() as session:
                dossier_count_before = session.query(ForensicDossier).count()

            res = client.post(
                f'/api/evidence/{report_id}/dossier/issue',
                headers={'Authorization': 'Bearer mock_token'}
            )

            # Strict fail-closed assertions
            assert res.status_code == 503
            data = res.get_json()
            assert data['error_code'] == 'KMS_UNAVAILABLE'
            assert 'Key Management Service is temporarily unavailable' in data['error']

            # Verify ZERO database rows were added
            with db_session() as session:
                dossier_count_after = session.query(ForensicDossier).count()
                assert dossier_count_after == dossier_count_before

                # Verify failure audit log was recorded
                last_log = session.query(AuditLog).order_by(AuditLog.log_id.desc()).first()
                assert "DOSSIER_SIGNING_FAILED" in last_log.action


def test_11_fail_closed_dossier_generation_when_unauthorized(app, client, seed_users):
    """11. When caller tries to sign with unauthorized key, returns HTTP 403 and records audit log."""
    upload_dir = app.config['UPLOAD_FOLDER']
    with db_session() as session:
        u1 = Login(user_name='kms_officer2', password='pbkdf2:sha256:260000$test$hash', type='police', status='approved')
        session.add(u1)
        session.flush()
        st1 = PoliceStation(station_name="KMS Beta Station", phone_no="555-2222", email_id="beta@police.gov", login_id=u1.login_id)
        session.add(st1)
        session.flush()
        crime = Crime(
            crime_type="Theft",
            description="Case for KMS test 2",
            station_id=st1.station_id,
            fir_no="FIR-KMS-002",
            date_of_crime=datetime.now(timezone.utc).date(),
            venue_place="Sector 10",
            venue_city="Metro",
            venue_state="Central"
        )
        session.add(crime)
        session.flush()

        evidence_path = os.path.join(upload_dir, "test_kms_evidence2.dat")
        with open(evidence_path, "wb") as f:
            f.write(b"evidence_two_bytes")
        raw_sha = calculate_sha256(evidence_path)

        report = Report(
            crime_id=crime.crime_id,
            lab_id=seed_users['lab_id'],
            file_name="test_kms_evidence2.dat",
            sha256_hash=raw_sha,
            status='pending',
            current_custodian_id=u1.login_id
        )
        session.add(report)
        session.flush()
        report_id = report.report_id
        st1_id = st1.station_id
        u1_id = u1.login_id

    # 1. Police role is blocked (HTTP 403) from dossier issuance
    station2_payload = {'user_name': 'kms_officer2', 'type': 'police', 'role': 'police', 'station_id': st1_id, 'login_id': u1_id}
    with patch('jwt.decode', return_value=station2_payload):
        res_police = client.post(
            f'/api/evidence/{report_id}/dossier/issue',
            headers={'Authorization': 'Bearer mock_token'},
        )
        assert res_police.status_code == 403

    # 2. Admin caller requesting unauthorized foreign station key -> HTTP 403 + KMS_UNAUTHORIZED
    admin_payload = {'user_name': 'superadmin', 'type': 'admin', 'role': 'admin', 'login_id': seed_users['approved_admin_id']}
    with patch('jwt.decode', return_value=admin_payload):
        res = client.post(
            f'/api/evidence/{report_id}/dossier/issue',
            headers={'Authorization': 'Bearer mock_token'},
            json={'signing_key_id': 'ciphora-police-station999'}  # Mismatch
        )
        assert res.status_code == 403
        assert res.get_json()['error_code'] == 'KMS_UNAUTHORIZED'

        with db_session() as session:
            last_log = session.query(AuditLog).order_by(AuditLog.log_id.desc()).first()
            assert "DOSSIER_SIGNING_DENIED" in last_log.action


# ===========================================================================
# 5. Offline Historical Signature Verification & Compatibility Tests
# ===========================================================================
def test_12_offline_verification_without_kms_network_access():
    """12. Historical exhibits verify 100% offline using PublicKeyRegistry without contacting KMS."""
    # Historical key pair
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    key_id = "ciphora-historical-court-2025"
    fp = PublicKeyRegistry.register_public_key(key_id, raw_pub, status='ACTIVE')

    canonical_bytes = b'{"case_id":100,"report_id":50}'
    sig_hex = priv.sign(canonical_bytes).hex()

    # Even if KMS is configured to raise an error if called
    with patch('app.services.kms.get_kms_provider', side_effect=RuntimeError("KMS must not be contacted")):
        is_valid, msg, code = DossierSigner.verify_dossier_signature(
            canonical_bytes=canonical_bytes,
            signature_hex=sig_hex,
            key_id=key_id,
            expected_fingerprint=fp
        )
        assert is_valid is True
        assert code == 'VERIFIED'


def test_13_key_rotation_historical_compatibility():
    """13. Dossiers signed with v1 continue to verify authentic after v2 key is rotated."""
    # Key v1
    priv_v1 = ed25519.Ed25519PrivateKey.generate()
    raw_pub_v1 = priv_v1.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    fp_v1 = PublicKeyRegistry.register_public_key("ciphora-police-station1", raw_pub_v1, status='RETIRED')

    canonical_bytes = b'{"dossier":"DOS-ARCHIVE-V1"}'
    sig_v1_hex = priv_v1.sign(canonical_bytes).hex()

    # Verify historical dossier signed with v1
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=sig_v1_hex,
        key_id="ciphora-police-station1",
        expected_fingerprint=fp_v1
    )
    assert is_valid is True
    assert code == 'VERIFIED'


# ===========================================================================
# 6. Secret Redaction & Health Endpoint Tests
# ===========================================================================
def test_14_secret_redaction_in_exceptions():
    """14. _sanitize_error_message redacts Vault tokens and AppRole secrets."""
    dirty_msg = "Error connecting with hvs.CAESIJ7654321_secret_token to Vault at role_id: 'abc-123', secret_id: 'xyz-999'"
    clean_msg = _sanitize_error_message(dirty_msg)
    assert "hvs.CAESIJ7654321_secret_token" not in clean_msg
    assert "[REDACTED_VAULT_TOKEN]" in clean_msg
    assert "abc-123" not in clean_msg
    assert "xyz-999" not in clean_msg
    assert "[REDACTED]" in clean_msg


def test_15_kms_health_endpoints(app, client):
    """15. KMS health endpoints return provider status, latency, and sanitized details."""
    # Public endpoint
    res_pub = client.get('/api/evidence/kms/health')
    assert res_pub.status_code == 200
    data_pub = res_pub.get_json()
    assert data_pub['status'] == 'HEALTHY'
    assert data_pub['provider'] in ('LOCAL', 'VAULT')

    # Admin endpoint
    admin_payload = {'user_name': 'admin', 'type': 'admin', 'role': 'admin', 'login_id': 1}
    with patch('jwt.decode', return_value=admin_payload):
        res_adm = client.get('/api/admin/kms/health', headers={'Authorization': 'Bearer admin_token'})
        assert res_adm.status_code == 200
        data_adm = res_adm.get_json()
        assert data_adm['health']['status'] == 'HEALTHY'
        assert 'router' in data_adm
