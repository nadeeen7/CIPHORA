"""
CIPHORA Historical Ed25519 Public Key Verification & Key Rotation Tests.
Every Trace Matters.

Validates:
1. Valid signature using correct historical public key.
2. Verification when original private key is unavailable/destroyed.
3. Invalid signature detection.
4. Unknown key ID rejection.
5. Missing public key rejection.
6. Public-key fingerprint mismatch rejection.
7. Corrupted/malformed public key rejection.
8. Coexistence of new signing key alongside old verification key.
9. Strict prevention of private key disclosure in logs, models, and endpoints.
10. Full backward compatibility with existing dossiers and direct verifier.
"""

import os
import json
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from app.services.dossier_signer import (
    DossierSigner,
    PublicKeyRegistry,
    UnknownKeyIdError,
    MalformedKeyError,
    DEFAULT_KEY_ID
)
from app.services.manifest_generator import serialize_canonical_manifest


@pytest.fixture(autouse=True)
def clean_public_key_registry():
    """Ensure clean public key registry state for isolated testing."""
    PublicKeyRegistry.clear_for_testing()
    yield
    PublicKeyRegistry.clear_for_testing()


def test_1_valid_signature_using_historical_public_key():
    """1. A valid signature can be verified using the correct historical public key."""
    # Generate historical key pair
    priv_hist = ed25519.Ed25519PrivateKey.generate()
    pub_hist = priv_hist.public_key()
    pub_bytes = pub_hist.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # Register only the public key with a stable key_id
    key_id = "ciphora-court-2024-v1"
    fp = PublicKeyRegistry.register_public_key(key_id, pub_bytes, status='ACTIVE')

    # Sign data with the private key
    canonical_bytes = b'{"case":"FIR-2024-001","evidence_id":101}'
    sig_bytes = priv_hist.sign(canonical_bytes)
    sig_hex = sig_bytes.hex()

    # Verify using registry method
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=sig_hex,
        key_id=key_id,
        expected_fingerprint=fp
    )
    assert is_valid is True
    assert code == 'VERIFIED'
    assert 'verified authentic' in msg.lower()


def test_2_verification_when_private_key_is_unavailable():
    """2. Verification succeeds when the original private key is completely destroyed/unavailable."""
    # Ephemeral private key used once to sign, then discarded
    priv_transient = ed25519.Ed25519PrivateKey.generate()
    pub_transient = priv_transient.public_key()
    pub_hex = pub_transient.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    ).hex()

    canonical_bytes = b'{"dossier_number":"DOS-20250101-R1-ABCD","status":"ACTIVE"}'
    sig_hex = priv_transient.sign(canonical_bytes).hex()

    # Discard private key
    del priv_transient

    # Provision only the public key hex in the registry
    key_id = "ciphora-retired-archive-2025"
    fp = PublicKeyRegistry.register_public_key(key_id, pub_hex, status='RETIRED')

    # Verification must succeed without any access to the private key
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=sig_hex,
        key_id=key_id,
        expected_fingerprint=fp
    )
    assert is_valid is True
    assert code == 'VERIFIED'


def test_3_invalid_signature_rejection():
    """3. An invalid or tampered signature is detected and rejected explicitly."""
    priv = ed25519.Ed25519PrivateKey.generate()
    key_id = "ciphora-test-key-3"
    fp = PublicKeyRegistry.register_public_key(key_id, priv.public_key())

    canonical_bytes = b'{"evidence":"authentic_record"}'
    real_sig = priv.sign(canonical_bytes)

    # Tamper with signature
    tampered_sig = bytearray(real_sig)
    tampered_sig[0] ^= 0xFF
    tampered_sig_hex = bytes(tampered_sig).hex()

    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=tampered_sig_hex,
        key_id=key_id,
        expected_fingerprint=fp
    )
    assert is_valid is False
    assert code == 'INVALID_SIGNATURE'
    assert 'verification failed' in msg.lower()


def test_4_unknown_key_id_rejection():
    """4. A signature referencing an unknown or unregistered key ID is explicitly rejected."""
    canonical_bytes = b'{"case":"FIR-2026-999"}'
    dummy_sig_hex = "00" * 64

    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=dummy_sig_hex,
        key_id="unregistered-foreign-key-id",
        expected_fingerprint="1234567812345678"
    )
    assert is_valid is False
    assert code == 'UNKNOWN_KEY_ID'
    assert 'not in the trusted public key registry' in msg


def test_5_missing_or_empty_public_key_rejection():
    """5. Missing public key identification or empty signatures reject safely."""
    canonical_bytes = b'{"test":"empty_checks"}'

    # Missing signature
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex="",
        key_id="some-key"
    )
    assert is_valid is False
    assert code == 'MISSING_SIGNATURE'

    # Empty key ID
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex="aa" * 64,
        key_id=""
    )
    assert is_valid is False
    assert code == 'UNKNOWN_KEY_ID'


def test_6_public_key_fingerprint_mismatch_rejection():
    """6. A public key fingerprint mismatch rejects verification immediately."""
    priv = ed25519.Ed25519PrivateKey.generate()
    key_id = "ciphora-key-mismatch-test"
    real_fp = PublicKeyRegistry.register_public_key(key_id, priv.public_key())

    canonical_bytes = b'{"critical":"record"}'
    sig_hex = priv.sign(canonical_bytes).hex()

    # Provide conflicting expected fingerprint
    wrong_fp = "ffffffffffffffff"
    is_valid, msg, code = DossierSigner.verify_dossier_signature(
        canonical_bytes=canonical_bytes,
        signature_hex=sig_hex,
        key_id=key_id,
        expected_fingerprint=wrong_fp
    )
    assert is_valid is False
    assert code == 'FINGERPRINT_MISMATCH'
    assert 'fingerprint mismatch' in msg.lower()


def test_7_corrupted_or_malformed_public_key_rejection():
    """7. Malformed, truncated, or invalid public key material fails safely."""
    key_id = "ciphora-corrupted-key"

    # Truncated 16-byte key
    with pytest.raises(MalformedKeyError):
        PublicKeyRegistry.register_public_key(key_id, b'too_short_bytes')

    # Non-hex string
    with pytest.raises(MalformedKeyError):
        PublicKeyRegistry.register_public_key(key_id, "this-is-not-hex-or-pem")


def test_8_new_signing_key_alongside_old_verification_key():
    """8. New signing key functions correctly while historical verification key remains valid."""
    # 1. Historical Key v1
    priv_v1 = ed25519.Ed25519PrivateKey.generate()
    key_id_v1 = "ciphora-ed25519-2025-v1"
    fp_v1 = PublicKeyRegistry.register_public_key(key_id_v1, priv_v1.public_key(), status='RETIRED')

    doc_v1 = b'{"exhibit":"2025_exhibit_v1"}'
    sig_v1_hex = priv_v1.sign(doc_v1).hex()
    del priv_v1  # Destroy old private key

    # 2. Active New Key v2
    signer_v2 = DossierSigner(key_id="ciphora-ed25519-2026-v2")
    doc_v2 = b'{"exhibit":"2026_exhibit_v2"}'
    sig_v2_meta = signer_v2.sign_manifest_bytes(doc_v2)

    # Both must verify successfully using their respective key IDs!
    # Historical dossier:
    v1_valid, v1_msg, v1_code = DossierSigner.verify_dossier_signature(
        canonical_bytes=doc_v1,
        signature_hex=sig_v1_hex,
        key_id=key_id_v1,
        expected_fingerprint=fp_v1
    )
    assert v1_valid is True
    assert v1_code == 'VERIFIED'

    # Current new dossier:
    v2_valid, v2_msg, v2_code = DossierSigner.verify_dossier_signature(
        canonical_bytes=doc_v2,
        signature_hex=sig_v2_meta['signature_hex'],
        key_id="ciphora-ed25519-2026-v2",
        expected_fingerprint=sig_v2_meta['fingerprint']
    )
    assert v2_valid is True
    assert v2_code == 'VERIFIED'


def test_9_no_accidental_private_key_disclosure(client):
    """9. Private signing key material is never exposed in models, public registry listings, or endpoints."""
    signer = DossierSigner()
    # Check public key registry list
    keys = PublicKeyRegistry.list_keys()
    assert len(keys) > 0
    for k in keys:
        assert 'private_key' not in k
        assert 'private_key_bytes' not in k
        assert 'private_key_hex' not in k

    # Check /api/evidence/dossier/public-key endpoint
    res = client.get('/api/evidence/dossier/public-key')
    assert res.status_code == 200
    data = res.get_json()
    assert 'private' not in json.dumps(data).lower()
    assert 'public_key_pem' in data
    assert 'fingerprint' in data

    # Check /api/evidence/dossier/public-keys listing endpoint
    res_list = client.get('/api/evidence/dossier/public-keys')
    assert res_list.status_code == 200
    list_data = res_list.get_json()
    assert 'private' not in json.dumps(list_data).lower()


def test_10_backward_compatibility_with_existing_dossiers():
    """10. Preserves backward compatibility with direct verify_signature method and existing models."""
    signer = DossierSigner()
    raw_data = b'{"compatibility":"test_payload"}'
    sig_meta = signer.sign_manifest_bytes(raw_data)
    pub_bytes = signer.get_public_key_bytes()

    # Legacy verify_signature classmethod remains functional
    valid, reason = DossierSigner.verify_signature(
        canonical_bytes=raw_data,
        signature_hex=sig_meta['signature_hex'],
        public_key_bytes=pub_bytes
    )
    assert valid is True
    assert 'verified authentic' in reason.lower()

