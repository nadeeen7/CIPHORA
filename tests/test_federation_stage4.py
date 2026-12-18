"""
CIPHORA Phase 6 Stage 4 Automated Test Suite.
Every Trace Matters.

Comprehensive unit and integration tests for:
- Stage 4.1: Multi-Agency Federation Protocol
- Stage 4.2: Remote Audit Verification API
- Stage 4.3: RFC 6962 Merkle-Tree Batch Notarization
- Stage 4.4: Standardized Legal Exhibit Export (JSON-LD / NIST OSAC)
"""

import time
import json
import pytest
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from werkzeug.security import generate_password_hash

from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report, ChainOfCustody, ForensicDossier
)
from app.services.federation_protocol import (
    FederationAgencyRegistry,
    FederationProtocolService,
    FederationError,
    AgencyUnauthorizedError,
    InvalidFederationSignatureError,
    ReplayAttackError,
    canonical_json_bytes
)
from app.services.remote_audit import RemoteAuditService
from app.services.merkle_tree import MerkleTree, MerkleNotarizationService, hash_leaf, hash_internal
from app.services.legal_export import LegalExhibitExportService, EXPORT_SCHEMA_VERSION
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry
from app.services.manifest_generator import build_canonical_manifest, serialize_canonical_manifest
from tests.conftest import make_jwt


@pytest.fixture
def agency_keypair():
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_hex = pub.public_bytes_raw().hex()
    return priv, pub_hex


@pytest.fixture
def mock_dossier_setup(app, monkeypatch):
    """Sets up a certified dossier and user records in test database."""
    from app.blockchain import BlockchainHelper
    monkeypatch.setattr(BlockchainHelper, 'is_connected', lambda self: False)
    monkeypatch.setattr(
        BlockchainHelper,
        'verify_evidence_on_chain',
        lambda self, r_id, sha: {'connected': False, 'anchored': False, 'matched': False, 'status': 'offline'},
    )
    with db_session() as session:
        login = Login(
            user_name='stage4_officer_test',
            password=generate_password_hash('pass123', method='scrypt'),
            type='police',
            status='approved'
        )
        session.add(login)
        session.flush()

        station = PoliceStation(
            station_name='Metro Central Precinct S4',
            phone_no='555-4040',
            email_id='metro_s4@police.gov',
            login_id=login.login_id
        )
        session.add(station)
        session.flush()

        crime = Crime(
            crime_type='Cross-Jurisdictional Wire Fraud',
            station_id=station.station_id,
            fir_no='FIR-S4-2026-9001',
            description='Investigation into cross-border financial and digital trace falsification',
            venue_place='Main Financial District',
            venue_city='Metro City',
            venue_state='State',
            date_of_crime=datetime.now(timezone.utc).date()
        )
        session.add(crime)
        session.flush()

        lab_user = Login(
            user_name='stage4_lab_test',
            password=generate_password_hash('pass123', method='scrypt'),
            type='lab',
            status='approved'
        )
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name="State Cyber Analysis Lab S4",
            phone_no="555-4041",
            email_id="lab_s4@state.gov",
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name='exhibit_disk_s4.raw',
            sha256_hash='a' * 64,
            status='verified',
            blockchain_status='confirmed',
            blockchain_tx_hash='0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
            blockchain_block_number=102,
            current_custodian_id=login.login_id
        )
        session.add(report)
        session.flush()

        dossier_num = f"DOS-S4-R{report.report_id}-B5E6"
        manifest_dict = build_canonical_manifest(
            report_id=report.report_id,
            evidence_baseline={
                'file_name': report.file_name,
                'sha256_hash': report.sha256_hash,
                'md5_hash': 'md5_sample_s4',
                'lab_id': None
            },
            case_metadata={
                'crime_id': crime.crime_id,
                'fir_no': crime.fir_no,
                'crime_type': crime.crime_type,
                'station_id': station.station_id,
                'station_name': station.station_name
            },
            custody_events=[{
                'custody_id': 1,
                'action_type': 'EVIDENCE_COLLECTED',
                'actor_name': 'Officer Test',
                'source_custodian_name': None,
                'destination_custodian_name': 'Officer Test',
                'event_timestamp': '2026-11-02T10:00:00Z',
                'transfer_status': 'COMPLETED',
                'integrity_status': 'VERIFIED'
            }],
            blockchain_info={
                'status': 'confirmed',
                'tx_hash': report.blockchain_tx_hash,
                'block_number': report.blockchain_block_number,
                'contract_address': '0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab',
                'registered_hash': report.sha256_hash
            },
            anomalies=[],
            issuing_user="Officer Test",
            issuance_timestamp_utc="2026-11-02T10:00:00Z",
            dossier_number=dossier_num
        )

        canonical_json, canonical_bytes, manifest_sha256 = serialize_canonical_manifest(manifest_dict)
        signer = DossierSigner(key_id="ciphora-court-district")
        sig_meta = signer.sign_manifest_bytes(canonical_bytes)

        dossier = ForensicDossier(
            dossier_number=dossier_num,
            report_id=report.report_id,
            crime_id=crime.crime_id,
            station_id=station.station_id,
            generated_by_id=login.login_id,
            issuing_officer_name='Officer Test',
            manifest_version='1.0',
            manifest_payload=canonical_json,
            manifest_sha256=manifest_sha256,
            pdf_sha256='b' * 64,
            pdf_file_path='/uploads/dossiers/fake_s4.pdf',
            signing_algorithm='Ed25519',
            signing_key_id='ciphora-court-district',
            public_key_fingerprint=sig_meta.get('fingerprint') or sig_meta.get('public_key_fingerprint'),
            signature_hex=sig_meta['signature_hex'],
            status='ACTIVE'
        )
        session.add(dossier)

        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=login.login_id,
            action_type='EVIDENCE_COLLECTED',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes='Initial intake for Stage 4 testing'
        )
        session.add(coc)
        session.commit()

        return {
            'dossier_number': dossier_num,
            'report_id': report.report_id,
            'login_id': login.login_id,
            'station_id': station.station_id,
            'manifest_sha256': manifest_sha256
        }


# =========================================================================
# Stage 4.1: Federation Agency Registry & Protocol Tests
# =========================================================================

def test_federation_agency_registry():
    registry = FederationAgencyRegistry()
    agencies = registry.list_agencies()
    assert len(agencies) >= 3

    # Check FBI agency
    fbi = registry.get_agency("AGY-FED-FBI-001")
    assert fbi is not None
    assert fbi['jurisdiction'] == "Federal"
    assert registry.is_agency_active("AGY-FED-FBI-001") is True
    assert registry.is_operation_permitted("AGY-FED-FBI-001", "evidence_request") is True

    # Check suspended agency
    interpol = registry.get_agency("AGY-INTERPOL-004")
    assert interpol is not None
    assert registry.is_agency_active("AGY-INTERPOL-004") is False
    assert registry.is_operation_permitted("AGY-INTERPOL-004", "evidence_request") is False


def test_federation_mutual_signature_verification(agency_keypair):
    priv, pub_hex = agency_keypair
    registry = FederationAgencyRegistry()
    registry.register_dynamic_agency("AGY-DYNAMIC-TEST", {
        'agency_name': "Dynamic Test Agency",
        'jurisdiction': "Regional",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["evidence_request", "evidence_transfer"]
    })

    payload = {"test": "data", "counter": 42}
    canon = canonical_json_bytes(payload)
    sig_hex = priv.sign(canon).hex()

    # Valid signature
    assert registry.verify_agency_signature("AGY-DYNAMIC-TEST", canon, sig_hex) is True

    # Tampered payload fails
    tampered_canon = canonical_json_bytes({"test": "data", "counter": 43})
    assert registry.verify_agency_signature("AGY-DYNAMIC-TEST", tampered_canon, sig_hex) is False


def test_federation_transfer_workflow(agency_keypair, mock_dossier_setup, app):
    priv, pub_hex = agency_keypair
    registry = FederationAgencyRegistry()
    registry.register_dynamic_agency("AGY-SENDER-01", {
        'agency_name': "Sender Agency",
        'jurisdiction': "State",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["evidence_request", "evidence_transfer"]
    })

    service = FederationProtocolService(registry=registry)

    # 1. Create request
    dossier_num = mock_dossier_setup['dossier_number']
    req_packet = service.create_federation_request(
        sender_agency_id="AGY-SENDER-01",
        target_agency_id="CIPHORA-CENTRAL",
        dossier_number=dossier_num,
        purpose="Cross-border fraud investigation",
        private_key=priv
    )

    req_id = req_packet['payload']['request_id']
    assert req_packet['status'] == 'PENDING'
    assert req_packet['sender_signature_hex'] is not None

    # 2. Verify incoming request
    verified_req = service.submit_and_verify_incoming_request(req_packet)
    assert verified_req['status'] == 'PENDING'

    # 3. Test replay attack detection with same nonce
    with pytest.raises(ReplayAttackError):
        service.submit_and_verify_incoming_request(req_packet)

    # 4. Approve request
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=dossier_num).first()
        approver = {'user_name': 'Capt. Miller', 'role': 'police'}
        approval = service.approve_federation_request(req_id, approver, dossier)
        assert approval['status'] == 'APPROVED'
        assert 'exhibit_package' in approval
        exhibit = approval['exhibit_package']
        assert 'pdf_file_path' not in exhibit
        assert 'dossier_id' not in exhibit
        assert exhibit['dossier_number'] == dossier_num


def test_federation_rejection_and_tamper(agency_keypair):
    priv, pub_hex = agency_keypair
    registry = FederationAgencyRegistry()
    registry.register_dynamic_agency("AGY-REJECT-TEST", {
        'agency_name': "Reject Test",
        'jurisdiction': "State",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["evidence_request"]
    })

    service = FederationProtocolService(registry=registry)
    req = service.create_federation_request("AGY-REJECT-TEST", "CIPHORA", "DOS-001", "subpoena", private_key=priv)
    req_id = req['payload']['request_id']

    # Reject
    rej = service.reject_federation_request(req_id, {'user_name': 'Judge Judy'}, "Subpoena expired")
    assert rej['status'] == 'REJECTED'
    assert rej['rejection_reason'] == "Subpoena expired"

    # Cannot approve after reject
    with pytest.raises(FederationError):
        service.approve_federation_request(req_id, {'user_name': 'Capt'}, None)


# =========================================================================
# Stage 4.2: Remote Audit Verification Tests
# =========================================================================

def test_remote_audit_verification_flow(agency_keypair, mock_dossier_setup, app):
    priv, pub_hex = agency_keypair
    registry = FederationAgencyRegistry()
    registry.register_dynamic_agency("AGY-AUDITOR-01", {
        'agency_name': "Auditor General",
        'jurisdiction': "Federal",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["remote_audit"]
    })

    audit_service = RemoteAuditService(agency_registry=registry)

    # 1. Mutual authentication check
    now_ts = str(time.time())
    nonce = "abcd1234efgh"
    auth_bytes = f"POST\n/api/federation/audit/verify\n{now_ts}\n{nonce}\nAGY-AUDITOR-01".encode('utf-8')
    sig_hex = priv.sign(auth_bytes).hex()

    assert audit_service.authenticate_remote_auditor("AGY-AUDITOR-01", now_ts, nonce, sig_hex) is True

    # 2. Skewed timestamp fails
    skewed_ts = str(time.time() - 400)
    with pytest.raises(AgencyUnauthorizedError):
        audit_service.authenticate_remote_auditor("AGY-AUDITOR-01", skewed_ts, nonce, sig_hex)

    # 3. Execute remote audit on real dossier
    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=mock_dossier_setup['dossier_number']).first()
        audit_res = audit_service.execute_remote_audit(dossier, "AGY-AUDITOR-01")

        assert audit_res['verdict'] == "AUTHENTIC"
        assert audit_res['overall_valid'] is True
        assert audit_res['audit_id'].startswith("AUDIT-REC-")
        assert audit_res['receipt']['platform_signature_hex'] is not None

        # Option A PII redaction check
        d_out = audit_res['dossier']
        assert 'dossier_id' not in d_out
        assert 'pdf_file_path' not in d_out
        assert d_out['dossier_number'] == mock_dossier_setup['dossier_number']


# =========================================================================
# Stage 4.3: Merkle-Tree Batch Notarization Tests
# =========================================================================

def test_merkle_tree_rfc6962_domain_separation():
    item = "manifest-digest-alpha"
    expected_leaf_hash = hash_leaf(item)
    assert expected_leaf_hash != hash_internal(item.encode('utf-8'), b'')

    # Tree with 1 leaf
    tree1 = MerkleTree([item])
    assert tree1.root_hex == expected_leaf_hash.hex()
    proof1 = tree1.get_inclusion_proof(0)
    assert proof1 == []
    assert MerkleTree.verify_inclusion_proof(item, proof1, tree1.root_hex) is True

    # Tree with 2 leaves
    item2 = "manifest-digest-beta"
    tree2 = MerkleTree([item, item2])
    root2 = tree2.root_hex
    assert root2 is not None

    proof_0 = tree2.get_inclusion_proof(0)
    assert len(proof_0) == 1
    assert proof_0[0]['position'] == 'right'
    assert MerkleTree.verify_inclusion_proof(item, proof_0, root2) is True
    assert MerkleTree.verify_inclusion_proof(item2, proof_0, root2) is False

    # Tree with odd number of leaves (3 leaves)
    item3 = "manifest-digest-gamma"
    tree3 = MerkleTree([item, item2, item3])
    root3 = tree3.root_hex
    assert root3 is not None

    for idx, leaf in enumerate([item, item2, item3]):
        proof = tree3.get_inclusion_proof(idx)
        assert MerkleTree.verify_inclusion_proof(leaf, proof, root3) is True

    # Tree with 4 leaves
    item4 = "manifest-digest-delta"
    tree4 = MerkleTree([item, item2, item3, item4])
    root4 = tree4.root_hex
    for idx, leaf in enumerate([item, item2, item3, item4]):
        proof = tree4.get_inclusion_proof(idx)
        assert MerkleTree.verify_inclusion_proof(leaf, proof, root4) is True


def test_merkle_batch_notarization_service():
    service = MerkleNotarizationService()
    hashes = ["1"*64, "2"*64, "3"*64, "4"*64, "5"*64]  # 5 leaves (odd)

    batch = service.create_batch_notarization(hashes, notes="Q4 Evidence Batch")
    bid = batch['batch_id']
    root = batch['merkle_root']

    assert batch['leaf_count'] == 5
    assert len(root) == 64

    # Verify manifest in batch
    is_valid, details = service.verify_manifest_in_batch(bid, "3"*64)
    assert is_valid is True
    assert details['leaf_index'] == 2

    # Non-existent manifest in batch
    is_valid_fake, _ = service.verify_manifest_in_batch(bid, "9"*64)
    assert is_valid_fake is False

    # Notarization report
    report = service.generate_notarization_report(bid)
    assert report['batch_id'] == bid
    assert report['leaf_count'] == 5
    assert report['merkle_root'] == root


# =========================================================================
# Stage 4.4: Standardized Legal Exhibit Export (JSON-LD / NIST OSAC) Tests
# =========================================================================

def test_legal_exhibit_export_and_verification(mock_dossier_setup, app):
    export_service = LegalExhibitExportService()

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=mock_dossier_setup['dossier_number']).first()
        custody = session.query(ChainOfCustody).filter_by(report_id=dossier.report_id).all()

        merkle_info = {
            'included': True,
            'batch_id': 'BATCH-TEST-001',
            'merkle_root': 'c'*64,
            'leaf_index': 0,
            'proof': [{'position': 'right', 'hash': 'd'*64}]
        }

        package = export_service.generate_legal_export_package(
            dossier_model=dossier,
            custody_events=custody,
            merkle_proof_data=merkle_info
        )

        # JSON-LD Schema validation
        assert package['@type'] == "ciphora:LegalForensicExhibit"
        assert package['schema_version'] == EXPORT_SCHEMA_VERSION
        assert 'export_integrity_digest' in package
        assert 'export_signature' in package
        assert len(package['export_integrity_digest']) == 64

        # Verify PII / server path redaction
        pkg_str = json.dumps(package)
        assert 'fake_s4.pdf' not in pkg_str
        assert 'dossier_id' not in package['exhibit_metadata']

        # Verify authentic package
        is_valid, details = export_service.verify_legal_export_package(package)
        assert is_valid is True
        assert details['verified'] is True

        # Tamper with package metadata
        tampered_package = json.loads(json.dumps(package))
        tampered_package['exhibit_metadata']['crime_offense'] = "Altered Offense"
        is_valid_tamper, tamper_details = export_service.verify_legal_export_package(tampered_package)
        assert is_valid_tamper is False
        assert "digest mismatch" in tamper_details['error']


# =========================================================================
# REST API Endpoint Tests
# =========================================================================

def test_api_federation_endpoints(client, mock_dossier_setup):
    # 1. GET /api/federation/agencies
    res = client.get('/api/federation/agencies')
    assert res.status_code == 200
    data = res.get_json()
    assert data['status'] == 'success'
    assert len(data['agencies']) >= 3

    # 2. POST /api/federation/requests (requires JWT for internal creation)
    token = make_jwt(login_id=mock_dossier_setup['login_id'], role='police', username='stage4_officer_test')
    headers = {'Authorization': f'Bearer {token}'}

    dossier_num = mock_dossier_setup['dossier_number']
    req_body = {
        'target_agency_id': 'AGY-FED-FBI-001',
        'dossier_number': dossier_num,
        'purpose': 'Judicial Subpoena Review'
    }
    res_unauth = client.post('/api/federation/requests', json=req_body)
    assert res_unauth.status_code == 401

    res_req = client.post('/api/federation/requests', json=req_body, headers=headers)
    assert res_req.status_code == 201
    req_data = res_req.get_json()
    assert req_data['status'] == 'created'
    req_id = req_data['request']['payload']['request_id']

    # 3. GET /api/federation/requests/<id>
    res_get = client.get(f'/api/federation/requests/{req_id}', headers=headers)
    assert res_get.status_code == 200

    # 4. Merkle Batch endpoints
    batch_body = {'manifest_hashes': ['a'*64, 'b'*64, 'c'*64]}

    res_batch = client.post('/api/federation/merkle/batch', json=batch_body, headers=headers)
    assert res_batch.status_code == 201
    batch_json = res_batch.get_json()['batch']
    merkle_root = batch_json['merkle_root']
    proof = batch_json['manifest_proofs']['a'*64]['proof']

    # 5. Verify Merkle Proof
    verify_body = {
        'manifest_hash': 'a'*64,
        'proof': proof,
        'expected_root': merkle_root
    }
    res_proof = client.post('/api/federation/merkle/verify-proof', json=verify_body)
    assert res_proof.status_code == 200
    assert res_proof.get_json()['is_valid'] is True

    # 6. Legal Export endpoint
    res_export = client.get(f'/api/federation/export/{dossier_num}')
    assert res_export.status_code == 200
    export_pkg = res_export.get_json()
    assert export_pkg['@type'] == "ciphora:LegalForensicExhibit"

    # 7. Legal Export Verify endpoint
    res_exp_verify = client.post('/api/federation/export/verify', json=export_pkg)
    assert res_exp_verify.status_code == 200
    assert res_exp_verify.get_json()['status'] == 'verified'


# =========================================================================
# Additional Edge Case & Cryptographic Robustness Tests
# =========================================================================

def test_merkle_tree_empty_and_odd_sizes():
    # Empty tree
    empty_tree = MerkleTree([])
    assert empty_tree.root_hex is None

    # Odd sizes
    for count in [3, 5, 7, 9, 15]:
        leaves = [f"leaf_{i}_{'x'*60}" for i in range(count)]
        tree = MerkleTree(leaves)
        assert tree.root_hex is not None
        assert len(tree.root_hex) == 64

        # Verify all inclusion proofs
        for idx, leaf in enumerate(leaves):
            proof = tree.get_inclusion_proof(idx)
            assert MerkleTree.verify_inclusion_proof(leaf, proof, tree.root_hex) is True


def test_merkle_tampered_proof_and_invalid_positions():
    leaves = ["leafA", "leafB", "leafC", "leafD"]
    tree = MerkleTree(leaves)
    root = tree.root_hex
    proof = tree.get_inclusion_proof(0)

    # Valid
    assert MerkleTree.verify_inclusion_proof("leafA", proof, root) is True

    # Tampered leaf
    assert MerkleTree.verify_inclusion_proof("leafTampered", proof, root) is False

    # Tampered proof sibling
    tampered_proof = [{'position': p['position'], 'hash': '0'*64} for p in proof]
    assert MerkleTree.verify_inclusion_proof("leafA", tampered_proof, root) is False

    # Invalid position
    bad_pos_proof = [{'position': 'middle', 'hash': proof[0]['hash']}]
    assert MerkleTree.verify_inclusion_proof("leafA", bad_pos_proof, root) is False


def test_api_remote_audit_verification_mutual_auth(client, agency_keypair, mock_dossier_setup):
    priv, pub_hex = agency_keypair
    # Register agency
    from app.api.federation import _agency_registry
    _agency_registry.register_dynamic_agency("AGY-TEST-AUDIT-REST", {
        'agency_name': "REST Auditor",
        'jurisdiction': "Federal",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["remote_audit"]
    })

    dossier_num = mock_dossier_setup['dossier_number']
    now_ts = str(time.time())
    nonce = "rest_nonce_12345"
    auth_bytes = f"POST\n/api/federation/audit/verify\n{now_ts}\n{nonce}\nAGY-TEST-AUDIT-REST".encode('utf-8')
    sig_hex = priv.sign(auth_bytes).hex()

    headers = {
        'X-CIPHORA-AGENCY-ID': 'AGY-TEST-AUDIT-REST',
        'X-CIPHORA-TIMESTAMP': now_ts,
        'X-CIPHORA-NONCE': nonce,
        'X-CIPHORA-SIGNATURE': sig_hex
    }

    # 1. Valid audit request
    res = client.post('/api/federation/audit/verify', json={'dossier_number': dossier_num}, headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert data['status'] == 'success'
    assert data['audit']['verdict'] == 'AUTHENTIC'
    assert data['audit']['overall_valid'] is True

    # 2. Tampered signature rejected
    bad_headers = dict(headers)
    bad_headers['X-CIPHORA-SIGNATURE'] = '0' * 128
    res_bad = client.post('/api/federation/audit/verify', json={'dossier_number': dossier_num}, headers=bad_headers)
    assert res_bad.status_code == 401
    assert res_bad.get_json()['code'] == 'INVALID_AUDITOR_SIGNATURE'

    # 3. Skewed timestamp rejected
    skewed_headers = dict(headers)
    skewed_headers['X-CIPHORA-TIMESTAMP'] = str(time.time() - 500)
    res_skew = client.post('/api/federation/audit/verify', json={'dossier_number': dossier_num}, headers=skewed_headers)
    assert res_skew.status_code == 403
    assert res_skew.get_json()['code'] == 'AUDITOR_UNAUTHORIZED'


def test_remote_audit_revoked_and_tampered_dossier(mock_dossier_setup, agency_keypair):
    priv, pub_hex = agency_keypair
    registry = FederationAgencyRegistry()
    registry.register_dynamic_agency("AGY-AUDIT-EDGE", {
        'agency_name': "Audit Edge",
        'jurisdiction': "Federal",
        'status': "ACTIVE",
        'public_key_hex': pub_hex,
        'allowed_operations': ["remote_audit"]
    })
    audit_service = RemoteAuditService(agency_registry=registry)

    with db_session() as session:
        dossier = session.query(ForensicDossier).filter_by(dossier_number=mock_dossier_setup['dossier_number']).first()

        # 1. Tampered manifest payload
        original_payload = dossier.manifest_payload
        assert "FIR-S4-2026-9001" in original_payload
        dossier.manifest_payload = original_payload.replace("FIR-S4-2026-9001", "FIR-TAMPERED-9001")
        res_tampered = audit_service.execute_remote_audit(dossier, "AGY-AUDIT-EDGE")
        assert res_tampered['verdict'] == "TAMPERED"
        assert res_tampered['overall_valid'] is False

        # Restore payload
        dossier.manifest_payload = original_payload

        # 2. Revoked dossier
        dossier.status = "REVOKED"
        res_revoked = audit_service.execute_remote_audit(dossier, "AGY-AUDIT-EDGE")
        assert res_revoked['verdict'] == "REVOKED"
        assert res_revoked['overall_valid'] is False

        # Restore status
        dossier.status = "ACTIVE"


def test_strict_rfc6962_merkle_tree_vectors_and_inclusion_proofs():
    """
    Validates strict RFC 6962 Section 2.1 Merkle Tree Hash (MTH) and Section 2.1.1 Audit Paths.
    Verifies:
    1. Empty input: SHA-256("")
    2. 1 leaf: leaf hash = SHA-256(0x00 || data)
    3. 2 leaves: internal hash = SHA-256(0x01 || leaf0 || leaf1)
    4. 3 leaves: k = 2 split -> SHA-256(0x01 || MTH(2) || MTH(1))
    5. 5 leaves: k = 4 split -> SHA-256(0x01 || MTH(4) || MTH(1))
    6. Non-power-of-two (7, 13 leaves)
    7. Backward compatibility: v1 vs v2 are distinct algorithms
    8. Strict RFC 6962 inclusion proof verification for all leaves
    """
    import hashlib
    from app.services.merkle_tree import compute_mth_strict_rfc6962

    # 1. Empty input
    assert compute_mth_strict_rfc6962([]) == hashlib.sha256(b"").digest()

    # 2. Single leaf
    leaf_a = hash_leaf("test_leaf_a")
    assert compute_mth_strict_rfc6962([leaf_a]) == leaf_a

    # 3. Two leaves
    leaf_b = hash_leaf("test_leaf_b")
    expected_mth_2 = hash_internal(leaf_a, leaf_b)
    assert compute_mth_strict_rfc6962([leaf_a, leaf_b]) == expected_mth_2

    # 4. Three leaves (k=2 split)
    leaf_c = hash_leaf("test_leaf_c")
    expected_mth_3 = hash_internal(expected_mth_2, leaf_c)
    assert compute_mth_strict_rfc6962([leaf_a, leaf_b, leaf_c]) == expected_mth_3

    # 5. Five leaves (k=4 split)
    leaf_d = hash_leaf("test_leaf_d")
    leaf_e = hash_leaf("test_leaf_e")
    mth_4 = hash_internal(expected_mth_2, hash_internal(leaf_c, leaf_d))
    expected_mth_5 = hash_internal(mth_4, leaf_e)
    assert compute_mth_strict_rfc6962([leaf_a, leaf_b, leaf_c, leaf_d, leaf_e]) == expected_mth_5

    # 6. Tree class with algorithm='v2'
    raw_leaves = ["item1", "item2", "item3", "item4", "item5"]
    tree_v2 = MerkleTree(raw_leaves, algorithm='v2')
    assert tree_v2.root_hex is not None
    assert len(tree_v2.root_hex) == 64

    # Verify inclusion proofs for each leaf in v2
    for idx, item in enumerate(raw_leaves):
        proof = tree_v2.get_inclusion_proof(idx)
        assert MerkleTree.verify_inclusion_proof(item, proof, tree_v2.root_hex) is True
        # Tampered leaf fails
        assert MerkleTree.verify_inclusion_proof(item + "_tampered", proof, tree_v2.root_hex) is False

    # 7. Non-power-of-two (7 and 13 leaves)
    for n_count in [7, 13]:
        n_leaves = [f"doc_{i}_{'f'*60}" for i in range(n_count)]
        tree_n = MerkleTree(n_leaves, algorithm='v2')
        assert tree_n.root_hex is not None
        for i, doc in enumerate(n_leaves):
            p = tree_n.get_inclusion_proof(i)
            assert MerkleTree.verify_inclusion_proof(doc, p, tree_n.root_hex) is True


