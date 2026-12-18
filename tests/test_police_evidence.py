import io
import json
import pytest
from tests.conftest import make_jwt

def test_get_evidence_empty(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {police_token}'})
    assert res.status_code == 200
    data = res.get_json()
    assert 'evidence' in data
    assert 'metrics' in data
    assert data['metrics']['total_items'] == 0
    assert data['metrics']['physical_count'] == 0
    assert data['metrics']['digital_count'] == 0

def test_register_digital_evidence_requires_file(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    payload = {
        'crime_id': seed_users['crime_id'],
        'evidence_name': 'Suspect Hard Drive Image',
        'evidence_type': 'digital'
    }
    res = client.post('/api/police/evidence', json=payload, headers={'Authorization': f'Bearer {police_token}'})
    assert res.status_code == 400
    data = res.get_json()
    assert 'Digital evidence requires an evidence file upload' in data['error']

def test_register_physical_evidence_creates_manifest_and_sha256(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    payload = {
        'crime_id': seed_users['crime_id'],
        'evidence_name': 'Blood-Stained Cotton Fabric',
        'evidence_type': 'physical',
        'condition': 'Sealed in Tamper-Evident Bag',
        'seizure_location': 'Crime Scene Bedroom Floor',
        'officer_name': 'Officer Smith (Badge #4092)',
        'description': 'Recovered fabric exhibit with presumptive positive blood traces.'
    }
    res = client.post('/api/police/evidence', json=payload, headers={'Authorization': f'Bearer {police_token}'})
    assert res.status_code == 201
    data = res.get_json()
    assert 'evidence' in data
    ev = data['evidence']
    assert ev['evidence_name'] == 'Blood-Stained Cotton Fabric'
    assert ev['evidence_type'] == 'physical'
    assert len(ev['sha256_hash']) == 64
    assert len(ev['md5_hash']) == 32
    assert ev['status'] == 'collected'

    # Check evidence list now contains it
    list_res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {police_token}'})
    assert list_res.status_code == 200
    list_data = list_res.get_json()
    assert list_data['metrics']['total_items'] == 1
    assert list_data['metrics']['physical_count'] == 1
    assert list_data['metrics']['digital_count'] == 0
    item = list_data['evidence'][0]
    assert item['evidence_name'] == 'Blood-Stained Cotton Fabric'
    assert item['fir_no'] == 'FIR-2026-9081'
    assert item['sha256_hash'] == ev['sha256_hash']

def test_register_digital_evidence_with_file_upload(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    file_bytes = b"SAMPLE_FORENSIC_RAW_RAM_DUMP_CIPHORA_EVIDENCE_PAYLOAD"
    data = {
        'crime_id': str(seed_users['crime_id']),
        'evidence_name': 'RAM Memory Dump artifact.bin',
        'evidence_type': 'digital',
        'condition': 'Hardware Volatile Memory Captured',
        'seizure_location': 'Target Server Room Rack 4',
        'officer_name': 'Detective Miller',
        'description': 'RAM capture taken before system shutdown.',
        'file': (io.BytesIO(file_bytes), 'memory_dump.bin')
    }
    res = client.post('/api/police/evidence', data=data, content_type='multipart/form-data', headers={'Authorization': f'Bearer {police_token}'})
    assert res.status_code == 201
    ev = res.get_json()['evidence']
    assert ev['evidence_type'] == 'digital'
    assert len(ev['sha256_hash']) == 64

    # Check custody history via evidence API
    custody_res = client.get(f"/api/evidence/{ev['report_id']}/custody", headers={'Authorization': f'Bearer {police_token}'})
    assert custody_res.status_code == 200
    custody_data = custody_res.get_json()
    assert len(custody_data['custody_events']) >= 1
    assert custody_data['custody_events'][0]['action_type'] == 'COLLECTION'
    assert custody_data['custody_events'][0]['integrity_status'] == 'VERIFIED'

def test_get_recipients(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    res = client.get('/api/police/recipients', headers={'Authorization': f'Bearer {police_token}'})
    assert res.status_code == 200
    data = res.get_json()
    assert 'labs' in data
    assert 'hospitals' in data
    assert 'stations' in data

def test_handshake_initiation_from_police_evidence(client, seed_users):
    police_token = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')
    # 1. Register evidence
    payload = {
        'crime_id': seed_users['crime_id'],
        'evidence_name': 'Recovered Exhibit Item #1',
        'evidence_type': 'physical',
        'condition': 'Sealed & Intact',
        'seizure_location': 'Scene Location A',
        'officer_name': 'Officer Smith',
        'description': 'Physical evidence for handshake test.'
    }
    reg_res = client.post('/api/police/evidence', json=payload, headers={'Authorization': f'Bearer {police_token}'})
    assert reg_res.status_code == 201
    report_id = reg_res.get_json()['evidence']['report_id']

    # 2. Initiate custody handshake
    hs_payload = {
        'expires_in_minutes': 30,
        'notes': 'Transfer to Regional Forensic Science Lab'
    }
    hs_res = client.post(f'/api/evidence/{report_id}/custody/handshake/initiate', json=hs_payload, headers={'Authorization': f'Bearer {police_token}'})
    assert hs_res.status_code == 201
    hs_data = hs_res.get_json()
    assert 'data' in hs_data
    assert 'transfer_code' in hs_data['data']
    assert 'raw_token' in hs_data['data']
    assert 'qr_payload' in hs_data['data']

    # 3. Check /api/police/evidence shows Pending Transfer
    list_res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {police_token}'})
    assert list_res.status_code == 200
    evidence = list_res.get_json()['evidence']
    target = next((e for e in evidence if e['report_id'] == report_id), None)
    assert target is not None
    assert target['is_pending_transfer'] is True
    assert target['custody_status'] == 'Pending Transfer'
    assert list_res.get_json()['metrics']['pending_transfers'] >= 1

    # 4. Attempt duplicate transfer on pending item should fail
    dup_res = client.post(f'/api/evidence/{report_id}/custody/handshake/initiate', json=hs_payload, headers={'Authorization': f'Bearer {police_token}'})
    assert dup_res.status_code in (400, 409)


