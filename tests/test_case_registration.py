import pytest
from tests.conftest import make_jwt

@pytest.fixture
def police_headers(seed_users):
    token = make_jwt(
        login_id=seed_users['police_login_id'],
        role='police',
        username='officer_smith'
    )
    return {
        'Authorization': f'Bearer {token}',
        'Content-Type': 'application/json'
    }

def test_successful_case_registration_with_all_required_fields(client, police_headers):
    """Ensure valid case FIR submissions with all 4 required fields succeed."""
    payload = {
        'fir_no': 'FIR-2026-0151',
        'crime_type': 'Road Accident Investigation',
        'date_of_crime': '2026-11-07',
        'description': 'A road accident was reported in Aluva. During preliminary investigation, a blood-stained shirt was recovered.'
    }
    res = client.post('/api/police/cases', json=payload, headers=police_headers)
    assert res.status_code == 201
    data = res.get_json()
    assert 'registered successfully' in data['message']
    assert data['fir_no'] == 'FIR-2026-0151'
    assert data.get('crime_id') is not None

def test_missing_required_fields(client, police_headers):
    """Ensure submission with missing fields returns 400 and identifies missing fields."""
    res = client.post('/api/police/cases', json={}, headers=police_headers)
    assert res.status_code == 400
    data = res.get_json()
    assert 'Missing required fields' in data['error']
    assert 'fir_no' in data['missing_fields']
    assert 'crime_type' in data['missing_fields']
    assert 'date_of_crime' in data['missing_fields']
    assert 'description' in data['missing_fields']

def test_missing_single_field(client, police_headers):
    """Ensure missing single field (e.g. description) highlights that exact field."""
    payload = {
        'fir_no': 'FIR-2026-0152',
        'crime_type': 'Cyber Fraud Investigation',
        'date_of_crime': '2026-11-08',
        'description': ''
    }
    res = client.post('/api/police/cases', json=payload, headers=police_headers)
    assert res.status_code == 400
    data = res.get_json()
    assert 'description' in data['missing_fields']
    assert data['field'] == 'description'

def test_invalid_date_format(client, police_headers):
    """Ensure invalid date formats are rejected with informative error message."""
    payload = {
        'fir_no': 'FIR-2026-0153',
        'crime_type': 'Cyber Fraud Investigation',
        'date_of_crime': '08/11/2026', # Invalid format, expects YYYY-MM-DD
        'description': 'Valid test incident description'
    }
    res = client.post('/api/police/cases', json=payload, headers=police_headers)
    assert res.status_code == 400
    data = res.get_json()
    assert data['error_code'] == 'INVALID_DATE'

def test_description_too_long(client, police_headers):
    """Ensure descriptions exceeding 500 characters are rejected with character count."""
    payload = {
        'fir_no': 'FIR-2026-0154',
        'crime_type': 'Cyber Fraud Investigation',
        'date_of_crime': '2026-11-08',
        'description': 'A' * 501 # 501 chars exceeds 500 limit
    }
    res = client.post('/api/police/cases', json=payload, headers=police_headers)
    assert res.status_code == 400
    data = res.get_json()
    assert data['error_code'] == 'DESCRIPTION_TOO_LONG'

def test_duplicate_fir_rejection(client, police_headers):
    """Ensure duplicate FIR numbers are rejected with 409 Conflict."""
    # Seed already has 'FIR-2026-9081'
    payload = {
        'fir_no': 'FIR-2026-9081',
        'crime_type': 'Duplicate Attempt Investigation',
        'date_of_crime': '2026-11-08',
        'description': 'Attempting to register identical FIR number.'
    }
    res = client.post('/api/police/cases', json=payload, headers=police_headers)
    assert res.status_code == 409
    data = res.get_json()
    assert data['error_code'] == 'DUPLICATE_FIR_NUMBER'
    assert 'already registered' in data['error']
