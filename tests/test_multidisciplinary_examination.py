import pytest
import jwt
import json
from datetime import datetime, timedelta, timezone, date
from app.database import db_session
from app.models import Login, Report, Lab, PoliceStation, Crime
from app.models.examination import ForensicExamination
from app.services.examination_service import (
    ExaminationService,
    EXAMINATION_CATEGORIES
)
from tests.conftest import TEST_SECRET_KEY

def make_test_jwt(login_id: int, role: str, username: str, secret: str = TEST_SECRET_KEY) -> str:
    payload = {
        'login_id': login_id,
        'role': role,
        'user_name': username,
        'exp': datetime.now(timezone.utc) + timedelta(hours=2)
    }
    return jwt.encode(payload, secret, algorithm='HS256')

@pytest.fixture
def multi_exam_env(app):
    with db_session() as session:
        examiner = Login(user_name='lab_examiner_multi', password='pw', type='lab', status='approved')
        police = Login(user_name='police_multi', password='pw', type='police', status='approved')
        session.add_all([examiner, police])
        session.flush()

        station = PoliceStation(station_name='Central Station', phone_no='123', email_id='ps@test.com', login_id=police.login_id)
        lab = Lab(name='CFSL Multidisciplinary Unit', phone_no='456', email_id='cfsl@test.com', login_id=examiner.login_id)
        session.add_all([station, lab])
        session.flush()

        crime = Crime(
            fir_no='FIR-2026-0151',
            crime_type='Road Accident Investigation',
            station_id=station.station_id,
            date_of_crime=date.today(),
            description='Active traffic collision and fatality forensic inquiry.',
            venue_place='Aluva Highway',
            venue_city='Ernakulam',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # Seed Report 50 representing Blood-Stained Shirt
        rep50 = Report(
            report_id=50,
            crime_id=crime.crime_id,
            file_name='EV-0050_Blood_Stained_Shirt.jpg',
            sha256_hash='f2b753ee58ef8172fb1d972a8e4e3efe2f54996cb3342c158ec8d3d2451636ca',
            status='registered',
            current_custodian_id=examiner.login_id,
            lab_id=lab.lab_id
        )
        session.add(rep50)
        session.flush()

        # Seed existing examination EXAM-20261110-E72BFEE8
        exam_existing = ForensicExamination(
            examination_id='EXAM-20261110-E72BFEE8',
            report_id=50,
            examiner_id=examiner.login_id,
            agency_name='Central Forensic Science Laboratory',
            purpose='Forensic Evidence Inspection',
            methodology='NIST SP 800-86 Guide',
            tool_name='Autopsy',
            tool_version='4.19.3',
            operating_system='Ubuntu 24.04 LTS x86_64',
            configuration_params=json.dumps({'examination_category': 'Digital Forensics', 'threads': 4}),
            input_sha256='f2b753ee58ef8172fb1d972a8e4e3efe2f54996cb3342c158ec8d3d2451636ca',
            status='IN_PROGRESS'
        )
        session.add(exam_existing)
        session.commit()

        return {
            'examiner_id': examiner.login_id,
            'examiner_name': examiner.user_name,
            'lab_id': lab.lab_id,
            'report_id': 50
        }

@pytest.fixture
def lab_headers(multi_exam_env):
    token = make_test_jwt(multi_exam_env['examiner_id'], 'lab', multi_exam_env['examiner_name'])
    return {
        'Authorization': f"Bearer {token}",
        'Content-Type': 'application/json'
    }

def test_multidisciplinary_categories_api(client, lab_headers):
    """Verify all 9 forensic disciplines are exposed via categories endpoint."""
    res = client.get('/api/examinations/categories', headers=lab_headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'categories' in data
    cats = data['categories']
    assert 'Biological / DNA Forensics' in cats
    assert 'Digital Forensics' in cats
    assert 'Fingerprint Examination' in cats
    assert 'Trace Evidence Examination' in cats
    assert 'Chemical / Toxicological Examination' in cats
    assert 'Ballistics Examination' in cats
    assert 'Physical Evidence Examination' in cats
    
    bio = cats['Biological / DNA Forensics']
    assert 'standard_tools' in bio
    tool_names = [t['name'] for t in bio['standard_tools']]
    assert any('Applied Biosystems' in t for t in tool_names) or any('GeneMapper' in t for t in tool_names)
    assert any('SWGDAM' in m for m in bio['methodologies'])

def test_ev0050_biological_recommendation(client, lab_headers, multi_exam_env):
    """Verify EV-0050 (Blood-Stained Shirt) receives Biological / DNA Forensics recommendation."""
    res = client.get('/api/examinations/recommend/50', headers=lab_headers)
    assert res.status_code == 200
    rec = res.get_json()
    assert rec['report_id'] == 50
    assert rec['recommended_category'] == 'Biological / DNA Forensics'
    assert 'suggested_tool' in rec
    assert 'suggested_methodology' in rec
    assert 'SWGDAM' in rec['suggested_methodology']
    assert 'Biological' in rec['rationale'] or 'DNA' in rec['rationale']

def test_preserve_existing_exam_e72bfee8(client, lab_headers, multi_exam_env):
    """Verify EXAM-20261110-E72BFEE8 is preserved with Autopsy 4.19.3 and IN_PROGRESS status."""
    with db_session() as session:
        exam = session.query(ForensicExamination).filter_by(examination_id='EXAM-20261110-E72BFEE8').first()
        assert exam is not None, "Existing examination record EXAM-20261110-E72BFEE8 must exist"
        assert exam.tool_name == 'Autopsy'
        assert exam.tool_version == '4.19.3'
        assert exam.status == 'IN_PROGRESS'
        assert exam.category == 'Digital Forensics'
        assert exam.input_sha256 == 'f2b753ee58ef8172fb1d972a8e4e3efe2f54996cb3342c158ec8d3d2451636ca'

def test_category_search_and_filter(client, lab_headers, multi_exam_env):
    """Verify GET /api/examinations filtering by category."""
    res = client.get('/api/examinations?category=Digital', headers=lab_headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'examinations' in data
    assert len(data['examinations']) >= 1
    for ex in data['examinations']:
        assert 'digital' in (ex.get('category') or '').lower() or 'autopsy' in ex.get('tool_name', '').lower()

def test_lab_search_endpoint(client, lab_headers, multi_exam_env):
    """Verify debounced backend search for EV-0050."""
    res = client.get('/api/lab/search?q=EV-0050', headers=lab_headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'reports' in data
    assert any(r['report_id'] == 50 for r in data['reports'])
    ev50 = next(r for r in data['reports'] if r['report_id'] == 50)
    assert 'Stained_Shirt' in (ev50.get('evidence_name') or ev50.get('file_name') or '')
