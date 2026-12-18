import os
import pytest
import datetime
import jwt
from tests.conftest import TEST_SECRET_KEY, make_jwt
from app.database import db_session
from app.models import Login, PoliceStation, Hospital, Doctor, Lab, Crime, SessionModel
from app.config import Config
import bcrypt
from werkzeug.security import generate_password_hash


@pytest.fixture
def auth_fixture_users(app):
    """Seed all five roles (Admin, Police, Hospital, Lab, Doctor) for full auth testing."""
    with db_session() as session:
        # 1. Admin
        admin_login = Login(
            user_name='auth_admin',
            password=generate_password_hash('Admin123!@#', method='scrypt'),
            type='admin',
            status='approved'
        )
        session.add(admin_login)

        # 2. Police
        police_pw = bcrypt.hashpw(b'Police123!@#', bcrypt.gensalt()).decode('utf-8')
        police_login = Login(
            user_name='auth_police',
            password=police_pw,
            type='police',
            status='approved'
        )
        session.add(police_login)
        session.flush()

        police_station = PoliceStation(
            station_name='Downtown Precinct',
            phone_no='0484-2391005',
            email_id='downtown@police.gov',
            login_id=police_login.login_id
        )
        session.add(police_station)

        # 3. Hospital
        hosp_pw = bcrypt.hashpw(b'Hospital123!@#', bcrypt.gensalt()).decode('utf-8')
        hosp_login = Login(
            user_name='auth_hospital',
            password=hosp_pw,
            type='hospital',
            status='approved'
        )
        session.add(hosp_login)
        session.flush()

        hospital = Hospital(
            name='City General Hospital',
            place='Central Avenue',
            post='Hospital PO',
            pin=682001,
            district='Central District',
            state='National',
            phone_no='0484-2391006',
            email_id='admin@cityhospital.gov',
            login_id=hosp_login.login_id
        )
        session.add(hospital)
        session.flush()

        # 4. Lab
        lab_pw = bcrypt.hashpw(b'Lab123!@#', bcrypt.gensalt()).decode('utf-8')
        lab_login = Login(
            user_name='auth_lab',
            password=lab_pw,
            type='lab',
            status='approved'
        )
        session.add(lab_login)
        session.flush()

        lab = Lab(
            hospital_id=hospital.hospital_id,
            name='Central Forensic Lab',
            phone_no='0484-2391007',
            email_id='contact@centrallab.gov',
            login_id=lab_login.login_id
        )
        session.add(lab)

        # 5. Doctor
        doc_pw = bcrypt.hashpw(b'Doctor123!@#', bcrypt.gensalt()).decode('utf-8')
        doc_login = Login(
            user_name='auth_doctor',
            password=doc_pw,
            type='doctor',
            status='approved'
        )
        session.add(doc_login)
        session.flush()

        doctor = Doctor(
            hospital_id=hospital.hospital_id,
            name='Dr. Sarah Jenkins',
            department='Pathology & Forensic Medicine',
            phone_no='0484-2391008',
            email_id='sjenkins@cityhospital.gov',
            login_id=doc_login.login_id
        )
        session.add(doctor)
        session.commit()

        return {
            'admin': {'username': 'auth_admin', 'password': 'Admin123!@#', 'role': 'admin', 'login_id': admin_login.login_id},
            'police': {'username': 'auth_police', 'password': 'Police123!@#', 'role': 'police', 'login_id': police_login.login_id},
            'hospital': {'username': 'auth_hospital', 'password': 'Hospital123!@#', 'role': 'hospital', 'login_id': hosp_login.login_id},
            'lab': {'username': 'auth_lab', 'password': 'Lab123!@#', 'role': 'lab', 'login_id': lab_login.login_id},
            'doctor': {'username': 'auth_doctor', 'password': 'Doctor123!@#', 'role': 'doctor', 'login_id': doc_login.login_id},
        }


def test_admin_login_and_dashboard_access(client, auth_fixture_users):
    """Test 1: Admin login, token issuance, profile access, and dashboard access."""
    admin_info = auth_fixture_users['admin']
    res = client.post('/api/auth/admin/login', json={
        'username': admin_info['username'],
        'password': admin_info['password'],
        'remember_me': False
    })
    assert res.status_code == 200
    data = res.get_json()
    token = data['token']
    assert token is not None
    assert data['user']['role'] == 'admin'

    # Profile verification
    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200
    assert me_res.get_json()['profile']['login']['user_name'] == admin_info['username']

    # Admin Dashboard verification
    dash_res = client.get('/api/admin/dashboard', headers={'Authorization': f'Bearer {token}'})
    assert dash_res.status_code == 200


def test_police_login_and_dashboard_access(client, auth_fixture_users):
    """Test 2: Police login, station assignment, profile access, and dashboard access."""
    police_info = auth_fixture_users['police']
    res = client.post('/api/auth/user/login', json={
        'username': police_info['username'],
        'password': police_info['password'],
        'remember_me': False
    })
    assert res.status_code == 200
    data = res.get_json()
    token = data['token']
    assert data['user']['role'] == 'police'

    # Profile verification with station
    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200
    profile = me_res.get_json()['profile']
    assert profile['station'] is not None
    assert profile['station']['station_name'] == 'Downtown Precinct'

    # Police Dashboard
    dash_res = client.get('/api/police/dashboard', headers={'Authorization': f'Bearer {token}'})
    assert dash_res.status_code == 200


def test_hospital_login_and_dashboard_access(client, auth_fixture_users):
    """Test 3: Hospital login, hospital assignment, and dashboard access."""
    hosp_info = auth_fixture_users['hospital']
    res = client.post('/api/auth/user/login', json={
        'username': hosp_info['username'],
        'password': hosp_info['password'],
        'remember_me': False
    })
    assert res.status_code == 200
    data = res.get_json()
    token = data['token']
    assert data['user']['role'] == 'hospital'

    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200
    profile = me_res.get_json()['profile']
    assert profile['hospital']['name'] == 'City General Hospital'

    dash_res = client.get('/api/hospital/dashboard', headers={'Authorization': f'Bearer {token}'})
    assert dash_res.status_code == 200


def test_laboratory_login_and_dashboard_access(client, auth_fixture_users):
    """Test 4: Lab technician login, lab assignment, and dashboard access."""
    lab_info = auth_fixture_users['lab']
    res = client.post('/api/auth/user/login', json={
        'username': lab_info['username'],
        'password': lab_info['password'],
        'remember_me': False
    })
    assert res.status_code == 200
    data = res.get_json()
    token = data['token']
    assert data['user']['role'] == 'lab'

    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200
    profile = me_res.get_json()['profile']
    assert profile['lab']['name'] == 'Central Forensic Lab'

    dash_res = client.get('/api/lab/dashboard', headers={'Authorization': f'Bearer {token}'})
    assert dash_res.status_code == 200


def test_doctor_login_and_dashboard_access(client, auth_fixture_users):
    """Test 5: Doctor login, doctor profile, and dashboard access."""
    doc_info = auth_fixture_users['doctor']
    res = client.post('/api/auth/user/login', json={
        'username': doc_info['username'],
        'password': doc_info['password'],
        'remember_me': False
    })
    assert res.status_code == 200
    data = res.get_json()
    token = data['token']
    assert data['user']['role'] == 'doctor'

    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200
    profile = me_res.get_json()['profile']
    assert profile['doctor']['name'] == 'Dr. Sarah Jenkins'

    dash_res = client.get('/api/doctor/dashboard', headers={'Authorization': f'Bearer {token}'})
    assert dash_res.status_code == 200


def test_remember_me_behavior_difference(client, auth_fixture_users):
    """Test 6 & 7: Remember Me enabled (30-day lifetime) vs Remember Me disabled (8-hour lifetime)."""
    police_info = auth_fixture_users['police']

    # 1. Login with Remember Me = True
    res_persistent = client.post('/api/auth/user/login', json={
        'username': police_info['username'],
        'password': police_info['password'],
        'remember_me': True
    })
    assert res_persistent.status_code == 200
    token_p = res_persistent.get_json()['token']
    decoded_p = jwt.decode(token_p, TEST_SECRET_KEY, algorithms=['HS256'])
    assert decoded_p['remember_me'] is True
    # Lifetime ~30 days
    lifetime_p_seconds = decoded_p['exp'] - decoded_p['iat']
    assert 29 * 86400 <= lifetime_p_seconds <= 31 * 86400

    # 2. Login with Remember Me = False
    res_session = client.post('/api/auth/user/login', json={
        'username': police_info['username'],
        'password': police_info['password'],
        'remember_me': False
    })
    assert res_session.status_code == 200
    token_s = res_session.get_json()['token']
    decoded_s = jwt.decode(token_s, TEST_SECRET_KEY, algorithms=['HS256'])
    assert decoded_s['remember_me'] is False
    # Lifetime ~8 hours
    lifetime_s_seconds = decoded_s['exp'] - decoded_s['iat']
    assert 7 * 3600 <= lifetime_s_seconds <= 9 * 3600


def test_expired_jwt_rejection(client, auth_fixture_users):
    """Test 8: Expired JWT tokens are strictly rejected with 401."""
    police_info = auth_fixture_users['police']
    expired_token = make_jwt(police_info['login_id'], 'police', police_info['username'], expired=True)

    res = client.get('/api/police/dashboard', headers={'Authorization': f'Bearer {expired_token}'})
    assert res.status_code == 401
    assert 'expired' in res.get_json().get('error', '').lower()


def test_invalid_jwt_rejection(client):
    """Test 9: Invalid/malformed JWT tokens are rejected with 401."""
    res = client.get('/api/user/me', headers={'Authorization': 'Bearer malformed.or.invalid.token'})
    assert res.status_code == 401
    assert 'invalid' in res.get_json().get('error', '').lower()


def test_missing_jwt_rejection(client):
    """Test 10: Missing JWT tokens are rejected with 401."""
    res = client.get('/api/user/me')
    assert res.status_code == 401
    assert 'missing' in res.get_json().get('error', '').lower()


def test_logout_and_subsequent_invalidation(client, auth_fixture_users):
    """Test 11: Logging out revokes the session and subsequent requests fail."""
    admin_info = auth_fixture_users['admin']
    res = client.post('/api/auth/admin/login', json={
        'username': admin_info['username'],
        'password': admin_info['password']
    })
    token = res.get_json()['token']

    # Confirm session works
    me_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert me_res.status_code == 200

    # Logout
    logout_res = client.post('/api/auth/logout', headers={'Authorization': f'Bearer {token}'})
    assert logout_res.status_code == 200
    assert 'logged out' in logout_res.get_json().get('message', '').lower()

    # Subsequent request using same token must fail
    followup_res = client.get('/api/user/me', headers={'Authorization': f'Bearer {token}'})
    assert followup_res.status_code == 401


def test_rbac_boundary_enforcement(client, auth_fixture_users):
    """Test 12: Role-based boundary enforcement between agency domains."""
    police_info = auth_fixture_users['police']
    res = client.post('/api/auth/user/login', json={
        'username': police_info['username'],
        'password': police_info['password']
    })
    police_token = res.get_json()['token']

    # Police cannot access Admin Dashboard
    admin_res = client.get('/api/admin/dashboard', headers={'Authorization': f'Bearer {police_token}'})
    assert admin_res.status_code == 403

    # Police cannot access Hospital Dashboard
    hosp_res = client.get('/api/hospital/dashboard', headers={'Authorization': f'Bearer {police_token}'})
    assert hosp_res.status_code == 403


def test_complete_role_selection_and_credential_matrix(client, auth_fixture_users, monkeypatch):
    """
    Phase 2 & 3 Complete 5x5 Matrix:
    - /api/auth/user/login strictly enforces selected role == account role (for police, hospital, lab, doctor).
    - Admin role selection or admin credentials are always rejected on /api/auth/user/login.
    - /api/auth/admin/login strictly allows admin role + admin credentials, rejecting all others.
    - Wrong password with wrong role returns generic 401 (no role enumeration).
    - Mismatched role creates no sessions and logs a SECURITY audit entry.
    """
    from app.models import AuditLog, SessionModel
    from app.database import db_session

    monkeypatch.setenv('CIPHORA_LOGIN_RATE_LIMIT', '100/60')
    monkeypatch.setenv('CIPHORA_LOGIN_IP_RATE_LIMIT', '500/60')

    user_roles = ['police', 'hospital', 'lab', 'doctor']
    all_roles = ['admin', 'police', 'hospital', 'lab', 'doctor']
    expected_generic = 'Invalid username or password. Please check your credentials and try again.'
    baseline_fail_bytes = None

    # 1. User login endpoint: full 5 (selected) x 5 (credential) matrix
    for selected_role in all_roles:
        for cred_role in all_roles:
            creds = auth_fixture_users[cred_role]
            res = client.post('/api/auth/user/login', json={
                'username': creds['username'],
                'password': creds['password'],
                'role': selected_role,
            })
            if selected_role == cred_role and cred_role in user_roles:
                assert res.status_code == 200, f"Expected allow for {selected_role}/{cred_role}, got {res.status_code}: {res.data}"
                body = res.get_json()
                assert body['user']['role'] == cred_role
                assert body['token']
            else:
                assert res.status_code == 401, f"Expected generic 401 reject for {selected_role}/{cred_role}, got {res.status_code}: {res.data}"
                body = res.get_json()
                assert list(body.keys()) == ['error']
                assert body['error'] == expected_generic
                if baseline_fail_bytes is None:
                    baseline_fail_bytes = res.data
                else:
                    assert res.data == baseline_fail_bytes

    # Exact regression scenario: Selected Laboratory ('lab') + valid Hospital credentials -> generic 401
    lab_hosp_res = client.post('/api/auth/user/login', json={
        'username': auth_fixture_users['hospital']['username'],
        'password': auth_fixture_users['hospital']['password'],
        'role': 'lab',
    })
    assert lab_hosp_res.status_code == 401
    assert lab_hosp_res.data == baseline_fail_bytes

    # Laboratory alias ('laboratory') works ONLY with lab credentials, rejected identically with hospital
    assert client.post('/api/auth/user/login', json={
        'username': auth_fixture_users['lab']['username'],
        'password': auth_fixture_users['lab']['password'],
        'role': 'laboratory',
    }).status_code == 200
    r_alias_mismatch = client.post('/api/auth/user/login', json={
        'username': auth_fixture_users['hospital']['username'],
        'password': auth_fixture_users['hospital']['password'],
        'role': 'laboratory',
    })
    assert r_alias_mismatch.status_code == 401
    assert r_alias_mismatch.data == baseline_fail_bytes

    # Empty or tampered invalid role strings rejected with identical generic 401
    for bad_role in ('', '   ', 'superadmin', 'root'):
        r_bad = client.post('/api/auth/user/login', json={
            'username': auth_fixture_users['hospital']['username'],
            'password': auth_fixture_users['hospital']['password'],
            'role': bad_role,
        })
        assert r_bad.status_code == 401
        assert r_bad.data == baseline_fail_bytes

    # 2. Admin login endpoint matrix
    admin_creds = auth_fixture_users['admin']
    ok_adm = client.post('/api/auth/admin/login', json={
        'username': admin_creds['username'],
        'password': admin_creds['password'],
        'role': 'admin',
    })
    assert ok_adm.status_code == 200
    assert ok_adm.get_json()['user']['role'] == 'admin'

    for bad_adm_role in ('police', 'hospital', 'lab', 'doctor', 'superadmin'):
        r_adm_bad = client.post('/api/auth/admin/login', json={
            'username': admin_creds['username'],
            'password': admin_creds['password'],
            'role': bad_adm_role,
        })
        assert r_adm_bad.status_code == 401
        assert r_adm_bad.data == baseline_fail_bytes

    for non_admin_role in user_roles:
        c = auth_fixture_users[non_admin_role]
        r_non_adm = client.post('/api/auth/admin/login', json={
            'username': c['username'],
            'password': c['password'],
            'role': 'admin',
        })
        assert r_non_adm.status_code == 401
        assert r_non_adm.data == baseline_fail_bytes

    # 3. Unknown username and wrong password must return byte-identical 401 (no enumeration)
    unk_res = client.post('/api/auth/user/login', json={
        'username': 'nonexistent_user_xyz_123',
        'password': 'CompletelyWrongPassword!1',
        'role': 'police',
    })
    assert unk_res.status_code == 401
    assert unk_res.data == baseline_fail_bytes

    enum_res = client.post('/api/auth/user/login', json={
        'username': auth_fixture_users['hospital']['username'],
        'password': 'CompletelyWrongPassword!1',
        'role': 'lab',
    })
    assert enum_res.status_code == 401
    assert enum_res.data == baseline_fail_bytes

    # Verify SECURITY audit logs captured role mismatch
    from app.services.audit_service import classify_audit_action
    with db_session() as s:
        sec_logs = s.query(AuditLog).all()
        assert any(
            'role mismatch' in (log.action or '').lower()
            and classify_audit_action(log.action) == ('SECURITY', 'WARNING')
            for log in sec_logs
        )
        # Mismatch on hospital user should NOT have left an active session for mismatched attempt
        hosp_sessions = s.query(SessionModel).filter_by(login_id=auth_fixture_users['hospital']['login_id']).all()
        assert len(hosp_sessions) == 1  # only the 1 valid hospital/hospital login


def test_cross_role_api_matrix_and_forged_jwt_claim(client, auth_fixture_users, monkeypatch):
    """Verify 5x5 API authorization matrix, forged JWT claim override, and post-logout invalidation."""
    from tests.conftest import make_jwt
    monkeypatch.setenv('CIPHORA_LOGIN_IP_RATE_LIMIT', '500/60')
    monkeypatch.setenv('CIPHORA_LOGIN_RATE_LIMIT', '100/60')

    tokens = {}
    for role in ('police', 'hospital', 'lab', 'doctor'):
        r = client.post('/api/auth/user/login', json={
            'username': auth_fixture_users[role]['username'],
            'password': auth_fixture_users[role]['password'],
            'role': role,
        })
        assert r.status_code == 200
        tokens[role] = r.get_json()['token']
    r_adm = client.post('/api/auth/admin/login', json={
        'username': auth_fixture_users['admin']['username'],
        'password': auth_fixture_users['admin']['password'],
        'role': 'admin',
    })
    assert r_adm.status_code == 200
    tokens['admin'] = r_adm.get_json()['token']

    endpoints = {
        'admin': '/api/admin/dashboard',
        'police': '/api/police/dashboard',
        'hospital': '/api/hospital/dashboard',
        'lab': '/api/lab/dashboard',
        'doctor': '/api/doctor/dashboard',
    }

    for token_role, tok in tokens.items():
        for target_role, url in endpoints.items():
            res = client.get(url, headers={'Authorization': f'Bearer {tok}'})
            if token_role == target_role:
                assert res.status_code == 200, f"{token_role} failed own dashboard {url}: {res.status_code}"
            else:
                assert res.status_code == 403, f"{token_role} bypassed RBAC on {url}: {res.status_code}"

    # Forged JWT with hospital role claim for a police login_id:
    # 1) When active sessions exist for the user, unregistered forged token is rejected with 401
    forged_tok = make_jwt(
        auth_fixture_users['police']['login_id'],
        'hospital',
        auth_fixture_users['police']['username'],
    )
    assert client.get('/api/hospital/dashboard', headers={'Authorization': f'Bearer {forged_tok}'}).status_code == 401

    # 2) Even if no sessions exist for the user, middleware enforces DB login.type == 'police' -> 403
    from app.database import db_session
    from app.models import SessionModel
    with db_session() as s:
        s.query(SessionModel).filter_by(login_id=auth_fixture_users['police']['login_id']).delete()
        s.commit()
    forged_res = client.get('/api/hospital/dashboard', headers={'Authorization': f'Bearer {forged_tok}'})
    assert forged_res.status_code == 403
    assert 'hospital role' in forged_res.get_json().get('error', '').lower()

    # Logout invalidation for user role (hospital)
    hosp_tok = tokens['hospital']
    assert client.post('/api/auth/logout', headers={'Authorization': f'Bearer {hosp_tok}'}).status_code == 200
    assert client.get('/api/hospital/dashboard', headers={'Authorization': f'Bearer {hosp_tok}'}).status_code == 401
    assert client.get('/api/user/me', headers={'Authorization': f'Bearer {hosp_tok}'}).status_code == 401


def test_pending_and_deactivated_accounts_rejected_even_with_matching_role(client, auth_fixture_users):
    """Unapproved (pending) and deactivated accounts are rejected even when selected role matches."""
    from app.database import db_session
    from app.models import Login
    from app.services.password_policy import hash_password_secure

    with db_session() as s:
        pw = hash_password_secure('StrongPass!123')
        s.add_all([
            Login(user_name='pending_hosp', password=pw, type='hospital', status='pending'),
            Login(user_name='deactivated_lab', password=pw, type='lab', status='deactivated'),
        ])
        s.commit()

    r_pend = client.post('/api/auth/user/login', json={
        'username': 'pending_hosp', 'password': 'StrongPass!123', 'role': 'hospital',
    })
    assert r_pend.status_code == 401
    assert r_pend.get_json() == {'error': 'Invalid username or password. Please check your credentials and try again.'}

    r_deact = client.post('/api/auth/user/login', json={
        'username': 'deactivated_lab', 'password': 'StrongPass!123', 'role': 'lab',
    })
    assert r_deact.status_code == 401
    assert r_deact.data == r_pend.data


