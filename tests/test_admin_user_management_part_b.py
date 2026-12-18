import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import create_engine, text
from werkzeug.security import generate_password_hash

from app.database import db_session, get_engine
from app.models.audit import AuditLog
from app.models.user import Doctor, Hospital, Login, PoliceStation
from scripts.rename_test_users import apply_renames, parse_mappings
from tests.conftest import make_jwt


def _pg_admin_url_and_test_db():
    """Returns `(admin_postgres_url, test_db_name, test_db_url)` from .env without touching ciphora_db."""
    from dotenv import dotenv_values
    env_vals = dotenv_values(os.path.join(os.path.dirname(__file__), '..', '.env'))
    base_url = (env_vals.get('DATABASE_URL') or '').strip()
    if not base_url:
        pg_user = env_vals.get('PG_USER', 'postgres')
        pg_pw = env_vals.get('PG_PASSWORD', 'postgres')
        pg_host = env_vals.get('PG_HOST', 'localhost')
        pg_port = env_vals.get('PG_PORT', '5432')
        pg_db = env_vals.get('PG_DB', 'ciphora_db')
        base_url = f"postgresql+psycopg://{pg_user}:{pg_pw}@{pg_host}:{pg_port}/{pg_db}"
    if not base_url.startswith('postgresql'):
        return None, None, None
    prefix, _ = base_url.rsplit('/', 1)
    test_db_name = f"ciphora_test_mig0009_{uuid.uuid4().hex[:8]}"
    return f"{prefix}/postgres", test_db_name, f"{prefix}/{test_db_name}"


class TestPartBUserManagementAPI:
    def test_departments_catalog_and_global_ci_email_409(self, client, seed_users):
        admin_tok = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')

        pub_res = client.get('/api/auth/departments')
        assert pub_res.status_code == 200
        pub_names = {d['name'] for d in pub_res.get_json()['departments']}
        assert {'Forensic Medicine', 'Emergency', 'Pathology', 'Radiology', 'Digital Forensics', 'Cyber Cell', 'Admin'} <= pub_names

        adm_res = client.get('/api/admin/departments', headers={'Authorization': f'Bearer {admin_tok}'})
        assert adm_res.status_code == 200
        assert {d['name'] for d in adm_res.get_json()['departments']} == pub_names

        # Create approved hospital & doctor via Admin API
        h_create = client.post(
            '/api/admin/users',
            headers={'Authorization': f'Bearer {admin_tok}'},
            json={
                'role': 'hospital',
                'user_name': 'hosp_unique_1',
                'name': 'City Medico-Legal Hospital',
                'organization': 'City Medico-Legal Hospital',
                'email_id': 'UniqueHospital@Ciphora.Gov',
                'phone_no': '9000011111',
                'department': 'Admin',
                'district': 'North Zone',
                'status': 'approved',
                'password': 'Password123!',
                'confirm_password': 'Password123!',
            },
        )
        assert h_create.status_code == 201
        hosp_login_id = h_create.get_json()['login_id']

        # Case-insensitive cross-role duplicate email rejected on public /register -> HTTP 409
        reg_dup = client.post(
            '/api/auth/register',
            json={
                'role': 'doctor',
                'name': 'Dr. Dup Test',
                'organization': 'City Medico-Legal Hospital',
                'email_id': '  uniquehospital@ciphora.gov ',
                'phone_no': '9000022222',
                'department': 'Forensic Medicine',
                'username': 'dr_dup_email',
                'password': 'Password123!',
                'confirm_password': 'Password123!',
            },
        )
        assert reg_dup.status_code == 409
        assert reg_dup.get_json()['error'] == 'Email already in use'
        assert reg_dup.get_json()['field'] == 'email_id'

        # Invalid free-text department rejected with 400
        bad_dept = client.post(
            '/api/admin/users',
            headers={'Authorization': f'Bearer {admin_tok}'},
            json={
                'role': 'doctor',
                'user_name': 'dr_bad_dept',
                'name': 'Dr. Bad Dept',
                'email_id': 'dr.baddept@ciphora.gov',
                'department': 'Arbitrary Free Text Dept',
                'password': 'Password123!',
                'confirm_password': 'Password123!',
            },
        )
        assert bad_dept.status_code == 400
        assert bad_dept.get_json()['field'] == 'department'

        # Create valid doctor user
        d_create = client.post(
            '/api/admin/users',
            headers={'Authorization': f'Bearer {admin_tok}'},
            json={
                'role': 'doctor',
                'user_name': 'dr_partb_1',
                'name': 'Dr. PartB',
                'email_id': 'dr.partb@ciphora.gov',
                'phone_no': '9000033333',
                'department': 'Forensic Medicine',
                'district': 'Central',
                'password': 'Password123!',
                'confirm_password': 'Password123!',
            },
        )
        assert d_create.status_code == 201
        doc_login_id = d_create.get_json()['login_id']

        # Edit profile trying to reuse hospital's email (different case) -> HTTP 409
        edit_dup = client.patch(
            f'/api/admin/users/{doc_login_id}',
            headers={'Authorization': f'Bearer {admin_tok}'},
            json={
                'name': 'Dr. PartB Updated',
                'email_id': 'UNIQUEHOSPITAL@CIPHORA.GOV',
                'department': 'Pathology',
                'district': 'South',
            },
        )
        assert edit_dup.status_code == 409
        assert edit_dup.get_json()['error'] == 'Email already in use'

        # Verify separate fields preserved on Hospital (district vs department vs organization)
        h_det = client.get(f'/api/admin/users/{hosp_login_id}/details', headers={'Authorization': f'Bearer {admin_tok}'})
        assert h_det.status_code == 200
        hu = h_det.get_json()['user']
        assert hu['organization'] == 'City Medico-Legal Hospital'
        assert hu['department'] == 'Admin'
        assert hu['district'] == 'North Zone'
        assert hu['registered_at'] is not None

    def test_historical_null_created_at_not_inferred_from_unrelated_audit(self, client, seed_users):
        admin_tok = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')
        with db_session() as s:
            legacy_login = Login(
                user_name='legacy_imported_user',
                password=generate_password_hash('Strong!123'),
                type='police',
                status='approved',
                email='legacy.imported@test.local',
                created_at=None,
            )
            s.add(legacy_login)
            s.flush()
            legacy_id = legacy_login.login_id
            # Simulate a pre-tracking historical row whose created_at was NULL
            s.execute(text("UPDATE login SET created_at = NULL WHERE login_id = :lid"), {'lid': legacy_id})
            s.add(PoliceStation(
                station_name='Legacy Station',
                district='Old District',
                phone_no='111222',
                email_id='legacy.imported@test.local',
                login_id=legacy_id,
            ))
            # Unrelated operational/login audit log must NOT be treated as registration date
            s.add(AuditLog(login_id=legacy_id, action='Police Login Successful'))
            s.flush()

        res = client.get('/api/admin/users?search=legacy_imported_user', headers={'Authorization': f'Bearer {admin_tok}'})
        assert res.status_code == 200
        users = res.get_json()['users']
        assert len(users) == 1
        assert users[0]['registered_at'] is None
        assert users[0]['created_at'] is None

    def test_departments_staff_counts_legacy_and_patch(self, client, seed_users, monkeypatch):
        admin_tok = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')
        headers = {'Authorization': f'Bearer {admin_tok}'}

        with db_session() as s:
            h_l = Login(user_name='hosp_cnt_1', password=generate_password_hash('Strong!123'), type='hospital', status='approved', email='hospcnt@test.local')
            d1_l = Login(user_name='doc_std_cnt', password=generate_password_hash('Strong!123'), type='doctor', status='approved', email='docstd@test.local')
            d2_l = Login(user_name='doc_hist_cnt', password=generate_password_hash('Strong!123'), type='doctor', status='pending', email='dochist@test.local')
            s.add_all([h_l, d1_l, d2_l])
            s.flush()
            hosp = Hospital(name='Count Check Hospital', district='Central', phone_no='555111', email_id='hospcnt@test.local', login_id=h_l.login_id)
            s.add(hosp)
            s.flush()
            s.add(Doctor(name='Dr Standard Count', phone_no='555222', email_id='docstd@test.local', department='Forensic Medicine', hospital_id=hosp.hospital_id, login_id=d1_l.login_id))
            s.add(Doctor(name='Dr Legacy Count', phone_no='555333', email_id='dochist@test.local', department='doctor unit aluva', hospital_id=hosp.hospital_id, login_id=d2_l.login_id))
            s.flush()

        res = client.get('/api/admin/departments', headers=headers)
        assert res.status_code == 200
        data = res.get_json()
        summary = data['summary']
        assert summary['total_users'] >= 3
        assert summary['active_users'] >= 2
        assert summary['pending_users'] >= 1
        assert summary['by_role']['doctor'] >= 2
        assert summary['by_role']['hospital'] >= 1
        assert summary['total_hospitals'] >= 1
        assert summary['departments_with_staff'] >= 2
        assert summary['assigned_staff_total'] >= 2

        fm_row = next(d for d in data['departments'] if d['name'] == 'Forensic Medicine')
        assert fm_row['staff_count'] >= 1
        assert any(m['user_name'] == 'doc_std_cnt' for m in fm_row['staff_members'])

        hist_row = next(d for d in data['legacy_departments'] if d['name'] == 'doctor unit aluva')
        assert hist_row['staff_count'] == 1
        assert hist_row['staff_members'][0]['user_name'] == 'doc_hist_cnt'

        # When `departments` table exists -> POST and PATCH work cleanly
        if data.get('has_departments_table'):
            add_res = client.post(
                '/api/admin/departments',
                json={'name': 'Toxicology Unit', 'description': 'Initial scope'},
                headers=headers,
            )
            assert add_res.status_code == 201
            tox = next(d for d in add_res.get_json()['departments'] if d['name'] == 'Toxicology Unit')
            patch_res = client.patch(
                f"/api/admin/departments/{tox['department_id']}",
                json={'name': 'Toxicology & Poisons', 'description': 'Updated forensic toxicology', 'is_active': True},
                headers=headers,
            )
            assert patch_res.status_code == 200
            updated = next(d for d in patch_res.get_json()['departments'] if d['department_id'] == tox['department_id'])
            assert updated['name'] == 'Toxicology & Poisons'
            assert updated['description'] == 'Updated forensic toxicology'

        # Pre-0009 (no `departments` table) -> PATCH returns 409 safely without mutating DB
        monkeypatch.setattr('app.api.admin.has_table', lambda tbl: False if tbl == 'departments' else True)
        res_409 = client.patch('/api/admin/departments/1', json={'description': 'Blocked pre-0009'}, headers=headers)
        assert res_409.status_code == 409

    def test_optional_manual_rename_script_dry_run_and_apply(self, client, seed_users):
        with db_session() as s:
            doc_l = Login(user_name='test_rename_doc', password=generate_password_hash('Strong!123'), type='doctor', status='approved', email='ren.doc@test.local')
            s.add(doc_l)
            s.flush()
            doc_id = doc_l.login_id
            s.add(Doctor(name='doctor test old', phone_no='777', email_id='ren.doc@test.local', department='Forensic Medicine', login_id=doc_id))
            other_l = Login(user_name='untouched_doc', password=generate_password_hash('Strong!123'), type='doctor', status='approved', email='untouched@test.local')
            s.add(other_l)
            s.flush()
            other_id = other_l.login_id
            s.add(Doctor(name='Keep Untouched', phone_no='888', email_id='untouched@test.local', department='Pathology', login_id=other_id))
            s.flush()

        from app.db import DBConnection
        db = DBConnection()
        mappings = parse_mappings([f'{doc_id}=Dr. Anil Kumar'])

        # Dry-run leaves DB untouched
        apply_renames(db, mappings, apply_changes=False)
        with db_session() as s:
            assert s.query(Doctor).filter_by(login_id=doc_id).first().name == 'doctor test old'

        # Apply updates ONLY requested user + writes audit event
        changed = apply_renames(db, mappings, apply_changes=True)
        assert changed == 1
        with db_session() as s:
            assert s.query(Doctor).filter_by(login_id=doc_id).first().name == 'Dr. Anil Kumar'
            assert s.query(Doctor).filter_by(login_id=other_id).first().name == 'Keep Untouched'
            audit = s.query(AuditLog).filter(AuditLog.action.like(f'%Manual rename applied%ID #{doc_id}%')).first()
            assert audit is not None

    def test_legacy_duplicate_emails_preserved_while_blocking_new_conflicts(self, client, seed_users):
        """
        Mirrors preserved testing accounts (#62 & #65 both with doc@gmail.com):
        1. Existing duplicate accounts remain untouched and intact.
        2. New registration / Admin Create User with doc@gmail.com -> 409.
        3. Unrelated user edit trying to claim doc@gmail.com -> 409.
        4. Updating non-email fields on one preserved account succeeds without modifying emails.
        """
        admin_tok = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')
        police_tok = make_jwt(seed_users['police_login_id'], 'police', 'officer_smith')

        with db_session() as s:
            # Mirrors ciphora_db state where pre-0009 legacy doctors #62 & #65 hold doc@gmail.com in `doctor.email_id`
            l62 = Login(user_name='legacy_doc1', password=generate_password_hash('Strong!123'), type='doctor', status='approved', email=None)
            l65 = Login(user_name='legacy_doc123', password=generate_password_hash('Strong!123'), type='doctor', status='approved', email=None)
            other_l = Login(user_name='other_lab', password=generate_password_hash('Strong!123'), type='lab', status='approved', email='other@lab.local')
            s.add_all([l62, l65, other_l])
            s.flush()
            s.add(Doctor(name='doctor 1', phone_no='111', email_id='doc@gmail.com', department='doctor unit aluva', login_id=l62.login_id))
            s.add(Doctor(name='doctor sam', phone_no='222', email_id='doc@gmail.com', department='doctor', login_id=l65.login_id))
            from app.models.user import Lab
            s.add(Lab(name='Other Lab', phone_no='333', email_id='other@lab.local', login_id=other_l.login_id))
            s.commit()
            id62, id65, id_other = l62.login_id, l65.login_id, other_l.login_id

        # Non-admin denied creating departments or users
        non_adm = client.post('/api/admin/departments', headers={'Authorization': f'Bearer {police_tok}'}, json={'name': 'Toxicology'})
        assert non_adm.status_code == 403

        # Admin can add a department when departments table exists
        dept_res = client.post('/api/admin/departments', headers={'Authorization': f'Bearer {admin_tok}'}, json={'name': 'Ballistics'})
        assert dept_res.status_code == 201
        assert any(d['name'] == 'Ballistics' for d in dept_res.get_json()['departments'])

        # 2a. Public registration using preserved duplicate email fails with 409
        reg_409 = client.post('/api/auth/register', json={
            'role': 'police',
            'name': 'New Officer',
            'organization': 'Cyber Station',
            'email_id': 'DOC@GMAIL.COM',
            'phone_no': '444',
            'department': 'Cyber Cell',
            'username': 'new_police_dup',
            'password': 'Password123!',
            'confirm_password': 'Password123!',
        })
        assert reg_409.status_code == 409
        assert reg_409.get_json()['error'] == 'Email already in use'

        # 2b. Admin Create User using doc@gmail.com fails with 409
        adm_create_409 = client.post('/api/admin/users', headers={'Authorization': f'Bearer {admin_tok}'}, json={
            'role': 'doctor',
            'user_name': 'new_dr_dup',
            'name': 'Dr. New Dup',
            'email_id': ' doc@gmail.com ',
            'department': 'Forensic Medicine',
            'password': 'Password123!',
            'confirm_password': 'Password123!',
        })
        assert adm_create_409.status_code == 409

        # 3. Unrelated user cannot edit their email to doc@gmail.com
        other_edit_409 = client.patch(f'/api/admin/users/{id_other}', headers={'Authorization': f'Bearer {admin_tok}'}, json={
            'name': 'Other Lab',
            'email_id': 'DOC@gmail.com',
        })
        assert other_edit_409.status_code == 409

        # 4. Updating non-email fields on #65 keeps both preserved emails & departments untouched
        ok_edit_65 = client.patch(f'/api/admin/users/{id65}', headers={'Authorization': f'Bearer {admin_tok}'}, json={
            'name': 'doctor sam',
            'email_id': 'doc@gmail.com',
            'department': 'doctor',
            'qualification': 'MD Forensic Medicine',
            'experience': '6 years',
        })
        assert ok_edit_65.status_code == 200
        with db_session() as s:
            assert s.query(Doctor).filter_by(login_id=id62).first().email_id == 'doc@gmail.com'
            assert s.query(Doctor).filter_by(login_id=id65).first().email_id == 'doc@gmail.com'
            assert s.query(Doctor).filter_by(login_id=id65).first().department == 'doctor'


class TestIsolatedPostgresMigration0009:
    def test_isolated_postgresql_migration_0009_safety_and_ci_email_index(self):
        admin_url, test_db_name, test_db_url = _pg_admin_url_and_test_db()
        if not admin_url:
            pytest.skip('PostgreSQL URL not configured')

        admin_eng = create_engine(admin_url, isolation_level='AUTOCOMMIT')
        try:
            with admin_eng.connect() as conn:
                conn.execute(text(f'CREATE DATABASE "{test_db_name}"'))
        except Exception as exc:
            pytest.skip(f'Unable to create isolated test PostgreSQL database: {exc}')

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        env = {**os.environ, 'DATABASE_URL': test_db_url}
        try:
            # 1. Upgrade isolated DB up to 0008 (pre-0009 baseline)
            up8 = subprocess.run(
                [sys.executable, '-m', 'alembic', 'upgrade', '0008_multi_exhibit_dossiers'],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            assert up8.returncode == 0, f"Baseline alembic 0008 failed: {up8.stderr}"

            iso_eng = create_engine(test_db_url)
            # 2. Seed baseline users INCLUDING unresolved duplicate email across two accounts
            with iso_eng.begin() as conn:
                conn.execute(text(
                    "INSERT INTO login (login_id, user_name, password, type, status) VALUES "
                    "(61, 'hospital1', 'h', 'hospital', 'approved'), "
                    "(62, 'doctor1', 'h', 'doctor', 'approved'), "
                    "(65, 'doctor123', 'h', 'doctor', 'approved')"
                ))
                conn.execute(text(
                    "INSERT INTO hospital (hospital_id, name, district, state, phone_no, email_id, login_id) VALUES "
                    "(2, 'hospital 1', 'hospital wing', 'N/A', '111', 'hos@gmail.com', 61)"
                ))
                conn.execute(text(
                    "INSERT INTO doctor (doctor_id, name, phone_no, email_id, department, login_id, hospital_id) VALUES "
                    "(1, 'doctor 1', '222', 'doc@gmail.com', 'doctor unit aluva', 62, 2), "
                    "(2, 'doctor sam', '333', 'doc@gmail.com', 'doctor', 65, 2)"
                ))

            # 3. Migration 0009 preserves legacy duplicate doctors #62 and #65 via Option 2 grandfathering
            #    while enforcing global case-insensitive uniqueness for all new accounts/updates.
            up9_ok = subprocess.run(
                [sys.executable, '-m', 'alembic', 'upgrade', 'head'],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            assert up9_ok.returncode == 0, f"Alembic Option 2 upgrade failed: {up9_ok.stderr}"

            with iso_eng.begin() as conn:
                r62_flag = conn.execute(text("SELECT email, email_legacy_duplicate FROM login WHERE login_id = 62")).fetchone()
                r65_flag = conn.execute(text("SELECT email, email_legacy_duplicate FROM login WHERE login_id = 65")).fetchone()
                assert r62_flag == ('doc@gmail.com', False)
                assert r65_flag == ('doc@gmail.com', True)

            # New account attempting legacy duplicate DOC@GMAIL.COM is still blocked at DB level
            with pytest.raises(Exception):
                with iso_eng.begin() as conn:
                    conn.execute(text("INSERT INTO login (user_name, password, type, status, email) VALUES ('dup_doc_3', 'h', 'doctor', 'approved', 'DOC@GMAIL.COM')"))

            # 5. Verify schema, preserved historical NULL created_at, preserved department/district, default timestamp for new inserts, and global CI email unique constraint
            with iso_eng.begin() as conn:
                depts = [r[0] for r in conn.execute(text("SELECT name FROM departments ORDER BY department_id")).fetchall()]
                assert 'Forensic Medicine' in depts and 'Cyber Cell' in depts

                row_62 = conn.execute(text("SELECT l.email, l.created_at, d.department FROM login l JOIN doctor d ON l.login_id = d.login_id WHERE l.login_id = 62")).fetchone()
                assert row_62[0] == 'doc@gmail.com'
                assert row_62[1] is None  # Historical unknown date preserved NULL -> Imported
                assert row_62[2] == 'doctor unit aluva'  # Legacy department untouched

                row_61 = conn.execute(text("SELECT l.email, l.created_at, h.district, h.department FROM login l JOIN hospital h ON l.login_id = h.login_id WHERE l.login_id = 61")).fetchone()
                assert row_61[0] == 'hos@gmail.com'
                assert row_61[1] is None
                assert row_61[2] == 'hospital wing'  # District untouched
                assert row_61[3] is None

                # New user insert gets created_at automatically via DEFAULT CURRENT_TIMESTAMP
                conn.execute(text("INSERT INTO login (user_name, password, type, status, email) VALUES ('new_user', 'h', 'lab', 'approved', 'newlab@test.gov')"))
                new_ts = conn.execute(text("SELECT created_at FROM login WHERE user_name = 'new_user'")).scalar()
                assert new_ts is not None

            # Global CI unique index blocks mixed-case duplicate on login.email
            with pytest.raises(Exception):
                with iso_eng.begin() as conn:
                    conn.execute(text("INSERT INTO login (user_name, password, type, status, email) VALUES ('dup_ci', 'h', 'police', 'approved', '  DOC@GMAIL.COM ')"))
            iso_eng.dispose()
        finally:
            try:
                with admin_eng.connect() as conn:
                    conn.execute(text(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{test_db_name}' AND pid <> pg_backend_pid()"))
                    conn.execute(text(f'DROP DATABASE IF EXISTS "{test_db_name}"'))
            except Exception:
                pass
            admin_eng.dispose()
