import os
import sys
import tempfile
import pytest
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlunparse
from dotenv import dotenv_values
from sqlalchemy import inspect as sa_inspect, text

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from app.config import Config
from app.database import init_engine, Base, db_session
from app.models import (
    Login, PoliceStation, Hospital, Doctor, Lab, Crime,
    Report, AllocatedReport, AuditLog, SessionModel
)
from werkzeug.security import generate_password_hash
import bcrypt
import jwt

TEST_SECRET_KEY = 'ciphora-super-secret-key-32bytes-for-test-environments'

@pytest.fixture(scope='session')
def test_db_path():
    db_file = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
    db_file.close()
    yield db_file.name
    try:
        os.remove(db_file.name)
    except Exception:
        pass

def _resolve_isolated_pg_url(pg_db: str) -> str:
    """Builds an isolated PostgreSQL URL strictly refusing primary/system databases."""
    clean_db = pg_db.strip()
    if not clean_db or clean_db.lower() in ('ciphora_db', 'postgres', 'template0', 'template1') or 'test' not in clean_db.lower():
        raise RuntimeError(f"Refusing unsafe PostgreSQL test database target: {clean_db!r}")

    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.env')
    env_vals = dotenv_values(env_path) if os.path.exists(env_path) else {}
    base_url = (env_vals.get('DATABASE_URL') or Config.DATABASE_URL or '').strip()
    if base_url.startswith('postgresql'):
        parsed = urlparse(base_url)
        return urlunparse(parsed._replace(path=f"/{clean_db}"))

    pg_user = env_vals.get('PG_USER', os.environ.get('PG_USER', 'postgres'))
    pg_pw = env_vals.get('PG_PASSWORD', os.environ.get('PG_PASSWORD', 'postgres'))
    pg_host = env_vals.get('PG_HOST', os.environ.get('PG_HOST', 'localhost'))
    pg_port = env_vals.get('PG_PORT', os.environ.get('PG_PORT', '5432'))
    return f"postgresql+psycopg://{pg_user}:{pg_pw}@{pg_host}:{pg_port}/{clean_db}"


def _truncate_pg_tables(engine, expected_db: str) -> None:
    """Truncates all non-alembic tables in the isolated PostgreSQL test database."""
    insp = sa_inspect(engine)
    tables = [t for t in insp.get_table_names() if t != 'alembic_version']
    with engine.begin() as conn:
        active_db = conn.execute(text("SELECT current_database()")).scalar()
        if active_db != expected_db or active_db == 'ciphora_db':
            raise RuntimeError(f"Safety abort: connected to unexpected DB {active_db!r}, expected {expected_db!r}")
        if tables:
            quoted = ", ".join(f'"{t}"' for t in tables)
            conn.execute(text(f"TRUNCATE TABLE {quoted} RESTART IDENTITY CASCADE"))


@pytest.fixture
def app(test_db_path):
    pg_test_db = os.environ.get('CIPHORA_TEST_PG_DB', '').strip()
    if pg_test_db:
        database_url = _resolve_isolated_pg_url(pg_test_db)
        os.environ['DATABASE_URL'] = database_url
        Config.DATABASE_URL = database_url
        Config.SQLALCHEMY_DATABASE_URI = database_url
        Config.SECRET_KEY = TEST_SECRET_KEY

        engine = init_engine(database_url)
        _truncate_pg_tables(engine, pg_test_db)

        app = create_app()
        app.config['TESTING'] = True
        app.config['SECRET_KEY'] = TEST_SECRET_KEY

        upload_dir = tempfile.mkdtemp()
        app.config['UPLOAD_FOLDER'] = upload_dir

        yield app

        _truncate_pg_tables(engine, pg_test_db)
        return

    prev_env_db = os.environ.get('DATABASE_URL')
    prev_cfg_db = Config.DATABASE_URL
    prev_cfg_sqla = Config.SQLALCHEMY_DATABASE_URI
    prev_cfg_secret = Config.SECRET_KEY

    database_url = f"sqlite:///{test_db_path}"
    os.environ['DATABASE_URL'] = database_url
    Config.DATABASE_URL = database_url
    Config.SQLALCHEMY_DATABASE_URI = database_url
    Config.SECRET_KEY = TEST_SECRET_KEY
    
    # Initialize engine & create tables
    engine = init_engine(database_url)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app()
    app.config['TESTING'] = True
    app.config['SECRET_KEY'] = TEST_SECRET_KEY
    
    upload_dir = tempfile.mkdtemp()
    app.config['UPLOAD_FOLDER'] = upload_dir

    try:
        yield app
    finally:
        Base.metadata.drop_all(bind=engine)
        import app.database as db_mod
        db_mod._engine = None
        db_mod._engine_url = None
        db_mod._config_url_at_init = None
        db_mod._SessionFactory = None
        if prev_env_db is not None:
            os.environ['DATABASE_URL'] = prev_env_db
        else:
            os.environ.pop('DATABASE_URL', None)
        Config.DATABASE_URL = prev_cfg_db
        Config.SQLALCHEMY_DATABASE_URI = prev_cfg_sqla
        Config.SECRET_KEY = prev_cfg_secret

@pytest.fixture
def client(app):
    return app.test_client()

@pytest.fixture
def seed_users(app):
    """Seed test users across roles with various statuses."""
    with db_session() as session:
        # 1. Approved Admin (using bcrypt)
        admin_pw = bcrypt.hashpw(b'AdminPassword123!', bcrypt.gensalt()).decode('utf-8')
        approved_admin = Login(
            user_name='superadmin',
            password=admin_pw,
            type='admin',
            status='approved'
        )
        session.add(approved_admin)

        # 2. Pending Admin (attempted unauthorized or pending admin)
        pending_admin = Login(
            user_name='pendingadmin',
            password=admin_pw,
            type='admin',
            status='pending'
        )
        session.add(pending_admin)

        # 3. Rejected Admin
        rejected_admin = Login(
            user_name='rejectedadmin',
            password=admin_pw,
            type='admin',
            status='rejected'
        )
        session.add(rejected_admin)

        # 4. Scrypt Admin (seeded like schema.sql)
        scrypt_pw = generate_password_hash('ScryptAdmin123!', method='scrypt')
        scrypt_admin = Login(
            user_name='scryptadmin',
            password=scrypt_pw,
            type='admin',
            status='approved'
        )
        session.add(scrypt_admin)

        # 5. Police User & Station
        police_pw = bcrypt.hashpw(b'PolicePass123!', bcrypt.gensalt()).decode('utf-8')
        police_login = Login(
            user_name='officer_smith',
            password=police_pw,
            type='police',
            status='approved'
        )
        session.add(police_login)
        session.flush()

        police_station = PoliceStation(
            station_name='Central Precinct',
            phone_no='555-0100',
            email_id='central@police.gov',
            login_id=police_login.login_id
        )
        session.add(police_station)

        # 6. Lab User & Lab
        lab_pw = bcrypt.hashpw(b'LabPass123!', bcrypt.gensalt()).decode('utf-8')
        lab_login = Login(
            user_name='forensic_lab_1',
            password=lab_pw,
            type='lab',
            status='approved'
        )
        session.add(lab_login)
        session.flush()

        lab = Lab(
            name='Metropolitan Forensic Lab',
            phone_no='555-0200',
            email_id='lab1@forensics.gov',
            login_id=lab_login.login_id
        )
        session.add(lab)
        session.flush()

        # 7. Seed a Crime Case
        crime = Crime(
            crime_type='Digital Hacking & Extortion',
            station_id=police_station.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description='Unauthorized intrusion into hospital telemetry database.',
            fir_no='FIR-2026-9081',
            venue_place='Main Hospital Server Room',
            venue_city='Metro City',
            venue_state='NY'
        )
        session.add(crime)
        session.commit()

        return {
            'approved_admin_id': approved_admin.login_id,
            'police_login_id': police_login.login_id,
            'lab_login_id': lab_login.login_id,
            'lab_id': lab.lab_id,
            'crime_id': crime.crime_id
        }

def make_jwt(login_id, role, username, secret=TEST_SECRET_KEY, expired=False):
    exp = datetime.now(timezone.utc) + (timedelta(hours=-1) if expired else timedelta(hours=8))
    payload = {
        'login_id': login_id,
        'role': role,
        'username': username,
        'exp': exp
    }
    return jwt.encode(payload, secret, algorithm='HS256')

