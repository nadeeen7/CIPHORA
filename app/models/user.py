from sqlalchemy import Boolean, Column, Date, DateTime, ForeignKey, Index, Integer, String, event, func, inspect, text, update
from sqlalchemy.orm import relationship
from app.database import Base

STANDARD_DEPARTMENTS = (
    'Forensic Medicine',
    'Clinical Forensics',
    'Emergency',
    'Pathology',
    'Radiology',
    'Digital Forensics',
    'Cyber Cell',
    'Admin',
)


class Department(Base):
    __tablename__ = 'departments'

    department_id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(80), unique=True, nullable=False)
    description = Column(String(200), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, server_default=text('true'))


class Login(Base):
    __tablename__ = 'login'

    login_id = Column(Integer, primary_key=True, autoincrement=True)
    user_name = Column(String(50), unique=True, nullable=False, index=True)
    password = Column(String(255), nullable=False)
    type = Column(String(30), nullable=False)
    status = Column(String(30), default='approved')
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    # Canonical global account email (nullable for historical accounts; CI unique when non-empty).
    # Excluded from static mapper INSERT/RETURNING so pre-0009 schemas (e.g. 0008) work seamlessly via ORM.
    email = Column(String(120), nullable=True, index=True)
    # Marks only grandfathered secondary legacy duplicate rows during 0009 so unique index stays active cleanly.
    email_legacy_duplicate = Column(Boolean, nullable=False, server_default=text('false'))
    # Nullable for historical imported rows; auto-populated via DEFAULT CURRENT_TIMESTAMP for new inserts
    created_at = Column(DateTime, nullable=True, server_default=func.current_timestamp())

    __mapper_args__ = {'exclude_properties': ['email', 'email_legacy_duplicate', 'created_at']}

    def __init__(self, **kwargs):
        self._compat_email = kwargs.pop('email', None)
        kwargs.pop('email_legacy_duplicate', None)
        self._compat_has_created_at = 'created_at' in kwargs
        self._compat_created_at = kwargs.pop('created_at', None)
        super().__init__(**kwargs)

    police_station = relationship("PoliceStation", back_populates="login", uselist=False, cascade="all, delete-orphan")
    hospital = relationship("Hospital", back_populates="login", uselist=False, cascade="all, delete-orphan")
    doctor = relationship("Doctor", back_populates="login", uselist=False, cascade="all, delete-orphan")
    lab = relationship("Lab", back_populates="login", uselist=False, cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="user")
    notifications = relationship("Notification", back_populates="user", cascade="all, delete-orphan")
    sessions = relationship("SessionModel", back_populates="user", cascade="all, delete-orphan")


Index(
    'uq_login_email_ci',
    func.lower(func.trim(Login.__table__.c.email)),
    unique=True,
    postgresql_where=text("email IS NOT NULL AND TRIM(email) <> '' AND email_legacy_duplicate IS FALSE"),
    sqlite_where=text("email IS NOT NULL AND TRIM(email) <> '' AND email_legacy_duplicate = 0"),
)


class PoliceStation(Base):
    __tablename__ = 'police_station'

    station_id = Column(Integer, primary_key=True, autoincrement=True)
    station_name = Column(String(100), nullable=False)
    place = Column(String(50), nullable=False, default='N/A')
    post = Column(String(50), nullable=False, default='N/A')
    pin = Column(Integer, nullable=False, default=0)
    district = Column(String(50), nullable=False, default='N/A')
    department = Column(String(80), nullable=True)
    state = Column(String(50), nullable=False, default='N/A')
    phone_no = Column(String(20), nullable=False)
    email_id = Column(String(100), nullable=False)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)

    __mapper_args__ = {'exclude_properties': ['department']}

    def __init__(self, **kwargs):
        self._compat_department = kwargs.pop('department', None)
        super().__init__(**kwargs)

    login = relationship("Login", back_populates="police_station")
    crimes = relationship("Crime", back_populates="police_station")


class Hospital(Base):
    __tablename__ = 'hospital'

    hospital_id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    place = Column(String(50), nullable=False, default='N/A')
    post = Column(String(50), nullable=False, default='N/A')
    pin = Column(Integer, nullable=False, default=0)
    district = Column(String(60), nullable=False, default='N/A')
    department = Column(String(80), nullable=True)
    state = Column(String(60), nullable=False, default='N/A')
    phone_no = Column(String(20), nullable=False)
    email_id = Column(String(100), nullable=False)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)

    __mapper_args__ = {'exclude_properties': ['department']}

    def __init__(self, **kwargs):
        self._compat_department = kwargs.pop('department', None)
        super().__init__(**kwargs)

    login = relationship("Login", back_populates="hospital")
    doctors = relationship("Doctor", back_populates="hospital")
    labs = relationship("Lab", back_populates="hospital")


class Doctor(Base):
    __tablename__ = 'doctor'

    doctor_id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    photo = Column(String(255), default='')
    qualification = Column(String(100), default='N/A')
    experience = Column(String(50), default='0')
    dob = Column(Date, nullable=True)
    place = Column(String(60), default='N/A')
    pin = Column(Integer, default=0)
    post = Column(String(60), default='N/A')
    district = Column(String(60), default='N/A')
    state = Column(String(60), default='N/A')
    phone_no = Column(String(20), nullable=False)
    email_id = Column(String(100), nullable=False)
    department = Column(String(60), default='N/A')
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)
    hospital_id = Column(Integer, ForeignKey('hospital.hospital_id', ondelete='SET NULL'), nullable=True)

    login = relationship("Login", back_populates="doctor")
    hospital = relationship("Hospital", back_populates="doctors")
    allocated_reports = relationship("AllocatedReport", back_populates="doctor")


class Lab(Base):
    __tablename__ = 'lab'

    lab_id = Column(Integer, primary_key=True, autoincrement=True)
    hospital_id = Column(Integer, ForeignKey('hospital.hospital_id', ondelete='SET NULL'), nullable=True)
    name = Column(String(100), nullable=False)
    department = Column(String(80), nullable=True)
    phone_no = Column(String(20), nullable=False)
    email_id = Column(String(100), nullable=False)
    login_id = Column(Integer, ForeignKey('login.login_id', ondelete='CASCADE'), nullable=False)

    __mapper_args__ = {'exclude_properties': ['department']}

    def __init__(self, **kwargs):
        self._compat_department = kwargs.pop('department', None)
        super().__init__(**kwargs)

    login = relationship("Login", back_populates="lab")
    hospital = relationship("Hospital", back_populates="labs")
    reports = relationship("Report", back_populates="lab")


@event.listens_for(Login, 'after_insert')
def _sync_login_0009_columns(mapper, connection, target):
    compat_email = getattr(target, '_compat_email', None)
    has_created_at = getattr(target, '_compat_has_created_at', False)
    if compat_email is None and not has_created_at:
        return
    cols = {c['name'] for c in inspect(connection).get_columns('login')}
    updates = {}
    if 'email' in cols and compat_email is not None:
        updates['email'] = compat_email
    if 'created_at' in cols and has_created_at:
        updates['created_at'] = getattr(target, '_compat_created_at', None)
    if updates:
        connection.execute(
            update(Login.__table__).where(Login.__table__.c.login_id == target.login_id).values(**updates)
        )


def _sync_org_department(connection, model_cls, pk_col_name: str, pk_val, target):
    dept_val = getattr(target, '_compat_department', None)
    if dept_val is None:
        return
    tbl = model_cls.__table__
    cols = {c['name'] for c in inspect(connection).get_columns(tbl.name)}
    if 'department' in cols:
        connection.execute(
            update(tbl).where(getattr(tbl.c, pk_col_name) == pk_val).values(department=dept_val)
        )


@event.listens_for(PoliceStation, 'after_insert')
def _sync_station_department(mapper, connection, target):
    _sync_org_department(connection, PoliceStation, 'station_id', target.station_id, target)


@event.listens_for(Hospital, 'after_insert')
def _sync_hospital_department(mapper, connection, target):
    _sync_org_department(connection, Hospital, 'hospital_id', target.hospital_id, target)


@event.listens_for(Lab, 'after_insert')
def _sync_lab_department(mapper, connection, target):
    _sync_org_department(connection, Lab, 'lab_id', target.lab_id, target)
