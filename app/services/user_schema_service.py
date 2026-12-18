"""
User Schema, Department Catalog, and Global Case-Insensitive Email Uniqueness Helpers.

Supports both PostgreSQL (including pre-migration 0009 inspection safety) and SQLite
test databases cleanly without breaking existing queries.
"""

from __future__ import annotations

import datetime
from sqlalchemy import inspect as sa_inspect, text
from sqlalchemy.exc import IntegrityError

from app.database import get_engine
from app.models.user import STANDARD_DEPARTMENTS


def has_table(table_name: str) -> bool:
    try:
        return bool(sa_inspect(get_engine()).has_table(table_name))
    except Exception:
        return False


def has_column(table_name: str, column_name: str) -> bool:
    try:
        insp = sa_inspect(get_engine())
        if not insp.has_table(table_name):
            return False
        return any(c['name'] == column_name for c in insp.get_columns(table_name))
    except Exception:
        return False


def get_departments_catalog(db=None) -> list[dict]:
    """Returns canonical standardized departments merged with active rows in `departments` table."""
    catalog: list[dict | None] = [
        {'department_id': None, 'name': name, 'description': ''}
        for name in STANDARD_DEPARTMENTS
    ]
    by_lower = {name.lower(): i for i, name in enumerate(STANDARD_DEPARTMENTS)}

    if has_table('departments') and db is not None:
        try:
            rows = db.execute_query(
                "SELECT department_id, name, description, is_active FROM departments ORDER BY department_id ASC",
                fetchall=True,
            ) or []
            for r in rows:
                name = (r.get('name') or '').strip()
                if not name:
                    continue
                key = name.lower()
                is_act = bool(r.get('is_active', True))
                if key in by_lower:
                    idx = by_lower[key]
                    if not is_act:
                        catalog[idx] = None
                    else:
                        catalog[idx] = {
                            'department_id': r.get('department_id'),
                            'name': name,
                            'description': r.get('description') or '',
                            'is_active': True,
                        }
                elif is_act:
                    by_lower[key] = len(catalog)
                    catalog.append({
                        'department_id': r.get('department_id'),
                        'name': name,
                        'description': r.get('description') or '',
                        'is_active': True,
                    })
        except Exception:
            pass
    return [c for c in catalog if c is not None]


def get_valid_department_names(db=None) -> set[str]:
    return {d['name'] for d in get_departments_catalog(db)}


def normalize_email(raw: str | None) -> str:
    return (raw or '').strip()


def is_unique_violation_error(exc: Exception) -> bool:
    msg = str(exc or '').lower()
    orig = str(getattr(exc, 'orig', '') or '').lower()
    sqlstate = getattr(getattr(exc, 'orig', None), 'pgcode', None) or getattr(exc, 'pgcode', None)
    if str(sqlstate or '') == '23505':
        return True
    combined = f"{msg} {orig}"
    return any(tok in combined for tok in ('unique', 'duplicate key', 'uq_login_email_ci', 'already exists'))


def acquire_pg_advisory_lock_conn(conn, lock_key: str) -> None:
    """Acquires a transaction-scoped PostgreSQL advisory lock when running on PostgreSQL."""
    if getattr(getattr(conn, 'dialect', None), 'name', '') == 'postgresql' and lock_key:
        conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {'k': lock_key})


def acquire_email_advisory_lock_conn(conn, candidate_email: str | None) -> None:
    norm = (candidate_email or '').strip().lower()
    if norm:
        acquire_pg_advisory_lock_conn(conn, f"ciphora_email:{norm}")


def check_global_email_conflict_conn(
    conn,
    candidate_email: str | None,
    exclude_login_id: int | None = None,
    current_norm_email: str | None = None,
) -> tuple[bool, str | None]:
    """
    Transaction-bound global case-insensitive email uniqueness check across `login.email` and
    all role profile tables. Should be called inside a transaction holding `acquire_email_advisory_lock_conn`.
    """
    norm = (candidate_email or '').strip().lower()
    if not norm:
        return False, None

    if exclude_login_id is not None and current_norm_email is not None:
        if norm == current_norm_email.strip().lower():
            return False, None

    insp = sa_inspect(conn)
    login_cols = {c['name'] for c in insp.get_columns('login')} if insp.has_table('login') else set()
    if 'email' in login_cols:
        q = (
            "SELECT login_id FROM login "
            "WHERE email IS NOT NULL AND TRIM(email) <> '' AND LOWER(TRIM(email)) = :norm"
        )
        params: dict = {'norm': norm}
        if exclude_login_id is not None:
            q += " AND login_id != :ex_id"
            params['ex_id'] = exclude_login_id
        if conn.execute(text(q), params).fetchone():
            return True, 'Email already in use'

    for tbl in ('police_station', 'hospital', 'lab', 'doctor'):
        if not insp.has_table(tbl):
            continue
        q = (
            f"SELECT login_id FROM {tbl} "
            "WHERE email_id IS NOT NULL AND TRIM(email_id) <> '' AND LOWER(TRIM(email_id)) = :norm"
        )
        params = {'norm': norm}
        if exclude_login_id is not None:
            q += " AND login_id != :ex_id"
            params['ex_id'] = exclude_login_id
        if conn.execute(text(q), params).fetchone():
            return True, 'Email already in use'

    return False, None


def check_global_email_conflict(
    db,
    candidate_email: str | None,
    exclude_login_id: int | None = None,
    current_norm_email: str | None = None,
) -> tuple[bool, str | None]:
    """
    Enforces global case-insensitive email uniqueness across `login.email` and all role profile tables.
    When updating an account without changing its already-stored email (`norm == current_norm_email`),
    preserves non-email edits on uncleaned historical duplicates until duplicates are resolved.
    """
    norm = (candidate_email or '').strip().lower()
    if not norm:
        return False, None

    if exclude_login_id is not None and current_norm_email is not None:
        if norm == current_norm_email.strip().lower():
            return False, None

    if has_column('login', 'email'):
        if exclude_login_id is not None:
            row = db.execute_query(
                "SELECT login_id FROM login WHERE email IS NOT NULL AND TRIM(email) <> '' AND LOWER(TRIM(email)) = %s AND login_id != %s",
                (norm, exclude_login_id),
                fetchone=True,
            )
        else:
            row = db.execute_query(
                "SELECT login_id FROM login WHERE email IS NOT NULL AND TRIM(email) <> '' AND LOWER(TRIM(email)) = %s",
                (norm,),
                fetchone=True,
            )
        if row:
            return True, 'Email already in use'

    for tbl in ('police_station', 'hospital', 'lab', 'doctor'):
        if not has_table(tbl):
            continue
        if exclude_login_id is not None:
            row = db.execute_query(
                f"SELECT login_id FROM {tbl} WHERE email_id IS NOT NULL AND TRIM(email_id) <> '' AND LOWER(TRIM(email_id)) = %s AND login_id != %s",
                (norm, exclude_login_id),
                fetchone=True,
            )
        else:
            row = db.execute_query(
                f"SELECT login_id FROM {tbl} WHERE email_id IS NOT NULL AND TRIM(email_id) <> '' AND LOWER(TRIM(email_id)) = %s",
                (norm,),
                fetchone=True,
            )
        if row:
            return True, 'Email already in use'

    return False, None


def create_user_account_atomic(
    *,
    username: str,
    hashed_password: str,
    role: str,
    status: str,
    email_id: str,
    name: str,
    organization: str,
    district: str,
    department: str | None,
    phone_no: str,
    hospital_id: int | None = None,
    qualification: str = 'N/A',
    experience: str = '0',
    created_at: datetime.datetime | None = None,
) -> tuple[int | None, str | None, str | None]:
    """
    Atomically checks username + global CI email uniqueness under PostgreSQL advisory locks
    and inserts `login` + role profile record in a single transaction.
    Returns `(login_id, conflict_field, error_message)`.
    """
    engine = get_engine()
    norm_user = (username or '').strip().lower()
    norm_email = (email_id or '').strip().lower()

    try:
        with engine.begin() as conn:
            acquire_pg_advisory_lock_conn(conn, f"ciphora_user:{norm_user}")
            acquire_email_advisory_lock_conn(conn, norm_email)

            if conn.execute(
                text("SELECT login_id FROM login WHERE LOWER(TRIM(user_name)) = :u"),
                {'u': norm_user},
            ).fetchone():
                return None, 'username', 'Username already exists'

            has_conflict, conflict_msg = check_global_email_conflict_conn(conn, email_id)
            if has_conflict:
                return None, 'email_id', (conflict_msg or 'Email already in use')

            insp = sa_inspect(conn)
            login_cols = {c['name'] for c in insp.get_columns('login')}
            cols = ['user_name', 'password', 'type', 'status']
            params: dict = {
                'user_name': username,
                'password': hashed_password,
                'type': role,
                'status': status,
            }
            if 'email' in login_cols:
                cols.append('email')
                params['email'] = email_id
            if 'created_at' in login_cols and created_at is not None:
                cols.append('created_at')
                params['created_at'] = created_at

            col_sql = ', '.join(cols)
            val_sql = ', '.join(f':{c}' for c in cols)
            if getattr(conn.dialect, 'name', '') == 'postgresql':
                new_login_id = conn.execute(
                    text(f"INSERT INTO login ({col_sql}) VALUES ({val_sql}) RETURNING login_id"),
                    params,
                ).scalar()
            else:
                res = conn.execute(text(f"INSERT INTO login ({col_sql}) VALUES ({val_sql})"), params)
                new_login_id = getattr(res, 'lastrowid', None)
                if not new_login_id:
                    new_login_id = conn.execute(
                        text("SELECT login_id FROM login WHERE user_name = :u"),
                        {'u': username},
                    ).scalar()

            if role == 'police':
                ps_cols = {c['name'] for c in insp.get_columns('police_station')}
                ps_name = organization or name or username
                if 'department' in ps_cols:
                    conn.execute(
                        text(
                            "INSERT INTO police_station (station_name, place, post, pin, district, department, state, phone_no, email_id, login_id) "
                            "VALUES (:nm, 'N/A', 'N/A', 0, :dist, :dept, 'N/A', :ph, :em, :lid)"
                        ),
                        {'nm': ps_name, 'dist': district, 'dept': department, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
                else:
                    conn.execute(
                        text(
                            "INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id) "
                            "VALUES (:nm, 'N/A', 'N/A', 0, :dist, 'N/A', :ph, :em, :lid)"
                        ),
                        {'nm': ps_name, 'dist': district, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
            elif role == 'hospital':
                h_cols = {c['name'] for c in insp.get_columns('hospital')}
                h_name = organization or name or username
                if 'department' in h_cols:
                    conn.execute(
                        text(
                            "INSERT INTO hospital (name, place, post, pin, district, department, state, phone_no, email_id, login_id) "
                            "VALUES (:nm, 'N/A', 'N/A', 0, :dist, :dept, 'N/A', :ph, :em, :lid)"
                        ),
                        {'nm': h_name, 'dist': district, 'dept': department, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
                else:
                    conn.execute(
                        text(
                            "INSERT INTO hospital (name, place, post, pin, district, state, phone_no, email_id, login_id) "
                            "VALUES (:nm, 'N/A', 'N/A', 0, :dist, 'N/A', :ph, :em, :lid)"
                        ),
                        {'nm': h_name, 'dist': district, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
            elif role == 'lab':
                l_cols = {c['name'] for c in insp.get_columns('lab')}
                l_name = organization or name or username
                if 'department' in l_cols:
                    conn.execute(
                        text(
                            "INSERT INTO lab (hospital_id, name, department, phone_no, email_id, login_id) "
                            "VALUES (:hid, :nm, :dept, :ph, :em, :lid)"
                        ),
                        {'hid': hospital_id, 'nm': l_name, 'dept': department, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
                else:
                    conn.execute(
                        text(
                            "INSERT INTO lab (hospital_id, name, phone_no, email_id, login_id) "
                            "VALUES (:hid, :nm, :ph, :em, :lid)"
                        ),
                        {'hid': hospital_id, 'nm': l_name, 'ph': phone_no, 'em': email_id, 'lid': new_login_id},
                    )
            elif role == 'doctor':
                d_name = name or organization or username
                conn.execute(
                    text(
                        "INSERT INTO doctor (name, photo, qualification, experience, dob, place, pin, post, district, state, phone_no, email_id, department, login_id, hospital_id) "
                        "VALUES (:nm, '', :qual, :exp, '1970-01-01', 'N/A', 0, 'N/A', :dist, 'N/A', :ph, :em, :dept, :lid, :hid)"
                    ),
                    {
                        'nm': d_name,
                        'qual': qualification or 'N/A',
                        'exp': experience or '0',
                        'dist': district,
                        'ph': phone_no,
                        'em': email_id,
                        'dept': department or 'Forensic Medicine',
                        'lid': new_login_id,
                        'hid': hospital_id,
                    },
                )

            return int(new_login_id), None, None
    except IntegrityError as exc:
        if is_unique_violation_error(exc):
            with engine.connect() as chk_conn:
                if chk_conn.execute(
                    text("SELECT login_id FROM login WHERE LOWER(TRIM(user_name)) = :u"),
                    {'u': norm_user},
                ).fetchone():
                    return None, 'username', 'Username already exists'
                has_c, c_msg = check_global_email_conflict_conn(chk_conn, email_id)
                if has_c:
                    return None, 'email_id', (c_msg or 'Email already in use')
            return None, 'email_id', 'Email already in use'
        raise


def update_login_and_profile_atomic(
    *,
    login_id: int,
    role: str,
    next_email: str,
    current_email: str,
    email_changed: bool,
    profile_sql: str,
    profile_params: dict,
) -> tuple[bool, str | None]:
    """
    Atomically checks global CI email conflict under PostgreSQL advisory lock, updates `login.email`
    (clearing `email_legacy_duplicate` when email changes), and executes the role-profile UPDATE.
    """
    engine = get_engine()
    try:
        with engine.begin() as conn:
            if next_email:
                acquire_email_advisory_lock_conn(conn, next_email)
                conflict, msg = check_global_email_conflict_conn(
                    conn,
                    next_email,
                    exclude_login_id=login_id,
                    current_norm_email=current_email,
                )
                if conflict:
                    return False, (msg or 'Email already in use')

            insp = sa_inspect(conn)
            login_cols = {c['name'] for c in insp.get_columns('login')}
            if email_changed and next_email and 'email' in login_cols:
                if 'email_legacy_duplicate' in login_cols:
                    conn.execute(
                        text(
                            "UPDATE login SET email = :em, email_legacy_duplicate = :leg WHERE login_id = :lid"
                        ),
                        {
                            'em': next_email,
                            'leg': False if getattr(conn.dialect, 'name', '') == 'postgresql' else 0,
                            'lid': login_id,
                        },
                    )
                else:
                    conn.execute(
                        text("UPDATE login SET email = :em WHERE login_id = :lid"),
                        {'em': next_email, 'lid': login_id},
                    )

            conn.execute(text(profile_sql), profile_params)
            return True, None
    except IntegrityError as exc:
        if is_unique_violation_error(exc):
            return False, 'Email already in use'
        raise


def format_timestamp_iso(val) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime.datetime):
        return val.replace(tzinfo=None).isoformat() + 'Z'
    s = str(val).strip()
    return s or None
