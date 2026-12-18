"""user_management_hardening

Revision ID: 0009_user_management_hardening
Revises: 0008_multi_exhibit_dossiers
Create Date: 2026-12-10 11:15:00.000000

Safely introduces:
1. Canonical `login.email` + `login.email_legacy_duplicate` columns and partial unique index
   `uq_login_email_ci` (`WHERE email IS NOT NULL AND TRIM(email) <> '' AND email_legacy_duplicate IS FALSE`)
   plus PostgreSQL trigger `trg_login_email_ci_guard` (advisory lock + ERRCODE 23505 enforcement on
   all new inserts and email changes). Option 2 preserves pre-existing grandfathered duplicates
   (such as legacy doctor accounts #62 and #65 sharing `doc@gmail.com`) completely untouched while
   blocking all new duplicate registrations or email updates at the database level.
2. Nullable `login.created_at` column (preserves NULL for historical untracked accounts,
   sets DEFAULT CURRENT_TIMESTAMP for new inserts only, backfills strictly from verified
   account-creation audit events).
3. Normalized `departments` lookup table seeded with canonical departments plus separate nullable
   `department` columns on `hospital`, `lab`, and `police_station` without mutating existing
   `district` or legacy `doctor.department` values.
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '0009_user_management_hardening'
down_revision: Union[str, None] = '0008_multi_exhibit_dossiers'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

STANDARD_DEPARTMENTS = (
    ('Forensic Medicine', 'Clinical forensic medicine and medico-legal examination unit'),
    ('Clinical Forensics', 'Clinical trauma documentation and live patient examination unit'),
    ('Emergency', 'Emergency trauma and urgent clinical evidence intake'),
    ('Pathology', 'Forensic pathology, histopathology, and autopsy unit'),
    ('Radiology', 'Forensic imaging and radiological diagnostics'),
    ('Digital Forensics', 'Digital device extraction, disk imaging, and cyber analysis'),
    ('Cyber Cell', 'Law enforcement cyber investigation and electronic evidence unit'),
    ('Admin', 'Hospital/facility administration and custody governance'),
)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    dialect = bind.dialect.name

    # 1. Create canonical departments table if missing & seed standard rows idempotently
    if not insp.has_table('departments'):
        op.create_table(
            'departments',
            sa.Column('department_id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('name', sa.String(length=80), nullable=False),
            sa.Column('description', sa.String(length=200), nullable=True),
            sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
            sa.PrimaryKeyConstraint('department_id'),
            sa.UniqueConstraint('name', name='uq_departments_name'),
        )
    for dept_name, dept_desc in STANDARD_DEPARTMENTS:
        if dialect == 'postgresql':
            bind.execute(
                sa.text(
                    "INSERT INTO departments (name, description, is_active) "
                    "VALUES (:name, :desc, TRUE) ON CONFLICT (name) DO NOTHING"
                ),
                {'name': dept_name, 'desc': dept_desc},
            )
        else:
            existing = bind.execute(
                sa.text("SELECT department_id FROM departments WHERE name = :name"),
                {'name': dept_name},
            ).fetchone()
            if not existing:
                bind.execute(
                    sa.text("INSERT INTO departments (name, description, is_active) VALUES (:name, :desc, 1)"),
                    {'name': dept_name, 'desc': dept_desc},
                )

    # 2. Add separate optional department columns to organization tables without altering district values
    for tbl in ('hospital', 'lab', 'police_station'):
        cols = {c['name'] for c in insp.get_columns(tbl)}
        if 'department' not in cols:
            op.add_column(tbl, sa.Column('department', sa.String(length=80), nullable=True))

    # 3. Extend login table safely (nullable email, email_legacy_duplicate flag, nullable created_at)
    login_cols = {c['name'] for c in insp.get_columns('login')}
    if 'email' not in login_cols:
        op.add_column('login', sa.Column('email', sa.String(length=120), nullable=True))
    if 'email_legacy_duplicate' not in login_cols:
        op.add_column(
            'login',
            sa.Column('email_legacy_duplicate', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        )

    # Populate login.email from existing profile tables ONLY where login.email is NULL
    bind.execute(sa.text("""
        UPDATE login
        SET email = COALESCE(
            NULLIF(TRIM((SELECT ps.email_id FROM police_station ps WHERE ps.login_id = login.login_id LIMIT 1)), ''),
            NULLIF(TRIM((SELECT h.email_id FROM hospital h WHERE h.login_id = login.login_id LIMIT 1)), ''),
            NULLIF(TRIM((SELECT lb.email_id FROM lab lb WHERE lb.login_id = login.login_id LIMIT 1)), ''),
            NULLIF(TRIM((SELECT doc.email_id FROM doctor doc WHERE doc.login_id = login.login_id LIMIT 1)), '')
        )
        WHERE email IS NULL
    """))

    # Legacy duplicate email grandfathering (Option 2):
    # Preserve existing legacy accounts and their email addresses unchanged while
    # allowing only the earliest account (MIN(login_id)) per normalized email in uq_login_email_ci
    # and marking only additional historical duplicate rows as email_legacy_duplicate = TRUE.
    dup_rows = bind.execute(sa.text("""
        SELECT LOWER(TRIM(email)) AS norm_email, COUNT(*) AS cnt
        FROM login
        WHERE email IS NOT NULL AND TRIM(email) <> ''
        GROUP BY LOWER(TRIM(email))
        HAVING COUNT(*) > 1
    """)).fetchall()
    if dup_rows:
        dup_list = ", ".join(f"{r[0]} (count={r[1]})" for r in dup_rows)
        dup_candidates = bind.execute(sa.text("""
            SELECT login_id, LOWER(TRIM(email)) AS norm_email
            FROM login
            WHERE email IS NOT NULL AND TRIM(email) <> ''
            ORDER BY LOWER(TRIM(email)) ASC, login_id ASC
        """)).fetchall()
        seen_norms = set()
        exempt_ids = []
        for lid, norm in dup_candidates:
            if norm in seen_norms:
                exempt_ids.append(lid)
            else:
                seen_norms.add(norm)
        for lid in exempt_ids:
            if dialect == 'postgresql':
                bind.execute(
                    sa.text("UPDATE login SET email_legacy_duplicate = TRUE WHERE login_id = :lid"),
                    {'lid': lid},
                )
            else:
                bind.execute(
                    sa.text("UPDATE login SET email_legacy_duplicate = 1 WHERE login_id = :lid"),
                    {'lid': lid},
                )
        if insp.has_table('audit_logs'):
            audit_msg = (
                f"Migration 0009 preserved grandfathered legacy duplicate email exception(s) "
                f"[{dup_list}] without altering credentials or email addresses."
            )[:250]
            bind.execute(
                sa.text("INSERT INTO audit_logs (login_id, action) VALUES (NULL, :act)"),
                {'act': audit_msg},
            )

    existing_indexes = {idx['name'] for idx in insp.get_indexes('login') if idx.get('name')}
    if 'uq_login_email_ci' not in existing_indexes:
        if dialect == 'postgresql':
            op.execute(sa.text("""
                CREATE UNIQUE INDEX IF NOT EXISTS uq_login_email_ci
                ON login (LOWER(TRIM(email)))
                WHERE email IS NOT NULL AND TRIM(email) <> '' AND email_legacy_duplicate IS FALSE
            """))
        else:
            op.execute(sa.text("""
                CREATE UNIQUE INDEX IF NOT EXISTS uq_login_email_ci
                ON login (LOWER(TRIM(email)))
                WHERE email IS NOT NULL AND TRIM(email) <> '' AND email_legacy_duplicate = 0
            """))

    # Database-level trigger guard on PostgreSQL:
    # - Serializes concurrent email writes with pg_advisory_xact_lock
    # - Rejects ANY new duplicate email (including grandfathered emails like doc@gmail.com)
    #   and clears legacy exemption automatically if a grandfathered account changes email.
    if dialect == 'postgresql':
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION ciphora_enforce_login_email_ci()
            RETURNS TRIGGER AS $$
            DECLARE
                v_norm_new TEXT;
                v_norm_old TEXT;
            BEGIN
                v_norm_new := LOWER(TRIM(COALESCE(NEW.email, '')));
                IF TG_OP = 'INSERT' THEN
                    NEW.email_legacy_duplicate := FALSE;
                    IF v_norm_new <> '' THEN
                        PERFORM pg_advisory_xact_lock(hashtext('ciphora_email:' || v_norm_new));
                        IF EXISTS (
                            SELECT 1 FROM login
                            WHERE email IS NOT NULL
                              AND TRIM(email) <> ''
                              AND LOWER(TRIM(email)) = v_norm_new
                        ) THEN
                            RAISE EXCEPTION 'Email "%" already in use', NEW.email
                                USING ERRCODE = '23505', CONSTRAINT = 'uq_login_email_ci';
                        END IF;
                    END IF;
                ELSIF TG_OP = 'UPDATE' THEN
                    v_norm_old := LOWER(TRIM(COALESCE(OLD.email, '')));
                    IF v_norm_new IS DISTINCT FROM v_norm_old THEN
                        NEW.email_legacy_duplicate := FALSE;
                        IF v_norm_new <> '' THEN
                            PERFORM pg_advisory_xact_lock(hashtext('ciphora_email:' || v_norm_new));
                            IF EXISTS (
                                SELECT 1 FROM login
                                WHERE login_id <> NEW.login_id
                                  AND email IS NOT NULL
                                  AND TRIM(email) <> ''
                                  AND LOWER(TRIM(email)) = v_norm_new
                            ) THEN
                                RAISE EXCEPTION 'Email "%" already in use', NEW.email
                                    USING ERRCODE = '23505', CONSTRAINT = 'uq_login_email_ci';
                            END IF;
                        END IF;
                    END IF;
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_login_email_ci_guard ON login"))
        op.execute(sa.text("""
            CREATE TRIGGER trg_login_email_ci_guard
            BEFORE INSERT OR UPDATE OF email, email_legacy_duplicate ON login
            FOR EACH ROW
            EXECUTE FUNCTION ciphora_enforce_login_email_ci()
        """))

    # Add nullable created_at WITHOUT default first so existing historical rows remain NULL,
    # then set DEFAULT CURRENT_TIMESTAMP for all future inserts.
    if 'created_at' not in login_cols:
        op.add_column('login', sa.Column('created_at', sa.DateTime(), nullable=True))
        # Backfill strictly from verified registration audit entries if any exist
        if insp.has_table('audit_logs'):
            bind.execute(sa.text("""
                UPDATE login
                SET created_at = (
                    SELECT MIN(al.created_at)
                    FROM audit_logs al
                    WHERE al.login_id = login.login_id
                      AND al.created_at IS NOT NULL
                      AND al.action LIKE 'New % account registration submitted for %'
                )
                WHERE created_at IS NULL
            """))
        if dialect == 'postgresql':
            op.execute(sa.text("ALTER TABLE login ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP"))


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    dialect = bind.dialect.name

    if dialect == 'postgresql':
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_login_email_ci_guard ON login"))
        op.execute(sa.text("DROP FUNCTION IF EXISTS ciphora_enforce_login_email_ci()"))

    op.execute(sa.text("DROP INDEX IF EXISTS uq_login_email_ci"))
    op.execute(sa.text("DROP INDEX IF EXISTS ix_login_email"))

    login_cols = {c['name'] for c in insp.get_columns('login')}
    if 'created_at' in login_cols:
        op.drop_column('login', 'created_at')
    if 'email_legacy_duplicate' in login_cols:
        op.drop_column('login', 'email_legacy_duplicate')
    if 'email' in login_cols:
        op.drop_column('login', 'email')

    for tbl in ('police_station', 'lab', 'hospital'):
        cols = {c['name'] for c in insp.get_columns(tbl)}
        if 'department' in cols:
            op.drop_column(tbl, 'department')

    if insp.has_table('departments'):
        op.drop_table('departments')
