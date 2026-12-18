-- ============================================================================
-- CIPHORA Migration 0009: User Management Hardening (PostgreSQL Safe Script)
-- Revises: 0008_multi_exhibit_dossiers
--
-- IMPORTANT:
--   1. Review duplicate emails BEFORE executing this script. If duplicates
--      still exist in `login.email`, the DO block below aborts safely without
--      corrupting or modifying existing accounts.
--   2. Existing historical `doctor.department` and `hospital/police_station.district`
--      values are preserved untouched by this migration.
--   3. Historical `login.created_at` values remain NULL unless a verified
--      registration audit event exists (never inferred from unrelated logins).
-- ============================================================================

BEGIN;

-- ----------------------------------------------------------------------------
-- 1. Standardized Departments Lookup Table
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS departments (
    department_id SERIAL PRIMARY KEY,
    name VARCHAR(80) NOT NULL UNIQUE,
    description VARCHAR(200),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO departments (name, description, is_active) VALUES
    ('Forensic Medicine', 'Clinical forensic medicine and medico-legal examination unit', TRUE),
    ('Clinical Forensics', 'Clinical trauma documentation and live patient examination unit', TRUE),
    ('Emergency', 'Emergency trauma and urgent clinical evidence intake', TRUE),
    ('Pathology', 'Forensic pathology, histopathology, and autopsy unit', TRUE),
    ('Radiology', 'Forensic imaging and radiological diagnostics', TRUE),
    ('Digital Forensics', 'Digital device extraction, disk imaging, and cyber analysis', TRUE),
    ('Cyber Cell', 'Law enforcement cyber investigation and electronic evidence unit', TRUE),
    ('Admin', 'Hospital/facility administration and custody governance', TRUE)
ON CONFLICT (name) DO NOTHING;

-- ----------------------------------------------------------------------------
-- 2. Separate Department Column on Facility Tables (preserving district)
-- ----------------------------------------------------------------------------
ALTER TABLE hospital ADD COLUMN IF NOT EXISTS department VARCHAR(80);
ALTER TABLE lab ADD COLUMN IF NOT EXISTS department VARCHAR(80);
ALTER TABLE police_station ADD COLUMN IF NOT EXISTS department VARCHAR(80);

-- ----------------------------------------------------------------------------
-- 3. Canonical Global Account Email (`login.email`) + CI Unique Index
-- ----------------------------------------------------------------------------
ALTER TABLE login ADD COLUMN IF NOT EXISTS email VARCHAR(120);

UPDATE login
SET email = COALESCE(
    NULLIF(TRIM((SELECT ps.email_id FROM police_station ps WHERE ps.login_id = login.login_id LIMIT 1)), ''),
    NULLIF(TRIM((SELECT h.email_id FROM hospital h WHERE h.login_id = login.login_id LIMIT 1)), ''),
    NULLIF(TRIM((SELECT lb.email_id FROM lab lb WHERE lb.login_id = login.login_id LIMIT 1)), ''),
    NULLIF(TRIM((SELECT doc.email_id FROM doctor doc WHERE doc.login_id = login.login_id LIMIT 1)), '')
)
WHERE email IS NULL;

-- Pre-flight check: halt cleanly if duplicate non-empty emails exist
DO $$
DECLARE
    dup_info TEXT;
BEGIN
    SELECT STRING_AGG(norm_email || ' (' || cnt || ')', ', ')
    INTO dup_info
    FROM (
        SELECT LOWER(TRIM(email)) AS norm_email, COUNT(*) AS cnt
        FROM login
        WHERE email IS NOT NULL AND TRIM(email) <> ''
        GROUP BY LOWER(TRIM(email))
        HAVING COUNT(*) > 1
    ) d;

    IF dup_info IS NOT NULL THEN
        RAISE EXCEPTION 'Aborted safely: duplicate emails exist in login.email [%]. Confirm and update duplicate emails first.', dup_info;
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_login_email_ci
    ON login (LOWER(TRIM(email)))
    WHERE email IS NOT NULL AND TRIM(email) <> '';

-- ----------------------------------------------------------------------------
-- 4. Nullable `login.created_at` (Historical NULL -> Imported; New -> NOW)
-- ----------------------------------------------------------------------------
ALTER TABLE login ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITHOUT TIME ZONE;

UPDATE login
SET created_at = (
    SELECT MIN(al.created_at)
    FROM audit_logs al
    WHERE al.login_id = login.login_id
      AND al.created_at IS NOT NULL
      AND al.action LIKE 'New % account registration submitted for %'
)
WHERE created_at IS NULL;

ALTER TABLE login ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP;

COMMIT;

-- ============================================================================
-- MIGRATION STATUS & DUPLICATE-EMAIL COMPATIBILITY NOTE
--
-- If legacy/testing accounts share an email in the primary DB, DO NOT force
-- this migration or silently modify those testing accounts without explicit
-- user confirmation. While legacy duplicates remain, global case-insensitive
-- uniqueness is enforced in the application layer (HTTP 409) for all new
-- registrations and email edits, without claiming DB-level uniqueness.
-- ============================================================================
