import os
import datetime
import secrets
import string
import logging
from collections import Counter, defaultdict
from flask import Blueprint, jsonify, request, current_app

logger = logging.getLogger(__name__)
from app.api.middleware import jwt_required
from app.db import DBConnection
from app.blockchain import BlockchainHelper
from app.services.integrity_checker import IntegrityChecker
from app.services.audit_service import record_audit_event, classify_audit_action
from app.services.password_policy import validate_password_policy, hash_password_secure, get_password_hasher_info
from app.services.rate_limiter import enforce_rate_limit, get_rate_limit_policy_summary
from app.services.user_schema_service import (
    has_table,
    has_column,
    get_departments_catalog,
    get_valid_department_names,
    normalize_email,
    create_user_account_atomic,
    update_login_and_profile_atomic,
    format_timestamp_iso,
)
from app.config import get_crypto_config_status
from app.tz import utc_now_naive

def generate_temporary_password(length=14):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    while True:
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        is_strong, _ = validate_password_policy(password)
        if is_strong:
            return password

admin_extended_api = Blueprint('admin_extended_api', __name__)


def _format_audit_row(row: dict) -> dict:
    item = dict(row)
    action_text = item.get('action') or ''
    cat, sev = classify_audit_action(action_text)
    item['category'] = cat
    item['severity'] = sev
    created = item.get('created_at')
    if isinstance(created, datetime.datetime):
        item['created_at'] = created.isoformat() + 'Z'
        item['timestamp_missing'] = False
    elif created:
        item['created_at'] = str(created)
        item['timestamp_missing'] = False
    else:
        item['created_at'] = None
        item['timestamp_missing'] = True
    return item


@admin_extended_api.route('/dashboard', methods=['GET'])
@jwt_required(role='admin')
def dashboard():
    from sqlalchemy import text
    from app.database import db_session

    force_refresh = request.args.get('refresh', '').lower() in ('1', 'true', 'yes')
    counts = {
        'total_users': 0,
        'pending_approvals': 0,
        'total_cases': 0,
        'total_reports': 0,
        'verified_reports': 0,
    }
    recent_logs = []

    with db_session() as session:
        summary_row = session.execute(text("""
            SELECT
                (SELECT COUNT(*) FROM login WHERE type != 'admin') AS total_users,
                (SELECT COUNT(*) FROM login WHERE status = 'pending') AS pending_approvals,
                (SELECT COUNT(*) FROM crime) AS total_cases,
                (SELECT COUNT(*) FROM report) AS total_reports,
                (SELECT COUNT(*) FROM reports_verified) AS verified_reports
        """)).mappings().first()
        if summary_row:
            counts = {k: int(summary_row[k] or 0) for k in counts}

        recent_logs_raw = session.execute(text("""
            SELECT al.*, l.user_name, l.type as role
            FROM audit_logs al
            LEFT JOIN login l ON al.login_id = l.login_id
            ORDER BY CASE WHEN al.created_at IS NULL THEN 1 ELSE 0 END ASC, al.created_at DESC, al.log_id DESC
            LIMIT 10
        """)).mappings().all()
        recent_logs = [_format_audit_row(dict(r)) for r in recent_logs_raw]

    # Honest multi-stage Blockchain diagnostics (fast probe + short TTL cache unless refresh requested)
    blockchain_details = {
        'connected': False,
        'status': 'offline',
        'state_code': 'NODE_UNAVAILABLE',
        'reason': 'Blockchain check unavailable',
    }
    blockchain_count = 0
    try:
        bc = BlockchainHelper()
        blockchain_details = bc.get_health_details(use_cache=not force_refresh)
        if blockchain_details.get('connected'):
            reports = bc.get_all_reports()
            blockchain_count = len(reports)
    except Exception as e:
        blockchain_details = {
            'connected': False,
            'status': 'offline',
            'state_code': 'NODE_UNAVAILABLE',
            'reason': str(e),
        }

    # Separate Sovereign KMS / HSM health diagnostics
    kms_status = 'unknown'
    kms_provider_name = 'none'
    kms_details = {}
    try:
        from app.services.kms import get_kms_provider
        kms_provider = get_kms_provider()
        kms_details = kms_provider.health_check() or {}
        kms_status = kms_details.get('status', 'unknown')
        kms_provider_name = kms_provider.provider_type
    except Exception as e:
        kms_status = 'unavailable'
        kms_details = {'error': str(e)}

    crypto_cfg = get_crypto_config_status()

    return jsonify({
        'metrics': {
            'total_users': counts['total_users'],
            'pending_approvals': counts['pending_approvals'],
            'total_cases': counts['total_cases'],
            'total_reports': counts['total_reports'],
            'verified_reports': counts['verified_reports'],
            'blockchain_status': blockchain_details.get('status', 'offline'),
            'blockchain_state_code': blockchain_details.get('state_code', 'NODE_UNAVAILABLE'),
            'blockchain_reason': blockchain_details.get('reason', ''),
            'blockchain_details': blockchain_details,
            'blockchain_transactions': blockchain_count,
            'kms_status': kms_status,
            'kms_provider': kms_provider_name,
            'kms_details': kms_details,
            'crypto_config': crypto_cfg,
            'password_hasher': get_password_hasher_info(),
        },
        'recent_activity': recent_logs
    })


@admin_extended_api.route('/analytics', methods=['GET'])
@jwt_required(role='admin')
def get_admin_analytics():
    """
    Returns genuine database-backed operational analytics for the Admin Dashboard.
    Distinguishes synthetic training exhibits from operational case evidence.
    """
    from sqlalchemy import text
    from app.database import db_session

    days_raw = (request.args.get('days', '30') or '30').strip().lower()
    is_all_time = days_raw in ('all', 'all_time', '0', '-1')
    if is_all_time:
        days = 0
    else:
        try:
            days = int(days_raw)
        except ValueError:
            days = 30
        if days not in (7, 14, 30, 90):
            days = max(7, min(90, days or 30))

    timeline_only = request.args.get('timeline_only', '').lower() in ('1', 'true', 'yes')
    now_dt = utc_now_naive()
    today_date = now_dt.date()

    with db_session() as session:
        # 1. Evidence & classification breakdown (report + crime + earliest CoC) in one pooled session
        report_rows = session.execute(text("""
            SELECT r.report_id, r.crime_id, r.file_name, r.status,
                   r.created_at, r.blockchain_status, r.current_custodian_id,
                   c.fir_no, c.date_of_crime,
                   coc.first_ts AS coc_first_ts
            FROM report r
            LEFT JOIN crime c ON r.crime_id = c.crime_id
            LEFT JOIN (
                SELECT report_id, MIN(event_timestamp) AS first_ts
                FROM chain_of_custody
                WHERE report_id IS NOT NULL
                GROUP BY report_id
            ) coc ON coc.report_id = r.report_id
        """)).mappings().all()

        daily_operational = defaultdict(int)
        daily_synthetic = defaultdict(int)
        custody_status_counts = Counter()
        blockchain_status_counts = Counter()
        synthetic_count = 0
        operational_count = 0
        parsed_events = []

        for rep in report_rows:
            fir_no = str(rep.get('fir_no') or '')
            fname = str(rep.get('file_name') or '')
            is_synthetic = (
                fir_no.upper().startswith('SYNTH')
                or 'TRAINING' in fname.upper()
                or 'SYNTHETIC' in fname.upper()
            )
            if is_synthetic:
                synthetic_count += 1
            else:
                operational_count += 1

            c_status = (rep.get('status') or 'UNKNOWN').upper()
            custody_status_counts[c_status] += 1

            b_status = (rep.get('blockchain_status') or 'pending').lower()
            blockchain_status_counts[b_status] += 1

            ev_date = None
            for cand in (rep.get('created_at'), rep.get('coc_first_ts'), rep.get('date_of_crime')):
                if isinstance(cand, datetime.datetime):
                    ev_date = cand.date()
                    break
                elif isinstance(cand, datetime.date):
                    ev_date = cand
                    break
                elif isinstance(cand, str) and cand.strip():
                    try:
                        ev_date = datetime.date.fromisoformat(cand.strip()[:10])
                        break
                    except ValueError:
                        pass

            if ev_date and ev_date <= today_date:
                parsed_events.append((ev_date, is_synthetic))

        if is_all_time:
            earliest = min((ev_d for ev_d, _ in parsed_events), default=today_date - datetime.timedelta(days=29))
            start_day = min(earliest, today_date)
            span_days = max(1, (today_date - start_day).days + 1)
        else:
            start_day = (now_dt - datetime.timedelta(days=days - 1)).date()
            span_days = days

        for ev_date, is_synthetic in parsed_events:
            if start_day <= ev_date <= today_date:
                day_key = ev_date.isoformat()
                if is_synthetic:
                    daily_synthetic[day_key] += 1
                else:
                    daily_operational[day_key] += 1

        timeline = []
        if span_days <= 365:
            for i in range(span_days):
                d = start_day + datetime.timedelta(days=i)
                d_iso = d.isoformat()
                op_val = daily_operational.get(d_iso, 0)
                sy_val = daily_synthetic.get(d_iso, 0)
                timeline.append({
                    'date': d_iso,
                    'label': d.strftime('%b %d'),
                    'operational': op_val,
                    'synthetic': sy_val,
                    'total': op_val + sy_val,
                })
        else:
            # Weekly buckets for multi-year All Time spans to preserve SVG readability
            cur = start_day
            while cur <= today_date:
                bucket_end = min(today_date, cur + datetime.timedelta(days=6))
                op_val = 0
                sy_val = 0
                d_walk = cur
                while d_walk <= bucket_end:
                    iso_k = d_walk.isoformat()
                    op_val += daily_operational.get(iso_k, 0)
                    sy_val += daily_synthetic.get(iso_k, 0)
                    d_walk += datetime.timedelta(days=1)
                timeline.append({
                    'date': cur.isoformat(),
                    'label': cur.strftime('%b %d'),
                    'operational': op_val,
                    'synthetic': sy_val,
                    'total': op_val + sy_val,
                })
                cur += datetime.timedelta(days=7)

        payload = {
            'window_days': 'all' if is_all_time else days,
            'window_span_days': span_days,
            'timeline': timeline,
            'evidence_summary': {
                'total': len(report_rows),
                'operational': operational_count,
                'synthetic': synthetic_count,
                'by_status': dict(custody_status_counts),
                'by_blockchain_status': dict(blockchain_status_counts),
            },
        }

        if timeline_only:
            return jsonify(payload), 200

        # 2. Custody transfers breakdown (SQL GROUP BY)
        transfer_rows = session.execute(text(
            "SELECT UPPER(COALESCE(status, 'UNKNOWN')) AS status, COUNT(*) AS cnt FROM custody_transfers GROUP BY 1"
        )).mappings().all()
        transfer_counts = {r['status']: int(r['cnt']) for r in transfer_rows}

        # 3. Forensic + Medical Examinations breakdown (SQL GROUP BY)
        exam_rows = session.execute(text(
            "SELECT UPPER(COALESCE(status, 'UNKNOWN')) AS status, COUNT(*) AS cnt FROM forensic_examinations GROUP BY 1"
        )).mappings().all()
        exam_counts = {r['status']: int(r['cnt']) for r in exam_rows}

        alloc_rows = session.execute(text(
            "SELECT UPPER(COALESCE(status, 'PENDING')) AS status, COUNT(*) AS cnt FROM allocated_report GROUP BY 1"
        )).mappings().all()
        alloc_counts = {r['status']: int(r['cnt']) for r in alloc_rows}
        alloc_submitted = sum(
            cnt for st, cnt in alloc_counts.items()
            if st in ('COMPLETED', 'SUBMITTED', 'VERIFIED', 'REPORT_SUBMITTED')
        )

        # 4. Reports & Dossiers summary
        verified_count = int(session.execute(text("SELECT COUNT(*) FROM reports_verified")).scalar() or 0)
        try:
            dossier_rows = session.execute(text(
                "SELECT UPPER(COALESCE(status, 'ISSUED')) AS status, COUNT(*) AS cnt FROM forensic_dossiers GROUP BY 1"
            )).mappings().all()
            dossier_counts = {r['status']: int(r['cnt']) for r in dossier_rows}
        except Exception:
            dossier_counts = {}

        # 5. Audit activity grouped by role
        role_rows = session.execute(text("""
            SELECT COALESCE(l.type, 'system') AS role, COUNT(*) AS count
            FROM audit_logs al
            LEFT JOIN login l ON al.login_id = l.login_id
            GROUP BY COALESCE(l.type, 'system')
        """)).mappings().all()
        user_activity_by_role = {r['role']: int(r['count']) for r in role_rows}

        payload.update({
            'custody_transfers': {
                'total': sum(transfer_counts.values()),
                'by_status': transfer_counts,
            },
            'examinations': {
                'forensic_total': sum(exam_counts.values()),
                'forensic_by_status': exam_counts,
                'medical_allocations_total': sum(alloc_counts.values()),
                'medical_by_status': alloc_counts,
                'medical_reports_submitted': alloc_submitted,
            },
            'reports_and_dossiers': {
                'verified_reports': verified_count,
                'dossiers_total': sum(dossier_counts.values()),
                'dossiers_by_status': dossier_counts,
            },
            'user_activity_by_role': user_activity_by_role,
        })
        return jsonify(payload), 200


@admin_extended_api.route('/kms/health', methods=['GET'])
@jwt_required(role='admin')
def get_admin_kms_health():
    """Admin endpoint for detailed KMS health diagnostics and agency mapping inventory."""
    try:
        from app.services.kms import get_kms_provider, get_agency_router
        provider = get_kms_provider()
        health = provider.health_check()
        router = get_agency_router()
        return jsonify({
            'health': health,
            'crypto_config': get_crypto_config_status(),
            'rate_limit_policy': get_rate_limit_policy_summary(),
            'password_hasher': get_password_hasher_info(),
            'router': {
                'configured_sections': list(router._agency_mappings.keys()),
                'config_path': os.path.basename(router.config_path) if router.config_path else None
            }
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def _build_user_projection_sql() -> dict:
    has_login_email = has_column('login', 'email')
    has_login_created = has_column('login', 'created_at')
    has_ps_dept = has_column('police_station', 'department')
    has_hosp_dept = has_column('hospital', 'department')
    has_lab_dept = has_column('lab', 'department')

    email_expr = (
        "COALESCE(NULLIF(TRIM(l.email), ''), NULLIF(TRIM(ps.email_id), ''), NULLIF(TRIM(h.email_id), ''), NULLIF(TRIM(lb.email_id), ''), NULLIF(TRIM(doc.email_id), ''))"
        if has_login_email
        else "COALESCE(NULLIF(TRIM(ps.email_id), ''), NULLIF(TRIM(h.email_id), ''), NULLIF(TRIM(lb.email_id), ''), NULLIF(TRIM(doc.email_id), ''))"
    )
    created_expr = "l.created_at" if has_login_created else "NULL"

    dept_parts = []
    if has_ps_dept:
        dept_parts.append("NULLIF(TRIM(ps.department), '')")
    if has_hosp_dept:
        dept_parts.append("NULLIF(TRIM(h.department), '')")
    if has_lab_dept:
        dept_parts.append("NULLIF(TRIM(lb.department), '')")
    dept_parts.append("NULLIF(TRIM(doc.department), '')")
    dept_expr = f"COALESCE({', '.join(dept_parts)})"

    return {
        'has_login_email': has_login_email,
        'has_login_created': has_login_created,
        'has_ps_dept': has_ps_dept,
        'has_hosp_dept': has_hosp_dept,
        'has_lab_dept': has_lab_dept,
        'email_expr': email_expr,
        'created_expr': created_expr,
        'dept_expr': dept_expr,
    }


def _compute_departments_and_staff_summary(db) -> dict:
    """Computes live PostgreSQL department rosters, staff counts, and role/status summaries."""
    proj = _build_user_projection_sql()
    raw_users = db.execute_query(f"""
        SELECT l.login_id, l.user_name, l.type, l.status, l.locked_until,
               COALESCE(ps.station_name, h.name, lb.name, doc.name, l.user_name) as name,
               COALESCE(ps.station_name, h.name, lb.name, h_doc.name) as organization,
               {proj['email_expr']} as email,
               {proj['dept_expr']} as department,
               COALESCE(h.name, h_doc.name, h_lab.name) as hospital_name
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN hospital h ON l.login_id = h.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        LEFT JOIN hospital h_doc ON doc.hospital_id = h_doc.hospital_id
        LEFT JOIN hospital h_lab ON lb.hospital_id = h_lab.hospital_id
        ORDER BY l.login_id ASC
    """, fetchall=True) or []

    now_dt = utc_now_naive()
    by_role = Counter()
    summary = {'total_users': 0, 'active_users': 0, 'pending_users': 0, 'suspended_users': 0}
    dept_members = {}

    for u in raw_users:
        locked_until = u.get('locked_until')
        is_locked = False
        if locked_until:
            if isinstance(locked_until, str):
                try:
                    locked_until = datetime.datetime.fromisoformat(locked_until)
                except Exception:
                    locked_until = None
            if isinstance(locked_until, datetime.datetime):
                is_locked = now_dt < locked_until.replace(tzinfo=None)
        st = (u.get('status') or 'approved').lower()
        account_state = 'deactivated' if st in ('deactivated', 'rejected') else ('locked' if is_locked else ('pending' if st == 'pending' else 'active'))
        role = (u.get('type') or 'unknown').lower()

        summary['total_users'] += 1
        by_role[role] += 1
        if st == 'pending':
            summary['pending_users'] += 1
        elif account_state == 'active':
            summary['active_users'] += 1
        else:
            summary['suspended_users'] += 1

        dept_val = (u.get('department') or '').strip()
        if dept_val:
            dept_members.setdefault(dept_val.lower(), {'label': dept_val, 'members': []})
            dept_members[dept_val.lower()]['members'].append({
                'login_id': u.get('login_id'),
                'user_name': u.get('user_name'),
                'name': u.get('name') or u.get('user_name'),
                'type': role,
                'email': u.get('email'),
                'organization': u.get('organization'),
                'hospital_name': u.get('hospital_name'),
                'department': dept_val,
                'account_status': account_state,
                'approval_status': st,
            })

    catalog = get_departments_catalog(db)
    standard_lower = set()
    departments_out = []
    for d in catalog:
        key = d['name'].strip().lower()
        standard_lower.add(key)
        members = (dept_members.get(key) or {}).get('members', [])
        is_act = bool(d.get('is_active', True))
        departments_out.append({
            'department_id': d.get('department_id'),
            'name': d['name'],
            'description': d.get('description') or '',
            'is_active': is_act,
            'status': 'active' if is_act else 'inactive',
            'is_standard': True,
            'staff_count': len(members),
            'active_staff_count': sum(1 for m in members if m['account_status'] == 'active'),
            'staff_members': members,
        })

    legacy_out = []
    for key, info in dept_members.items():
        if key not in standard_lower:
            members = info['members']
            legacy_out.append({
                'department_id': None,
                'name': info['label'],
                'description': 'Existing organizational department label preserved from historical records',
                'is_active': True,
                'status': 'active',
                'is_standard': False,
                'staff_count': len(members),
                'active_staff_count': sum(1 for m in members if m['account_status'] == 'active'),
                'staff_members': members,
            })
    legacy_out.sort(key=lambda r: (-r['staff_count'], r['name'].lower()))

    hosp_cnt = (db.execute_query("SELECT COUNT(*) as c FROM hospital", fetchone=True) or {}).get('c', 0)
    lab_cnt = (db.execute_query("SELECT COUNT(*) as c FROM lab", fetchone=True) or {}).get('c', 0)
    ps_cnt = (db.execute_query("SELECT COUNT(*) as c FROM police_station", fetchone=True) or {}).get('c', 0)
    assigned_total = sum(len(info['members']) for info in dept_members.values())
    all_combined = departments_out + legacy_out

    return {
        'departments': departments_out,
        'legacy_departments': legacy_out,
        'has_departments_table': has_table('departments'),
        'summary': {
            **summary,
            'by_role': {
                'admin': int(by_role.get('admin', 0)),
                'police': int(by_role.get('police', 0)),
                'hospital': int(by_role.get('hospital', 0)),
                'doctor': int(by_role.get('doctor', 0)),
                'lab': int(by_role.get('lab', 0)),
            },
            'total_hospitals': int(hosp_cnt or 0),
            'total_labs': int(lab_cnt or 0),
            'total_police_stations': int(ps_cnt or 0),
            'total_departments': len(all_combined),
            'standard_departments': len(departments_out),
            'legacy_departments': len(legacy_out),
            'departments_with_staff': sum(1 for d in all_combined if d['staff_count'] > 0),
            'assigned_staff_total': assigned_total,
            'unassigned_department_staff': max(0, summary['total_users'] - assigned_total),
        },
    }


@admin_extended_api.route('/departments', methods=['GET'])
@jwt_required(role='admin')
def get_admin_departments():
    db = DBConnection()
    return jsonify(_compute_departments_and_staff_summary(db)), 200


@admin_extended_api.route('/departments/<int:department_id>', methods=['PATCH'])
@jwt_required(role='admin')
def update_admin_department(department_id):
    """Updates a standardized department entry when Migration 0009 `departments` table is active."""
    db = DBConnection()
    if not has_table('departments'):
        return jsonify({'error': 'Department catalog table is not yet created (Migration 0009 pending).'}), 409

    existing = db.execute_query(
        "SELECT department_id, name, description, is_active FROM departments WHERE department_id = %s",
        (department_id,),
        fetchone=True,
    )
    if not existing:
        return jsonify({'error': 'Department not found'}), 404

    data = request.get_json(silent=True) or {}
    name = (data.get('name') if 'name' in data else existing.get('name') or '').strip()
    description = (data.get('description') if 'description' in data else existing.get('description') or '').strip()[:200]
    is_active = bool(data.get('is_active')) if 'is_active' in data else bool(existing.get('is_active', True))

    if not name or len(name) < 2 or len(name) > 80:
        return jsonify({'error': 'Department name (2-80 characters) is required.', 'field': 'name'}), 400

    dup = db.execute_query(
        "SELECT department_id FROM departments WHERE LOWER(TRIM(name)) = LOWER(TRIM(%s)) AND department_id != %s",
        (name, department_id),
        fetchone=True,
    )
    if dup:
        return jsonify({'error': f"Department '{name}' already exists.", 'field': 'name'}), 409

    db.execute_query(
        "UPDATE departments SET name = %s, description = %s, is_active = %s WHERE department_id = %s",
        (name, description or None, is_active, department_id),
        commit=True,
    )
    record_audit_event(
        request.user['login_id'],
        f"Admin updated standardized department #{department_id} ('{existing.get('name')}' -> '{name}', active={is_active})",
        category='ADMIN',
        severity='INFO',
        db=db,
    )
    payload = _compute_departments_and_staff_summary(db)
    payload['message'] = f"Department '{name}' updated."
    return jsonify(payload), 200


@admin_extended_api.route('/departments', methods=['POST'])
@jwt_required(role='admin')
def create_admin_department():
    """Creates a standardized department entry when Migration 0009 `departments` table is active."""
    db = DBConnection()
    from app.services.user_schema_service import has_table
    if not has_table('departments'):
        return jsonify({'error': 'Department catalog table is not yet created (Migration 0009 pending).'}), 409

    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    description = (data.get('description') or '').strip()[:200]
    if not name or len(name) < 2 or len(name) > 80:
        return jsonify({'error': 'Department name (2-80 characters) is required.', 'field': 'name'}), 400

    dup = db.execute_query(
        "SELECT department_id FROM departments WHERE LOWER(TRIM(name)) = LOWER(TRIM(%s))",
        (name,),
        fetchone=True,
    )
    if dup:
        return jsonify({'error': f"Department '{name}' already exists.", 'field': 'name'}), 409

    db.execute_query(
        "INSERT INTO departments (name, description, is_active) VALUES (%s, %s, %s)",
        (name, description or None, True),
        commit=True,
    )
    record_audit_event(
        request.user['login_id'],
        f"Admin added standardized department '{name}'",
        category='ADMIN',
        severity='INFO',
        db=db,
    )
    payload = _compute_departments_and_staff_summary(db)
    payload['message'] = f"Department '{name}' added."
    return jsonify(payload), 201


@admin_extended_api.route('/users', methods=['GET'])
@jwt_required(role='admin')
def get_all_users():
    db = DBConnection()
    search = (request.args.get('search') or '').strip().lower()
    role_filter = (request.args.get('role') or 'all').strip().lower()
    approval_filter = (request.args.get('approval') or 'all').strip().lower()
    status_filter = (request.args.get('status') or 'all').strip().lower()
    subview = (request.args.get('subview') or 'all').strip().lower()
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = min(100, max(5, request.args.get('per_page', 100, type=int) or 100))

    proj = _build_user_projection_sql()
    raw_users = db.execute_query(f"""
        SELECT l.login_id, l.user_name, l.type, l.status, l.failed_attempts, l.locked_until,
               {proj['created_expr']} as created_at,
               COALESCE(ps.station_name, h.name, lb.name, doc.name, l.user_name) as name,
               COALESCE(ps.station_name, h.name, lb.name, h_doc.name) as organization,
               {proj['email_expr']} as email,
               COALESCE(ps.phone_no, h.phone_no, lb.phone_no, doc.phone_no) as phone,
               {proj['dept_expr']} as department,
               COALESCE(NULLIF(ps.district, 'N/A'), NULLIF(h.district, 'N/A'), NULLIF(doc.district, 'N/A')) as district,
               doc.doctor_id, doc.qualification, doc.experience,
               lb.lab_id, ps.station_id,
               COALESCE(h.hospital_id, doc.hospital_id, lb.hospital_id) as hospital_id,
               COALESCE(h.name, h_doc.name, h_lab.name) as hospital_name
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN hospital h ON l.login_id = h.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        LEFT JOIN hospital h_doc ON doc.hospital_id = h_doc.hospital_id
        LEFT JOIN hospital h_lab ON lb.hospital_id = h_lab.hospital_id
        ORDER BY l.login_id DESC
    """, fetchall=True) or []

    # Backfill ONLY from verified account-creation audit events if login.created_at is absent
    verified_reg_dates = {}
    if not proj['has_login_created']:
        try:
            reg_rows = db.execute_query("""
                SELECT login_id, MIN(created_at) as first_ts
                FROM audit_logs
                WHERE login_id IS NOT NULL
                  AND created_at IS NOT NULL
                  AND action LIKE 'New %% account registration submitted for %%'
                GROUP BY login_id
            """, fetchall=True) or []
            for rr in reg_rows:
                iso_val = format_timestamp_iso(rr.get('first_ts'))
                if iso_val:
                    verified_reg_dates[rr['login_id']] = iso_val
        except Exception:
            pass

    # Doctor allocation counts
    doc_order_counts = {}
    try:
        ord_rows = db.execute_query(
            "SELECT doctor_id, COUNT(*) as cnt FROM allocated_report GROUP BY doctor_id",
            fetchall=True
        ) or []
        doc_order_counts = {r['doctor_id']: int(r['cnt']) for r in ord_rows}
    except Exception:
        pass

    now_dt = utc_now_naive()
    by_role = Counter()
    summary = {'total': 0, 'pending': 0, 'active': 0, 'suspended': 0}
    filtered = []

    for u in raw_users:
        item = dict(u)
        locked_until = item.get('locked_until')
        is_locked = False
        if locked_until:
            if isinstance(locked_until, str):
                try:
                    locked_until = datetime.datetime.fromisoformat(locked_until)
                except Exception:
                    locked_until = None
            if isinstance(locked_until, datetime.datetime):
                is_locked = now_dt < locked_until.replace(tzinfo=None)
            item['locked_until'] = locked_until.isoformat() if hasattr(locked_until, 'isoformat') else str(locked_until)

        st = (item.get('status') or 'approved').lower()
        account_state = 'deactivated' if st in ('deactivated', 'rejected') else ('locked' if is_locked else ('pending' if st == 'pending' else 'active'))
        item['account_status'] = account_state
        item['approval_status'] = st

        reg_iso = format_timestamp_iso(item.get('created_at'))
        if not reg_iso and not proj['has_login_created']:
            reg_iso = verified_reg_dates.get(item['login_id'])
        item['created_at'] = reg_iso
        item['registered_at'] = reg_iso
        item['assigned_orders'] = doc_order_counts.get(item.get('doctor_id'), 0) if item.get('doctor_id') else 0

        summary['total'] += 1
        by_role[(item.get('type') or 'unknown').lower()] += 1
        if st == 'pending':
            summary['pending'] += 1
        elif account_state == 'active':
            summary['active'] += 1
        else:
            summary['suspended'] += 1

        if subview == 'pending' and st != 'pending':
            continue
        if subview == 'active' and account_state != 'active':
            continue
        if subview == 'suspended' and st not in ('deactivated', 'rejected') and not is_locked:
            continue

        if role_filter != 'all' and (item.get('type') or '').lower() != role_filter:
            continue
        if approval_filter != 'all' and st != approval_filter:
            continue
        if status_filter != 'all' and account_state != status_filter:
            continue
        if search:
            haystack = (
                f"{item.get('user_name') or ''} {item.get('name') or ''} {item.get('email') or ''} "
                f"{item.get('organization') or ''} {item.get('hospital_name') or ''} "
                f"{item.get('department') or ''} {item.get('district') or ''}"
            ).lower()
            if search not in haystack:
                continue

        filtered.append(item)

    total = len(filtered)
    total_pages = max(1, (total + per_page - 1) // per_page)
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * per_page

    return jsonify({
        'users': filtered[offset:offset + per_page],
        'total': total,
        'page': page,
        'per_page': per_page,
        'total_pages': total_pages,
        'summary': {**summary, 'by_role': dict(by_role)},
    })


@admin_extended_api.route('/users', methods=['POST'])
@jwt_required(role='admin')
def create_admin_user():
    """Creates a new staff/facility user with global CI email uniqueness and standardized department."""
    limited = enforce_rate_limit(
        'admin_user_create',
        'CIPHORA_SENSITIVE_RATE_LIMIT',
        '30/60',
        identifier=f"admin:{request.user['login_id']}",
        actor_login_id=request.user['login_id'],
    )
    if limited:
        return limited

    data = request.get_json(silent=True) or {}
    role = (data.get('role') or data.get('type') or '').strip().lower()
    username = (data.get('user_name') or data.get('username') or '').strip()
    name = (data.get('name') or '').strip()
    organization = (data.get('organization') or name or '').strip()
    email_id = normalize_email(data.get('email_id') or data.get('email'))
    phone_no = (data.get('phone_no') or data.get('phone') or '').strip()
    department = (data.get('department') or '').strip()
    district = (data.get('district') or 'N/A').strip() or 'N/A'
    password = (data.get('password') or '').strip()
    confirm_password = data.get('confirm_password')
    initial_status = (data.get('status') or 'approved').strip().lower()

    if role not in {'police', 'hospital', 'lab', 'doctor'}:
        return jsonify({'error': "Role must be one of: police, hospital, lab, doctor"}), 400
    if not username or len(username) < 3 or len(username) > 50:
        return jsonify({'error': 'Username must be between 3 and 50 characters.', 'field': 'username'}), 400
    if not name or len(name) > 100:
        return jsonify({'error': 'Valid full name / facility name (1-100 characters) is required.', 'field': 'name'}), 400
    if not email_id or '@' not in email_id or len(email_id) > 120:
        return jsonify({'error': 'Valid official email address is required.', 'field': 'email_id'}), 400
    if initial_status not in {'approved', 'pending'}:
        initial_status = 'approved'

    is_strong, pw_err = validate_password_policy(
        password,
        confirm_password=confirm_password,
        enforce_confirm=(confirm_password is not None),
    )
    if not is_strong:
        return jsonify({'error': pw_err, 'field': 'password'}), 400

    db = DBConnection()
    valid_depts = get_valid_department_names(db)
    if not department or department not in valid_depts:
        return jsonify({
            'error': f"Department is required and must be one of: {', '.join(sorted(valid_depts))}",
            'field': 'department',
        }), 400

    selected_hospital_id = None
    raw_hosp_id = data.get('hospital_id')
    if raw_hosp_id not in (None, '', 0, '0'):
        try:
            cand_hosp_id = int(raw_hosp_id)
            hosp_row = db.execute_query("""
                SELECT h.hospital_id FROM hospital h
                JOIN login l ON h.login_id = l.login_id
                WHERE h.hospital_id = %s AND l.status = 'approved'
            """, (cand_hosp_id,), fetchone=True)
            if not hosp_row:
                return jsonify({'error': 'Selected hospital must exist and be approved.', 'field': 'hospital_id'}), 400
            selected_hospital_id = hosp_row['hospital_id']
        except (ValueError, TypeError):
            return jsonify({'error': 'Invalid hospital_id', 'field': 'hospital_id'}), 400

    hashed_pw = hash_password_secure(password)
    new_login_id, conflict_field, conflict_err = create_user_account_atomic(
        username=username,
        hashed_password=hashed_pw,
        role=role,
        status=initial_status,
        email_id=email_id,
        name=name,
        organization=organization,
        district=district,
        department=department,
        phone_no=phone_no,
        hospital_id=selected_hospital_id,
        qualification=(data.get('qualification') or 'N/A').strip() or 'N/A',
        experience=(data.get('experience') or '0').strip() or '0',
        created_at=utc_now_naive(),
    )
    if conflict_err:
        return jsonify({'error': conflict_err, 'field': conflict_field}), 409
    if not new_login_id:
        return jsonify({'error': 'Failed to create user account.'}), 500

    record_audit_event(
        request.user['login_id'],
        f"Admin created new {role.upper()} user '{username}' (ID #{new_login_id}, dept='{department}', status='{initial_status}')",
        category='ADMIN',
        severity='INFO',
        db=db,
    )
    return jsonify({
        'message': f"User '{username}' created successfully.",
        'login_id': new_login_id,
        'user_name': username,
        'role': role,
    }), 201


@admin_extended_api.route('/users/<int:login_id>/details', methods=['GET'])
@jwt_required(role='admin')
def get_user_details(login_id):
    db = DBConnection()
    proj = _build_user_projection_sql()
    user = db.execute_query(f"""
        SELECT l.login_id, l.user_name, l.type, l.status, l.failed_attempts, l.locked_until,
               {proj['created_expr']} as created_at,
               COALESCE(ps.station_name, h.name, lb.name, doc.name, l.user_name) as name,
               COALESCE(ps.station_name, h.name, lb.name, h_doc.name) as organization,
               {proj['email_expr']} as email,
               COALESCE(ps.phone_no, h.phone_no, lb.phone_no, doc.phone_no) as phone,
               {proj['dept_expr']} as department,
               COALESCE(NULLIF(ps.district, 'N/A'), NULLIF(h.district, 'N/A'), NULLIF(doc.district, 'N/A')) as district,
               doc.doctor_id, doc.qualification, doc.experience,
               lb.lab_id, ps.station_id,
               COALESCE(h.hospital_id, doc.hospital_id, lb.hospital_id) as hospital_id,
               COALESCE(h.name, h_doc.name, h_lab.name) as hospital_name
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN hospital h ON l.login_id = h.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        LEFT JOIN hospital h_doc ON doc.hospital_id = h_doc.hospital_id
        LEFT JOIN hospital h_lab ON lb.hospital_id = h_lab.hospital_id
        WHERE l.login_id = %s
    """, (login_id,), fetchone=True)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    item = dict(user)
    reg_iso = format_timestamp_iso(item.get('created_at'))
    if not reg_iso and not proj['has_login_created']:
        reg_row = db.execute_query("""
            SELECT MIN(created_at) as first_ts
            FROM audit_logs
            WHERE login_id = %s
              AND created_at IS NOT NULL
              AND action LIKE 'New %% account registration submitted for %%'
        """, (login_id,), fetchone=True)
        reg_iso = format_timestamp_iso(reg_row.get('first_ts') if reg_row else None)
    item['created_at'] = reg_iso
    item['registered_at'] = reg_iso

    # Audit & approval history targeting this user or performed by this user
    history_rows = db.execute_query("""
        SELECT al.log_id, al.login_id, al.action, al.ip_address, al.created_at, l.user_name as actor_name
        FROM audit_logs al
        LEFT JOIN login l ON al.login_id = l.login_id
        WHERE al.login_id = %s OR al.action LIKE %s OR al.action LIKE %s
        ORDER BY CASE WHEN al.created_at IS NULL THEN 1 ELSE 0 END ASC, al.created_at DESC, al.log_id DESC
        LIMIT 30
    """, (login_id, f"%ID: {login_id}%", f"%ID #{login_id}%"), fetchall=True) or []
    history = [_format_audit_row(r) for r in history_rows]

    assignments = []
    if item.get('doctor_id'):
        assignments = db.execute_query("""
            SELECT ar.allocated_report_id, ar.report_id, ar.allocated_date, ar.status,
                   r.file_name, c.fir_no, c.crime_type
            FROM allocated_report ar
            JOIN report r ON ar.report_id = r.report_id
            JOIN crime c ON r.crime_id = c.crime_id
            WHERE ar.doctor_id = %s
            ORDER BY ar.allocated_report_id DESC
            LIMIT 25
        """, (item['doctor_id'],), fetchall=True) or []
        for a in assignments:
            if hasattr(a.get('allocated_date'), 'isoformat'):
                a['allocated_date'] = a['allocated_date'].isoformat()

    eligibility = {'eligible': item.get('status') == 'approved', 'reason': 'Approved active account'}
    if (item.get('type') or '').lower() == 'doctor':
        if item.get('status') != 'approved':
            eligibility = {'eligible': False, 'reason': f"Doctor account status is '{item.get('status')}' (requires admin approval)."}
        elif not item.get('hospital_id'):
            eligibility = {'eligible': False, 'reason': 'Doctor has no associated hospital facility.'}
        else:
            eligibility = {'eligible': True, 'reason': f"Eligible for allocations from {item.get('hospital_name') or 'assigned hospital'}"}

    return jsonify({
        'user': item,
        'eligibility': eligibility,
        'history': history,
        'assignments': assignments,
    }), 200


@admin_extended_api.route('/users/<int:login_id>', methods=['PATCH'])
@jwt_required(role='admin')
def update_user_profile(login_id):
    """Updates permitted non-credential organizational profile fields with full audit trail & CI email uniqueness."""
    limited = enforce_rate_limit(
        'admin_user_edit',
        'CIPHORA_SENSITIVE_RATE_LIMIT',
        '30/60',
        identifier=f"admin:{request.user['login_id']}",
        actor_login_id=request.user['login_id'],
    )
    if limited:
        return limited

    db = DBConnection()
    has_login_email = has_column('login', 'email')
    select_login = "SELECT login_id, user_name, type, status, email FROM login WHERE login_id = %s" if has_login_email else "SELECT login_id, user_name, type, status FROM login WHERE login_id = %s"
    user = db.execute_query(select_login, (login_id,), fetchone=True)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    data = request.get_json(silent=True) or {}
    role = (user.get('type') or '').lower()
    if role == 'admin':
        return jsonify({'error': 'Administrator profile records cannot be edited through this endpoint.'}), 400

    name = (data.get('name') or '').strip()
    organization = (data.get('organization') or '').strip()
    email_id = normalize_email(data.get('email_id') or data.get('email'))
    phone_no = (data.get('phone_no') or data.get('phone') or '').strip()
    department = (data.get('department') or '').strip()
    district = (data.get('district') or '').strip()
    qualification = (data.get('qualification') or '').strip()
    experience = (data.get('experience') or '').strip()

    if not name or len(name) > 100:
        return jsonify({'error': 'Valid name (1-100 characters) is required.', 'field': 'name'}), 400
    if email_id and ('@' not in email_id or len(email_id) > 120):
        return jsonify({'error': 'Invalid email format.', 'field': 'email_id'}), 400
    if phone_no and len(phone_no) > 20:
        return jsonify({'error': 'Phone number exceeds 20 characters.', 'field': 'phone_no'}), 400

    valid_depts = get_valid_department_names(db)

    if role == 'doctor':
        existing_row = db.execute_query("SELECT name, email_id, phone_no, department, district, qualification, experience FROM doctor WHERE login_id = %s", (login_id,), fetchone=True)
        if not existing_row:
            return jsonify({'error': 'Doctor profile record not found'}), 404
        existing_dept = (existing_row.get('department') or '').strip()
        if department and department != existing_dept and department not in valid_depts:
            return jsonify({'error': f"Invalid department '{department}'. Choose a standardized department.", 'field': 'department'}), 400
        current_email = (user.get('email') or existing_row.get('email_id') or '').strip()
        next_email = email_id or existing_row.get('email_id') or ''
        email_changed = bool(email_id and email_id.strip().lower() != current_email.lower())
        ok, err_msg = update_login_and_profile_atomic(
            login_id=login_id,
            role=role,
            next_email=next_email,
            current_email=current_email,
            email_changed=email_changed,
            profile_sql="""
                UPDATE doctor SET name = :nm, email_id = :em, phone_no = :ph, department = :dept, district = :dist, qualification = :qual, experience = :exp
                WHERE login_id = :lid
            """,
            profile_params={
                'nm': name,
                'em': next_email,
                'ph': phone_no or existing_row.get('phone_no') or '',
                'dept': department or existing_dept or 'N/A',
                'dist': district or existing_row.get('district') or 'N/A',
                'qual': qualification or existing_row.get('qualification') or 'N/A',
                'exp': experience or existing_row.get('experience') or '0',
                'lid': login_id,
            },
        )
        if not ok:
            return jsonify({'error': err_msg or 'Email already in use', 'field': 'email_id'}), 409
    elif role == 'hospital':
        has_hd = has_column('hospital', 'department')
        existing_row = db.execute_query(
            f"SELECT name, email_id, phone_no, district{', department' if has_hd else ''} FROM hospital WHERE login_id = %s",
            (login_id,), fetchone=True
        )
        if not existing_row:
            return jsonify({'error': 'Hospital profile record not found'}), 404
        existing_dept = (existing_row.get('department') or '').strip() if has_hd else ''
        if department and department != existing_dept and department not in valid_depts:
            return jsonify({'error': f"Invalid department '{department}'. Choose a standardized department.", 'field': 'department'}), 400
        current_email = (user.get('email') or existing_row.get('email_id') or '').strip()
        next_email = email_id or existing_row.get('email_id') or ''
        email_changed = bool(email_id and email_id.strip().lower() != current_email.lower())
        next_org_name = organization or name
        next_dist = district or existing_row.get('district') or 'N/A'
        p_sql = (
            "UPDATE hospital SET name = :nm, email_id = :em, phone_no = :ph, district = :dist, department = :dept WHERE login_id = :lid"
            if has_hd
            else "UPDATE hospital SET name = :nm, email_id = :em, phone_no = :ph, district = :dist WHERE login_id = :lid"
        )
        p_params = {
            'nm': next_org_name,
            'em': next_email,
            'ph': phone_no or existing_row.get('phone_no') or '',
            'dist': next_dist,
            'lid': login_id,
        }
        if has_hd:
            p_params['dept'] = department or existing_dept or None
        ok, err_msg = update_login_and_profile_atomic(
            login_id=login_id,
            role=role,
            next_email=next_email,
            current_email=current_email,
            email_changed=email_changed,
            profile_sql=p_sql,
            profile_params=p_params,
        )
        if not ok:
            return jsonify({'error': err_msg or 'Email already in use', 'field': 'email_id'}), 409
    elif role == 'lab':
        has_ld = has_column('lab', 'department')
        existing_row = db.execute_query(
            f"SELECT name, email_id, phone_no{', department' if has_ld else ''} FROM lab WHERE login_id = %s",
            (login_id,), fetchone=True
        )
        if not existing_row:
            return jsonify({'error': 'Lab profile record not found'}), 404
        existing_dept = (existing_row.get('department') or '').strip() if has_ld else ''
        if department and department != existing_dept and department not in valid_depts:
            return jsonify({'error': f"Invalid department '{department}'. Choose a standardized department.", 'field': 'department'}), 400
        current_email = (user.get('email') or existing_row.get('email_id') or '').strip()
        next_email = email_id or existing_row.get('email_id') or ''
        email_changed = bool(email_id and email_id.strip().lower() != current_email.lower())
        next_org_name = organization or name
        p_sql = (
            "UPDATE lab SET name = :nm, email_id = :em, phone_no = :ph, department = :dept WHERE login_id = :lid"
            if has_ld
            else "UPDATE lab SET name = :nm, email_id = :em, phone_no = :ph WHERE login_id = :lid"
        )
        p_params = {
            'nm': next_org_name,
            'em': next_email,
            'ph': phone_no or existing_row.get('phone_no') or '',
            'lid': login_id,
        }
        if has_ld:
            p_params['dept'] = department or existing_dept or None
        ok, err_msg = update_login_and_profile_atomic(
            login_id=login_id,
            role=role,
            next_email=next_email,
            current_email=current_email,
            email_changed=email_changed,
            profile_sql=p_sql,
            profile_params=p_params,
        )
        if not ok:
            return jsonify({'error': err_msg or 'Email already in use', 'field': 'email_id'}), 409
    elif role == 'police':
        has_pd = has_column('police_station', 'department')
        existing_row = db.execute_query(
            f"SELECT station_name as name, email_id, phone_no, district{', department' if has_pd else ''} FROM police_station WHERE login_id = %s",
            (login_id,), fetchone=True
        )
        if not existing_row:
            return jsonify({'error': 'Police station profile record not found'}), 404
        existing_dept = (existing_row.get('department') or '').strip() if has_pd else ''
        if department and department != existing_dept and department not in valid_depts:
            return jsonify({'error': f"Invalid department '{department}'. Choose a standardized department.", 'field': 'department'}), 400
        current_email = (user.get('email') or existing_row.get('email_id') or '').strip()
        next_email = email_id or existing_row.get('email_id') or ''
        email_changed = bool(email_id and email_id.strip().lower() != current_email.lower())
        next_org_name = organization or name
        next_dist = district or existing_row.get('district') or 'N/A'
        p_sql = (
            "UPDATE police_station SET station_name = :nm, email_id = :em, phone_no = :ph, district = :dist, department = :dept WHERE login_id = :lid"
            if has_pd
            else "UPDATE police_station SET station_name = :nm, email_id = :em, phone_no = :ph, district = :dist WHERE login_id = :lid"
        )
        p_params = {
            'nm': next_org_name,
            'em': next_email,
            'ph': phone_no or existing_row.get('phone_no') or '',
            'dist': next_dist,
            'lid': login_id,
        }
        if has_pd:
            p_params['dept'] = department or existing_dept or None
        ok, err_msg = update_login_and_profile_atomic(
            login_id=login_id,
            role=role,
            next_email=next_email,
            current_email=current_email,
            email_changed=email_changed,
            profile_sql=p_sql,
            profile_params=p_params,
        )
        if not ok:
            return jsonify({'error': err_msg or 'Email already in use', 'field': 'email_id'}), 409
    else:
        return jsonify({'error': 'Unsupported user profile type'}), 400

    record_audit_event(
        request.user['login_id'],
        f"Admin updated profile for {role} user '{user['user_name']}' (ID #{login_id}, prev_name='{existing_row.get('name')}', new_name='{name}')",
        category='ADMIN',
        severity='INFO',
        db=db,
    )
    return jsonify({'message': f"Profile updated for '{user['user_name']}'", 'login_id': login_id}), 200


@admin_extended_api.route('/doctors', methods=['GET'])
@jwt_required(role='admin')
def get_admin_doctors():
    """Dedicated Medical Officer directory with hospital associations and allocation eligibility."""
    db = DBConnection()
    search = (request.args.get('search') or '').strip().lower()
    approval_filter = (request.args.get('approval') or 'all').strip().lower()
    hospital_filter = (request.args.get('hospital_id') or 'all').strip().lower()

    rows = db.execute_query("""
        SELECT d.doctor_id, d.name, d.email_id, d.phone_no, d.department,
               d.qualification, d.experience, d.hospital_id,
               l.login_id, l.user_name, l.status as login_status, l.locked_until, l.type,
               h.name as hospital_name, hl.status as hospital_login_status
        FROM doctor d
        JOIN login l ON d.login_id = l.login_id
        LEFT JOIN hospital h ON d.hospital_id = h.hospital_id
        LEFT JOIN login hl ON h.login_id = hl.login_id
        WHERE l.type = 'doctor'
        ORDER BY d.doctor_id DESC
    """, fetchall=True) or []

    order_rows = db.execute_query("""
        SELECT doctor_id,
               COUNT(*) as total_orders,
               SUM(CASE WHEN UPPER(COALESCE(status, 'PENDING')) IN ('PENDING', 'ACCEPTED', 'IN_PROGRESS') THEN 1 ELSE 0 END) as active_orders
        FROM allocated_report
        GROUP BY doctor_id
    """, fetchall=True) or []
    order_map = {r['doctor_id']: r for r in order_rows}

    now_dt = utc_now_naive()
    doctors = []
    for r in rows:
        item = dict(r)
        st = (item.get('login_status') or 'pending').lower()
        hosp_id = item.get('hospital_id')
        hosp_st = (item.get('hospital_login_status') or '').lower()
        locked_until = item.get('locked_until')
        is_locked = False
        if locked_until:
            if isinstance(locked_until, str):
                try:
                    locked_until = datetime.datetime.fromisoformat(locked_until)
                except Exception:
                    locked_until = None
            if isinstance(locked_until, datetime.datetime):
                is_locked = now_dt < locked_until.replace(tzinfo=None)
            item['locked_until'] = locked_until.isoformat() if hasattr(locked_until, 'isoformat') else str(locked_until)

        ords = order_map.get(item['doctor_id'], {})
        item['assigned_orders'] = int(ords.get('total_orders') or 0)
        item['active_orders'] = int(ords.get('active_orders') or 0)
        item['approval_status'] = st
        item['account_status'] = 'deactivated' if st in ('deactivated', 'rejected') else ('locked' if is_locked else ('pending' if st == 'pending' else 'active'))

        if st == 'pending':
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = 'Awaiting administrator approval'
        elif st in ('deactivated', 'rejected'):
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = f"Account {st}"
        elif st != 'approved':
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = f"Password reset required ({st})"
        elif is_locked:
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = 'Account temporarily locked'
        elif not hosp_id or not item.get('hospital_name'):
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = 'No hospital associated'
        elif hosp_st and hosp_st != 'approved':
            item['eligible_for_allocation'] = False
            item['ineligibility_reason'] = f"Associated hospital is {hosp_st}"
        else:
            item['eligible_for_allocation'] = True
            item['ineligibility_reason'] = f"Eligible for {item['hospital_name']}"

        if approval_filter != 'all' and st != approval_filter:
            continue
        if hospital_filter == 'unassigned' and hosp_id is not None:
            continue
        elif hospital_filter not in ('all', 'unassigned'):
            try:
                if hosp_id != int(hospital_filter):
                    continue
            except ValueError:
                pass
        if search:
            hay = f"{item.get('name') or ''} {item.get('user_name') or ''} {item.get('email_id') or ''} {item.get('hospital_name') or ''} {item.get('department') or ''}".lower()
            if search not in hay:
                continue

        doctors.append(item)

    return jsonify({'doctors': doctors, 'total': len(doctors)}), 200


@admin_extended_api.route('/doctors/<int:doctor_id>/associate-hospital', methods=['POST'])
@jwt_required(role='admin')
def associate_doctor_hospital(doctor_id):
    """
    Associates an existing Doctor profile with a target approved Hospital.
    Approval status (login.status) remains independent and unchanged.
    """
    db = DBConnection()
    data = request.get_json(silent=True) or {}
    hospital_id = data.get('hospital_id')
    if not hospital_id:
        return jsonify({'error': 'hospital_id is required'}), 400
    try:
        hospital_id = int(hospital_id)
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid hospital_id'}), 400

    doctor = db.execute_query("""
        SELECT d.doctor_id, d.name, d.hospital_id, l.login_id, l.user_name, l.type, h.name as previous_hospital_name
        FROM doctor d
        JOIN login l ON d.login_id = l.login_id
        LEFT JOIN hospital h ON d.hospital_id = h.hospital_id
        WHERE d.doctor_id = %s
    """, (doctor_id,), fetchone=True)
    if not doctor or (doctor.get('type') or '').lower() != 'doctor':
        return jsonify({'error': 'Doctor profile not found'}), 404

    target_hospital = db.execute_query("""
        SELECT h.hospital_id, h.name, h.login_id as hosp_login_id, l.status
        FROM hospital h
        JOIN login l ON h.login_id = l.login_id
        WHERE h.hospital_id = %s
    """, (hospital_id,), fetchone=True)
    if not target_hospital:
        return jsonify({'error': 'Target hospital not found'}), 404
    if (target_hospital.get('status') or '').lower() != 'approved':
        return jsonify({'error': 'Target hospital account must be approved before associating medical officers.'}), 400

    prev_hosp_id = doctor.get('hospital_id')
    prev_hosp_name = doctor.get('previous_hospital_name') or ('Unassigned' if not prev_hosp_id else f'Hospital #{prev_hosp_id}')
    if prev_hosp_id == hospital_id:
        return jsonify({
            'message': f"Doctor '{doctor['name']}' is already associated with {target_hospital['name']}.",
            'doctor_id': doctor_id,
            'hospital_id': hospital_id,
            'hospital_name': target_hospital['name'],
        }), 200

    db.execute_query("UPDATE doctor SET hospital_id = %s WHERE doctor_id = %s", (hospital_id, doctor_id), commit=True)

    admin_id = request.user['login_id']
    record_audit_event(
        admin_id,
        f"Associated Doctor '{doctor['user_name']}' (ID #{doctor_id}, Login ID #{doctor['login_id']}) from '{prev_hosp_name}' (#{prev_hosp_id}) to '{target_hospital['name']}' (#{hospital_id})",
        category='ADMIN',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_USER_MGMT
        NotificationService.create_notification(
            recipient_id=doctor['login_id'],
            event_type='HOSPITAL_ASSOCIATION_UPDATED',
            title='Hospital Association Updated',
            message=f"Administrator associated your medical officer profile with {target_hospital['name']}.",
            category=CATEGORY_USER_MGMT,
            related_entity_type='doctor',
            related_entity_id=doctor_id,
            sender_name=request.user.get('username', 'Admin'),
            target_url='/doctor/dashboard',
        )
        NotificationService.create_notification(
            recipient_id=target_hospital['hosp_login_id'],
            event_type='DOCTOR_ASSOCIATED',
            title='Medical Officer Linked to Hospital',
            message=f"Dr. {doctor['name']} (@{doctor['user_name']}) is now associated with {target_hospital['name']}.",
            category=CATEGORY_USER_MGMT,
            related_entity_type='doctor',
            related_entity_id=doctor_id,
            sender_name=request.user.get('username', 'Admin'),
            target_url='/hospital/dashboard',
        )
    except Exception:
        pass

    return jsonify({
        'message': f"Associated Dr. {doctor['name']} with {target_hospital['name']}.",
        'doctor_id': doctor_id,
        'hospital_id': hospital_id,
        'hospital_name': target_hospital['name'],
    }), 200


@admin_extended_api.route('/labs/<int:lab_id>/associate-hospital', methods=['POST'])
@jwt_required(role='admin')
def associate_lab_hospital(lab_id):
    """Associates an existing Laboratory profile with a target approved Hospital."""
    db = DBConnection()
    data = request.get_json(silent=True) or {}
    hospital_id = data.get('hospital_id')
    if not hospital_id:
        return jsonify({'error': 'hospital_id is required'}), 400
    try:
        hospital_id = int(hospital_id)
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid hospital_id'}), 400

    lab = db.execute_query("""
        SELECT lb.lab_id, lb.name, lb.hospital_id, l.login_id, l.user_name, h.name as prev_hosp
        FROM lab lb
        JOIN login l ON lb.login_id = l.login_id
        LEFT JOIN hospital h ON lb.hospital_id = h.hospital_id
        WHERE lb.lab_id = %s
    """, (lab_id,), fetchone=True)
    if not lab:
        return jsonify({'error': 'Lab profile not found'}), 404

    target_hospital = db.execute_query("""
        SELECT h.hospital_id, h.name, l.status
        FROM hospital h
        JOIN login l ON h.login_id = l.login_id
        WHERE h.hospital_id = %s
    """, (hospital_id,), fetchone=True)
    if not target_hospital or (target_hospital.get('status') or '').lower() != 'approved':
        return jsonify({'error': 'Target approved hospital not found'}), 404

    db.execute_query("UPDATE lab SET hospital_id = %s WHERE lab_id = %s", (hospital_id, lab_id), commit=True)
    record_audit_event(
        request.user['login_id'],
        f"Associated Lab '{lab['name']}' (ID #{lab_id}) from '{lab.get('prev_hosp') or 'Unassigned'}' to '{target_hospital['name']}' (#{hospital_id})",
        category='ADMIN',
        severity='INFO',
        db=db,
    )
    return jsonify({
        'message': f"Associated Lab '{lab['name']}' with {target_hospital['name']}.",
        'lab_id': lab_id,
        'hospital_id': hospital_id,
        'hospital_name': target_hospital['name'],
    }), 200


@admin_extended_api.route('/organizations', methods=['GET'])
@jwt_required(role='admin')
def get_admin_organizations():
    """Returns real PostgreSQL Hospitals, Laboratories, and Police Stations with staff associations."""
    db = DBConnection()
    hospitals = db.execute_query("""
        SELECT h.hospital_id, h.name, h.district, h.state, h.email_id, h.phone_no,
               l.login_id, l.user_name, l.status
        FROM hospital h
        JOIN login l ON h.login_id = l.login_id
        ORDER BY h.hospital_id ASC
    """, fetchall=True) or []

    doc_counts = db.execute_query("""
        SELECT d.hospital_id,
               COUNT(*) as total_doctors,
               SUM(CASE WHEN l.status = 'approved' THEN 1 ELSE 0 END) as approved_doctors
        FROM doctor d
        JOIN login l ON d.login_id = l.login_id
        WHERE d.hospital_id IS NOT NULL
        GROUP BY d.hospital_id
    """, fetchall=True) or []
    doc_map = {r['hospital_id']: r for r in doc_counts}

    labs = db.execute_query("""
        SELECT lb.lab_id, lb.name, lb.hospital_id, lb.email_id, lb.phone_no,
               l.login_id, l.user_name, l.status, h.name as hospital_name
        FROM lab lb
        JOIN login l ON lb.login_id = l.login_id
        LEFT JOIN hospital h ON lb.hospital_id = h.hospital_id
        ORDER BY lb.lab_id ASC
    """, fetchall=True) or []

    police_stations = db.execute_query("""
        SELECT ps.station_id, ps.station_name, ps.district, ps.state, ps.email_id, ps.phone_no,
               l.login_id, l.user_name, l.status
        FROM police_station ps
        JOIN login l ON ps.login_id = l.login_id
        ORDER BY ps.station_id ASC
    """, fetchall=True) or []

    for h in hospitals:
        dc = doc_map.get(h['hospital_id'], {})
        h['total_doctors'] = int(dc.get('total_doctors') or 0)
        h['approved_doctors'] = int(dc.get('approved_doctors') or 0)
        h['lab_count'] = sum(1 for lb in labs if lb.get('hospital_id') == h['hospital_id'])

    return jsonify({
        'hospitals': hospitals,
        'labs': labs,
        'police_stations': police_stations,
    }), 200

@admin_extended_api.route('/users/pending', methods=['GET'])
@jwt_required(role='admin')
def get_pending_users():
    db = DBConnection()
    pending = db.execute_query("""
        SELECT l.login_id, l.user_name, l.type as role, l.status,
               COALESCE(ps.station_name, h.name, lb.name, doc.name, l.user_name) as applicant_name,
               COALESCE(ps.email_id, h.email_id, lb.email_id, doc.email_id, 'N/A') as email,
               COALESCE(ps.phone_no, h.phone_no, lb.phone_no, doc.phone_no, 'N/A') as phone,
               COALESCE(ps.district, h.district, doc.department, 'Central Station / Facility') as organization
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN hospital h ON l.login_id = h.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        WHERE l.status = 'pending'
        ORDER BY l.login_id DESC
    """, fetchall=True) or []
    return jsonify({'pending': pending})

@admin_extended_api.route('/users/approve/<int:login_id>', methods=['POST'])
@jwt_required(role='admin')
def approve_user(login_id):
    db = DBConnection()
    existing = db.execute_query("SELECT status, user_name, type FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not existing:
        return jsonify({'error': 'User account not found'}), 404
    if existing.get('status') == 'approved':
        return jsonify({'error': f"User '{existing.get('user_name')}' is already approved."}), 400

    prev_status = existing.get('status')
    db.execute_query("UPDATE login SET status = 'approved', failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (login_id,), commit=True)
    record_audit_event(
        request.user['login_id'],
        f"Approved {existing.get('type')} user '{existing.get('user_name')}' (ID: {login_id}, prev_status='{prev_status}' -> 'approved')",
        category='AUTH',
        severity='INFO',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_USER_MGMT
        NotificationService.create_notification(
            recipient_id=login_id,
            event_type='ACCOUNT_APPROVED',
            title='Account Approved',
            message=f"Your CIPHORA {existing.get('type', 'staff').upper()} account has been verified and approved by the system administrator.",
            category=CATEGORY_USER_MGMT,
            related_entity_type='user',
            related_entity_id=login_id,
            sender_name=request.user.get('username', 'Admin'),
            target_url='/'
        )
    except Exception as e:
        logger.error(f"Failed to send approval notification: {e}")

    return jsonify({'message': f"User '{existing.get('user_name')}' approved successfully", 'login_id': login_id, 'status': 'approved'})

@admin_extended_api.route('/users/reject/<int:login_id>', methods=['POST'])
@jwt_required(role='admin')
def reject_user(login_id):
    db = DBConnection()
    existing = db.execute_query("SELECT status, user_name, type FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not existing:
        return jsonify({'error': 'User account not found'}), 404
    if existing.get('status') == 'rejected':
        return jsonify({'error': f"User '{existing.get('user_name')}' is already rejected."}), 400

    data = request.get_json(silent=True) or {}
    reason = (data.get('reason') or 'Administrative review rejection').strip()

    prev_status = existing.get('status')
    db.execute_query("UPDATE login SET status = 'rejected' WHERE login_id = %s", (login_id,), commit=True)
    record_audit_event(
        request.user['login_id'],
        f"Rejected {existing.get('type')} user '{existing.get('user_name')}' (ID: {login_id}, prev_status='{prev_status}' -> 'rejected'). Reason: {reason}",
        category='AUTH',
        severity='WARNING',
        db=db,
    )

    try:
        from app.services.notification_service import NotificationService, CATEGORY_USER_MGMT
        NotificationService.create_notification(
            recipient_id=login_id,
            event_type='ACCOUNT_REJECTED',
            title='Account Application Rejected',
            message=f"Your CIPHORA account registration was rejected. Reason: {reason}",
            category=CATEGORY_USER_MGMT,
            related_entity_type='user',
            related_entity_id=login_id,
            sender_name=request.user.get('username', 'Admin'),
            target_url='/'
        )
    except Exception as e:
        logger.error(f"Failed to send rejection notification: {e}")

    return jsonify({'message': f"User '{existing.get('user_name')}' rejected", 'login_id': login_id, 'status': 'rejected', 'reason': reason})

@admin_extended_api.route('/users/<int:login_id>/change-password', methods=['POST'])
@jwt_required(role='admin')
def admin_change_user_password(login_id):
    """
    Secure password reset for a user account initiated by an administrator.
    Supports auto-generation of strong temporary passwords or custom inputs.
    Enforces password strength, updates password hash, invalidates active sessions,
    flags temporary password requirement on next login, and records audit entry.
    """
    db = DBConnection()
    target = db.execute_query("SELECT login_id, user_name, type, status FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not target:
        return jsonify({'error': 'Target user account not found'}), 404

    limited = enforce_rate_limit(
        'admin_password_reset',
        'CIPHORA_SENSITIVE_RATE_LIMIT',
        '20/60',
        identifier=f"admin:{request.user['login_id']}",
        actor_login_id=request.user['login_id'],
    )
    if limited:
        return limited

    data = request.get_json() or {}
    auto_generate = data.get('auto_generate', False)
    new_password = (data.get('new_password') or '').strip()
    confirm_password = data.get('confirm_password')
    must_change = data.get('must_change_on_login', True)

    if auto_generate or not new_password:
        password_to_set = generate_temporary_password(14)
    else:
        is_strong, err_msg = validate_password_policy(
            new_password,
            confirm_password=confirm_password,
            enforce_confirm=(confirm_password is not None),
        )
        if not is_strong:
            return jsonify({'error': err_msg}), 400
        password_to_set = new_password

    hashed = hash_password_secure(password_to_set)
    new_status = 'reset_required' if must_change else (target.get('status') if target.get('status') != 'reset_required' else 'approved')

    # Update credentials & reset lockouts
    db.execute_query(
        "UPDATE login SET password = %s, status = %s, failed_attempts = 0, locked_until = NULL WHERE login_id = %s",
        (hashed, new_status, login_id),
        commit=True
    )

    # Invalidate all existing sessions and tokens for this user
    db.execute_query("DELETE FROM sessions WHERE login_id = %s", (login_id,), commit=True)

    # Audit log
    admin_id = request.user['login_id']
    admin_user = request.user.get('username', 'admin')
    action_msg = f"Admin '{admin_user}' (ID #{admin_id}) reset password for user '{target['user_name']}' (ID #{login_id}). Must change on login: {must_change}"
    record_audit_event(admin_id, action_msg, category='AUTH', severity='INFO', db=db)

    try:
        from app.services.notification_service import NotificationService, CATEGORY_USER_MGMT
        NotificationService.create_notification(
            recipient_id=login_id,
            event_type='PASSWORD_RESET',
            title='Security Alert: Password Reset by Admin',
            message='Your password was reset by an administrator. Please log in with your temporary credentials and establish a new secure password.',
            category=CATEGORY_USER_MGMT,
            related_entity_type='user',
            related_entity_id=login_id,
            sender_name=admin_user,
            target_url='/'
        )
    except Exception as e:
        logger.error(f"Failed to send password reset notification: {e}")

    return jsonify({
        'message': f"Password reset successfully for user '{target['user_name']}'",
        'temporary_password': password_to_set if (auto_generate or not new_password) else None,
        'must_change_on_login': must_change,
        'user_id': login_id,
        'username': target['user_name']
    }), 200

@admin_extended_api.route('/users/<int:login_id>/deactivate', methods=['POST'])
@jwt_required(role='admin')
def deactivate_user(login_id):
    """
    Soft deactivation of user account.
    Prevents self-deactivation and deactivation of the last active administrator.
    Invalidates sessions, retains all historical records and chain-of-custody references.
    """
    db = DBConnection()
    target = db.execute_query("SELECT login_id, user_name, type, status FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not target:
        return jsonify({'error': 'Target user account not found'}), 404

    current_admin_id = request.user['login_id']
    if login_id == current_admin_id:
        return jsonify({'error': 'Cannot deactivate your own administrative account.'}), 400

    if target.get('type') == 'admin':
        active_admins = db.execute_query(
            "SELECT COUNT(*) as c FROM login WHERE type = 'admin' AND status = 'approved'",
            fetchone=True
        )
        if active_admins and active_admins.get('c', 0) <= 1:
            return jsonify({'error': 'Cannot deactivate the last remaining active system administrator.'}), 400

    data = request.get_json(silent=True) or {}
    reason = (data.get('reason') or 'Administrative account deactivation').strip()

    # Soft deactivate
    db.execute_query("UPDATE login SET status = 'deactivated' WHERE login_id = %s", (login_id,), commit=True)

    # Invalidate active sessions
    db.execute_query("DELETE FROM sessions WHERE login_id = %s", (login_id,), commit=True)

    # Audit logging
    action_msg = f"Admin #{current_admin_id} deactivated user '{target['user_name']}' (ID #{login_id}, Role: {target['type']}). Reason: {reason}"
    record_audit_event(current_admin_id, action_msg, category='AUTH', severity='WARNING', db=db)

    return jsonify({
        'message': f"User account '{target['user_name']}' has been deactivated. Historical records preserved.",
        'login_id': login_id,
        'status': 'deactivated'
    }), 200

@admin_extended_api.route('/users/<int:login_id>/activate', methods=['POST'])
@jwt_required(role='admin')
def activate_user(login_id):
    """
    Re-activate a deactivated or pending account back to approved state.
    """
    db = DBConnection()
    target = db.execute_query("SELECT login_id, user_name, type, status FROM login WHERE login_id = %s", (login_id,), fetchone=True)
    if not target:
        return jsonify({'error': 'Target user account not found'}), 404

    db.execute_query("UPDATE login SET status = 'approved', failed_attempts = 0, locked_until = NULL WHERE login_id = %s", (login_id,), commit=True)
    current_admin_id = request.user['login_id']
    action_msg = f"Admin #{current_admin_id} re-activated user '{target['user_name']}' (ID #{login_id})"
    record_audit_event(current_admin_id, action_msg, category='AUTH', severity='INFO', db=db)

    return jsonify({
        'message': f"User account '{target['user_name']}' is now active.",
        'login_id': login_id,
        'status': 'approved'
    }), 200

@admin_extended_api.route('/users/delete/<int:login_id>', methods=['DELETE'])
@jwt_required(role='admin')
def delete_user(login_id):
    """
    Non-destructive soft deactivation replacing hard delete to preserve forensic evidence integrity.
    """
    return deactivate_user(login_id)

@admin_extended_api.route('/transfers', methods=['GET'])
@jwt_required(role='admin')
def get_admin_transfers():
    """
    Administrator oversight of all inter-agency custody transfers.
    Returns summary metrics and detailed transit ledger with enriched exhibit and station metadata.
    """
    from app.services.custody_handshake import CustodyHandshakeService
    from app.database import db_session
    from sqlalchemy import text

    summary_only = request.args.get('summary_only', '').lower() in ('1', 'true', 'yes')

    with db_session() as session:
        try:
            if summary_only:
                rows = session.execute(text(
                    "SELECT UPPER(COALESCE(status, 'UNKNOWN')) AS status, COUNT(*) AS cnt FROM custody_transfers GROUP BY 1"
                )).mappings().all()
                counts = {r['status']: int(r['cnt']) for r in rows}
                return jsonify({
                    'metrics': {
                        'total': sum(counts.values()),
                        'pending': counts.get('PENDING', 0),
                        'accepted': counts.get('ACCEPTED', 0) + counts.get('COMPLETED', 0),
                        'rejected': counts.get('REJECTED', 0),
                        'cancelled': counts.get('CANCELLED', 0),
                        'expired': counts.get('EXPIRED', 0),
                    }
                }), 200

            transfers = CustodyHandshakeService.list_transfers(
                session=session,
                actor_id=request.user['login_id'],
                actor_role='admin'
            )

            # Calculate summary metrics
            total = len(transfers)
            pending = sum(1 for t in transfers if t.get('status') == 'PENDING')
            accepted = sum(1 for t in transfers if t.get('status') in ('ACCEPTED', 'COMPLETED'))
            rejected = sum(1 for t in transfers if t.get('status') == 'REJECTED')
            cancelled = sum(1 for t in transfers if t.get('status') == 'CANCELLED')
            expired = sum(1 for t in transfers if t.get('status') == 'EXPIRED')

            return jsonify({
                'transfers': transfers,
                'metrics': {
                    'total': total,
                    'pending': pending,
                    'accepted': accepted,
                    'rejected': rejected,
                    'cancelled': cancelled,
                    'expired': expired
                }
            }), 200
        except Exception as e:
            return jsonify({'error': f"Failed to load custody transfers: {str(e)}"}), 500

@admin_extended_api.route('/cases', methods=['GET'])
@jwt_required(role='admin')
def get_all_cases():
    db = DBConnection()
    cases = db.execute_query("""
        SELECT c.*, ps.station_name
        FROM crime c
        JOIN police_station ps ON c.station_id = ps.station_id
        ORDER BY c.crime_id DESC
    """, fetchall=True) or []
    return jsonify({'cases': cases})

@admin_extended_api.route('/reports', methods=['GET'])
@jwt_required(role='admin')
def get_all_reports():
    db = DBConnection()
    reports = db.execute_query("""
        SELECT r.*, c.crime_type, c.fir_no, l.name as lab_name
        FROM report r
        JOIN crime c ON r.crime_id = c.crime_id
        JOIN lab l ON r.lab_id = l.lab_id
        ORDER BY r.report_id DESC
    """, fetchall=True) or []
    return jsonify({'reports': reports})

@admin_extended_api.route('/audit-logs', methods=['GET'])
@jwt_required(role='admin')
def get_audit_logs():
    db = DBConnection()
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = min(100, max(10, request.args.get('per_page', 25, type=int) or 25))
    role_filter = (request.args.get('role') or 'all').strip().lower()
    category_filter = (request.args.get('category') or 'ALL').strip().upper()
    severity_filter = (request.args.get('severity') or 'ALL').strip().upper()
    search_term = (request.args.get('search') or request.args.get('action') or '').strip().lower()
    start_date_str = (request.args.get('start_date') or '').strip()
    end_date_str = (request.args.get('end_date') or '').strip()

    all_raw = db.execute_query("""
        SELECT al.*, l.user_name, l.type as role
        FROM audit_logs al
        LEFT JOIN login l ON al.login_id = l.login_id
        ORDER BY CASE WHEN al.created_at IS NULL THEN 1 ELSE 0 END ASC, al.created_at DESC, al.log_id DESC
    """, fetchall=True) or []

    start_date = None
    end_date = None
    try:
        if start_date_str:
            start_date = datetime.date.fromisoformat(start_date_str[:10])
    except ValueError:
        pass
    try:
        if end_date_str:
            end_date = datetime.date.fromisoformat(end_date_str[:10])
    except ValueError:
        pass

    role_breakdown = Counter()
    category_breakdown = Counter()
    filtered = []

    for row in all_raw:
        formatted = _format_audit_row(row)
        actor_role = (formatted.get('role') or 'system').lower()
        role_breakdown[actor_role] += 1
        category_breakdown[formatted['category']] += 1

        if role_filter != 'all' and actor_role != role_filter:
            continue
        if category_filter != 'ALL' and formatted['category'] != category_filter:
            continue
        if severity_filter != 'ALL' and formatted['severity'] != severity_filter:
            continue
        if search_term:
            haystack = f"{formatted.get('user_name') or ''} {formatted.get('action') or ''} {formatted.get('ip_address') or ''}".lower()
            if search_term not in haystack:
                continue

        if start_date or end_date:
            ts = row.get('created_at')
            row_date = None
            if isinstance(ts, datetime.datetime):
                row_date = ts.date()
            elif isinstance(ts, str) and len(ts) >= 10:
                try:
                    row_date = datetime.date.fromisoformat(ts[:10])
                except ValueError:
                    row_date = None
            if row_date is None:
                continue
            if start_date and row_date < start_date:
                continue
            if end_date and row_date > end_date:
                continue

        filtered.append(formatted)

    total = len(filtered)
    total_pages = max(1, (total + per_page - 1) // per_page)
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * per_page
    paged_logs = filtered[offset:offset + per_page]

    return jsonify({
        'logs': paged_logs,
        'total': total,
        'page': page,
        'per_page': per_page,
        'total_pages': total_pages,
        'role_breakdown': dict(role_breakdown),
        'category_breakdown': dict(category_breakdown),
    })

@admin_extended_api.route('/blockchain', methods=['GET'])
@jwt_required(role='admin')
def blockchain_data():
    try:
        bc = BlockchainHelper()
        details = bc.get_health_details()
        if not details.get('connected'):
            return jsonify({
                'error': details.get('reason') or 'Blockchain unavailable.',
                'records': [],
                'connected': False,
                'details': details,
            })
        reports = bc.get_all_reports()
        return jsonify({'records': reports, 'connected': True, 'count': len(reports), 'details': details})
    except Exception as e:
        return jsonify({'error': str(e), 'records': [], 'connected': False})

@admin_extended_api.route('/blockchain/status', methods=['GET'])
@jwt_required(role='admin')
def blockchain_status():
    try:
        bc = BlockchainHelper()
        details = bc.get_health_details()
        return jsonify({
            **details,
            'ganache_url': details.get('rpc_url'),
        })
    except Exception as e:
        return jsonify({'connected': False, 'status': 'offline', 'state_code': 'NODE_UNAVAILABLE', 'reason': str(e), 'error': str(e)})

@admin_extended_api.route('/integrity-check', methods=['POST'])
@jwt_required(role='admin')
def run_integrity_check():
    """
    Run on-demand background integrity scan across all evidence reports.
    Identifies missing files, hash mismatches, and logs tamper alerts.
    """
    limited = enforce_rate_limit(
        'admin_integrity_check',
        'CIPHORA_SENSITIVE_RATE_LIMIT',
        '10/60',
        identifier=f"admin:{request.user['login_id']}",
        actor_login_id=request.user['login_id'],
    )
    if limited:
        return limited

    db = DBConnection()
    try:
        checker = IntegrityChecker()
        summary = checker.run_audit()
        sev = 'CRITICAL' if summary.get('tampered', 0) > 0 or summary.get('missing', 0) > 0 else 'INFO'
        cat = 'SECURITY' if sev == 'CRITICAL' else 'ADMIN'
        record_audit_event(
            request.user['login_id'],
            f"Triggered evidence integrity audit. Scanned: {summary['scanned']}, Verified: {summary['verified']}, Tampered: {summary['tampered']}, Missing: {summary['missing']}",
            category=cat,
            severity=sev,
            db=db,
        )
        return jsonify({
            'message': 'Evidence integrity audit completed',
            'summary': summary
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@admin_extended_api.route('/custody/recovery-requests', methods=['GET'])
@jwt_required(role='admin')
def get_admin_custody_recovery_overview():
    """
    Returns KPI metrics and all recovery requests for administrator oversight.
    """
    from app.services.custody_recovery import CustodyRecoveryService
    from app.database import db_session
    from sqlalchemy import text
    summary_only = request.args.get('summary_only', '').lower() in ('1', 'true', 'yes')
    with db_session() as session:
        try:
            if summary_only:
                rows = session.execute(text(
                    "SELECT UPPER(COALESCE(status, 'PENDING')) AS status, COUNT(*) AS cnt FROM custody_recovery_requests GROUP BY 1"
                )).mappings().all()
                counts = {r['status']: int(r['cnt']) for r in rows}
                return jsonify({
                    'metrics': {
                        'pending_count': counts.get('PENDING', 0),
                        'approved_count': counts.get('APPROVED', 0),
                        'rejected_count': counts.get('REJECTED', 0),
                        'total_count': sum(counts.values()),
                    }
                }), 200
            overview = CustodyRecoveryService.get_admin_overview(session)
            return jsonify(overview), 200
        except Exception as e:
            return jsonify({'error': f"Failed to fetch recovery requests: {str(e)}"}), 500


@admin_extended_api.route('/custody/recovery-requests/<int:request_id>/approve', methods=['POST'])
@jwt_required(role='admin')
def approve_custody_recovery_request(request_id):
    """
    Administrator approves a cancelled custody transfer recovery request.
    Verifies all pre-flight conditions and authorizes the officer to initiate a new transfer.
    """
    from app.services.custody_recovery import (
        CustodyRecoveryService,
        RecoveryRequestNotFoundError,
        RecoveryRequestNotPendingError,
        UnauthorizedTransferError,
        EvidenceMissingError,
        EvidenceIntegrityError,
        CustodyHandshakeError
    )
    from app.database import db_session
    from app.config import Config
    data = request.get_json() or {}
    admin_notes = data.get('admin_notes') or data.get('notes')
    if not admin_notes or not admin_notes.strip():
        return jsonify({'error': 'Administrator confirmation and approval note is mandatory'}), 400

    upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

    try:
        with db_session() as session:
            result = CustodyRecoveryService.approve_recovery(
                session=session,
                request_id=request_id,
                admin_id=request.user['login_id'],
                admin_role=request.user.get('role', 'admin'),
                admin_notes=admin_notes,
                upload_folder=upload_folder
            )
            return jsonify({
                'message': 'Recovery request approved successfully. Police officer is authorized to initiate a new transfer.',
                'data': result
            }), 200
    except RecoveryRequestNotFoundError as rnfe:
        return jsonify({'error': str(rnfe)}), 404
    except RecoveryRequestNotPendingError as rnpe:
        return jsonify({'error': str(rnpe)}), 400
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except (EvidenceMissingError, EvidenceIntegrityError) as eie:
        return jsonify({'error': str(eie)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        return jsonify({'error': f"Failed to approve recovery: {str(e)}"}), 500


@admin_extended_api.route('/custody/recovery-requests/<int:request_id>/reject', methods=['POST'])
@jwt_required(role='admin')
def reject_custody_recovery_request(request_id):
    """
    Administrator rejects a cancelled custody transfer recovery request with a mandatory reason.
    Evidence remains in existing custody.
    """
    from app.services.custody_recovery import (
        CustodyRecoveryService,
        RecoveryRequestNotFoundError,
        RecoveryRequestNotPendingError,
        UnauthorizedTransferError,
        CustodyHandshakeError
    )
    from app.database import db_session
    data = request.get_json() or {}
    rejection_reason = data.get('rejection_reason') or data.get('reason')
    if not rejection_reason or not rejection_reason.strip():
        return jsonify({'error': 'Mandatory rejection reason is required'}), 400

    try:
        with db_session() as session:
            result = CustodyRecoveryService.reject_recovery(
                session=session,
                request_id=request_id,
                admin_id=request.user['login_id'],
                admin_role=request.user.get('role', 'admin'),
                rejection_reason=rejection_reason
            )
            return jsonify({
                'message': 'Recovery request rejected. Evidence remains in current custody.',
                'data': result
            }), 200
    except RecoveryRequestNotFoundError as rnfe:
        return jsonify({'error': str(rnfe)}), 404
    except RecoveryRequestNotPendingError as rnpe:
        return jsonify({'error': str(rnpe)}), 400
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        return jsonify({'error': f"Failed to reject recovery: {str(e)}"}), 500
