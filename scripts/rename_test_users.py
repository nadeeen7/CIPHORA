"""
CIPHORA Optional Manual Test-User Rename & Department Inspection CLI.

Safety rules:
- Never imported or executed automatically at startup or during migrations.
- Defaults to dry-run preview; modifies records ONLY when `--apply` is explicitly supplied
  AND only for the `--map <login_id>=<New Name>` pairs specified on the command line.
- Records an ADMIN audit log entry for every applied rename.

Examples:
    python scripts/rename_test_users.py --print-mapping-report
    python scripts/rename_test_users.py --map 65="Dr. Anil Kumar" --map 62="Dr. Meera Nair"
    python scripts/rename_test_users.py --map 65="Dr. Anil Kumar" --map 62="Dr. Meera Nair" --apply
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.db import DBConnection
from app.services.audit_service import record_audit_event
from app.services.user_schema_service import has_column


def print_mapping_report(db: DBConnection) -> None:
    has_h_dept = has_column('hospital', 'department')
    has_l_dept = has_column('lab', 'department')
    has_p_dept = has_column('police_station', 'department')
    dept_expr = (
        "COALESCE(ps.department, h.department, lb.department, doc.department)"
        if (has_h_dept and has_l_dept and has_p_dept)
        else "doc.department"
    )
    rows = db.execute_query(f"""
        SELECT l.login_id, l.user_name, l.type, l.status,
               COALESCE(ps.station_name, h.name, lb.name, doc.name, l.user_name) AS name,
               COALESCE(ps.email_id, h.email_id, lb.email_id, doc.email_id) AS email,
               {dept_expr} AS current_department,
               COALESCE(ps.district, h.district, doc.district) AS current_district,
               COALESCE(h.name, h_doc.name, h_lab.name) AS organization_or_hospital
        FROM login l
        LEFT JOIN police_station ps ON l.login_id = ps.login_id
        LEFT JOIN hospital h ON l.login_id = h.login_id
        LEFT JOIN lab lb ON l.login_id = lb.login_id
        LEFT JOIN doctor doc ON l.login_id = doc.login_id
        LEFT JOIN hospital h_doc ON doc.hospital_id = h_doc.hospital_id
        LEFT JOIN hospital h_lab ON lb.hospital_id = h_lab.hospital_id
        ORDER BY l.login_id
    """, fetchall=True) or []

    print(f"{'ID':<5} {'USER':<18} {'ROLE':<9} {'NAME':<36} {'DEPT':<20} {'DISTRICT':<20} {'ORG/HOSPITAL'}")
    print("-" * 125)
    for r in rows:
        print(
            f"{str(r['login_id']):<5} {str(r['user_name'])[:17]:<18} {str(r['type'])[:8]:<9} "
            f"{str(r.get('name') or '')[:35]:<36} {str(r.get('current_department') or '-')[:19]:<20} "
            f"{str(r.get('current_district') or '-')[:19]:<20} {str(r.get('organization_or_hospital') or '-')}"
        )


def parse_mappings(raw_items: list[str]) -> dict[int, str]:
    parsed: dict[int, str] = {}
    for item in raw_items:
        if '=' not in item:
            raise ValueError(f"Invalid --map specification '{item}'. Expected <login_id>=<New Name>.")
        id_part, new_name = item.split('=', 1)
        login_id = int(id_part.strip())
        clean_name = new_name.strip()
        if not clean_name or len(clean_name) > 100:
            raise ValueError(f"Invalid replacement name for login_id #{login_id}.")
        parsed[login_id] = clean_name
    return parsed


def apply_renames(db: DBConnection, targets: dict[int, str], apply_changes: bool = False) -> int:
    role_table_map = {
        'doctor': ('doctor', 'name'),
        'hospital': ('hospital', 'name'),
        'lab': ('lab', 'name'),
        'police': ('police_station', 'station_name'),
    }
    changed = 0
    for login_id, new_name in targets.items():
        user = db.execute_query(
            "SELECT login_id, user_name, type FROM login WHERE login_id = %s",
            (login_id,),
            fetchone=True,
        )
        if not user:
            print(f"[SKIP] login_id #{login_id} not found.")
            continue
        role = (user.get('type') or '').lower()
        if role not in role_table_map:
            print(f"[SKIP] login_id #{login_id} (@{user['user_name']}, role={role}) has no renameable profile table.")
            continue

        tbl, col = role_table_map[role]
        prof = db.execute_query(f"SELECT {col} AS current_name FROM {tbl} WHERE login_id = %s", (login_id,), fetchone=True)
        if not prof:
            print(f"[SKIP] login_id #{login_id} has no row in {tbl}.")
            continue

        old_name = prof.get('current_name') or ''
        mode_tag = "APPLY" if apply_changes else "DRY-RUN"
        print(f"[{mode_tag}] #{login_id} (@{user['user_name']}, {role}): '{old_name}' -> '{new_name}'")
        if apply_changes:
            db.execute_query(f"UPDATE {tbl} SET {col} = %s WHERE login_id = %s", (new_name, login_id), commit=True)
            record_audit_event(
                None,
                f"Manual rename applied to {role} user '{user['user_name']}' (ID #{login_id}): '{old_name}' -> '{new_name}'",
                category='ADMIN',
                severity='INFO',
                db=db,
            )
            changed += 1

    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description='Optional CIPHORA manual user rename & mapping inspection script.')
    parser.add_argument('--print-mapping-report', action='store_true', help='Read-only report of current names, departments, districts, and hospitals.')
    parser.add_argument('--map', action='append', default=[], help='Target rename in <login_id>=<New Name> format. Can be repeated.')
    parser.add_argument('--apply', action='store_true', help='Actually write changes to DB (default is dry-run preview only).')
    args = parser.parse_args()

    db = DBConnection()
    if args.print_mapping_report:
        print_mapping_report(db)

    if args.map:
        targets = parse_mappings(args.map)
        count = apply_renames(db, targets, apply_changes=args.apply)
        if not args.apply:
            print("\nDry-run only: no database records were modified. Re-run with --apply to persist.")
        else:
            print(f"\nCompleted {count} update(s) with audit trail.")
    elif not args.print_mapping_report:
        parser.print_help()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
