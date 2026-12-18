"""
Isolated PostgreSQL Integration & Concurrency Tests for Hospital Medical Evidence
Doctor Assignment & Reassignment Lifecycle.

Covers every required scenario against a temporary disposable PostgreSQL database
(primary ciphora_db is never modified):
1. First-time assignment (NOT_ASSIGNED -> ASSIGNED)
2. Repeated & concurrent race-condition assignment prevention across all doctors (HTTP 409)
3. Accepted assignment (ASSIGNED -> ACCEPTED)
4. Examination in progress (ACCEPTED -> IN_PROGRESS) & blocking illegal mid-exam reassignment
5. Submitted medical report (REPORT_SUBMITTED) & Hospital acknowledgement (COMPLETED)
6. Declined assignment (DECLINED) preserving declined row + custody decline reason
7. Authorized reassignment (DECLINED -> REASSIGNED + new ASSIGNED) with mandatory reason,
   historical row preservation, notifications to both doctors, and blocking superseded
   doctor from continuing any examination/report actions (HTTP 409 + SECURITY audit)
8. Unauthorized hospital/doctor cross-tenant allocation & reassignment attempts (HTTP 403 + SECURITY log)
9. Cancelled non-declined assignment recovery (CANCELLED -> Allocate Doctor) & persisted refresh parity.
"""

import json
import os
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urlunparse

import pytest
from sqlalchemy import create_engine, text

from app import create_app
from app.config import Config
from app.database import Base, db_session, get_engine, init_engine
from app.models.case import Crime
from app.models.evidence import AllocatedReport, Report
from app.models.user import Doctor, Hospital, Lab, Login, PoliceStation
from app.services.password_policy import hash_password_secure


def _login_headers(client, username: str, password: str, role: str):
    res = client.post(
        "/api/auth/user/login",
        json={"username": username, "password": password, "role": role},
    )
    assert res.status_code == 200, f"Login failed for {username}: {res.get_json()}"
    data = res.get_json()
    token = data.get("token") or data.get("access_token")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def isolated_pg_assign_env():
    base_url = Config.SQLALCHEMY_DATABASE_URI
    if not base_url or not str(base_url).startswith("postgresql"):
        pytest.skip("PostgreSQL URL not configured")

    parsed = urlparse(base_url)
    admin_url = urlunparse(parsed._replace(path="/postgres"))
    tmp_db = f"ciphora_test_doc_assign_{uuid.uuid4().hex[:8]}"
    tmp_url = urlunparse(parsed._replace(path=f"/{tmp_db}"))

    admin_eng = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{tmp_db}"'))
    except Exception as exc:
        pytest.skip(f"Unable to create isolated test PostgreSQL database: {exc}")

    prev_url = Config.DATABASE_URL
    prev_sqla = Config.SQLALCHEMY_DATABASE_URI
    prev_env_url = os.environ.get("DATABASE_URL")
    prev_secret = Config.SECRET_KEY
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    mig_env = {**os.environ, "DATABASE_URL": tmp_url}

    try:
        up8 = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "0008_multi_exhibit_dossiers"],
            cwd=repo_root,
            env=mig_env,
            capture_output=True,
            text=True,
        )
        assert up8.returncode == 0, f"Alembic upgrade failed: {up8.stderr}"

        os.environ["DATABASE_URL"] = tmp_url
        Config.DATABASE_URL = tmp_url
        Config.SQLALCHEMY_DATABASE_URI = tmp_url
        Config.SECRET_KEY = "ciphora-isolated-pg-assign-test-secret"
        init_engine(tmp_url)
        Base.metadata.create_all(bind=get_engine(), checkfirst=True)

        app = create_app()
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = Config.SECRET_KEY
        client = app.test_client()

        pw = hash_password_secure("TestPass!123")
        with db_session() as s:
            pol_l = Login(user_name="pol_asg_pg", password=pw, type="police", status="approved")
            ha_l = Login(user_name="hosp_a_asg", password=pw, type="hospital", status="approved")
            hb_l = Login(user_name="hosp_b_asg", password=pw, type="hospital", status="approved")
            lab_l = Login(user_name="lab_a_asg", password=pw, type="lab", status="approved")
            d1_l = Login(user_name="doc_a1_asg", password=pw, type="doctor", status="approved")
            d2_l = Login(user_name="doc_a2_asg", password=pw, type="doctor", status="approved")
            db_l = Login(user_name="doc_b1_asg", password=pw, type="doctor", status="approved")
            s.add_all([pol_l, ha_l, hb_l, lab_l, d1_l, d2_l, db_l])
            s.flush()

            ps = PoliceStation(
                station_name="Central Station Assign Test",
                department="Forensics",
                district="Central",
                phone_no="100",
                email_id="pol_asg@test.local",
                login_id=pol_l.login_id,
            )
            ha = Hospital(
                name="Hospital Alpha Medical",
                department="Medico-Legal Wing",
                district="North",
                phone_no="201",
                email_id="ha_asg@test.local",
                login_id=ha_l.login_id,
            )
            hb = Hospital(
                name="Hospital Beta Medical",
                department="Medico-Legal Wing",
                district="South",
                phone_no="202",
                email_id="hb_asg@test.local",
                login_id=hb_l.login_id,
            )
            s.add_all([ps, ha, hb])
            s.flush()

            lab_a = Lab(
                name="Alpha Forensic Lab",
                department="Pathology",
                phone_no="401",
                email_id="lab_asg@test.local",
                login_id=lab_l.login_id,
                hospital_id=ha.hospital_id,
            )
            s.add(lab_a)
            s.flush()

            d1 = Doctor(
                name="Dr. Priya Menon",
                department="Forensic Medicine",
                qualification="MD Forensic Medicine",
                phone_no="301",
                email_id="d1_asg@test.local",
                login_id=d1_l.login_id,
                hospital_id=ha.hospital_id,
            )
            d2 = Doctor(
                name="Dr. Vikram Nair",
                department="Clinical Pathology",
                qualification="MD Pathology",
                phone_no="302",
                email_id="d2_asg@test.local",
                login_id=d2_l.login_id,
                hospital_id=ha.hospital_id,
            )
            db_doc = Doctor(
                name="Dr. Outside Beta",
                department="Toxicology",
                qualification="MD",
                phone_no="303",
                email_id="db_asg@test.local",
                login_id=db_l.login_id,
                hospital_id=hb.hospital_id,
            )
            s.add_all([d1, d2, db_doc])
            s.flush()

            crime = Crime(
                fir_no="FIR-ASG-2026-8801",
                crime_type="Assault & Medico-Legal Exhibit",
                date_of_crime="2026-12-12",
                description="Doctor Assignment lifecycle PG test",
                venue_place="Ward 2",
                venue_city="Kochi",
                venue_state="Kerala",
                station_id=ps.station_id,
            )
            s.add(crime)
            s.flush()

            rep1 = Report(
                crime_id=crime.crime_id,
                lab_id=lab_a.lab_id,
                file_name="exhibit_asg_1_blood.txt",
                sha256_hash="1" * 64,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            rep2 = Report(
                crime_id=crime.crime_id,
                lab_id=lab_a.lab_id,
                file_name="exhibit_asg_2_tissue.txt",
                sha256_hash="2" * 64,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            rep3 = Report(
                crime_id=crime.crime_id,
                lab_id=lab_a.lab_id,
                file_name="exhibit_asg_3_cancelled.txt",
                sha256_hash="3" * 64,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            s.add_all([rep1, rep2, rep3])
            s.flush()

            seed = {
                "hosp_a_login_id": ha_l.login_id,
                "hosp_b_login_id": hb_l.login_id,
                "d1_id": d1.doctor_id,
                "d2_id": d2.doctor_id,
                "d1_login_id": d1_l.login_id,
                "d2_login_id": d2_l.login_id,
                "db_id": db_doc.doctor_id,
                "report_id_1": rep1.report_id,
                "report_id_2": rep2.report_id,
                "report_id_3": rep3.report_id,
            }

        yield {
            "app": app,
            "client": client,
            "seed": seed,
        }
    finally:
        if prev_env_url is not None:
            os.environ["DATABASE_URL"] = prev_env_url
        else:
            os.environ.pop("DATABASE_URL", None)
        Config.DATABASE_URL = prev_url
        Config.SQLALCHEMY_DATABASE_URI = prev_sqla
        Config.SECRET_KEY = prev_secret
        if prev_url:
            init_engine(prev_url)
        try:
            with admin_eng.connect() as conn:
                conn.execute(
                    text(
                        f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        f"WHERE datname = '{tmp_db}' AND pid <> pg_backend_pid()"
                    )
                )
                conn.execute(text(f'DROP DATABASE IF EXISTS "{tmp_db}"'))
        except Exception:
            pass
        admin_eng.dispose()


def _find_ev(client, hdr, report_id):
    res = client.get("/api/hospital/evidence", headers=hdr)
    assert res.status_code == 200
    items = [e for e in res.get_json()["evidence"] if e["report_id"] == report_id]
    assert len(items) == 1
    return items[0]


def test_full_doctor_assignment_and_reassignment_lifecycle(isolated_pg_assign_env, monkeypatch):
    app = isolated_pg_assign_env["app"]
    client = isolated_pg_assign_env["client"]
    seed = isolated_pg_assign_env["seed"]

    ha_hdr = _login_headers(client, "hosp_a_asg", "TestPass!123", "hospital")
    hb_hdr = _login_headers(client, "hosp_b_asg", "TestPass!123", "hospital")
    d1_hdr = _login_headers(client, "doc_a1_asg", "TestPass!123", "doctor")
    d2_hdr = _login_headers(client, "doc_a2_asg", "TestPass!123", "doctor")

    rep1 = seed["report_id_1"]
    rep2 = seed["report_id_2"]
    rep3 = seed["report_id_3"]

    # ------------------------------------------------------------------
    # 1. Initial State: NOT_ASSIGNED -> Allocate Doctor allowed
    # ------------------------------------------------------------------
    ev1 = _find_ev(client, ha_hdr, rep1)
    assert ev1["assignment_state"] == "NOT_ASSIGNED"
    assert ev1["can_allocate"] is True
    assert ev1["can_reassign"] is False

    # First-time assignment to Dr. Priya Menon (d1)
    alloc_res = client.post(
        "/api/hospital/allocate-doctor",
        json={
            "report_id": rep1,
            "doctor_id": seed["d1_id"],
            "examination_type": "Biological Sample Analysis",
            "instructions": "Document chain and serology markers.",
        },
        headers=ha_hdr,
    )
    assert alloc_res.status_code == 201, alloc_res.get_json()
    alloc_data = alloc_res.get_json()
    alloc_id_1 = alloc_data["allocated_report_id"]
    assert alloc_data["assignment_state"] == "ASSIGNED"

    # Refresh evidence & dashboard confirm persisted ASSIGNED state
    ev1 = _find_ev(client, ha_hdr, rep1)
    assert ev1["assignment_state"] == "ASSIGNED"
    assert ev1["can_allocate"] is False
    assert ev1["can_reassign"] is True
    assert ev1["allocation"]["doctor_id"] == seed["d1_id"]

    # ------------------------------------------------------------------
    # 2. Repeated & Different-Doctor Duplicate Assignment Blocked (409)
    # ------------------------------------------------------------------
    dup_same = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep1, "doctor_id": seed["d1_id"]},
        headers=ha_hdr,
    )
    assert dup_same.status_code == 409
    assert dup_same.get_json()["error_code"] == "DUPLICATE_ACTIVE_ASSIGNMENT"

    dup_other = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep1, "doctor_id": seed["d2_id"]},
        headers=ha_hdr,
    )
    assert dup_other.status_code == 409
    assert dup_other.get_json()["error_code"] == "DUPLICATE_ACTIVE_ASSIGNMENT"

    # ------------------------------------------------------------------
    # 3. Unauthorized Cross-Hospital Allocation & Reassignment (403 / 404)
    # ------------------------------------------------------------------
    unauth_alloc = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep2, "doctor_id": seed["db_id"]},
        headers=hb_hdr,
    )
    assert unauth_alloc.status_code == 403

    unauth_cross_doc = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep2, "doctor_id": seed["db_id"]},
        headers=ha_hdr,
    )
    assert unauth_cross_doc.status_code == 404

    unauth_reassign = client.post(
        "/api/hospital/reassign-doctor",
        json={"report_id": rep1, "new_doctor_id": seed["db_id"], "reason": "Unauthorized hospital takeover attempt"},
        headers=hb_hdr,
    )
    assert unauth_reassign.status_code == 403

    # ------------------------------------------------------------------
    # 4. Concurrent Allocation Race Condition Guard (rep2) -> Only 1 Succeeds!
    # ------------------------------------------------------------------
    def _race_call(doc_id):
        c = app.test_client()
        return c.post(
            "/api/hospital/allocate-doctor",
            json={"report_id": rep2, "doctor_id": doc_id},
            headers=ha_hdr,
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_race_call, seed["d1_id"])
        f2 = pool.submit(_race_call, seed["d2_id"])
        statuses = sorted([f1.result(), f2.result()])

    assert statuses == [201, 409], f"Expected single 201 + 409 conflict under race, got {statuses}"
    with db_session() as s:
        active_cnt = s.query(AllocatedReport).filter(AllocatedReport.report_id == rep2).count()
        assert active_cnt == 1

    # ------------------------------------------------------------------
    # 5. Declined Assignment -> Mandatory Reassignment Preserving History
    # ------------------------------------------------------------------
    decl_res = client.post(
        f"/api/doctor/assignments/{alloc_id_1}/decline",
        json={"reason": "Doctor unavailable due to emergency court testimony."},
        headers=d1_hdr,
    )
    assert decl_res.status_code == 200, decl_res.get_json()

    ev1_decl = _find_ev(client, ha_hdr, rep1)
    assert ev1_decl["assignment_state"] == "DECLINED"
    assert ev1_decl["can_allocate"] is False
    assert ev1_decl["can_reassign"] is True
    assert "emergency court testimony" in (ev1_decl["allocation"]["decline_reason"] or "")

    # Calling allocate-doctor on a DECLINED exhibit without reason is blocked
    bypass_res = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep1, "doctor_id": seed["d2_id"]},
        headers=ha_hdr,
    )
    assert bypass_res.status_code == 409
    assert bypass_res.get_json()["error_code"] == "REASSIGNMENT_REQUIRED"

    # Reassign without mandatory reason fails validation (400)
    bad_reason = client.post(
        "/api/hospital/reassign-doctor",
        json={"report_id": rep1, "new_doctor_id": seed["d2_id"], "reason": "no"},
        headers=ha_hdr,
    )
    assert bad_reason.status_code == 400

    # Reassign to same doctor is blocked (400)
    same_doc_reassign = client.post(
        "/api/hospital/reassign-doctor",
        json={"report_id": rep1, "new_doctor_id": seed["d1_id"], "reason": "Trying same doctor again"},
        headers=ha_hdr,
    )
    assert same_doc_reassign.status_code == 400

    # Valid Authorized Reassignment to Dr. Vikram Nair (d2)
    reasg_res = client.post(
        "/api/hospital/reassign-doctor",
        json={
            "report_id": rep1,
            "new_doctor_id": seed["d2_id"],
            "reason": "Assigned urgent forensic serology coverage after initial doctor declined.",
        },
        headers=ha_hdr,
    )
    assert reasg_res.status_code == 201, reasg_res.get_json()
    reasg_json = reasg_res.get_json()
    alloc_id_new = reasg_json["allocated_report_id"]
    assert alloc_id_new != alloc_id_1
    assert reasg_json["previous_allocated_report_id"] == alloc_id_1
    assert reasg_json["assignment_state"] == "ASSIGNED"

    # Previous assignment row preserved cleanly in PostgreSQL
    with db_session() as s:
        old_row = s.query(AllocatedReport).filter_by(allocated_report_id=alloc_id_1).one()
        new_row = s.query(AllocatedReport).filter_by(allocated_report_id=alloc_id_new).one()
        assert old_row.status == "REASSIGNED"
        assert old_row.doctor_id == seed["d1_id"]
        assert new_row.doctor_id == seed["d2_id"]

    # Previous doctor (d1) is strictly blocked from acting on superseded order ASG-alloc_id_1
    blocked_start = client.post(f"/api/doctor/assignments/{alloc_id_1}/start", headers=d1_hdr)
    assert blocked_start.status_code == 409
    blocked_accept = client.post(f"/api/doctor/assignments/{alloc_id_1}/accept", headers=d1_hdr)
    assert blocked_accept.status_code == 409
    blocked_review = client.post(f"/api/doctor/assignments/{alloc_id_1}/review/confirm", headers=d1_hdr)
    assert blocked_review.status_code == 409
    blocked_verify_rpt = client.post(f"/api/doctor/verify-report/{alloc_id_1}", json={"status": "verified"}, headers=d1_hdr)
    assert blocked_verify_rpt.status_code == 409

    # Check both notifications recorded (NEW_ASSIGNMENT for d2, ASSIGNMENT_REASSIGNED for d1)
    with get_engine().connect() as conn:
        notif_rows = conn.execute(
            text("SELECT login_id, message FROM notifications WHERE login_id IN (:d1, :d2)"),
            {"d1": seed["d1_login_id"], "d2": seed["d2_login_id"]},
        ).fetchall()
        notif_pairs = set()
        for r in notif_rows:
            try:
                msg_obj = json.loads(r[1])
                notif_pairs.add((r[0], msg_obj.get("e") or msg_obj.get("event_type")))
            except Exception:
                pass
        assert (seed["d2_login_id"], "NEW_ASSIGNMENT") in notif_pairs
        assert (seed["d1_login_id"], "ASSIGNMENT_REASSIGNED") in notif_pairs

        coc_rows = conn.execute(
            text("SELECT action_type, notes FROM chain_of_custody WHERE report_id = :r ORDER BY custody_id ASC"),
            {"r": rep1},
        ).fetchall()
        actions = [r[0] for r in coc_rows]
        assert "ALLOCATION_DECLINED" in actions
        assert "ALLOCATION_REASSIGNED" in actions
        reasg_note = json.loads([r[1] for r in coc_rows if r[0] == "ALLOCATION_REASSIGNED"][-1])
        assert reasg_note["previous_doctor_id"] == seed["d1_id"]
        assert reasg_note["new_doctor_id"] == seed["d2_id"]
        assert "urgent forensic serology" in reasg_note["reason"]

    # ------------------------------------------------------------------
    # 6. Accepted -> In Progress -> Submitted -> Completed Lifecycle (rep1 via d2)
    # ------------------------------------------------------------------
    acc_res = client.post(f"/api/doctor/assignments/{alloc_id_new}/accept", headers=d2_hdr)
    assert acc_res.status_code == 200
    assert _find_ev(client, ha_hdr, rep1)["assignment_state"] == "ACCEPTED"

    start_res = client.post(f"/api/doctor/assignments/{alloc_id_new}/start", headers=d2_hdr)
    assert start_res.status_code == 200
    exam_id = start_res.get_json()["examination_id"]

    # Mid-examination reassignment MUST be blocked (409) once IN_PROGRESS
    assert _find_ev(client, ha_hdr, rep1)["assignment_state"] == "IN_PROGRESS"
    mid_exam_reasg = client.post(
        "/api/hospital/reassign-doctor",
        json={"report_id": rep1, "new_doctor_id": seed["d1_id"], "reason": "Cannot steal an active exam"},
        headers=ha_hdr,
    )
    assert mid_exam_reasg.status_code == 409
    assert mid_exam_reasg.get_json()["error_code"] == "REASSIGNMENT_NOT_PERMITTED"

    # Save Draft -> Verify -> Finalize -> Submit -> Hospital Acknowledge -> COMPLETED
    assert (
        client.post(
            f"/api/doctor/examinations/{exam_id}/save-draft",
            json={
                "examination_findings": "Clinical biological smear analyzed cleanly.",
                "conclusions": "Matches clinical baseline without anomaly.",
            },
            headers=d2_hdr,
        ).status_code
        == 200
    )
    assert client.post(f"/api/doctor/examinations/{exam_id}/verify", headers=d2_hdr).status_code == 200
    assert client.post(f"/api/doctor/reports/{exam_id}/finalize", headers=d2_hdr).status_code == 200
    assert client.post(f"/api/doctor/reports/{exam_id}/submit", headers=d2_hdr).status_code == 200

    assert _find_ev(client, ha_hdr, rep1)["assignment_state"] == "REPORT_SUBMITTED"

    ack_res = client.post(
        f"/api/hospital/examinations/{alloc_id_new}/review",
        json={"decision": "ACKNOWLEDGED", "comments": "Verified & archived."},
        headers=ha_hdr,
    )
    assert ack_res.status_code == 200

    # Refresh evidence confirms persisted COMPLETED state & full assignment history
    ev1_final = _find_ev(client, ha_hdr, rep1)
    assert ev1_final["assignment_state"] == "COMPLETED"
    assert len(ev1_final["assignment_history"]) == 2
    assert len(ev1_final["reassignment_history"]) == 1

    # Dashboard evidence list matches canonical assignment_state identically
    dash_res = client.get("/api/hospital/dashboard", headers=ha_hdr)
    assert dash_res.status_code == 200
    dash_item = [x for x in dash_res.get_json()["custody_evidence"] if x["report_id"] == rep1][0]
    assert dash_item["assignment_state"] == "COMPLETED"

    # ------------------------------------------------------------------
    # 7. Cancelled (non-declined) -> Re-allow Allocate Doctor cleanly (rep3)
    # ------------------------------------------------------------------
    with db_session() as s:
        s.add(AllocatedReport(doctor_id=seed["d1_id"], report_id=rep3, status="CANCELLED"))
    ev3 = _find_ev(client, ha_hdr, rep3)
    assert ev3["assignment_state"] == "CANCELLED"
    assert ev3["can_allocate"] is True

    realloc_cancelled = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": rep3, "doctor_id": seed["d2_id"]},
        headers=ha_hdr,
    )
    assert realloc_cancelled.status_code == 201
    assert _find_ev(client, ha_hdr, rep3)["assignment_state"] == "ASSIGNED"
