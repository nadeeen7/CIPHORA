"""
Isolated PostgreSQL Integration & Regression Tests for Hospital Admin & Doctor Examination Workflow.

Tests end-to-end against a temporary disposable PostgreSQL database (never touching ciphora_db):
1. Duplicate order/report prevention despite multiple reports_verified rows.
2. Draft findings editing on the same order vs submitted/finalized report immutability (HTTP 409).
3. Formal post-submission correction/version workflow (v2 creation via parent_examination_id,
   v1 byte-for-byte preservation, examination_corrections persistence, and cross-dashboard consistency).
4. Hospital acknowledgement persistence, duplicate acknowledgement prevention (HTTP 409),
   Activity History audit-trail synchronization, and Continuity Timeline events without
   treating report submission/acknowledgement as physical custody transfers.
5. Hospital and Doctor cross-tenant authorization enforcement & SECURITY audit logging.
"""

import json
import os
import subprocess
import sys
import uuid
from urllib.parse import urlparse, urlunparse

import pytest
from sqlalchemy import create_engine, text

from app import create_app
from app.config import Config
from app.database import Base, db_session, get_engine, init_engine
from app.models.case import Crime
from app.models.evidence import Report
from app.models.user import Doctor, Hospital, Lab, Login, PoliceStation
from app.services.password_policy import hash_password_secure


def _login_headers(client, username: str, password: str, role: str):
    res = client.post("/api/auth/user/login", json={"username": username, "password": password, "role": role})
    assert res.status_code == 200, f"Login failed for {username}: {res.get_json()}"
    data = res.get_json()
    token = data.get("token") or data.get("access_token")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def isolated_pg_hospital_env():
    base_url = Config.SQLALCHEMY_DATABASE_URI
    if not base_url or not str(base_url).startswith("postgresql"):
        pytest.skip("PostgreSQL URL not configured")

    parsed = urlparse(base_url)
    admin_url = urlunparse(parsed._replace(path="/postgres"))
    tmp_db = f"ciphora_test_hosp_exam_{uuid.uuid4().hex[:8]}"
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
        # Match primary DB baseline schema (0008_multi_exhibit_dossiers)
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
        Config.SECRET_KEY = "ciphora-isolated-pg-test-secret-32bytes"
        init_engine(tmp_url)
        Base.metadata.create_all(bind=get_engine(), checkfirst=True)

        app = create_app()
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = Config.SECRET_KEY
        client = app.test_client()

        pw = hash_password_secure("TestPass!123")
        with db_session() as s:
            pol_l = Login(user_name="pol_pg", password=pw, type="police", status="approved")
            ha_l = Login(user_name="hosp_a_pg", password=pw, type="hospital", status="approved")
            hb_l = Login(user_name="hosp_b_pg", password=pw, type="hospital", status="approved")
            lab_l = Login(user_name="lab_a_pg", password=pw, type="lab", status="approved")
            da_l = Login(user_name="doc_a_pg", password=pw, type="doctor", status="approved")
            db_l = Login(user_name="doc_b_pg", password=pw, type="doctor", status="approved")
            s.add_all([pol_l, ha_l, hb_l, lab_l, da_l, db_l])
            s.flush()

            ps = PoliceStation(
                station_name="Central Test Station",
                department="Forensic Wing",
                district="Central",
                phone_no="100",
                email_id="pol_pg@test.local",
                login_id=pol_l.login_id,
            )
            ha = Hospital(
                name="Hospital Alpha",
                department="Medico-Legal Dept",
                district="North",
                phone_no="201",
                email_id="hosp_a@test.local",
                login_id=ha_l.login_id,
            )
            hb = Hospital(
                name="Hospital Beta",
                department="Medico-Legal Dept",
                district="South",
                phone_no="202",
                email_id="hosp_b@test.local",
                login_id=hb_l.login_id,
            )
            s.add_all([ps, ha, hb])
            s.flush()

            lab_a = Lab(
                name="Alpha Forensic Lab",
                department="Pathology",
                phone_no="401",
                email_id="lab_a@test.local",
                login_id=lab_l.login_id,
                hospital_id=ha.hospital_id,
            )
            s.add(lab_a)
            s.flush()

            da = Doctor(
                name="Dr. Alpha",
                department="Forensic Medicine",
                qualification="MD Forensic",
                phone_no="301",
                email_id="doc_a@test.local",
                login_id=da_l.login_id,
                hospital_id=ha.hospital_id,
            )
            db_doc = Doctor(
                name="Dr. Beta",
                department="Toxicology",
                qualification="MD Toxicology",
                phone_no="302",
                email_id="doc_b@test.local",
                login_id=db_l.login_id,
                hospital_id=hb.hospital_id,
            )
            s.add_all([da, db_doc])
            s.flush()

            crime = Crime(
                fir_no="FIR-PG-2026-9001",
                crime_type="Assault & Medical Injury",
                date_of_crime="2026-12-10",
                description="Isolated PG workflow test case",
                venue_place="Sector 4 Clinical Wing",
                venue_city="Kochi",
                venue_state="Kerala",
                station_id=ps.station_id,
            )
            s.add(crime)
            s.flush()

            rep1 = Report(
                crime_id=crime.crime_id,
                lab_id=lab_a.lab_id,
                file_name="clinical_injury_sample_1.txt",
                sha256_hash="a" * 64,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            rep2 = Report(
                crime_id=crime.crime_id,
                lab_id=lab_a.lab_id,
                file_name="clinical_draft_sample_2.txt",
                sha256_hash="b" * 64,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            s.add_all([rep1, rep2])
            s.flush()

            seed_ids = {
                "hosp_a_login_id": ha_l.login_id,
                "hosp_b_login_id": hb_l.login_id,
                "doc_a_login_id": da_l.login_id,
                "doc_b_login_id": db_l.login_id,
                "hosp_a_id": ha.hospital_id,
                "hosp_b_id": hb.hospital_id,
                "doc_a_id": da.doctor_id,
                "doc_b_id": db_doc.doctor_id,
                "crime_id": crime.crime_id,
                "report_id_1": rep1.report_id,
                "report_id_2": rep2.report_id,
            }

        yield {
            "app": app,
            "client": client,
            "tmp_url": tmp_url,
            "seed": seed_ids,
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


def test_end_to_end_hospital_examination_workflow_pg(isolated_pg_hospital_env):
    client = isolated_pg_hospital_env["client"]
    tmp_url = isolated_pg_hospital_env["tmp_url"]
    seed = isolated_pg_hospital_env["seed"]

    ha_hdr = _login_headers(client, "hosp_a_pg", "TestPass!123", "hospital")
    hb_hdr = _login_headers(client, "hosp_b_pg", "TestPass!123", "hospital")
    da_hdr = _login_headers(client, "doc_a_pg", "TestPass!123", "doctor")
    db_hdr = _login_headers(client, "doc_b_pg", "TestPass!123", "doctor")

    # 1. Hospital A allocates Doctor A on Report 1
    alloc_res = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": seed["report_id_1"], "doctor_id": seed["doc_a_id"]},
        headers=ha_hdr,
    )
    assert alloc_res.status_code == 201, alloc_res.get_json()
    alloc_id = alloc_res.get_json()["allocated_report_id"]

    # 2. Doctor A accepts, starts exam, saves draft, verifies (adds reports_verified row #1),
    #    finalizes, and submits (adds reports_verified row #2)
    assert client.post(f"/api/doctor/assignments/{alloc_id}/accept", headers=da_hdr).status_code == 200
    start_res = client.post(
        f"/api/doctor/assignments/{alloc_id}/start",
        json={"examination_type": "Clinical Injury Examination"},
        headers=da_hdr,
    )
    assert start_res.status_code == 200
    v1_exam_id = start_res.get_json()["examination_id"]

    original_findings = "Original Doctor v1 Findings: Contusion 4cm on left forearm."
    original_conclusions = "Original v1 Conclusion: Consistent with blunt force trauma."
    save_res = client.post(
        f"/api/doctor/examinations/{v1_exam_id}/save-draft",
        json={
            "examination_type": "Clinical Injury Examination",
            "examination_findings": original_findings,
            "clinical_observations": "Stable vitals at intake.",
            "conclusions": original_conclusions,
        },
        headers=da_hdr,
    )
    assert save_res.status_code == 200

    assert client.post(f"/api/doctor/examinations/{v1_exam_id}/verify", json={"notes": "Reviewed measurements"}, headers=da_hdr).status_code == 200
    assert client.post(f"/api/doctor/reports/{v1_exam_id}/finalize", headers=da_hdr).status_code == 200
    sub_res = client.post(f"/api/doctor/reports/{v1_exam_id}/submit", headers=da_hdr)
    assert sub_res.status_code == 200
    report_ref = sub_res.get_json()["report_ref"]

    # 3. Verify GET /api/hospital/examinations returns strictly 1 row (NO duplicate despite multiple reports_verified rows)
    exams_res = client.get("/api/hospital/examinations", headers=ha_hdr)
    assert exams_res.status_code == 200
    exams = exams_res.get_json()["examinations"]
    assert len(exams) == 1, f"Expected strictly 1 order row, got {len(exams)}: {exams}"
    order1 = exams[0]
    assert order1["allocated_report_id"] == alloc_id
    assert order1["findings"] == original_findings
    assert order1["doctor_report"]["version"] == 1
    assert order1["doctor_report"]["report_ref"] == report_ref
    assert order1["doctor_report"]["report_status"] == "SUBMITTED"

    # 4. Direct POST /findings overwrite on submitted report is blocked with HTTP 409 Conflict
    blocked_overwrite = client.post(
        f"/api/hospital/examinations/{alloc_id}/findings",
        json={"status": "verified", "findings": "Silent overwrite attempt"},
        headers=ha_hdr,
    )
    assert blocked_overwrite.status_code == 409
    assert blocked_overwrite.get_json()["error_code"] == "FINALIZED_REPORT_IMMUTABLE"

    # 5. Cross-hospital & cross-doctor authorization checks (must return 403 and log SECURITY audit)
    for unauthorized_call in [
        client.post(f"/api/hospital/examinations/{alloc_id}/review", json={"decision": "ACKNOWLEDGED"}, headers=hb_hdr),
        client.post(f"/api/hospital/examinations/{alloc_id}/findings", json={"status": "verified", "findings": "Unauthorized"}, headers=hb_hdr),
        client.post(f"/api/hospital/examinations/{alloc_id}/correction", json={"correction_reason": "Unauthorized attempt", "examination_findings": "Tamper"}, headers=hb_hdr),
    ]:
        assert unauthorized_call.status_code == 403
    assert client.post(f"/api/doctor/examinations/{v1_exam_id}/verify", headers=db_hdr).status_code == 403
    assert len(client.get("/api/hospital/examinations", headers=hb_hdr).get_json()["examinations"]) == 0

    # 6. Acknowledge button persistence & duplicate protection (HTTP 200 first, HTTP 409 second)
    ack1 = client.post(
        f"/api/hospital/examinations/{alloc_id}/review",
        json={"decision": "ACKNOWLEDGED", "comments": "Verified & accepted into hospital file."},
        headers=ha_hdr,
    )
    assert ack1.status_code == 200
    assert ack1.get_json()["decision"] == "ACKNOWLEDGED"

    # Second Ack click must be rejected cleanly with HTTP 409
    ack_dup = client.post(
        f"/api/hospital/examinations/{alloc_id}/review",
        json={"decision": "ACKNOWLEDGED"},
        headers=ha_hdr,
    )
    assert ack_dup.status_code == 409
    assert ack_dup.get_json()["error_code"] == "ALREADY_ACKNOWLEDGED"

    # Confirm Acknowledge state persists across refresh on Hospital AND Doctor dashboards
    refetched_hosp = client.get("/api/hospital/examinations", headers=ha_hdr).get_json()["examinations"][0]
    assert refetched_hosp["doctor_report"]["report_status"] == "ACKNOWLEDGED"
    assert refetched_hosp["doctor_report"]["hospital_review"]["status"] == "ACKNOWLEDGED"

    doc_reports = client.get("/api/doctor/reports", headers=da_hdr).get_json()["reports"]
    doc_rep_1 = next(r for r in doc_reports if r["allocated_report_id"] == alloc_id)
    assert doc_rep_1["report_status"] == "ACKNOWLEDGED"
    assert doc_rep_1["hospital_review_status"] == "ACKNOWLEDGED"

    # Confirm Activity History (audit-trail) & Continuity Timeline both contain Hospital Acknowledgement
    audit_ack = client.get("/api/hospital/audit-trail?activity_type=ACKNOWLEDGED", headers=ha_hdr).get_json()["audit_trail"]
    assert any("Hospital Acknowledged" in a["action"] and report_ref in a["action"] for a in audit_ack)

    cont_res = client.get(f"/api/continuity/timeline/{seed['report_id_1']}", headers=ha_hdr)
    assert cont_res.status_code == 200
    timeline = cont_res.get_json()["timeline"]
    action_types = [e["action_type"] for e in timeline]
    assert "HOSPITAL_ACKNOWLEDGED" in action_types
    assert "REPORT_SUBMITTED" in action_types
    # Custodian must remain Hospital Alpha (non-custody actions must NOT change physical custodian)
    pg_eng = create_engine(tmp_url)
    with pg_eng.connect() as conn:
        cust = conn.execute(text("SELECT current_custodian_id FROM report WHERE report_id = :rid"), {"rid": seed["report_id_1"]}).scalar()
        assert cust == seed["hosp_a_login_id"]

    # 7. Formal Post-Submission Correction / Version Workflow (v2 created, v1 untouched in PG)
    amended_findings = "Amended v2 Findings: Contusion 4.5cm with secondary abrasion documented."
    amended_conclusions = "Amended v2 Conclusion: Updated laceration measurement per secondary clinical review."
    corr_res = client.post(
        f"/api/hospital/examinations/{alloc_id}/correction",
        json={
            "correction_reason": "Clarify secondary abrasion measurement from intake chart.",
            "examination_findings": amended_findings,
            "conclusions": amended_conclusions,
        },
        headers=ha_hdr,
    )
    assert corr_res.status_code == 201, corr_res.get_json()
    corr_json = corr_res.get_json()
    assert corr_json["version"] == 2
    v2_exam_id = corr_json["examination_id"]
    assert v2_exam_id != v1_exam_id
    assert corr_json["parent_examination_id"] == v1_exam_id

    # Verify PostgreSQL directly: still 1 allocated_report row, v1 untouched, v2 persisted, examination_corrections written
    with pg_eng.connect() as conn:
        alloc_cnt = conn.execute(text("SELECT COUNT(*) FROM allocated_report WHERE report_id = :rid"), {"rid": seed["report_id_1"]}).scalar()
        assert alloc_cnt == 1

        v1_db = conn.execute(
            text("SELECT findings, configuration_params FROM forensic_examinations WHERE examination_id = :eid"),
            {"eid": v1_exam_id},
        ).mappings().first()
        assert v1_db["findings"] == original_findings
        v1_cfg = json.loads(v1_db["configuration_params"])
        assert v1_cfg["findings_data"]["examination_findings"] == original_findings
        assert v1_cfg["findings_data"]["conclusions"] == original_conclusions

        v2_db = conn.execute(
            text("SELECT findings, parent_examination_id FROM forensic_examinations WHERE examination_id = :eid"),
            {"eid": v2_exam_id},
        ).mappings().first()
        assert v2_db["findings"] == amended_findings
        assert v2_db["parent_examination_id"] == v1_exam_id

        corr_rows = conn.execute(
            text("SELECT field_changed, previous_value, new_value, correction_reason, user_id, user_role FROM examination_corrections WHERE examination_id = :eid"),
            {"eid": v2_exam_id},
        ).mappings().all()
        assert len(corr_rows) >= 2
        assert any(r["field_changed"] == "examination_findings" and r["previous_value"] == original_findings and r["new_value"] == amended_findings for r in corr_rows)
        assert all(r["user_id"] == seed["hosp_a_login_id"] and r["user_role"] == "hospital" for r in corr_rows)

        sec_audit_cnt = conn.execute(
            text("SELECT COUNT(*) FROM audit_logs WHERE action LIKE :pat"),
            {"pat": f"%Unauthorized%Order #ORD-{alloc_id:04d}%"},
        ).scalar()
        assert sec_audit_cnt >= 3

    pg_eng.dispose()

    # Cross-dashboard consistency check after correction (Hospital & Doctor see exact v2 + preserved v1)
    hosp_after = client.get("/api/hospital/examinations", headers=ha_hdr).get_json()["examinations"]
    assert len(hosp_after) == 1  # Still strictly 1 order row!
    h1 = hosp_after[0]
    assert h1["findings"] == amended_findings
    assert h1["doctor_report"]["version"] == 2
    assert len(h1["doctor_report"]["version_history"]) == 2
    assert h1["doctor_report"]["version_history"][0]["version"] == 2
    assert h1["doctor_report"]["version_history"][1]["version"] == 1
    assert h1["doctor_report"]["version_history"][1]["findings_summary"] == original_findings
    assert len(h1["doctor_report"]["correction_history"]) >= 2

    doc_after = next(r for r in client.get("/api/doctor/reports", headers=da_hdr).get_json()["reports"] if r["allocated_report_id"] == alloc_id)
    assert doc_after["report_version"] == 2
    assert doc_after["findings_data"]["examination_findings"] == amended_findings
    assert len(doc_after["version_history"]) == 2
    assert doc_after["version_history"][1]["findings_summary"] == original_findings

    # 8. Draft Findings on a separate unsubmitted order CAN be updated in the same record without duplicates
    alloc2 = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": seed["report_id_2"], "doctor_id": seed["doc_a_id"]},
        headers=ha_hdr,
    ).get_json()["allocated_report_id"]
    client.post(f"/api/doctor/assignments/{alloc2}/accept", headers=da_hdr)
    d2_exam = client.post(f"/api/doctor/assignments/{alloc2}/start", headers=da_hdr).get_json()["examination_id"]
    client.post(f"/api/doctor/examinations/{d2_exam}/save-draft", json={"examination_findings": "Draft initial"}, headers=da_hdr)

    draft_upd1 = client.post(
        f"/api/hospital/examinations/{alloc2}/findings",
        json={"status": "under_examination", "findings": "Draft note updated once"},
        headers=ha_hdr,
    )
    assert draft_upd1.status_code == 200
    draft_upd2 = client.post(
        f"/api/hospital/examinations/{alloc2}/findings",
        json={"status": "under_examination", "findings": "Draft note updated twice"},
        headers=ha_hdr,
    )
    assert draft_upd2.status_code == 200

    hosp_two = client.get("/api/hospital/examinations", headers=ha_hdr).get_json()["examinations"]
    assert len(hosp_two) == 2  # Exactly ORD-1 and ORD-2, zero duplicates
    order2 = next(e for e in hosp_two if e["allocated_report_id"] == alloc2)
    assert order2["findings"] == "Draft note updated twice"
