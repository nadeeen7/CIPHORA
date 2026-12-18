"""
Comprehensive Non-Destructive Security, Audit, Password, Rate-Limit,
Analytics, Blockchain Health, and Federation Verification Tests.
Runs strictly against isolated test databases (never mutates ciphora_db).
"""

import io
import json
import os
import datetime
import pytest
from werkzeug.security import generate_password_hash

from tests.conftest import make_jwt
from app.database import db_session
from app.models.audit import AuditLog
from app.models.case import Crime
from app.models.evidence import Report
from app.models.user import Login, PoliceStation, Hospital, Lab
from app.services.audit_service import record_audit_event, classify_audit_action, redact_sensitive_text
from app.services.password_policy import validate_password_policy, verify_password_compatible
from app.services.rate_limiter import reset_rate_limiter
from app.blockchain import BlockchainHelper


class TestPasswordPolicyAndPreservation:
    def test_strong_password_rules_matrix(self):
        assert not validate_password_policy("short1!")[0]
        assert not validate_password_policy("lowercase123!")[0]
        assert not validate_password_policy("UPPERCASE123!")[0]
        assert not validate_password_policy("NoDigitsHere!")[0]
        assert not validate_password_policy("NoSpecial1234")[0]
        assert not validate_password_policy("A" * 125 + "a1!")[0] is False  # 128 chars OK
        assert not validate_password_policy("A" * 126 + "a1!")[0]  # 129 chars rejected
        assert not validate_password_policy("StrongPass1!", "Different1!")[0]
        ok, err = validate_password_policy("StrongPass1!", "StrongPass1!")
        assert ok and err == ""

    def test_registration_rejects_weak_and_mismatched_passwords(self, client):
        base = {
            "role": "police",
            "name": "Station Alpha",
            "email_id": "alpha@police.test",
            "phone_no": "5550100",
            "username": "weak_pw_user",
        }
        r1 = client.post("/api/auth/register", json={**base, "password": "Password123", "confirm_password": "Password123"})
        assert r1.status_code == 400
        assert "special" in r1.get_json()["error"].lower()

        r2 = client.post("/api/auth/register", json={**base, "password": "Password123!", "confirm_password": "Mismatch123!"})
        assert r2.status_code == 400
        assert "match" in r2.get_json()["error"].lower()

        r3 = client.post("/api/auth/register", json={**base, "password": "Password123!", "confirm_password": "Password123!"})
        assert r3.status_code == 201

    def test_user_change_password_and_historical_hash_compatibility(self, client, seed_users):
        # Historical bcrypt hash from seed_users remains valid without forced migration
        with db_session() as s:
            pol = s.query(Login).filter_by(login_id=seed_users["police_login_id"]).first()
            orig_hash = pol.password
            assert verify_password_compatible(orig_hash, "PolicePass123!")

        token = make_jwt(seed_users["police_login_id"], "police", "officer_smith")
        # Weak rejected
        r_weak = client.post(
            "/api/user/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={"current_password": "PolicePass123!", "new_password": "onlyletters", "confirm_password": "onlyletters"},
        )
        assert r_weak.status_code == 400

        # Valid succeeds & hashes securely
        r_ok = client.post(
            "/api/user/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={"current_password": "PolicePass123!", "new_password": "NewStrong!2026", "confirm_password": "NewStrong!2026"},
        )
        assert r_ok.status_code == 200
        with db_session() as s:
            pol = s.query(Login).filter_by(login_id=seed_users["police_login_id"]).first()
            assert pol.password != orig_hash
            assert verify_password_compatible(pol.password, "NewStrong!2026")


class TestRateLimitingAndHeaders:
    def test_login_and_lookup_rate_limits_return_429_with_retry_after(self, app, client, seed_users):
        reset_rate_limiter()
        app.config["RATE_LIMIT_ENABLED"] = True
        app.config["CIPHORA_LOGIN_RATE_LIMIT"] = "2/60"
        app.config["CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT"] = "2/60"
        try:
            for _ in range(2):
                res = client.post("/api/auth/user/login", json={"username": "officer_smith", "password": "WrongPass!1"})
                assert res.status_code == 401

            blocked = client.post("/api/auth/user/login", json={"username": "officer_smith", "password": "WrongPass!1"})
            assert blocked.status_code == 429
            assert "Retry-After" in blocked.headers
            assert blocked.get_json()["error_code"] == "RATE_LIMIT_EXCEEDED"

            # Public lookup rate limit
            for _ in range(2):
                client.get("/api/public/verify/reference/DOS-UNKNOWN-1")
            pub_blocked = client.get("/api/public/verify/reference/DOS-UNKNOWN-1")
            assert pub_blocked.status_code == 429
            assert "Retry-After" in pub_blocked.headers
        finally:
            app.config.pop("RATE_LIMIT_ENABLED", None)
            app.config.pop("CIPHORA_LOGIN_RATE_LIMIT", None)
            app.config.pop("CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT", None)
            reset_rate_limiter()

    def test_security_headers_cors_and_static_upload_block(self, client):
        res = client.get("/api/federation/agencies", headers={"Origin": "https://evil.example.com"})
        assert res.status_code == 200
        assert res.headers.get("X-Content-Type-Options") == "nosniff"
        assert res.headers.get("X-Frame-Options") == "DENY"
        assert res.headers.get("Access-Control-Allow-Origin") != "*"
        assert res.headers.get("Access-Control-Allow-Origin") != "https://evil.example.com"

        dev_res = client.get("/api/federation/agencies", headers={"Origin": "http://localhost:5173"})
        assert dev_res.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"

        static_res = client.get("/static/uploads/anything.pdf")
        assert static_res.status_code == 403


class TestAuditLogsAndAnalyticsAndHealth:
    def test_audit_redaction_classification_and_role_filtering(self, client, seed_users):
        redacted = redact_sensitive_text("Bearer eyJhbGciOi.secret.tok password=MySecret!123")
        assert "eyJhbGciOi" not in redacted
        assert "MySecret" not in redacted

        assert classify_audit_action("Admin Login Successful")[0] == "AUTH"
        assert classify_audit_action("Unauthorized access denied")[0] == "SECURITY"
        assert classify_audit_action("Registered Evidence EV-0001")[0] == "FORENSIC"

        with db_session() as s:
            doc_login = Login(user_name="dr_test", password=generate_password_hash("Strong!123"), type="doctor", status="approved")
            s.add(doc_login)
            s.flush()
            doc_login_id = doc_login.login_id
            record_audit_event(seed_users["police_login_id"], "Registered Case FIR-TEST-99", session=s)
            record_audit_event(seed_users["lab_login_id"], "Completed Examination EX-TEST-1", session=s)
            record_audit_event(doc_login_id, "Submitted Medical Report MR-TEST-1", session=s)

        # Simulate a legacy historical NULL created_at row via raw SQL (preserving legacy null behavior)
        from app.db import DBConnection
        DBConnection().execute_query(
            "INSERT INTO audit_logs (login_id, action, created_at) VALUES (%s, %s, NULL)",
            (seed_users["approved_admin_id"], "Legacy Admin Event"),
            commit=True,
        )

        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")
        res = client.get("/api/admin/audit-logs?per_page=10", headers={"Authorization": f"Bearer {admin_tok}"})
        assert res.status_code == 200
        data = res.get_json()
        logs = data["logs"]
        # Legacy NULL timestamp must sort AFTER valid timestamped entries
        assert logs[0]["timestamp_missing"] is False
        assert logs[-1]["timestamp_missing"] is True
        assert data["role_breakdown"]["police"] >= 1
        assert data["role_breakdown"]["lab"] >= 1
        assert data["role_breakdown"]["doctor"] >= 1

        # Filter by role=lab
        lab_res = client.get("/api/admin/audit-logs?role=lab", headers={"Authorization": f"Bearer {admin_tok}"})
        assert lab_res.status_code == 200
        assert all(l["role"] == "lab" for l in lab_res.get_json()["logs"])

    def test_admin_analytics_dashboard_and_blockchain_honesty(self, client, seed_users):
        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")

        dash = client.get("/api/admin/dashboard", headers={"Authorization": f"Bearer {admin_tok}"})
        assert dash.status_code == 200
        m = dash.get_json()["metrics"]
        assert "blockchain_status" in m
        assert "blockchain_state_code" in m
        assert "blockchain_reason" in m
        assert "kms_status" in m

        ana = client.get("/api/admin/analytics?days=30", headers={"Authorization": f"Bearer {admin_tok}"})
        assert ana.status_code == 200
        body = ana.get_json()
        assert len(body["timeline"]) == 30
        assert "evidence_summary" in body
        assert "custody_transfers" in body
        assert "examinations" in body
        assert "user_activity_by_role" in body

        bc_status = client.get("/api/admin/blockchain/status", headers={"Authorization": f"Bearer {admin_tok}"})
        assert bc_status.status_code == 200
        bc_data = bc_status.get_json()
        assert bc_data["connected"] is False or bc_data["state_code"] == "HEALTHY"


class TestAuthorizationAndUploadSecurity:
    def test_idor_role_boundaries_and_executable_upload_rejection(self, client, seed_users):
        pol_tok = make_jwt(seed_users["police_login_id"], "police", "officer_smith")
        with db_session() as s:
            hosp_login = Login(user_name="city_hospital", password=generate_password_hash("Strong!123"), type="hospital", status="approved")
            s.add(hosp_login)
            s.flush()
            hosp = Hospital(name="City Hospital", place="X", post="X", pin=111111, district="D", state="S", phone_no="123", email_id="h@test", login_id=hosp_login.login_id)
            s.add(hosp)
            s.flush()
            hosp_login_id = hosp_login.login_id
            hosp_id = hosp.hospital_id

            # Create a second police station + case NOT owned by seed police_login_id
            other_login = Login(user_name="other_station_usr", password=generate_password_hash("Strong!123"), type="police", status="approved")
            s.add(other_login)
            s.flush()
            other_station = PoliceStation(station_name="Other Station", place="Y", post="Y", pin=222222, district="D", state="S", phone_no="111", email_id="o@test", login_id=other_login.login_id)
            s.add(other_station)
            s.flush()
            other_case = Crime(
                crime_type="Fraud",
                station_id=other_station.station_id,
                date_of_crime=datetime.date(2026, 1, 1),
                description="Other",
                fir_no="FIR-OTHER-999",
                venue_place="Other Street",
                venue_city="Metro",
                venue_state="NY",
            )
            s.add(other_case)
            s.flush()
            other_case_id = other_case.crime_id

        hosp_tok = make_jwt(hosp_login_id, "hospital", "city_hospital")
        lab_tok = make_jwt(seed_users["lab_login_id"], "lab", "forensic_lab_1")

        # 1. Cross-station IDOR blocked on /api/police/assign-hospital
        idor_res = client.post(
            "/api/police/assign-hospital",
            headers={"Authorization": f"Bearer {pol_tok}"},
            json={"crime_id": other_case_id, "hospital_id": hosp_id},
        )
        assert idor_res.status_code == 403

        # 2. Unassigned hospital cannot assign lab or approve unrelated report
        hosp_idor = client.post(
            "/api/hospital/assign-lab",
            headers={"Authorization": f"Bearer {hosp_tok}"},
            json={"case_id": other_case_id, "lab_id": seed_users["lab_id"]},
        )
        assert hosp_idor.status_code == 403

        # 3. Role escalation: police token denied admin analytics (and audited)
        esc_res = client.get("/api/admin/analytics", headers={"Authorization": f"Bearer {pol_tok}"})
        assert esc_res.status_code == 403

        # 4. Spoofed Windows PE executable disguised as PDF rejected on police & lab uploads
        fake_pdf = io.BytesIO(b"MZ\x90\x00\x03\x00fake-exe-content")
        up_res = client.post(
            "/api/lab/hash-file",
            headers={"Authorization": f"Bearer {lab_tok}"},
            data={"file": (fake_pdf, "malicious.pdf")},
            content_type="multipart/form-data",
        )
        assert up_res.status_code == 400
        assert "signature" in up_res.get_json()["error"].lower() or "executable" in up_res.get_json()["error"].lower()


class TestFederationAndExaminationAuthorization:
    def test_security_csp_header_present(self, client):
        res = client.get("/")
        assert res.status_code == 200
        csp = res.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

    def test_federation_approve_reject_rbac_and_revoked_session(self, client, seed_users):
        lab_tok = make_jwt(seed_users["lab_login_id"], "lab", "forensic_lab_1")
        pol_tok = make_jwt(seed_users["police_login_id"], "police", "officer_smith")

        # 1. Non-admin/non-police role cannot approve or reject federation requests
        r_app = client.post("/api/federation/requests/FED-REQ-999/approve", headers={"Authorization": f"Bearer {lab_tok}"})
        assert r_app.status_code == 403
        r_rej = client.post("/api/federation/requests/FED-REQ-999/reject", headers={"Authorization": f"Bearer {lab_tok}"})
        assert r_rej.status_code == 403

        # 2. Revoked session on POST /api/federation/requests must be rejected with 401
        from app.db import DBConnection
        from app.tz import utc_now_naive
        past = utc_now_naive() - datetime.timedelta(hours=1)
        DBConnection().execute_query(
            "INSERT INTO sessions (session_id, login_id, token, expires_at) VALUES (%s, %s, %s, %s)",
            ("revoked-fed-sess", seed_users["police_login_id"], pol_tok, past),
            commit=True,
        )
        r_rev = client.post(
            "/api/federation/requests",
            headers={"Authorization": f"Bearer {pol_tok}"},
            json={"target_agency_id": "AGY-FED-FBI-001", "dossier_number": "DOS-2026-0001"},
        )
        assert r_rev.status_code == 401

        # 3. Deactivated user cannot initiate internal federation request
        with db_session() as s:
            deact = Login(user_name="deact_pol", password=generate_password_hash("Strong!123"), type="police", status="deactivated")
            s.add(deact)
            s.flush()
            deact_id = deact.login_id
        deact_tok = make_jwt(deact_id, "police", "deact_pol")
        r_deact = client.post(
            "/api/federation/requests",
            headers={"Authorization": f"Bearer {deact_tok}"},
            json={"target_agency_id": "AGY-FED-FBI-001", "dossier_number": "DOS-2026-0001"},
        )
        assert r_deact.status_code == 403

    def test_examination_detail_and_attestation_idor_blocked(self, client, seed_users):
        from app.models.examination import ForensicExamination
        from app.api.examination import ensure_examinations_table
        with db_session() as s:
            ensure_examinations_table(s.bind)
            station = s.query(PoliceStation).filter_by(login_id=seed_users["police_login_id"]).first()
            crime = Crime(
                crime_type="Cyber Theft",
                station_id=station.station_id,
                date_of_crime=datetime.date(2026, 2, 1),
                description="Scope test",
                fir_no="FIR-EXAM-SCOPE-1",
                venue_place="Lab Wing",
                venue_city="Metro",
                venue_state="NY",
            )
            s.add(crime)
            s.flush()
            rep = Report(
                crime_id=crime.crime_id,
                lab_id=seed_users["lab_id"],
                file_name="scope_evidence.bin",
                sha256_hash="c" * 64,
                status="in_lab",
                current_custodian_id=seed_users["lab_login_id"],
            )
            s.add(rep)
            s.flush()
            exam = ForensicExamination(
                examination_id="EXAM-IDOR-TEST-01",
                report_id=rep.report_id,
                examiner_id=seed_users["lab_login_id"],
                agency_name="Test Lab",
                purpose="Audit",
                methodology="ISO 27037",
                tool_name="Autopsy",
                tool_version="4.21",
                operating_system="Linux",
                input_sha256="c" * 64,
                status="COMPLETED",
            )
            s.add(exam)
            outsider = Login(user_name="outsider_doc", password=generate_password_hash("Strong!123"), type="doctor", status="approved")
            s.add(outsider)
            s.flush()
            outsider_id = outsider.login_id

        outsider_tok = make_jwt(outsider_id, "doctor", "outsider_doc")
        res_det = client.get("/api/examinations/EXAM-IDOR-TEST-01", headers={"Authorization": f"Bearer {outsider_tok}"})
        assert res_det.status_code == 403

        res_att = client.get("/api/examinations/EXAM-IDOR-TEST-01/attestation", headers={"Authorization": f"Bearer {outsider_tok}"})
        assert res_att.status_code == 403

        # Assigned lab remains authorized
        lab_tok = make_jwt(seed_users["lab_login_id"], "lab", "forensic_lab_1")
        res_ok = client.get("/api/examinations/EXAM-IDOR-TEST-01", headers={"Authorization": f"Bearer {lab_tok}"})
        assert res_ok.status_code == 200


class TestContinuityAuthorizationAndNoOracle:
    def test_continuity_multi_role_authorization_and_idor_oracle_prevention(self, client, seed_users):
        from app.models.anomaly import Anomaly
        from app.models.user import Doctor
        from app.models.evidence import AllocatedReport

        with db_session() as s:
            station_a = s.query(PoliceStation).filter_by(login_id=seed_users["police_login_id"]).first()

            # Case & Report A: Station A + Lab A + Hospital A + Doctor A
            hosp_a_login = Login(user_name="hosp_cont_a", password=generate_password_hash("Strong!123"), type="hospital", status="approved")
            doc_a_login = Login(user_name="doc_cont_a", password=generate_password_hash("Strong!123"), type="doctor", status="approved")
            # Outsiders (Station B + Lab B + Hospital B + Doctor B)
            pol_b_login = Login(user_name="pol_cont_b", password=generate_password_hash("Strong!123"), type="police", status="approved")
            lab_b_login = Login(user_name="lab_cont_b", password=generate_password_hash("Strong!123"), type="lab", status="approved")
            hosp_b_login = Login(user_name="hosp_cont_b", password=generate_password_hash("Strong!123"), type="hospital", status="approved")
            doc_b_login = Login(user_name="doc_cont_b", password=generate_password_hash("Strong!123"), type="doctor", status="approved")
            s.add_all([hosp_a_login, doc_a_login, pol_b_login, lab_b_login, hosp_b_login, doc_b_login])
            s.flush()

            hosp_a = Hospital(name="Hosp Cont A", place="A", post="A", pin=100001, district="D1", state="S1", phone_no="101", email_id="ha@test", login_id=hosp_a_login.login_id)
            hosp_b = Hospital(name="Hosp Cont B", place="B", post="B", pin=100002, district="D2", state="S2", phone_no="102", email_id="hb@test", login_id=hosp_b_login.login_id)
            pol_b_station = PoliceStation(station_name="Station Cont B", place="B", post="B", pin=200002, district="D2", state="S2", phone_no="202", email_id="pb@test", login_id=pol_b_login.login_id)
            lab_b = Lab(name="Lab Cont B", phone_no="302", email_id="lb@test", login_id=lab_b_login.login_id)
            doc_a = Doctor(name="Doc Cont A", phone_no="401", email_id="da@test", login_id=doc_a_login.login_id)
            doc_b = Doctor(name="Doc Cont B", phone_no="402", email_id="db@test", login_id=doc_b_login.login_id)
            s.add_all([hosp_a, hosp_b, pol_b_station, lab_b, doc_a, doc_b])
            s.flush()

            crime_a = Crime(
                crime_type="Fraud", station_id=station_a.station_id, date_of_crime=datetime.date(2026, 3, 1),
                description="Case A", fir_no="FIR-CONT-AUTH-A", venue_place="Loc A", venue_city="City", venue_state="ST",
            )
            crime_b = Crime(
                crime_type="Theft", station_id=pol_b_station.station_id, date_of_crime=datetime.date(2026, 3, 2),
                description="Case B", fir_no="FIR-CONT-AUTH-B", venue_place="Loc B", venue_city="City", venue_state="ST",
            )
            s.add_all([crime_a, crime_b])
            s.flush()

            rep_a = Report(
                crime_id=crime_a.crime_id, lab_id=seed_users["lab_id"], file_name="case_a_usb.raw",
                sha256_hash="a" * 64, status="in_lab", current_custodian_id=hosp_a_login.login_id,
            )
            rep_b = Report(
                crime_id=crime_b.crime_id, lab_id=lab_b.lab_id, file_name="case_b_disk.raw",
                sha256_hash="b" * 64, status="in_lab", current_custodian_id=lab_b_login.login_id,
            )
            s.add_all([rep_a, rep_b])
            s.flush()

            alloc_a = AllocatedReport(doctor_id=doc_a.doctor_id, report_id=rep_a.report_id, status="pending")
            s.add(alloc_a)

            anom_a = Anomaly(
                anomaly_type="CONTINUITY_MISSING_TRANSFER_APPROVAL",
                severity="HIGH",
                risk_score=0.85,
                status="OPEN",
                title="Case A Gap",
                description="Missing approval on Case A",
                fingerprint="fp-cont-auth-a",
                report_id=rep_a.report_id,
                crime_id=crime_a.crime_id,
            )
            anom_b = Anomaly(
                anomaly_type="CONTINUITY_TIMESTAMP_INVERSION",
                severity="MEDIUM",
                risk_score=0.55,
                status="OPEN",
                title="Case B Gap",
                description="Timestamp inversion on Case B",
                fingerprint="fp-cont-auth-b",
                report_id=rep_b.report_id,
                crime_id=crime_b.crime_id,
            )
            s.add_all([anom_a, anom_b])
            s.flush()

            ids = {
                "rep_a": rep_a.report_id,
                "rep_b": rep_b.report_id,
                "anom_a": anom_a.anomaly_id,
                "anom_b": anom_b.anomaly_id,
                "hosp_a_login": hosp_a_login.login_id,
                "doc_a_login": doc_a_login.login_id,
                "pol_b_login": pol_b_login.login_id,
                "lab_b_login": lab_b_login.login_id,
                "hosp_b_login": hosp_b_login.login_id,
                "doc_b_login": doc_b_login.login_id,
            }

        authorized_tokens = [
            make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin"),
            make_jwt(seed_users["police_login_id"], "police", "officer_smith"),
            make_jwt(seed_users["lab_login_id"], "lab", "forensic_lab_1"),
            make_jwt(ids["hosp_a_login"], "hospital", "hosp_cont_a"),
            make_jwt(ids["doc_a_login"], "doctor", "doc_cont_a"),
        ]
        for tok in authorized_tokens:
            hdr = {"Authorization": f"Bearer {tok}"}
            assert client.get(f"/api/continuity/timeline/{ids['rep_a']}", headers=hdr).status_code == 200
            r_list = client.get(f"/api/continuity/findings?report_id={ids['rep_a']}", headers=hdr)
            assert r_list.status_code == 200
            assert any(f["anomaly_id"] == ids["anom_a"] for f in r_list.get_json()["findings"])
            assert client.get(f"/api/continuity/findings/{ids['anom_a']}", headers=hdr).status_code == 200

        unauthorized_tokens = [
            ("pol_b", ids["pol_b_login"], make_jwt(ids["pol_b_login"], "police", "pol_cont_b")),
            ("lab_b", ids["lab_b_login"], make_jwt(ids["lab_b_login"], "lab", "lab_cont_b")),
            ("hosp_b", ids["hosp_b_login"], make_jwt(ids["hosp_b_login"], "hospital", "hosp_cont_b")),
            ("doc_b", ids["doc_b_login"], make_jwt(ids["doc_b_login"], "doctor", "doc_cont_b")),
        ]
        for label, actor_id, tok in unauthorized_tokens:
            hdr = {"Authorization": f"Bearer {tok}"}
            # Cross-report timeline blocked & identical to non-existent ID (no oracle)
            r_tl = client.get(f"/api/continuity/timeline/{ids['rep_a']}", headers=hdr)
            r_tl_missing = client.get("/api/continuity/timeline/999999", headers=hdr)
            assert r_tl.status_code == 403, f"{label} accessed timeline A"
            assert r_tl_missing.status_code == 403
            assert r_tl.get_json()["error"] == r_tl_missing.get_json()["error"]

            # Findings filtered by inaccessible report blocked cleanly
            r_flt = client.get(f"/api/continuity/findings?report_id={ids['rep_a']}", headers=hdr)
            assert r_flt.status_code == 403
            assert r_flt.get_json()["error"] == r_tl_missing.get_json()["error"]

            # Unfiltered findings never expose Case A findings to Case B/outsiders
            r_all = client.get("/api/continuity/findings", headers=hdr)
            assert r_all.status_code == 200
            returned_ids = [f["anomaly_id"] for f in r_all.get_json()["findings"]]
            assert ids["anom_a"] not in returned_ids

            # Finding detail IDOR blocked & identical to non-existent finding ID (no oracle)
            r_det = client.get(f"/api/continuity/findings/{ids['anom_a']}", headers=hdr)
            r_det_missing = client.get("/api/continuity/findings/999999", headers=hdr)
            assert r_det.status_code == 403
            assert r_det_missing.status_code == 403
            assert r_det.get_json()["error"] == r_det_missing.get_json()["error"]

            # Verify server-side SECURITY audit log recorded for unauthorized actor
            with db_session() as s:
                sec_log = (
                    s.query(AuditLog)
                    .filter(AuditLog.login_id == actor_id, AuditLog.action.like("%Unauthorized%"))
                    .first()
                )
                assert sec_log is not None


class TestFederationRateLimitingAndProtection:
    def test_federation_rate_limits_retry_after_and_quota_isolation(self, app, client, seed_users):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        from app.api.federation import _agency_registry, _federation_service
        from app.services.federation_protocol import canonical_json_bytes

        reset_rate_limiter()
        app.config["RATE_LIMIT_ENABLED"] = True
        app.config["CIPHORA_FEDERATION_RATE_LIMIT"] = "2/60"
        app.config["CIPHORA_FEDERATION_IP_RATE_LIMIT"] = "20/60"
        app.config["CIPHORA_FEDERATION_EXPORT_RATE_LIMIT"] = "2/60"

        priv = Ed25519PrivateKey.generate()
        pub_hex = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        _agency_registry.register_dynamic_agency("AGY-RL-VICTIM", {
            "agency_name": "Rate Limit Test Agency",
            "jurisdiction": "Test",
            "status": "ACTIVE",
            "public_key_hex": pub_hex,
            "allowed_operations": ["evidence_request", "remote_audit"],
        })

        try:
            pol_tok = make_jwt(seed_users["police_login_id"], "police", "officer_smith")
            admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")

            # 1. Attacker IP spams unsigned/tampered packets claiming AGY-RL-VICTIM -> gets 429 + Retry-After
            attacker_hdr = {"X-Forwarded-For": "198.51.100.77"}
            os.environ["CIPHORA_TRUSTED_PROXY_COUNT"] = "1"
            try:
                for i in range(2):
                    r = client.post(
                        "/api/federation/requests",
                        headers=attacker_hdr,
                        json={
                            "payload": {"sender_agency_id": "AGY-RL-VICTIM", "request_id": f"ATK-{i}", "nonce": f"n{i}"},
                            "sender_signature_hex": "0" * 128,
                        },
                    )
                    assert r.status_code in (400, 403)
                blocked_atk = client.post(
                    "/api/federation/requests",
                    headers=attacker_hdr,
                    json={
                        "payload": {"sender_agency_id": "AGY-RL-VICTIM", "request_id": "ATK-3", "nonce": "n3"},
                        "sender_signature_hex": "0" * 128,
                    },
                )
                assert blocked_atk.status_code == 429
                assert "Retry-After" in blocked_atk.headers

                # 2. Legitimate agency from its own IP is NOT exhausted by the attacker's quota spam,
                #    and Ed25519 signature + nonce replay protection still work!
                now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                exp_iso = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat()
                valid_payload = {
                    "request_id": "FED-REQ-ISOLATED-1",
                    "sender_agency_id": "AGY-RL-VICTIM",
                    "target_agency_id": "CIPHORA-PRIMARY",
                    "dossier_number": "DOS-2026-0001",
                    "purpose": "Mutual aid",
                    "transfer_mode": "DOSSIER_EXHIBIT",
                    "issued_at": now_iso,
                    "expires_at": exp_iso,
                    "nonce": "unique_legit_nonce_999",
                }
                sig = priv.sign(canonical_json_bytes(valid_payload)).hex()
                legit_hdr = {"X-Forwarded-For": "198.51.100.88"}
                ok_res = client.post(
                    "/api/federation/requests",
                    headers=legit_hdr,
                    json={"payload": valid_payload, "sender_signature_hex": sig},
                )
                assert ok_res.status_code == 201

                # Replaying exact same nonce must still be rejected
                replay_res = client.post(
                    "/api/federation/requests",
                    headers=legit_hdr,
                    json={"payload": valid_payload, "sender_signature_hex": sig},
                )
                assert replay_res.status_code == 400
                assert "Replay" in replay_res.get_json()["error"]

                # 3. Internal user quota isolation behind same IP + reject dead-code cleanup verification
                same_ip_pol = {"Authorization": f"Bearer {pol_tok}", "X-Forwarded-For": "203.0.113.10"}
                same_ip_adm = {"Authorization": f"Bearer {admin_tok}", "X-Forwarded-For": "203.0.113.10"}
                for _ in range(2):
                    r_p = client.post(
                        "/api/federation/requests",
                        headers=same_ip_pol,
                        json={"target_agency_id": "AGY-RL-VICTIM", "dossier_number": "DOS-2026-0001", "purpose": "Audit"},
                    )
                    assert r_p.status_code == 201
                pol_blocked = client.post(
                    "/api/federation/requests",
                    headers=same_ip_pol,
                    json={"target_agency_id": "AGY-RL-VICTIM", "dossier_number": "DOS-2026-0001", "purpose": "Audit"},
                )
                assert pol_blocked.status_code == 429
                assert "Retry-After" in pol_blocked.headers

                # Admin behind same NAT IP has separate user bucket
                adm_ok = client.post(
                    "/api/federation/requests",
                    headers=same_ip_adm,
                    json={"target_agency_id": "AGY-RL-VICTIM", "dossier_number": "DOS-2026-0001", "purpose": "Audit"},
                )
                assert adm_ok.status_code == 201

                # Reject rate limit & response shape preserved
                created_id = adm_ok.get_json()["request"]["payload"]["request_id"]
                rj1 = client.post(f"/api/federation/requests/{created_id}/reject", headers=same_ip_adm, json={"reason": "Legal hold"})
                assert rj1.status_code == 200
                assert rj1.get_json()["status"] == "success"
                rj2 = client.post("/api/federation/requests/FED-REQ-NONEXISTENT/reject", headers=same_ip_adm, json={"reason": "Invalid target"})
                assert rj2.status_code == 400
                rj3 = client.post(f"/api/federation/requests/{created_id}/reject", headers=same_ip_adm, json={"reason": "Third"})
                assert rj3.status_code == 429
                assert "Retry-After" in rj3.headers

                # Approve rate limit
                for _ in range(2):
                    r_ap = client.post("/api/federation/requests/FED-REQ-MISSING/approve", headers=same_ip_adm)
                    assert r_ap.status_code == 404
                ap_blocked = client.post("/api/federation/requests/FED-REQ-MISSING/approve", headers=same_ip_adm)
                assert ap_blocked.status_code == 429
                assert "Retry-After" in ap_blocked.headers

                # Remote audit verify rate limit
                audit_hdr = {
                    "X-Forwarded-For": "203.0.113.66",
                    "X-CIPHORA-AGENCY-ID": "AGY-RL-VICTIM",
                    "X-CIPHORA-TIMESTAMP": str(datetime.datetime.now(datetime.timezone.utc).timestamp()),
                    "X-CIPHORA-NONCE": "aud-n1",
                    "X-CIPHORA-SIGNATURE": "0" * 128,
                }
                for _ in range(2):
                    client.post("/api/federation/audit/verify", headers=audit_hdr, json={"dossier_number": "DOS-2026-0001"})
                aud_blocked = client.post("/api/federation/audit/verify", headers=audit_hdr, json={"dossier_number": "DOS-2026-0001"})
                assert aud_blocked.status_code == 429
                assert "Retry-After" in aud_blocked.headers

                # Export rate limit
                for _ in range(2):
                    client.get("/api/federation/export/DOS-NONEXISTENT-RL", headers={"X-Forwarded-For": "203.0.113.55"})
                exp_blocked = client.get("/api/federation/export/DOS-NONEXISTENT-RL", headers={"X-Forwarded-For": "203.0.113.55"})
                assert exp_blocked.status_code == 429
                assert "Retry-After" in exp_blocked.headers
            finally:
                os.environ.pop("CIPHORA_TRUSTED_PROXY_COUNT", None)
                _federation_service._requests_store.pop("FED-REQ-ISOLATED-1", None)
        finally:
            app.config.pop("RATE_LIMIT_ENABLED", None)
            app.config.pop("CIPHORA_FEDERATION_RATE_LIMIT", None)
            app.config.pop("CIPHORA_FEDERATION_IP_RATE_LIMIT", None)
            app.config.pop("CIPHORA_FEDERATION_EXPORT_RATE_LIMIT", None)
            reset_rate_limiter()


class TestIsolated0008And0010PostgresCompat:
    def test_0008_orm_compat_duplicate_email_protection_and_0010_migration(self):
        import subprocess
        import sys
        import uuid
        from urllib.parse import urlparse, urlunparse
        from dotenv import dotenv_values
        from sqlalchemy import create_engine, inspect as sa_inspect, text
        from app import create_app
        from app.config import Config
        from app.database import init_engine
        from app.models.custody import CustodyTransfer, CustodyRecoveryRequest
        from app.models.user import Doctor
        from app.services.password_policy import hash_password_secure

        env_vals = dotenv_values(os.path.join(os.path.dirname(__file__), "..", ".env"))
        base_url = (env_vals.get("DATABASE_URL") or "").strip()
        if not base_url.startswith("postgresql"):
            pytest.skip("PostgreSQL URL not configured")

        parsed = urlparse(base_url)
        admin_url = urlunparse(parsed._replace(path="/postgres"))
        tmp_db = f"ciphora_test_0008_0010_{uuid.uuid4().hex[:8]}"
        tmp_url = urlunparse(parsed._replace(path=f"/{tmp_db}"))

        admin_eng = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with admin_eng.connect() as conn:
                conn.execute(text(f'CREATE DATABASE "{tmp_db}"'))
        except Exception as exc:
            pytest.skip(f"Unable to create isolated test PostgreSQL database: {exc}")

        prev_url = Config.DATABASE_URL
        prev_env_url = os.environ.get("DATABASE_URL")
        prev_secret = Config.SECRET_KEY
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        mig_env = {**os.environ, "DATABASE_URL": tmp_url}

        try:
            # 1. Upgrade isolated temp PG DB strictly to 0008 (pre-0009 baseline)
            up8 = subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "0008_multi_exhibit_dossiers"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert up8.returncode == 0, f"Alembic 0008 failed: {up8.stderr}"

            # Point Flask/SQLAlchemy to the 0008 isolated temp PG DB
            os.environ["DATABASE_URL"] = tmp_url
            Config.DATABASE_URL = tmp_url
            Config.SQLALCHEMY_DATABASE_URI = tmp_url
            Config.SECRET_KEY = "ciphora-super-secret-key-32bytes-for-test-environments"
            init_engine(tmp_url)

            app8 = create_app()
            app8.config["TESTING"] = True
            app8.config["SECRET_KEY"] = Config.SECRET_KEY
            client8 = app8.test_client()

            # 2. Test ORM add_all + auth/login/register/admin on 0008 WITHOUT 0009
            with db_session() as s:
                pw_admin = hash_password_secure("AdminPass!123")
                pw_doc = hash_password_secure("DocPass!123")
                adm = Login(user_name="adm0008", password=pw_admin, type="admin", status="approved")
                pol = Login(user_name="pol0008", password=pw_doc, type="police", status="approved", email="pol@0008.test")
                h_l = Login(user_name="hosp0008", password=pw_doc, type="hospital", status="approved")
                d1_l = Login(user_name="doctor1", password=pw_doc, type="doctor", status="approved")
                d2_l = Login(user_name="doctor123", password=pw_doc, type="doctor", status="approved")
                s.add_all([adm, pol, h_l, d1_l, d2_l])
                s.flush()
                hosp = Hospital(name="Hosp 0008", department="Admin", phone_no="111", email_id="hosp@0008.test", login_id=h_l.login_id)
                st = PoliceStation(station_name="PS 0008", department="Cyber Cell", phone_no="222", email_id="ps@0008.test", login_id=pol.login_id)
                s.add_all([hosp, st])
                s.flush()
                lb_l = Login(user_name="lab0008", password=pw_doc, type="lab", status="approved")
                s.add(lb_l)
                s.flush()
                lb = Lab(name="Lab 0008", hospital_id=hosp.hospital_id, department="Digital Forensics", phone_no="333", email_id="lab@0008.test", login_id=lb_l.login_id)
                doc1 = Doctor(name="doctor 1", phone_no="444", email_id="doc@gmail.com", department="doctor unit aluva", login_id=d1_l.login_id, hospital_id=hosp.hospital_id)
                doc2 = Doctor(name="doctor sam", phone_no="555", email_id="doc@gmail.com", department="doctor", login_id=d2_l.login_id, hospital_id=hosp.hospital_id)
                s.add_all([lb, doc1, doc2])
                s.flush()
                adm_id = adm.login_id

            # Auth login works on 0008
            r_log = client8.post("/api/auth/user/login", json={"username": "pol0008", "password": "DocPass!123"})
            assert r_log.status_code == 200
            assert r_log.get_json()["token"]

            # Duplicate-email check still blocks doc@gmail.com on 0008 via profile tables -> HTTP 409
            r_dup = client8.post("/api/auth/register", json={
                "role": "police",
                "name": "New Station",
                "organization": "New Station",
                "email_id": "DOC@GMAIL.COM",
                "phone_no": "666",
                "username": "newpol0008",
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            })
            assert r_dup.status_code == 409

            # Unique user registration + admin listing preserve legacy duplicates on 0008
            r_ok = client8.post("/api/auth/register", json={
                "role": "police",
                "name": "Clean Station",
                "organization": "Clean Station",
                "email_id": "clean0008@police.gov",
                "phone_no": "777",
                "username": "cleanpol0008",
                "password": "StrongPass!123",
                "confirm_password": "StrongPass!123",
            })
            assert r_ok.status_code == 201

            adm_tok = make_jwt(adm_id, "admin", "adm0008")
            r_users = client8.get("/api/admin/users?role=doctor", headers={"Authorization": f"Bearer {adm_tok}"})
            assert r_users.status_code == 200
            docs_returned = r_users.get_json()["users"]
            assert len(docs_returned) == 2
            assert all(u["email"] == "doc@gmail.com" for u in docs_returned)

            # 3. Preserve BOTH legacy duplicate doctor accounts on 0008 -> 0009 -> 0010 -> 0011 (Option 2)
            # Also seed an active pre-0011 ForensicDossier to verify preservation across 0009->0010->0011.
            import hashlib
            from concurrent.futures import ThreadPoolExecutor
            from sqlalchemy.exc import IntegrityError
            from app.models.dossier import ForensicDossier

            iso_eng = create_engine(tmp_url)
            with db_session() as s:
                ps_obj = s.query(PoliceStation).first()
                lb_obj = s.query(Lab).first()
                pol_l = s.query(Login).filter_by(user_name="pol0008").first()
                cr_pre = Crime(
                    crime_type="Test", station_id=ps_obj.station_id, date_of_crime=datetime.date(2026, 4, 1),
                    description="Pre-0011 dossier case", fir_no="FIR-PRE11-001", venue_place="V", venue_city="C", venue_state="S",
                )
                s.add(cr_pre)
                s.flush()
                rp_pre = Report(
                    crime_id=cr_pre.crime_id, lab_id=lb_obj.lab_id, file_name="pre11.bin",
                    sha256_hash="a" * 64, status="registered", current_custodian_id=pol_l.login_id,
                )
                s.add(rp_pre)
                s.flush()
                man = '{"dossier_number": "DOS-PRE11-001"}'
                dos_pre = ForensicDossier(
                    dossier_number="DOS-PRE11-001",
                    report_id=rp_pre.report_id,
                    crime_id=cr_pre.crime_id,
                    dossier_scope="SINGLE_EXHIBIT",
                    exhibit_count=1,
                    merkle_root="a" * 64,
                    generated_by_id=adm_id,
                    issuing_officer_name="adm0008",
                    manifest_version="1.0",
                    manifest_payload=man,
                    manifest_sha256=hashlib.sha256(man.encode()).hexdigest(),
                    pdf_sha256="b" * 64,
                    signing_algorithm="Ed25519",
                    signing_key_id="k1",
                    status="ACTIVE",
                )
                s.add(dos_pre)
                s.commit()

            # Step 3a: Upgrade 0008 -> 0009 with doc@gmail.com duplicate intact
            up_0009 = subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "0009_user_management_hardening"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert up_0009.returncode == 0, f"Alembic upgrade to 0009 failed: {up_0009.stderr}"

            with iso_eng.begin() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0009_user_management_hardening"
                doc_rows = conn.execute(text(
                    "SELECT l.login_id, l.user_name, l.email, l.email_legacy_duplicate, d.email_id "
                    "FROM login l JOIN doctor d ON d.login_id = l.login_id "
                    "WHERE l.user_name IN ('doctor1', 'doctor123') ORDER BY l.login_id ASC"
                )).fetchall()
                assert len(doc_rows) == 2
                assert doc_rows[0][1] == "doctor1" and doc_rows[0][2] == "doc@gmail.com" and doc_rows[0][3] is False and doc_rows[0][4] == "doc@gmail.com"
                assert doc_rows[1][1] == "doctor123" and doc_rows[1][2] == "doc@gmail.com" and doc_rows[1][3] is True and doc_rows[1][4] == "doc@gmail.com"

                # DB-level trigger + partial unique index must exist and reject new doc@gmail.com
                insp = sa_inspect(conn)
                assert insp.has_table("departments")
                login_ix = {ix["name"] for ix in insp.get_indexes("login")}
                assert "uq_login_email_ci" in login_ix

            # Direct DB-level INSERT with case/whitespace duplicate must fail with SQLSTATE 23505
            with pytest.raises(IntegrityError):
                with iso_eng.begin() as conn:
                    conn.execute(text(
                        "INSERT INTO login (user_name, password, type, status, email) "
                        "VALUES ('raw_dup_doc', 'pw', 'police', 'approved', '  DOC@GMAIL.COM ')"
                    ))
            with pytest.raises(IntegrityError):
                with iso_eng.begin() as conn:
                    conn.execute(text(
                        "INSERT INTO login (user_name, password, type, status, email) "
                        "VALUES ('raw_dup_clean', 'pw', 'police', 'approved', 'CLEAN0008@POLICE.GOV')"
                    ))

            # Both legacy doctor accounts can still authenticate cleanly post-0009
            for doc_uname in ("doctor1", "doctor123"):
                r_dl = client8.post("/api/auth/user/login", json={
                    "username": doc_uname,
                    "password": "DocPass!123",
                    "role": "doctor",
                })
                assert r_dl.status_code == 200, f"{doc_uname} login failed post-0009: {r_dl.data}"

            # Duplicate email registrations (case-insensitive & whitespace) rejected with HTTP 409
            for dup_candidate in ("doc@gmail.com", "  DOC@GMAIL.COM  ", "Clean0008@Police.Gov "):
                r_reg_dup = client8.post("/api/auth/register", json={
                    "role": "police",
                    "name": "Dup Station",
                    "organization": "Dup Station",
                    "email_id": dup_candidate,
                    "phone_no": "778",
                    "username": f"dup_{abs(hash(dup_candidate)) % 100000}",
                    "password": "StrongPass!123",
                    "confirm_password": "StrongPass!123",
                })
                assert r_reg_dup.status_code == 409, f"Duplicate candidate {dup_candidate!r} not rejected: {r_reg_dup.status_code}"

            # Conflicting email update rejected (HTTP 409), while non-email update on doctor123 succeeds (200)
            with iso_eng.begin() as conn:
                pol_id = conn.execute(text("SELECT login_id FROM login WHERE user_name = 'pol0008'")).scalar()
                doc2_id = conn.execute(text("SELECT login_id FROM login WHERE user_name = 'doctor123'")).scalar()
            r_upd_conflict = client8.patch(
                f"/api/admin/users/{pol_id}",
                headers={"Authorization": f"Bearer {adm_tok}"},
                json={"name": "PS 0008", "email_id": "  DOC@GMAIL.COM "},
            )
            assert r_upd_conflict.status_code == 409
            r_upd_doc2 = client8.patch(
                f"/api/admin/users/{doc2_id}",
                headers={"Authorization": f"Bearer {adm_tok}"},
                json={"name": "doctor sam updated", "email_id": "doc@gmail.com"},
            )
            assert r_upd_doc2.status_code == 200

            # Concurrent PostgreSQL registration race test (6 threads with mixed case/whitespace same email)
            os.environ["CIPHORA_REGISTER_RATE_LIMIT"] = "100/60"
            def _attempt_concurrent_reg(idx: int):
                c = app8.test_client()
                return c.post("/api/auth/register", json={
                    "role": "police",
                    "name": f"Race PS {idx}",
                    "organization": f"Race PS {idx}",
                    "email_id": "  RACE.CONCURRENT@Ciphora.Gov " if idx % 2 else "race.concurrent@ciphora.gov",
                    "phone_no": "880",
                    "username": f"race_user_{idx}",
                    "password": "StrongPass!123",
                    "confirm_password": "StrongPass!123",
                }).status_code

            with ThreadPoolExecutor(max_workers=6) as pool:
                race_statuses = list(pool.map(_attempt_concurrent_reg, range(6)))
            assert race_statuses.count(201) == 1, f"Expected exactly 1 winner in concurrent PG race, got {race_statuses}"
            assert race_statuses.count(409) == 5, f"Expected 5 HTTP 409 rejections, got {race_statuses}"
            with iso_eng.begin() as conn:
                race_cnt = conn.execute(text("SELECT COUNT(*) FROM login WHERE LOWER(TRIM(email)) = 'race.concurrent@ciphora.gov'")).scalar()
                assert race_cnt == 1

            # Step 3b: Upgrade 0009 -> 0010 sequentially
            up_0010 = subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "0010_custody_recovery_requests"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert up_0010.returncode == 0, f"Alembic upgrade to 0010 failed: {up_0010.stderr}"

            with iso_eng.begin() as conn:
                ver_10 = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                assert ver_10 == "0010_custody_recovery_requests"
                insp = sa_inspect(conn)
                assert insp.has_table("custody_recovery_requests")
                ix_names = {ix["name"] for ix in insp.get_indexes("custody_recovery_requests")}
                assert {
                    "ix_custody_recovery_requests_original_transfer_id",
                    "ix_custody_recovery_requests_original_transfer_code",
                    "ix_custody_recovery_requests_report_id",
                    "ix_custody_recovery_requests_requesting_officer_id",
                    "ix_custody_recovery_requests_status",
                    "ix_custody_recovery_requests_created_at",
                } <= ix_names

            # Step 3c: Upgrade 0010 -> 0011 sequentially and confirm pre-existing active dossier preserved
            up_head = subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "0011_dossier_versioning"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert up_head.returncode == 0, f"Alembic upgrade to 0011 failed: {up_head.stderr}"

            with iso_eng.begin() as conn:
                ver = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                assert ver == "0011_dossier_versioning"
                d_row = conn.execute(text(
                    "SELECT status, version, issued_at, generated_at FROM forensic_dossiers WHERE dossier_number = 'DOS-PRE11-001'"
                )).fetchone()
                assert d_row is not None
                assert d_row[0] == "ACTIVE" and d_row[1] == 1 and d_row[2] == d_row[3]

            # Insert a synthetic CustodyRecoveryRequest and verify downgrade refuses data loss
            with db_session() as s:
                hosp_obj = s.query(Hospital).first()
                ps_obj = s.query(PoliceStation).first()
                lb_obj = s.query(Lab).first()
                pol_l = s.query(Login).filter_by(user_name="pol0008").first()
                h_login = s.query(Login).filter_by(user_name="hosp0008").first()
                cr = Crime(
                    crime_type="Test", station_id=ps_obj.station_id, date_of_crime=datetime.date(2026, 4, 1),
                    description="Mig test", fir_no="FIR-0010-TEST", venue_place="V", venue_city="C", venue_state="S",
                )
                s.add(cr)
                s.flush()
                rp = Report(crime_id=cr.crime_id, lab_id=lb_obj.lab_id, file_name="x.bin", sha256_hash="e" * 64, status="registered", current_custodian_id=pol_l.login_id)
                s.add(rp)
                s.flush()
                trf = CustodyTransfer(
                    transfer_code="TRF-0010-TEST",
                    report_id=rp.report_id,
                    source_custodian_id=pol_l.login_id,
                    destination_custodian_id=h_login.login_id,
                    destination_station_id=hosp_obj.hospital_id,
                    destination_station_type="hospital",
                    initiated_by_id=pol_l.login_id,
                    token_hash="f" * 64,
                    nonce="n0010",
                    status="CANCELLED",
                    expected_sha256="e" * 64,
                    expires_at=datetime.datetime(2027, 1, 1),
                )
                s.add(trf)
                s.flush()
                rec = CustodyRecoveryRequest(
                    original_transfer_id=trf.transfer_id,
                    original_transfer_code=trf.transfer_code,
                    report_id=rp.report_id,
                    requesting_officer_id=pol_l.login_id,
                    recovery_reason="Accidental cancellation during synthetic test",
                )
                s.add(rec)
                s.flush()
                rec_id = rec.request_id

            dn_blocked = subprocess.run(
                [sys.executable, "-m", "alembic", "downgrade", "0009_user_management_hardening"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert dn_blocked.returncode != 0
            assert "refusing destructive downgrade" in (dn_blocked.stderr + dn_blocked.stdout).lower()

            # Clean empty table allows downgrade -> re-upgrade
            with iso_eng.begin() as conn:
                conn.execute(text("DELETE FROM custody_recovery_requests WHERE request_id = :rid"), {"rid": rec_id})
            dn_ok = subprocess.run(
                [sys.executable, "-m", "alembic", "downgrade", "0009_user_management_hardening"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert dn_ok.returncode == 0
            up10_again = subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "head"],
                cwd=repo_root,
                env=mig_env,
                capture_output=True,
                text=True,
            )
            assert up10_again.returncode == 0
            iso_eng.dispose()
        finally:
            if prev_env_url is not None:
                os.environ["DATABASE_URL"] = prev_env_url
            else:
                os.environ.pop("DATABASE_URL", None)
            Config.DATABASE_URL = prev_url
            Config.SQLALCHEMY_DATABASE_URI = prev_url
            Config.SECRET_KEY = prev_secret
            if prev_url:
                init_engine(prev_url)
            try:
                with admin_eng.connect() as conn:
                    conn.execute(text(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{tmp_db}' AND pid <> pg_backend_pid()"))
                    conn.execute(text(f'DROP DATABASE IF EXISTS "{tmp_db}"'))
            except Exception:
                pass
            admin_eng.dispose()
