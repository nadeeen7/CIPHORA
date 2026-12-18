"""
End-to-End & Security Tests for:
- Admin User Management & Permitted Profile Edits
- Admin Medical Officer Management & Independent Approval vs Hospital Association
- Hospital Doctor Allocation Dropdown Eligibility, Empty States, & Duplicate/Auth Checks
- Doctor Dashboard Assignment Visibility & Custody Preservation
"""

import datetime
import pytest
from werkzeug.security import generate_password_hash

from tests.conftest import make_jwt
from app.database import db_session
from app.models.case import Crime
from app.models.evidence import Report
from app.models.examination import ForensicExamination
from app.models.user import Login, Hospital, Doctor


def _setup_two_hospitals_and_doctors(seed_users):
    with db_session() as s:
        # Hospital A
        hosp_a_login = Login(user_name="hosp_a", password=generate_password_hash("Strong!123"), type="hospital", status="approved")
        s.add(hosp_a_login)
        s.flush()
        hosp_a = Hospital(name="Central Hospital A", place="A", post="A", pin=100001, district="North", state="NY", phone_no="111", email_id="ha@test", login_id=hosp_a_login.login_id)
        s.add(hosp_a)
        s.flush()

        # Hospital B (mirrors hospital1 in ciphora_db having initially 0 doctors)
        hosp_b_login = Login(user_name="hosp_b", password=generate_password_hash("Strong!123"), type="hospital", status="approved")
        s.add(hosp_b_login)
        s.flush()
        hosp_b = Hospital(name="Metro Hospital B", place="B", post="B", pin=100002, district="South", state="NY", phone_no="222", email_id="hb@test", login_id=hosp_b_login.login_id)
        s.add(hosp_b)
        s.flush()

        # Approved Doctor 1 initially attached to Hospital A
        doc1_login = Login(user_name="dr_alpha", password=generate_password_hash("Strong!123"), type="doctor", status="approved")
        s.add(doc1_login)
        s.flush()
        doc1 = Doctor(name="Dr. Alpha", qualification="MD", experience="8", department="Forensic Medicine", phone_no="333", email_id="alpha@med", login_id=doc1_login.login_id, hospital_id=hosp_a.hospital_id)
        s.add(doc1)
        s.flush()

        # Pending Doctor 2 attached to Hospital B
        doc2_login = Login(user_name="dr_pending", password=generate_password_hash("Strong!123"), type="doctor", status="pending")
        s.add(doc2_login)
        s.flush()
        doc2 = Doctor(name="Dr. Pending", qualification="MD", experience="3", department="Pathology", phone_no="444", email_id="pend@med", login_id=doc2_login.login_id, hospital_id=hosp_b.hospital_id)
        s.add(doc2)
        s.flush()

        # Deactivated Doctor 3 attached to Hospital A
        doc3_login = Login(user_name="dr_inactive", password=generate_password_hash("Strong!123"), type="doctor", status="deactivated")
        s.add(doc3_login)
        s.flush()
        doc3 = Doctor(name="Dr. Inactive", qualification="MD", experience="5", department="Toxicology", phone_no="555", email_id="inact@med", login_id=doc3_login.login_id, hospital_id=hosp_a.hospital_id)
        s.add(doc3)
        s.flush()

        # Evidence report in custody of Hospital B with an existing lab examination record
        rep = Report(
            crime_id=seed_users["crime_id"],
            lab_id=seed_users["lab_id"],
            file_name="bio_sample_test.txt",
            status="collected",
            current_custodian_id=hosp_b_login.login_id,
            sha256_hash="a" * 64,
        )
        s.add(rep)
        s.flush()

        lab_exam = ForensicExamination(
            examination_id="EX-LAB-PRESERVE-1",
            report_id=rep.report_id,
            examiner_id=seed_users["lab_login_id"],
            agency_name="Metro Lab",
            purpose="Preservation test",
            methodology="Standard",
            tool_name="Tool",
            tool_version="1.0",
            operating_system="Linux",
            input_sha256="a" * 64,
            status="COMPLETED",
        )
        s.add(lab_exam)
        s.commit()

        return {
            "hosp_a_id": hosp_a.hospital_id,
            "hosp_a_login_id": hosp_a_login.login_id,
            "hosp_b_id": hosp_b.hospital_id,
            "hosp_b_login_id": hosp_b_login.login_id,
            "doc1_id": doc1.doctor_id,
            "doc1_login_id": doc1_login.login_id,
            "doc2_id": doc2.doctor_id,
            "doc2_login_id": doc2_login.login_id,
            "doc3_id": doc3.doctor_id,
            "doc3_login_id": doc3_login.login_id,
            "report_id": rep.report_id,
        }


class TestAdminUserAndDoctorManagement:
    def test_admin_lists_users_doctors_details_and_profile_edits(self, client, seed_users):
        ctx = _setup_two_hospitals_and_doctors(seed_users)
        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")
        police_tok = make_jwt(seed_users["police_login_id"], "police", "officer_smith")

        # 1. Admin lists all users cleanly without password exposure
        res = client.get("/api/admin/users?role=doctor", headers={"Authorization": f"Bearer {admin_tok}"})
        assert res.status_code == 200
        users = res.get_json()["users"]
        assert len(users) == 3
        for u in users:
            assert "password" not in u
            assert u["type"] == "doctor"

        # 2. Medical Officers endpoint computes honest eligibility
        doc_res = client.get("/api/admin/doctors", headers={"Authorization": f"Bearer {admin_tok}"})
        assert doc_res.status_code == 200
        docs_by_id = {d["doctor_id"]: d for d in doc_res.get_json()["doctors"]}
        assert docs_by_id[ctx["doc1_id"]]["eligible_for_allocation"] is True
        assert docs_by_id[ctx["doc2_id"]]["eligible_for_allocation"] is False
        assert "approval" in docs_by_id[ctx["doc2_id"]]["ineligibility_reason"].lower()
        assert docs_by_id[ctx["doc3_id"]]["eligible_for_allocation"] is False

        # 3. User Details returns eligibility + audit trail safely
        det_res = client.get(f"/api/admin/users/{ctx['doc1_login_id']}/details", headers={"Authorization": f"Bearer {admin_tok}"})
        assert det_res.status_code == 200
        assert det_res.get_json()["eligibility"]["eligible"] is True

        # 4. Permitted profile edit succeeds for admin & blocked for non-admin
        forbidden_edit = client.patch(
            f"/api/admin/users/{ctx['doc1_login_id']}",
            headers={"Authorization": f"Bearer {police_tok}"},
            json={"name": "Unauthorized Change"},
        )
        assert forbidden_edit.status_code == 403

        ok_edit = client.patch(
            f"/api/admin/users/{ctx['doc1_login_id']}",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"name": "Dr. Alpha Updated", "department": "Clinical Forensics"},
        )
        assert ok_edit.status_code == 200

        # 5. Real organizations directory reflects live DB hospitals
        org_res = client.get("/api/admin/organizations", headers={"Authorization": f"Bearer {admin_tok}"})
        assert org_res.status_code == 200
        hosp_names = {h["name"] for h in org_res.get_json()["hospitals"]}
        assert "Central Hospital A" in hosp_names
        assert "Metro Hospital B" in hosp_names

    def test_hospital_association_is_independent_of_approval_and_fixes_dropdown(self, client, seed_users):
        ctx = _setup_two_hospitals_and_doctors(seed_users)
        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")
        hosp_a_tok = make_jwt(ctx["hosp_a_login_id"], "hospital", "hosp_a")
        hosp_b_tok = make_jwt(ctx["hosp_b_login_id"], "hospital", "hosp_b")

        # Initially: Hospital B has only pending doctor doc2 -> empty dropdown + AWAITING_APPROVAL explanation
        b_docs_before = client.get("/api/hospital/doctors", headers={"Authorization": f"Bearer {hosp_b_tok}"})
        assert b_docs_before.status_code == 200
        b_data = b_docs_before.get_json()
        assert b_data["doctors"] == []
        assert b_data["eligibility"]["empty_reason_code"] == "AWAITING_APPROVAL"

        # Hospital A sees ONLY doc1 (doc3 deactivated excluded, doc2 in Hospital B excluded)
        a_docs = client.get("/api/hospital/doctors", headers={"Authorization": f"Bearer {hosp_a_tok}"}).get_json()
        assert [d["doctor_id"] for d in a_docs["doctors"]] == [ctx["doc1_id"]]

        # Associating pending doc2 to Hospital A must NOT auto-approve doc2
        assoc_pend = client.post(
            f"/api/admin/doctors/{ctx['doc2_id']}/associate-hospital",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"hospital_id": ctx["hosp_a_id"]},
        )
        assert assoc_pend.status_code == 200
        with db_session() as s:
            d2_login = s.query(Login).filter_by(login_id=ctx["doc2_login_id"]).first()
            assert d2_login.status == "pending"

        # Now associate approved doc1 with Hospital B -> appears in Hospital B dropdown immediately
        assoc_ok = client.post(
            f"/api/admin/doctors/{ctx['doc1_id']}/associate-hospital",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"hospital_id": ctx["hosp_b_id"]},
        )
        assert assoc_ok.status_code == 200

        b_docs_after = client.get("/api/hospital/doctors", headers={"Authorization": f"Bearer {hosp_b_tok}"}).get_json()
        assert [d["doctor_id"] for d in b_docs_after["doctors"]] == [ctx["doc1_id"]]
        assert b_docs_after["eligibility"]["empty_reason_code"] == "OK"

        # Non-admin cannot associate doctors
        unauth_assoc = client.post(
            f"/api/admin/doctors/{ctx['doc1_id']}/associate-hospital",
            headers={"Authorization": f"Bearer {hosp_b_tok}"},
            json={"hospital_id": ctx["hosp_b_id"]},
        )
        assert unauth_assoc.status_code == 403


class TestHospitalAllocationAndDoctorVisibility:
    def test_allocation_flow_security_and_custody_preservation(self, client, seed_users):
        ctx = _setup_two_hospitals_and_doctors(seed_users)
        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")
        hosp_b_tok = make_jwt(ctx["hosp_b_login_id"], "hospital", "hosp_b")
        doc1_tok = make_jwt(ctx["doc1_login_id"], "doctor", "dr_alpha")
        doc2_tok = make_jwt(ctx["doc2_login_id"], "doctor", "dr_pending")

        # Pending doctor cannot be allocated
        bad_pending = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_b_tok}"},
            json={"report_id": ctx["report_id"], "doctor_id": ctx["doc2_id"]},
        )
        assert bad_pending.status_code == 400

        # Doctor from another hospital (doc1 currently at Hospital A) rejected by Hospital B
        bad_cross_hosp = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_b_tok}"},
            json={"report_id": ctx["report_id"], "doctor_id": ctx["doc1_id"]},
        )
        assert bad_cross_hosp.status_code == 404

        # Doctor cannot self-allocate
        bad_self = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {doc1_tok}"},
            json={"report_id": ctx["report_id"], "doctor_id": ctx["doc1_id"]},
        )
        assert bad_self.status_code == 403

        # Associate doc1 to Hospital B cleanly
        assert client.post(
            f"/api/admin/doctors/{ctx['doc1_id']}/associate-hospital",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"hospital_id": ctx["hosp_b_id"]},
        ).status_code == 200

        # Valid allocation by Hospital B succeeds
        alloc_res = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_b_tok}"},
            json={
                "report_id": ctx["report_id"],
                "doctor_id": ctx["doc1_id"],
                "examination_type": "Clinical Injury Examination",
                "instructions": "Document forensic observations.",
            },
        )
        assert alloc_res.status_code == 201
        alloc_id = alloc_res.get_json()["allocated_report_id"]

        # Duplicate allocation rejected with 409
        dup_res = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_b_tok}"},
            json={"report_id": ctx["report_id"], "doctor_id": ctx["doc1_id"]},
        )
        assert dup_res.status_code == 409

        # Custody status, current_custodian_id, SHA-256 hash, and lab exam remain untouched
        with db_session() as s:
            rep = s.query(Report).filter_by(report_id=ctx["report_id"]).first()
            assert rep.current_custodian_id == ctx["hosp_b_login_id"]
            assert rep.status == "collected"
            assert rep.sha256_hash == "a" * 64
            lab_ex = s.query(ForensicExamination).filter_by(examination_id="EX-LAB-PRESERVE-1").first()
            assert lab_ex.status == "COMPLETED"

        # Assigned order appears in Doctor Dashboard & Assignments list
        doc_dash = client.get("/api/doctor/dashboard", headers={"Authorization": f"Bearer {doc1_tok}"})
        assert doc_dash.status_code == 200
        doc_asgs = client.get("/api/doctor/assignments", headers={"Authorization": f"Bearer {doc1_tok}"})
        assert doc_asgs.status_code == 200
        assert any(a["allocated_report_id"] == alloc_id for a in doc_asgs.get_json()["assignments"])

        # Another doctor cannot access doc1's assignment
        unauth_doc = client.get(f"/api/doctor/assignments/{alloc_id}", headers={"Authorization": f"Bearer {doc2_tok}"})
        assert unauth_doc.status_code in (403, 404)

    def test_public_registration_hospitals_directory_and_association(self, client, seed_users):
        ctx = _setup_two_hospitals_and_doctors(seed_users)
        h_res = client.get("/api/auth/hospitals")
        assert h_res.status_code == 200
        assert any(h["hospital_id"] == ctx["hosp_b_id"] for h in h_res.get_json()["hospitals"])

        reg_res = client.post(
            "/api/auth/register",
            json={
                "role": "doctor",
                "name": "Dr. Reg Chosen",
                "email_id": "reg@med.test",
                "phone_no": "9998887777",
                "username": "dr_reg_chosen",
                "password": "Password123!",
                "confirm_password": "Password123!",
                "hospital_id": ctx["hosp_b_id"],
            },
        )
        assert reg_res.status_code == 201
        with db_session() as s:
            l_row = s.query(Login).filter_by(user_name="dr_reg_chosen").first()
            assert l_row.status == "pending"
            d_row = s.query(Doctor).filter_by(login_id=l_row.login_id).first()
            assert d_row.hospital_id == ctx["hosp_b_id"]

    def test_rejected_and_temporarily_locked_doctors_excluded_from_hospital_allocation(self, client, seed_users):
        """Enforces Section 6 rules: rejected and temporarily locked doctors never appear or allocate."""
        from datetime import datetime, timedelta, timezone
        ctx = _setup_two_hospitals_and_doctors(seed_users)
        hosp_a_tok = make_jwt(ctx["hosp_a_login_id"], "hospital", "hosp_a")
        admin_tok = make_jwt(seed_users["approved_admin_id"], "admin", "approvedadmin")

        with db_session() as s:
            rej_l = Login(user_name="dr_rejected", password=generate_password_hash("Strong!123"), type="doctor", status="rejected")
            s.add(rej_l)
            s.flush()
            rej_d = Doctor(name="Dr. Rejected", qualification="MD", experience="2", department="Forensic Medicine", phone_no="101", email_id="rej@med.test", login_id=rej_l.login_id, hospital_id=ctx["hosp_a_id"])
            s.add(rej_d)

            locked_l = Login(
                user_name="dr_locked",
                password=generate_password_hash("Strong!123"),
                type="doctor",
                status="approved",
                locked_until=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=30),
            )
            s.add(locked_l)
            s.flush()
            locked_d = Doctor(name="Dr. Locked", qualification="MD", experience="4", department="Forensic Medicine", phone_no="102", email_id="lock@med.test", login_id=locked_l.login_id, hospital_id=ctx["hosp_a_id"])
            s.add(locked_d)
            s.commit()
            rej_id = rej_d.doctor_id
            locked_id = locked_d.doctor_id

        # Only doc1 (approved & active/unlocked at Hospital A) appears in /api/hospital/doctors
        h_res = client.get("/api/hospital/doctors", headers={"Authorization": f"Bearer {hosp_a_tok}"})
        assert h_res.status_code == 200
        returned_ids = [d["doctor_id"] for d in h_res.get_json()["doctors"]]
        assert ctx["doc1_id"] in returned_ids
        assert rej_id not in returned_ids
        assert locked_id not in returned_ids

        # Admin /api/admin/doctors marks locked doctor as ineligible too
        adm_res = client.get("/api/admin/doctors", headers={"Authorization": f"Bearer {admin_tok}"})
        assert adm_res.status_code == 200
        adm_map = {d["doctor_id"]: d for d in adm_res.get_json()["doctors"]}
        assert adm_map[locked_id]["eligible_for_allocation"] is False
        assert adm_map[rej_id]["eligible_for_allocation"] is False

        # Direct allocation attempt to rejected or temporarily locked doctor fails with 400
        # First attach a report to Hospital A
        with db_session() as s:
            r_a = Report(
                crime_id=seed_users["crime_id"],
                lab_id=seed_users["lab_id"],
                file_name="hosp_a_lock_test.txt",
                status="collected",
                current_custodian_id=ctx["hosp_a_login_id"],
                sha256_hash="b" * 64,
            )
            s.add(r_a)
            s.commit()
            rep_a_id = r_a.report_id

        res_rej = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_a_tok}"},
            json={"report_id": rep_a_id, "doctor_id": rej_id},
        )
        assert res_rej.status_code == 400

        res_lock = client.post(
            "/api/hospital/allocate-doctor",
            headers={"Authorization": f"Bearer {hosp_a_tok}"},
            json={"report_id": rep_a_id, "doctor_id": locked_id},
        )
        assert res_lock.status_code == 400
        assert "locked" in res_lock.get_json()["error"].lower()
