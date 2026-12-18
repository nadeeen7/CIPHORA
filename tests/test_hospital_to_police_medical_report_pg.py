"""
Isolated PostgreSQL End-to-End Integration & Security Tests for:
1. Hospital -> Police Medical Report Forwarding (review, authorized FIR recipient scoping,
   confirmation, duplicate & race prevention, forwarding history)
2. Police Received Medical Reports (list, view detail, mark as received, review findings,
   authorized PDF copy download, immutable Doctor findings & signature preservation)
3. Activity History & Custody Continuity 6-event separation without physical custody transfer
4. Removal of Court Dossier access from Police role (HTTP 403 + SECURITY audit)
5. Preservation of Admin Court Dossier issuance/verification/download and Public Verification Portal.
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
from app.models.evidence import Report
from app.models.user import Doctor, Hospital, Lab, Login, PoliceStation
from app.services.dossier_signer import DEFAULT_KEY_ID, DossierSigner, PublicKeyRegistry
from app.services.kms import get_kms_provider
from app.services.password_policy import hash_password_secure


def _login_headers(client, username: str, password: str, role: str, admin: bool = False):
    url = "/api/auth/admin/login" if admin else "/api/auth/user/login"
    payload = {"username": username, "password": password}
    if not admin:
        payload["role"] = role
    res = client.post(url, json=payload)
    assert res.status_code == 200, f"Login failed for {username}: {res.get_json()}"
    data = res.get_json()
    token = data.get("token") or data.get("access_token")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def isolated_pg_h2p_env():
    base_url = Config.SQLALCHEMY_DATABASE_URI
    if not base_url or not str(base_url).startswith("postgresql"):
        pytest.skip("PostgreSQL URL not configured")

    parsed = urlparse(base_url)
    admin_url = urlunparse(parsed._replace(path="/postgres"))
    tmp_db = f"ciphora_test_h2p_{uuid.uuid4().hex[:8]}"
    tmp_url = urlunparse(parsed._replace(path=f"/{tmp_db}"))

    admin_eng = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{tmp_db}"'))
    except Exception as exc:
        pytest.skip(f"Unable to create isolated PostgreSQL test DB: {exc}")

    prev_url = Config.DATABASE_URL
    prev_sqla = Config.SQLALCHEMY_DATABASE_URI
    prev_env_url = os.environ.get("DATABASE_URL")
    prev_secret = Config.SECRET_KEY
    prev_qr_secret = os.environ.get("CIPHORA_QR_SECRET_KEY")
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    mig_env = {**os.environ, "DATABASE_URL": tmp_url}

    upload_dir = os.path.join(repo_root, "tmp_test_uploads_" + tmp_db)
    os.makedirs(upload_dir, exist_ok=True)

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
        os.environ["CIPHORA_QR_SECRET_KEY"] = "ciphora-test-qr-secret-key-2026-h2p"
        Config.DATABASE_URL = tmp_url
        Config.SQLALCHEMY_DATABASE_URI = tmp_url
        Config.SECRET_KEY = "ciphora-isolated-pg-h2p-secret-key"
        init_engine(tmp_url)
        Base.metadata.create_all(bind=get_engine(), checkfirst=True)

        # Provision ephemeral Ed25519 KMS public key cleanly in isolated DB
        kms = get_kms_provider(force_new=True)
        pub_rec = kms.get_public_key(DEFAULT_KEY_ID)
        PublicKeyRegistry.register_public_key(key_id=DEFAULT_KEY_ID, public_key_material=pub_rec.public_key_bytes)

        app = create_app()
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = Config.SECRET_KEY
        app.config["UPLOAD_FOLDER"] = upload_dir
        client = app.test_client()

        pw = hash_password_secure("TestPass!123")
        ev_file_1 = "h2p_blood_sample_1.txt"
        ev_path_1 = os.path.join(upload_dir, ev_file_1)
        with open(ev_path_1, "wb") as f:
            f.write(b"Synthetic Forensic Biological Baseline Sample Content v1\n")
        import hashlib
        sha1 = hashlib.sha256(open(ev_path_1, "rb").read()).hexdigest()

        ev_file_2 = "h2p_tissue_sample_2.txt"
        ev_path_2 = os.path.join(upload_dir, ev_file_2)
        with open(ev_path_2, "wb") as f:
            f.write(b"Synthetic Forensic Tissue Baseline Sample Content v2\n")
        sha2 = hashlib.sha256(open(ev_path_2, "rb").read()).hexdigest()

        with db_session() as s:
            adm_l = Login(user_name="adm_h2p", password=pw, type="admin", status="approved")
            pa_l = Login(user_name="pol_a_h2p", password=pw, type="police", status="approved")
            pb_l = Login(user_name="pol_b_h2p", password=pw, type="police", status="approved")
            ha_l = Login(user_name="hosp_a_h2p", password=pw, type="hospital", status="approved")
            hb_l = Login(user_name="hosp_b_h2p", password=pw, type="hospital", status="approved")
            lab_l = Login(user_name="lab_a_h2p", password=pw, type="lab", status="approved")
            da_l = Login(user_name="doc_a_h2p", password=pw, type="doctor", status="approved")
            s.add_all([adm_l, pa_l, pb_l, ha_l, hb_l, lab_l, da_l])
            s.flush()

            psa = PoliceStation(
                station_name="Alpha Precinct Station",
                department="CID Forensics",
                district="North",
                phone_no="101",
                email_id="pa_h2p@test.local",
                login_id=pa_l.login_id,
            )
            psb = PoliceStation(
                station_name="Beta Unrelated Station",
                department="General",
                district="South",
                phone_no="102",
                email_id="pb_h2p@test.local",
                login_id=pb_l.login_id,
            )
            ha = Hospital(
                name="Alpha Forensic Hospital",
                department="Medico-Legal Wing",
                district="North",
                phone_no="201",
                email_id="ha_h2p@test.local",
                login_id=ha_l.login_id,
            )
            hb = Hospital(
                name="Beta Rival Hospital",
                department="Clinical Wing",
                district="South",
                phone_no="202",
                email_id="hb_h2p@test.local",
                login_id=hb_l.login_id,
            )
            s.add_all([psa, psb, ha, hb])
            s.flush()

            lab_a = Lab(
                name="Alpha Lab",
                department="Pathology",
                phone_no="301",
                email_id="lab_h2p@test.local",
                login_id=lab_l.login_id,
                hospital_id=ha.hospital_id,
            )
            s.add(lab_a)
            s.flush()

            da = Doctor(
                name="Dr. Asha Nair",
                department="Forensic Medicine",
                qualification="MD Forensic",
                phone_no="401",
                email_id="da_h2p@test.local",
                login_id=da_l.login_id,
                hospital_id=ha.hospital_id,
            )
            s.add(da)
            s.flush()

            crime_a = Crime(
                fir_no="FIR-H2P-2026-1001",
                crime_type="Aggravated Assault Investigation",
                date_of_crime="2026-12-15",
                description="Hospital-to-Police medical report forwarding verification",
                venue_place="Main Junction",
                venue_city="Kochi",
                venue_state="Kerala",
                station_id=psa.station_id,
            )
            s.add(crime_a)
            s.flush()

            rep1 = Report(
                crime_id=crime_a.crime_id,
                lab_id=lab_a.lab_id,
                file_name=ev_file_1,
                sha256_hash=sha1,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            rep2 = Report(
                crime_id=crime_a.crime_id,
                lab_id=lab_a.lab_id,
                file_name=ev_file_2,
                sha256_hash=sha2,
                status="registered",
                current_custodian_id=ha_l.login_id,
            )
            s.add_all([rep1, rep2])
            s.flush()

            seed = {
                "adm_login_id": adm_l.login_id,
                "pa_login_id": pa_l.login_id,
                "pb_login_id": pb_l.login_id,
                "ha_login_id": ha_l.login_id,
                "hb_login_id": hb_l.login_id,
                "da_login_id": da_l.login_id,
                "psa_id": psa.station_id,
                "psb_id": psb.station_id,
                "ha_id": ha.hospital_id,
                "da_id": da.doctor_id,
                "crime_id": crime_a.crime_id,
                "report_id_1": rep1.report_id,
                "report_id_2": rep2.report_id,
            }

        yield {"app": app, "client": client, "tmp_url": tmp_url, "seed": seed}
    finally:
        import shutil
        shutil.rmtree(upload_dir, ignore_errors=True)
        if prev_env_url is not None:
            os.environ["DATABASE_URL"] = prev_env_url
        else:
            os.environ.pop("DATABASE_URL", None)
        if prev_qr_secret is not None:
            os.environ["CIPHORA_QR_SECRET_KEY"] = prev_qr_secret
        else:
            os.environ.pop("CIPHORA_QR_SECRET_KEY", None)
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


def _run_doctor_to_submit(client, ha_hdr, da_hdr, report_id, doctor_id):
    al = client.post(
        "/api/hospital/allocate-doctor",
        json={"report_id": report_id, "doctor_id": doctor_id},
        headers=ha_hdr,
    )
    assert al.status_code == 201, al.get_json()
    alloc_id = al.get_json()["allocated_report_id"]

    assert client.post(f"/api/doctor/assignments/{alloc_id}/accept", headers=da_hdr).status_code == 200
    st = client.post(f"/api/doctor/assignments/{alloc_id}/start", headers=da_hdr)
    assert st.status_code == 200
    exam_id = st.get_json()["examination_id"]

    findings_text = "Original immutable injury findings: 3.8cm forearm contusion."
    conclusions_text = "Consistent with blunt trauma impact baseline."
    assert (
        client.post(
            f"/api/doctor/examinations/{exam_id}/save-draft",
            json={"examination_findings": findings_text, "conclusions": conclusions_text},
            headers=da_hdr,
        ).status_code
        == 200
    )
    assert client.post(f"/api/doctor/examinations/{exam_id}/verify", headers=da_hdr).status_code == 200
    assert client.post(f"/api/doctor/reports/{exam_id}/finalize", headers=da_hdr).status_code == 200
    assert client.post(f"/api/doctor/reports/{exam_id}/sign", headers=da_hdr).status_code == 200
    sub = client.post(f"/api/doctor/reports/{exam_id}/submit", headers=da_hdr)
    assert sub.status_code == 200, sub.get_json()
    return alloc_id, exam_id, findings_text


def test_hospital_to_police_medical_report_workflow_and_security(isolated_pg_h2p_env):
    app = isolated_pg_h2p_env["app"]
    client = isolated_pg_h2p_env["client"]
    tmp_url = isolated_pg_h2p_env["tmp_url"]
    seed = isolated_pg_h2p_env["seed"]

    adm_hdr = _login_headers(client, "adm_h2p", "TestPass!123", "admin", admin=True)
    pa_hdr = _login_headers(client, "pol_a_h2p", "TestPass!123", "police")
    pb_hdr = _login_headers(client, "pol_b_h2p", "TestPass!123", "police")
    ha_hdr = _login_headers(client, "hosp_a_h2p", "TestPass!123", "hospital")
    hb_hdr = _login_headers(client, "hosp_b_h2p", "TestPass!123", "hospital")
    da_hdr = _login_headers(client, "doc_a_h2p", "TestPass!123", "doctor")

    rep1 = seed["report_id_1"]
    rep2 = seed["report_id_2"]

    # 1. Doctor completes & submits report on rep1
    alloc_id_1, exam_id_1, orig_findings = _run_doctor_to_submit(
        client, ha_hdr, da_hdr, rep1, seed["da_id"]
    )

    # 2. Cannot forward before Hospital reviews & acknowledges
    unreviewed_fwd = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={"station_id": seed["psa_id"], "remarks": "Attempt prior to ack", "confirmed": True},
        headers=ha_hdr,
    )
    assert unreviewed_fwd.status_code == 409
    assert unreviewed_fwd.get_json()["error_code"] == "HOSPITAL_REVIEW_REQUIRED"

    # 3. Hospital Acknowledges report
    ack = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/review",
        json={"decision": "ACKNOWLEDGED", "comments": "Verified & approved for Police dispatch."},
        headers=ha_hdr,
    )
    assert ack.status_code == 200

    # 4. Authorized Police Recipients scoped strictly to FIR owning station (Alpha ONLY, never Beta)
    recips = client.get(f"/api/hospital/examinations/{alloc_id_1}/police-recipients", headers=ha_hdr)
    assert recips.status_code == 200
    recip_ids = [r["station_id"] for r in recips.get_json()["recipients"]]
    assert recip_ids == [seed["psa_id"]]
    assert seed["psb_id"] not in recip_ids

    # 5. Hospital Beta blocked (403) from querying or forwarding Hospital Alpha's order
    assert client.get(f"/api/hospital/examinations/{alloc_id_1}/police-recipients", headers=hb_hdr).status_code == 403
    assert client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={"station_id": seed["psa_id"], "confirmed": True},
        headers=hb_hdr,
    ).status_code == 403

    # 6. Hospital Alpha blocked (403) from forwarding to unrelated Police Station Beta
    bad_recip = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={"station_id": seed["psb_id"], "remarks": "Wrong precinct", "confirmed": True},
        headers=ha_hdr,
    )
    assert bad_recip.status_code == 403
    assert bad_recip.get_json()["error_code"] == "UNAUTHORIZED_POLICE_RECIPIENT"

    # 7. Forwarding without explicit confirmation blocked (400)
    unconfirmed = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={"station_id": seed["psa_id"], "confirmed": False},
        headers=ha_hdr,
    )
    assert unconfirmed.status_code == 400

    # 8. Valid Forward to Police Station Alpha -> 200 & persists in PG
    fwd = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={
            "station_id": seed["psa_id"],
            "remarks": "Forwarding signed MLC report for FIR investigation.",
            "confirmed": True,
        },
        headers=ha_hdr,
    )
    assert fwd.status_code == 200, fwd.get_json()
    fwd_json = fwd.get_json()
    assert fwd_json["police_forwarding"]["status"] == "FORWARDED"
    assert fwd_json["police_forwarding"]["station_id"] == seed["psa_id"]
    assert fwd_json["police_receipt"]["status"] == "PENDING_RECEIPT"
    assert len(fwd_json["forwarding_history"]) == 1

    # 9. Duplicate forwarding attempt blocked (409 ALREADY_FORWARDED)
    dup_fwd = client.post(
        f"/api/hospital/examinations/{alloc_id_1}/forward",
        json={"station_id": seed["psa_id"], "remarks": "Duplicate", "confirmed": True},
        headers=ha_hdr,
    )
    assert dup_fwd.status_code == 409
    assert dup_fwd.get_json()["error_code"] == "ALREADY_FORWARDED"

    # 10. Concurrent Forwarding Race Guard on rep2 -> Strictly [200, 409]
    alloc_id_2, _, _ = _run_doctor_to_submit(client, ha_hdr, da_hdr, rep2, seed["da_id"])
    assert client.post(
        f"/api/hospital/examinations/{alloc_id_2}/review",
        json={"decision": "ACKNOWLEDGED"},
        headers=ha_hdr,
    ).status_code == 200

    def _race_forward():
        c = app.test_client()
        return c.post(
            f"/api/hospital/examinations/{alloc_id_2}/forward",
            json={"station_id": seed["psa_id"], "remarks": "Race test", "confirmed": True},
            headers=ha_hdr,
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1 = pool.submit(_race_forward)
        r2 = pool.submit(_race_forward)
        assert sorted([r1.result(), r2.result()]) == [200, 409]

    # 11. Police IDOR / BOLA & Unauthorized Role Enforcement
    assert client.get("/api/police/medical-reports", headers=ha_hdr).status_code == 403
    assert client.get("/api/police/medical-reports", headers=da_hdr).status_code == 403
    assert client.get("/api/police/medical-reports").status_code == 401

    # Station Beta sees zero reports and cannot read/receive/review/download Alpha's report
    pb_list = client.get("/api/police/medical-reports", headers=pb_hdr)
    assert pb_list.status_code == 200
    assert pb_list.get_json()["reports"] == []
    assert client.get(f"/api/police/medical-reports/{alloc_id_1}", headers=pb_hdr).status_code == 403
    assert client.post(f"/api/police/medical-reports/{alloc_id_1}/receive", headers=pb_hdr).status_code == 403
    assert client.post(f"/api/police/medical-reports/{alloc_id_1}/review", json={"review_notes": "Hijack"}, headers=pb_hdr).status_code == 403
    assert client.get(f"/api/police/medical-reports/{alloc_id_1}/download", headers=pb_hdr).status_code == 403

    # 12. Police Station Alpha Receives -> Reviews -> Downloads Official PDF Copy
    pa_list = client.get("/api/police/medical-reports", headers=pa_hdr)
    assert pa_list.status_code == 200
    items = pa_list.get_json()["reports"]
    item_1 = next(r for r in items if r["allocated_report_id"] == alloc_id_1)
    assert item_1["receipt_status"] == "PENDING_RECEIPT"
    assert item_1["fir_no"] == "FIR-H2P-2026-1001"
    assert item_1["is_signed"] is True

    # Review before receipt fails cleanly (400)
    assert client.post(
        f"/api/police/medical-reports/{alloc_id_1}/review",
        json={"review_notes": "Premature review"},
        headers=pa_hdr,
    ).status_code == 400

    # Mark as Received
    rec_res = client.post(f"/api/police/medical-reports/{alloc_id_1}/receive", headers=pa_hdr)
    assert rec_res.status_code == 200
    assert rec_res.get_json()["report"]["receipt_status"] == "RECEIVED"
    # Duplicate receive blocked
    assert client.post(f"/api/police/medical-reports/{alloc_id_1}/receive", headers=pa_hdr).status_code == 409

    # Police Reviews Findings (preserving original immutable clinical findings & signature)
    rev_res = client.post(
        f"/api/police/medical-reports/{alloc_id_1}/review",
        json={"review_notes": "Reviewed injury timeline against witness statement."},
        headers=pa_hdr,
    )
    assert rev_res.status_code == 200
    rev_rep = rev_res.get_json()["report"]
    assert rev_rep["receipt_status"] == "REVIEWED"
    assert len(rev_rep["forwarding_history"]) == 3  # FORWARDED, RECEIVED, REVIEWED
    assert rev_rep["findings_data"]["examination_findings"] == orig_findings

    # Download Official PDF Copy
    dl_pdf = client.get(f"/api/police/medical-reports/{alloc_id_1}/download?format=pdf", headers=pa_hdr)
    assert dl_pdf.status_code == 200
    assert dl_pdf.mimetype == "application/pdf"
    assert dl_pdf.data.startswith(b"%PDF-")

    # 13. Activity History & Continuity Timeline Separation + Zero Physical Custody Change
    cont_res = client.get(f"/api/continuity/timeline/{rep1}", headers=pa_hdr)
    assert cont_res.status_code == 200
    action_types = {e["action_type"] for e in cont_res.get_json()["timeline"]}
    for expected_evt in (
        "MEDICAL_REPORT_SUBMITTED",
        "HOSPITAL_REPORT_RECEIVED",
        "HOSPITAL_ACKNOWLEDGED",
        "MEDICAL_REPORT_FORWARDED",
        "MEDICAL_REPORT_RECEIVED",
        "MEDICAL_REPORT_REVIEWED",
    ):
        assert expected_evt in action_types, f"Missing continuity event {expected_evt} in {action_types}"

    pg_eng = create_engine(tmp_url)
    with pg_eng.connect() as conn:
        cust_id = conn.execute(text("SELECT current_custodian_id FROM report WHERE report_id = :r"), {"r": rep1}).scalar()
        assert cust_id == seed["ha_login_id"], "Forwarding must NOT alter physical custody ownership"
        trf_cnt = conn.execute(text("SELECT COUNT(*) FROM custody_transfers WHERE report_id = :r"), {"r": rep1}).scalar()
        assert trf_cnt == 0

        exam_db = conn.execute(
            text("SELECT findings, signature_hex FROM forensic_examinations WHERE examination_id = :e"),
            {"e": exam_id_1},
        ).mappings().one()
        assert exam_db["findings"] == orig_findings
        assert exam_db["signature_hex"] is not None

        from app.services.audit_service import classify_audit_action
        sec_actions = conn.execute(
            text("SELECT action FROM audit_logs WHERE action LIKE '%Unauthorized%' OR action LIKE '%Blocked%'")
        ).scalars().all()
        assert len(sec_actions) >= 4
        assert all(classify_audit_action(a)[0] == "SECURITY" for a in sec_actions)

    # 14. Admin Issues Court Dossier & Public Verification Succeeds, While Police Is Blocked (403)
    assert client.get("/api/evidence/dossiers", headers=pa_hdr).status_code == 403
    assert client.get("/api/evidence/dossiers/eligible-cases", headers=pa_hdr).status_code == 403
    assert client.post(f"/api/evidence/{rep1}/dossier/issue", headers=pa_hdr).status_code == 403
    assert client.post(f"/api/evidence/cases/{seed['crime_id']}/dossier/issue", json={"report_ids": [rep1]}, headers=pa_hdr).status_code == 403
    assert client.get(f"/api/evidence/{rep1}/dossier", headers=pa_hdr).status_code == 403

    # Admin workflow continues working seamlessly
    elig_adm = client.get("/api/evidence/dossiers/eligible-cases", headers=adm_hdr)
    assert elig_adm.status_code == 200
    iss_adm = client.post(
        f"/api/evidence/cases/{seed['crime_id']}/dossier/issue",
        json={"report_ids": [rep1, rep2]},
        headers=adm_hdr,
    )
    assert iss_adm.status_code == 201, iss_adm.get_json()
    d_id = iss_adm.get_json()["dossier_id"]
    d_num = iss_adm.get_json()["dossier_number"]

    # Police still blocked even when requesting specific Admin-issued dossier directly
    assert client.get(f"/api/evidence/dossiers/{d_id}", headers=pa_hdr).status_code == 403
    assert client.get(f"/api/evidence/dossiers/{d_id}/download", headers=pa_hdr).status_code == 403
    assert client.post(f"/api/evidence/dossiers/{d_id}/revoke", json={"reason": "No access"}, headers=pa_hdr).status_code == 403

    # Admin Download & Public 5-Plane Verification succeed cleanly
    adm_dl = client.get(f"/api/evidence/dossiers/{d_id}/download", headers=adm_hdr)
    assert adm_dl.status_code == 200
    assert adm_dl.data.startswith(b"%PDF-")

    from unittest.mock import patch
    from app.blockchain import BlockchainHelper
    with patch.object(BlockchainHelper, "is_connected", return_value=False), \
         patch.object(BlockchainHelper, "verify_evidence_on_chain", return_value={"connected": False, "anchored": False, "matched": False, "status": "offline"}):
        pub_ver = client.get(f"/api/public/dossiers/{d_num}/verify")
        assert pub_ver.status_code == 200, pub_ver.get_json()
        pub_json = pub_ver.get_json()
        assert pub_json["verification_summary"]["overall_authentic"] is True
        cert_res = client.get(f"/api/public/dossiers/{d_num}/certificate")
        assert cert_res.status_code == 200
        assert cert_res.data.startswith(b"%PDF-")
