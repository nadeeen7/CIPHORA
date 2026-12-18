"""
Regression & Integration Test Suite for CIPHORA Cancelled Custody Transfer Recovery Workflow:
1. Police requests recovery of a cancelled transfer.
2. Admin sees the recovery request in list and metrics.
3. Unauthorized users cannot approve the request.
4. Admin approves the request with pre-flight verification and notes.
5. Police can initiate a new transfer after approval.
6. Original cancelled transfer remains CANCELLED (never mutated to PENDING).
7. New transfer receives a unique ID and single-use cryptographic token.
8. Receiving agency can acknowledge the new transfer.
9. Admin rejects a recovery request with mandatory reason.
10. Rejected requests cannot initiate replacement transfers.
11. Duplicate active handshakes and duplicate recovery requests are prevented.
12. Original evidence and SHA-256 baseline remain unchanged.
13. Complete historical custody and audit records remain intact.
14. EV-0050 cancelled transfer is excluded from active handshake checks in /api/police/evidence.
"""

import os
import hashlib
import json
import pytest
from datetime import datetime, timedelta, timezone

from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Hospital, Crime, Report,
    ChainOfCustody, CustodyTransfer, CustodyRecoveryRequest, AuditLog
)
from app.services.custody_handshake import CustodyHandshakeService
from app.services.custody_recovery import CustodyRecoveryService
from tests.conftest import make_jwt


@pytest.fixture
def recovery_test_setup(app, seed_users):
    """
    Sets up an evidence report, authentic physical file, and creates a cancelled transfer.
    """
    upload_dir = app.config['UPLOAD_FOLDER']
    os.makedirs(upload_dir, exist_ok=True)

    with db_session() as session:
        police_id = seed_users['police_login_id']
        lab_id = seed_users['lab_id']
        lab_login_id = seed_users['lab_login_id']
        crime_id = seed_users['crime_id']

        # Exhibit: EV-0050 (Blood-Stained Shirt)
        evidence_content = b"EVIDENCE_EXHIBIT_EV0050_BLOOD_STAINED_SHIRT_CIPHORA"
        evidence_hash = hashlib.sha256(evidence_content).hexdigest()
        file_name = "evidence_EV-0050_blood_stained_shirt.dat"
        file_path = os.path.join(upload_dir, file_name)
        with open(file_path, "wb") as f:
            f.write(evidence_content)

        report = Report(
            file_name=file_name,
            status="collected",
            crime_id=crime_id,
            lab_id=lab_id,
            current_custodian_id=police_id,
            sha256_hash=evidence_hash
        )
        session.add(report)
        session.flush()

        # Initial collection event
        session.add(ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime_id,
            actor_id=police_id,
            action_type="COLLECTION",
            source_custodian_id=police_id,
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes=json.dumps({
                "evidence_name": "Blood-Stained Shirt",
                "evidence_type": "physical",
                "condition": "Sealed & Intact",
                "seizure_location": "Aluva Accident Site",
                "officer_name": "Officer Smith"
            })
        ))

        # Initiate transfer to Lab
        handshake = CustodyHandshakeService.initiate_handshake(
            session=session,
            report_id=report.report_id,
            actor_id=police_id,
            actor_role="police",
            upload_folder=upload_dir,
            destination_login_id=lab_login_id,
            destination_station_id=lab_id,
            destination_station_type="lab",
            notes="Transfer to forensic laboratory for serology analysis"
        )
        transfer_code = handshake["transfer_code"]

        # Cancel transfer
        CustodyHandshakeService.cancel_handshake(
            session=session,
            transfer_identifier=transfer_code,
            actor_id=police_id,
            actor_role="police",
            reason="Cancelled by transferor accidentally"
        )

        session.commit()

        return {
            "report_id": report.report_id,
            "cancelled_transfer_code": transfer_code,
            "evidence_hash": evidence_hash,
            "police_id": police_id,
            "lab_login_id": lab_login_id,
            "lab_id": lab_id,
            "admin_id": seed_users["approved_admin_id"],
            "upload_dir": upload_dir
        }


def test_cancelled_transfer_excluded_from_police_evidence_active_checks(app, client, recovery_test_setup):
    """
    Test 14 & Core Requirement:
    Verify that when a transfer is CANCELLED:
    1. Active handshakes is 0.
    2. /api/police/evidence returns is_pending_transfer: False and custody_status: 'In Station Custody'.
    3. EV-0050 is not marked as pending transfer.
    """
    with app.app_context():
        police_token = make_jwt(recovery_test_setup["police_id"], "police", "officer_smith")

    headers = {"Authorization": f"Bearer {police_token}"}
    res = client.get("/api/police/evidence", headers=headers)
    assert res.status_code == 200, res.get_json()

    data = res.get_json()
    items = data.get("evidence", [])
    ev_item = next((i for i in items if i["report_id"] == recovery_test_setup["report_id"]), None)
    assert ev_item is not None, "Exhibit EV-0050 must be returned in police evidence inventory"
    assert ev_item["is_pending_transfer"] is False, "Cancelled transfer must NOT set is_pending_transfer to True"
    assert ev_item["custody_status"] == "In Station Custody"
    assert data["metrics"]["pending_transfers"] == 0


def test_police_request_transfer_recovery_lifecycle(app, client, recovery_test_setup):
    """
    Tests 1, 2, 3, 4, 5, 6, 7, 8, 12, 13:
    Full success path for police recovery request, admin review, approval, replacement transfer,
    and recipient acknowledgement.
    """
    police_id = recovery_test_setup["police_id"]
    admin_id = recovery_test_setup["admin_id"]
    lab_login_id = recovery_test_setup["lab_login_id"]
    lab_id = recovery_test_setup["lab_id"]
    report_id = recovery_test_setup["report_id"]
    cancelled_code = recovery_test_setup["cancelled_transfer_code"]
    baseline_hash = recovery_test_setup["evidence_hash"]

    with app.app_context():
        police_token = make_jwt(police_id, "police", "officer_smith")
        admin_token = make_jwt(admin_id, "admin", "superadmin")
        lab_token = make_jwt(lab_login_id, "lab", "forensic_lab_1")

    # 1. Police requests recovery of cancelled transfer
    recovery_payload = {
        "recovery_reason": "The previous transfer was cancelled accidentally. The evidence remains in police custody and we request authorization for a replacement transfer.",
        "intended_destination_agency": "Metropolitan Forensic Lab",
        "intended_destination_station_id": lab_id,
        "intended_destination_station_type": "lab",
        "intended_recipient_id": lab_login_id,
        "notes": "Urgent serology required for court docket"
    }

    req_res = client.post(
        f"/api/evidence/custody/transfers/{cancelled_code}/request-recovery",
        headers={"Authorization": f"Bearer {police_token}"},
        json=recovery_payload
    )
    assert req_res.status_code == 201, req_res.get_json()
    req_data = req_res.get_json()["data"]
    request_id = req_data["request_id"]
    assert req_data["status"] == "PENDING_ADMIN_REVIEW"
    assert req_data["original_transfer_code"] == cancelled_code

    # 11a. Prevent duplicate pending recovery requests for the same transfer
    dup_res = client.post(
        f"/api/evidence/custody/transfers/{cancelled_code}/request-recovery",
        headers={"Authorization": f"Bearer {police_token}"},
        json=recovery_payload
    )
    assert dup_res.status_code == 409

    # 2. Admin sees the recovery request in overview and list
    admin_overview_res = client.get(
        "/api/admin/custody/recovery-requests",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert admin_overview_res.status_code == 200
    overview_data = admin_overview_res.get_json()
    assert overview_data["metrics"]["pending_count"] >= 1
    found_req = next((r for r in overview_data["requests"] if r["request_id"] == request_id), None)
    assert found_req is not None
    assert found_req["recovery_reason"] == recovery_payload["recovery_reason"]

    # Recovery request details endpoint
    detail_res = client.get(
        f"/api/evidence/custody/recovery-requests/{request_id}",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert detail_res.status_code == 200
    detail_data = detail_res.get_json()["data"]
    assert detail_data["original_transfer"]["transfer_code"] == cancelled_code
    assert detail_data["evidence"]["sha256_hash"] == baseline_hash

    # 3. Unauthorized users (e.g. lab or police) cannot approve
    unauth_approve = client.post(
        f"/api/admin/custody/recovery-requests/{request_id}/approve",
        headers={"Authorization": f"Bearer {lab_token}"},
        json={"admin_notes": "Attempted unauthorized approval"}
    )
    assert unauth_approve.status_code in (401, 403)

    # 4. Admin approves the recovery request (requires admin notes)
    missing_notes_approve = client.post(
        f"/api/admin/custody/recovery-requests/{request_id}/approve",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"admin_notes": ""}
    )
    assert missing_notes_approve.status_code == 400

    approve_res = client.post(
        f"/api/admin/custody/recovery-requests/{request_id}/approve",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"admin_notes": "Verified evidence integrity and authorized replacement transfer to FSL."}
    )
    assert approve_res.status_code == 200, approve_res.get_json()
    approved_data = approve_res.get_json()["data"]
    assert approved_data["status"] == "APPROVED"
    assert approved_data["reviewed_by_id"] == admin_id

    # 6. Verify original cancelled transfer remains CANCELLED (never mutated to PENDING)
    with db_session() as session:
        orig_transfer = session.query(CustodyTransfer).filter_by(transfer_code=cancelled_code).first()
        assert orig_transfer.status == "CANCELLED", "Original transfer must NEVER mutate from CANCELLED to PENDING"

    # 5 & 7. Police initiates NEW replacement transfer after approval
    new_transfer_res = client.post(
        f"/api/evidence/{report_id}/custody/handshake/initiate",
        headers={"Authorization": f"Bearer {police_token}"},
        json={
            "destination_login_id": lab_login_id,
            "destination_station_id": lab_id,
            "destination_station_type": "lab",
            "recovery_request_id": request_id,
            "notes": "Replacement serology dispatch"
        }
    )
    assert new_transfer_res.status_code == 201, new_transfer_res.get_json()
    new_data = new_transfer_res.get_json()["data"]
    new_transfer_code = new_data["transfer_code"]
    raw_token = new_data["raw_token"]

    # Check unique ID and token
    assert new_transfer_code != cancelled_code
    assert raw_token is not None
    with db_session() as session:
        t_db = session.query(CustodyTransfer).filter_by(transfer_code=new_transfer_code).first()
        assert f"REQ-{request_id:04d}" in t_db.notes

    # 8. Receiving agency acknowledges new transfer
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{new_transfer_code}/acknowledge",
        headers={"Authorization": f"Bearer {lab_token}"},
        json={
            "token": raw_token,
            "notes": "Evidence envelope received intact. Physical seal matches docket baseline."
        }
    )
    assert ack_res.status_code == 200, ack_res.get_json()
    ack_data = ack_res.get_json()["data"]
    assert ack_data["status"] in ("ACCEPTED", "COMPLETED")

    # 12. Check evidence SHA-256 baseline remains unchanged
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=report_id).first()
        assert rep.sha256_hash == baseline_hash
        assert rep.current_custodian_id == lab_login_id

        # 13. Chronological timeline completeness check
        events = session.query(ChainOfCustody).filter_by(report_id=report_id)\
                        .order_by(ChainOfCustody.custody_id.asc()).all()
        actions = [e.action_type for e in events]
        assert "COLLECTION" in actions
        assert "TRANSFER_HANDSHAKE_INITIATED" in actions
        assert "TRANSFER_HANDSHAKE_CANCELLED" in actions
        assert "TRANSFER_RECOVERY_REQUESTED" in actions
        assert "TRANSFER_RECOVERY_APPROVED" in actions
        assert "TRANSFER_HANDSHAKE_COMPLETED" in actions

        # Recovery request fulfilled
        req_in_db = session.query(CustodyRecoveryRequest).filter_by(request_id=request_id).first()
        assert req_in_db.replacement_transfer_code == new_transfer_code


def test_admin_reject_recovery_request_lifecycle(app, client, recovery_test_setup):
    """
    Tests 9 & 10:
    Admin rejects recovery request with reason.
    Rejected requests cannot be used to initiate replacement transfers.
    Evidence remains in existing custody.
    """
    police_id = recovery_test_setup["police_id"]
    admin_id = recovery_test_setup["admin_id"]
    cancelled_code = recovery_test_setup["cancelled_transfer_code"]
    report_id = recovery_test_setup["report_id"]

    with app.app_context():
        police_token = make_jwt(police_id, "police", "officer_smith")
        admin_token = make_jwt(admin_id, "admin", "superadmin")

    # Police submits recovery request
    req_res = client.post(
        f"/api/evidence/custody/transfers/{cancelled_code}/request-recovery",
        headers={"Authorization": f"Bearer {police_token}"},
        json={"recovery_reason": "Transfer was cancelled prematurely"}
    )
    assert req_res.status_code == 201
    request_id = req_res.get_json()["data"]["request_id"]

    # 9. Admin rejects without reason -> rejected with 400
    empty_rej = client.post(
        f"/api/admin/custody/recovery-requests/{request_id}/reject",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"rejection_reason": ""}
    )
    assert empty_rej.status_code == 400

    # Admin rejects with valid reason
    rej_res = client.post(
        f"/api/admin/custody/recovery-requests/{request_id}/reject",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"rejection_reason": "Case under procedural review. Evidence must remain in police station locker."}
    )
    assert rej_res.status_code == 200
    rej_data = rej_res.get_json()["data"]
    assert rej_data["status"] == "REJECTED"
    assert "procedural review" in rej_data["admin_notes"]

    # 10. Attempt to initiate transfer linking rejected recovery request -> blocked
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=report_id).first()
        assert rep.current_custodian_id == police_id

    blocked_res = client.post(
        f"/api/evidence/{report_id}/custody/handshake/initiate",
        headers={"Authorization": f"Bearer {police_token}"},
        json={
            "recovery_request_id": request_id,
            "destination_station_type": "lab",
            "destination_station_id": recovery_test_setup["lab_id"]
        }
    )
    assert blocked_res.status_code == 400
    assert "not APPROVED" in blocked_res.get_json()["error"]
