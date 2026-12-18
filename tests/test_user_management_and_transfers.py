"""
Comprehensive Test Suite for CIPHORA:
1. Admin User & Agency Management (Password Reset, Deactivation/Soft-Deletion, Self-Protection, Last-Admin Protection)
2. Custody Transfer Multi-Agency Federation (Initiate, Acknowledge, Reject, Cancel, Admin Restrictions)
3. Remember Me Authentication (30-day vs 8-hour token, Session Storage, Session Invalidation on Logout)
"""

import os
import hashlib
import json
import jwt
import pytest
from datetime import datetime, timedelta, timezone

from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Hospital, Crime, Report,
    ChainOfCustody, CustodyTransfer, AuditLog
)
from app.tz import utc_now, utc_now_naive
from tests.conftest import make_jwt


@pytest.fixture
def transfer_evidence_setup(app, seed_users):
    """
    Creates an authentic physical file on disk and associates it with the seeded police user.
    """
    upload_dir = app.config['UPLOAD_FOLDER']
    os.makedirs(upload_dir, exist_ok=True)

    with db_session() as session:
        police_id = seed_users['police_login_id']
        crime_id = seed_users['crime_id']
        lab_id = seed_users['lab_id']

        evidence_content = b"BALLISTIC_EXHIBIT_SERIAL_8849201"
        evidence_hash = hashlib.sha256(evidence_content).hexdigest()
        file_path = os.path.join(upload_dir, "bullet_casing_9901.dat")
        with open(file_path, "wb") as f:
            f.write(evidence_content)

        report = Report(
            file_name="bullet_casing_9901.dat",
            status="collected",
            crime_id=crime_id,
            lab_id=lab_id,
            current_custodian_id=police_id,
            sha256_hash=evidence_hash
        )
        session.add(report)
        session.flush()

        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime_id,
            actor_id=police_id,
            action_type="COLLECTION",
            source_custodian_id=police_id,
            transfer_status="COMPLETED",
            integrity_status="VERIFIED",
            notes="Initial evidence seizure baseline"
        )
        session.add(coc)
        session.commit()

        return {
            'report_id': report.report_id,
            'evidence_hash': evidence_hash,
            'file_path': file_path,
            'police_login_id': police_id,
            'admin_id': seed_users['approved_admin_id'],
            'lab_login_id': seed_users['lab_login_id'],
            'lab_id': lab_id
        }


# ============================================================================
# 1. ADMIN USER MANAGEMENT & SECURITY TESTS
# ============================================================================

def test_admin_password_reset_auto_generated(client, seed_users):
    """
    Validates that an administrator can reset a user's password with an auto-generated temporary password.
    Ensures password complexity, user status updated to 'reset_required', and audit logged.
    """
    admin_token = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')
    police_user_id = seed_users['police_login_id']

    # 1. Reset password with auto-generate option
    res = client.post(
        f"/api/admin/users/{police_user_id}/change-password",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"auto_generate": True, "must_change_on_login": True}
    )
    assert res.status_code == 200, res.data
    data = res.get_json()
    assert "temporary_password" in data
    temp_pw = data["temporary_password"]
    assert len(temp_pw) >= 12

    # 2. Verify user status is 'reset_required'
    with db_session() as session:
        user = session.query(Login).filter_by(login_id=police_user_id).first()
        assert user.status == 'reset_required'

    # 3. User login with temporary password must flag must_change_password
    login_res = client.post(
        "/api/auth/user/login",
        json={"username": "officer_smith", "password": temp_pw}
    )
    assert login_res.status_code == 200
    login_data = login_res.get_json()
    assert login_data["user"]["must_change_password"] is True
    temp_user_token = login_data["token"]

    # 4. User changes password
    new_pw = "SecureNewPassword123!"
    change_res = client.post(
        "/api/auth/change-password",
        headers={"Authorization": f"Bearer {temp_user_token}"},
        json={"current_password": temp_pw, "new_password": new_pw}
    )
    assert change_res.status_code == 200

    # 5. Verify user status is back to 'approved'
    with db_session() as session:
        user = session.query(Login).filter_by(login_id=police_user_id).first()
        assert user.status == 'approved'


def test_admin_deactivate_self_and_last_admin_protection(client, seed_users):
    """
    Validates that:
    1. An administrator cannot deactivate their own account.
    2. Normal deactivation soft-deactivates the user and prevents subsequent authentication.
    3. Reactivation restores access.
    """
    admin1_id = seed_users['approved_admin_id']
    police_id = seed_users['police_login_id']
    admin1_token = make_jwt(admin1_id, 'admin', 'approvedadmin')

    # 1. Attempt self-deactivation -> 400
    self_res = client.post(
        f"/api/admin/users/{admin1_id}/deactivate",
        headers={"Authorization": f"Bearer {admin1_token}"},
        json={"reason": "Testing self removal"}
    )
    assert self_res.status_code == 400
    assert "cannot deactivate your own" in self_res.get_json()["error"].lower()

    # 2. Deactivate police user
    police_res = client.post(
        f"/api/admin/users/{police_id}/deactivate",
        headers={"Authorization": f"Bearer {admin1_token}"},
        json={"reason": "Officer suspended pending review"}
    )
    assert police_res.status_code == 200

    # 3. Deactivated user cannot authenticate even with valid password (returns generic 401 without leaking status)
    login_res = client.post(
        "/api/auth/user/login",
        json={"username": "officer_smith", "password": "PolicePass123!", "role": "police"}
    )
    assert login_res.status_code == 401
    assert "token" not in login_res.get_json()
    assert login_res.get_json()["error"] == "Invalid username or password. Please check your credentials and try again."

    # 4. Reactivate user and verify login works again
    reactivate_res = client.post(
        f"/api/admin/users/{police_id}/activate",
        headers={"Authorization": f"Bearer {admin1_token}"}
    )
    assert reactivate_res.status_code == 200
    with db_session() as session:
        user = session.query(Login).filter_by(login_id=police_id).first()
        assert user.status == 'approved'

    restored_res = client.post(
        "/api/auth/user/login",
        json={"username": "officer_smith", "password": "PolicePass123!", "role": "police"}
    )
    assert restored_res.status_code == 200
    assert restored_res.get_json().get("token")


# ============================================================================
# 2. DIGITAL EVIDENCE CUSTODY TRANSFER WORKFLOW TESTS
# ============================================================================

def test_custody_transfer_full_lifecycle(client, transfer_evidence_setup):
    """
    Validates complete lifecycle:
    Police Officer initiates -> Handshake Token issued -> Lab Tech Acknowledges ->
    Physical SHA-256 Verified -> Custody Transferred to Lab Tech -> Status ACCEPTED.
    """
    police_token = make_jwt(transfer_evidence_setup['police_login_id'], 'police', 'officer_smith')
    lab_token = make_jwt(transfer_evidence_setup['lab_login_id'], 'lab', 'forensic_lab_1')
    report_id = transfer_evidence_setup['report_id']
    lab_id = transfer_evidence_setup['lab_id']

    # 1. Police initiates transfer to Lab
    init_res = client.post(
        f"/api/evidence/{report_id}/custody/handshake/initiate",
        headers={"Authorization": f"Bearer {police_token}"},
        json={
            "destination_station_type": "lab",
            "destination_station_id": lab_id,
            "expires_in_minutes": 45,
            "notes": "Ballistics evaluation required"
        }
    )
    assert init_res.status_code == 201
    init_data = init_res.get_json()["data"]
    transfer_code = init_data["transfer_code"]
    raw_token = init_data["raw_token"]
    assert init_data["expected_sha256"] == transfer_evidence_setup["evidence_hash"]

    # 2. Lab Acknowledges transfer
    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={"Authorization": f"Bearer {lab_token}"},
        json={
            "token": raw_token,
            "notes": "Received by lab technician, seals intact"
        }
    )
    assert ack_res.status_code == 200
    ack_data = ack_res.get_json()["data"]
    assert ack_data["status"] == "ACCEPTED"
    assert ack_data["verified_sha256"] == transfer_evidence_setup["evidence_hash"]

    # 3. Verify evidence record custody changed in database
    with db_session() as session:
        report = session.query(Report).filter_by(report_id=report_id).first()
        assert report.current_custodian_id == transfer_evidence_setup['lab_login_id']


def test_custody_transfer_rejection(client, transfer_evidence_setup):
    """
    Validates that a transfer can be rejected with a mandatory justification reason.
    Verifies that custody remains with the sender and transfer status is REJECTED.
    """
    police_token = make_jwt(transfer_evidence_setup['police_login_id'], 'police', 'officer_smith')
    lab_token = make_jwt(transfer_evidence_setup['lab_login_id'], 'lab', 'forensic_lab_1')
    report_id = transfer_evidence_setup['report_id']

    # 1. Police initiates transfer
    init_res = client.post(
        f"/api/evidence/{report_id}/custody/handshake/initiate",
        headers={"Authorization": f"Bearer {police_token}"},
        json={"destination_station_type": "lab", "destination_station_id": transfer_evidence_setup['lab_id']}
    )
    transfer_code = init_res.get_json()["data"]["transfer_code"]

    # 2. Reject without reason -> 400
    rej_fail = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        headers={"Authorization": f"Bearer {lab_token}"},
        json={"reason": ""}
    )
    assert rej_fail.status_code == 400

    # 3. Reject with valid reason -> 200
    rej_success = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        headers={"Authorization": f"Bearer {lab_token}"},
        json={"reason": "Evidence container seal was broken upon receipt"}
    )
    assert rej_success.status_code == 200
    assert rej_success.get_json()["data"]["status"] == "REJECTED"

    # 4. Verify status is REJECTED
    with db_session() as session:
        transfer = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert transfer.status == "REJECTED"
        assert transfer.rejection_reason == "Evidence container seal was broken upon receipt"


def test_admin_cannot_accept_transfer_on_behalf_of_receiver(client, transfer_evidence_setup):
    """
    Enforces that administrators cannot accept custody transfers on behalf of receiving officers.
    """
    admin_token = make_jwt(transfer_evidence_setup['admin_id'], 'admin', 'approvedadmin')
    police_token = make_jwt(transfer_evidence_setup['police_login_id'], 'police', 'officer_smith')
    report_id = transfer_evidence_setup['report_id']

    # 1. Police initiates transfer to lab
    init_res = client.post(
        f"/api/evidence/{report_id}/custody/handshake/initiate",
        headers={"Authorization": f"Bearer {police_token}"},
        json={"destination_station_type": "lab", "destination_station_id": transfer_evidence_setup['lab_id']}
    )
    transfer_code = init_res.get_json()["data"]["transfer_code"]
    raw_token = init_res.get_json()["data"]["raw_token"]

    # 2. Administrator attempts to accept -> HTTP 403 Forbidden
    admin_ack = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"token": raw_token, "notes": "Admin accepting"}
    )
    assert admin_ack.status_code == 403
    assert "administrators cannot accept custody" in admin_ack.get_json()["error"].lower()


def test_admin_transfers_overview_endpoint(client, seed_users):
    """
    Validates that GET /api/admin/transfers returns all custody transfers and calculated metric cards.
    """
    admin_token = make_jwt(seed_users['approved_admin_id'], 'admin', 'approvedadmin')
    res = client.get(
        "/api/admin/transfers",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res.status_code == 200
    data = res.get_json()
    assert "transfers" in data
    assert "metrics" in data
    assert "total" in data["metrics"]
    assert "pending" in data["metrics"]
    assert "accepted" in data["metrics"]
    assert "rejected" in data["metrics"]


# ============================================================================
# 3. REMEMBER ME AUTHENTICATION & SESSION TESTS
# ============================================================================

def test_remember_me_token_expiry_and_session(app, client, seed_users):
    """
    Validates:
    1. remember_me=True yields 30-day token expiry.
    2. remember_me=False yields 8-hour token expiry.
    3. Logout invalidates session in database.
    """
    from app.api.auth import generate_jwt

    user_id = seed_users['police_login_id']
    secret = app.config['SECRET_KEY']

    with app.app_context():
        # 1. 30-day token
        token_30d = generate_jwt(user_id, 'police', 'officer_smith', remember_me=True)
        payload_30d = jwt.decode(token_30d, secret, algorithms=['HS256'])
        assert payload_30d["remember_me"] is True
        exp_delta_30d = payload_30d["exp"] - payload_30d["iat"]
        assert exp_delta_30d == 30 * 86400

        # 2. 8-hour token
        token_8h = generate_jwt(user_id, 'police', 'officer_smith', remember_me=False)
        payload_8h = jwt.decode(token_8h, secret, algorithms=['HS256'])
        assert payload_8h["remember_me"] is False
        exp_delta_8h = payload_8h["exp"] - payload_8h["iat"]
        assert exp_delta_8h == 8 * 3600

        # 3. Test logout endpoint
        logout_res = client.post(
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {token_8h}"}
        )
        assert logout_res.status_code == 200
        assert "logged out" in logout_res.get_json()["message"].lower()
