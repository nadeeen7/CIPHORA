import os
import json
import uuid
import datetime
import logging
from flask import Blueprint, jsonify, request, current_app

from app.api.middleware import jwt_required
from app.config import Config
from app.db import DBConnection
from app.database import db_session
from app.blockchain import BlockchainHelper
from app.tz import utc_now_naive, ensure_utc_iso
from app.services.audit_service import record_audit_event
from app.services.doctor_service import (
    WORKFLOW_KIND_DOCTOR,
    INACTIVE_ALLOCATION_STATUSES,
    EXAMINATION_TYPES,
    get_doctor_context,
    extract_doctor_exam_payload,
    find_doctor_exam_for_allocation,
    build_enriched_assignment,
    build_custody_timeline,
    build_lab_context_summary,
    build_canonical_medical_report_payload,
    generate_medical_report_ref,
)
from app.services.notification_service import NotificationService, CATEGORY_COURT_FORENSIC
from app.services.kms import (
    get_agency_router,
    KmsAuthorizationError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsRateLimitError,
    KmsAuthenticationError,
    KmsKeyNotFoundError,
    KmsConfigurationError,
)
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry
from app.services.custody_handshake import (
    CustodyHandshakeService,
    CustodyHandshakeError,
    UnauthorizedTransferError,
    EvidenceIntegrityError,
    EvidenceMissingError,
)

logger = logging.getLogger(__name__)

doctor_api = Blueprint('doctor_api', __name__)


def get_doctor_id(login_id):
    """Strictly resolves doctor_id from authenticated login_id (no cross-doctor fallback)."""
    db = DBConnection()
    row = db.execute_query("SELECT doctor_id FROM doctor WHERE login_id = %s", (login_id,), fetchone=True)
    if row and row.get('doctor_id'):
        return row['doctor_id']
    return None


def _get_doctor_allocation(db, allocated_report_id: int, doctor_id: int):
    return db.execute_query(
        "SELECT * FROM allocated_report WHERE allocated_report_id = %s AND doctor_id = %s",
        (allocated_report_id, doctor_id),
        fetchone=True,
    )


def _get_or_create_exam_for_allocation(db, alloc: dict, doctor: dict, hospital: dict | None):
    doctor_login_id = doctor['login_id']
    report_id = alloc['report_id']
    allocated_id = alloc['allocated_report_id']

    exam_row = find_doctor_exam_for_allocation(db, doctor_login_id, allocated_id, report_id)
    if exam_row:
        return exam_row, extract_doctor_exam_payload(exam_row), False

    report_row = db.execute_query("SELECT * FROM report WHERE report_id = %s", (report_id,), fetchone=True)
    if not report_row:
        return None, {}, False

    enriched = build_enriched_assignment(db, alloc, doctor, hospital)
    date_str = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
    exam_id = f"MED-{date_str}-{uuid.uuid4().hex[:8].upper()}"
    now_utc = utc_now_naive()

    cfg = {
        'workflow_kind': WORKFLOW_KIND_DOCTOR,
        'allocated_report_id': allocated_id,
        'examination_type': enriched.get('examination_type') or 'Clinical Injury Examination',
        'examination_instructions': enriched.get('examination_instructions') or '',
        'evidence_reviewed': False,
        'evidence_review_confirmed_at': None,
        'findings_data': {
            'examination_findings': '',
            'clinical_observations': '',
            'injury_observations': '',
            'test_results': '',
            'supporting_notes': '',
            'examination_limitations': '',
            'conclusions': '',
        },
        'verification': {
            'status': 'NOT_VERIFIED',
            'verified_at': None,
            'verified_by_login_id': None,
            'verified_by_name': None,
            'notes': '',
        },
        'report_doc': {
            'report_ref': '',
            'status': 'NONE',
            'title': '',
            'generated_at': None,
            'finalized_at': None,
            'submitted_at': None,
            'submitted_to_hospital_id': None,
            'submitted_to_hospital_name': None,
            'submitted_to_login_id': None,
            'signature': {'is_signed': False},
            'hospital_review': {'status': 'NONE', 'reviewed_at': None, 'reviewed_by': None, 'comments': ''},
        },
    }

    db.execute_query(
        """
        INSERT INTO forensic_examinations (
            examination_id, report_id, examiner_id, agency_name, purpose, methodology,
            tool_name, tool_version, operating_system, configuration_params,
            input_sha256, output_artifacts, findings, examiner_notes, status, started_at
        ) VALUES (
            %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s
        )
        """,
        (
            exam_id,
            report_id,
            doctor_login_id,
            (hospital.get('name') if hospital else 'Affiliated Hospital')[:100],
            (enriched.get('examination_type') or 'Clinical Medical Forensic Examination')[:255],
            'Standard Medico-Legal Clinical & Forensic Protocol',
            'Medical Forensic Workspace',
            'v1.0',
            'Clinical Forensic Portal',
            json.dumps(cfg),
            (report_row.get('sha256_hash') or ('0' * 64))[:64],
            '[]',
            '',
            '',
            'IN_PROGRESS',
            now_utc,
        ),
        commit=True,
    )

    created = db.execute_query(
        "SELECT * FROM forensic_examinations WHERE examination_id = %s",
        (exam_id,),
        fetchone=True,
    )
    return created, extract_doctor_exam_payload(created), True


def _update_exam_json_and_fields(
    db,
    exam_id: str,
    cfg: dict,
    status: str | None = None,
    findings: str | None = None,
    examiner_notes: str | None = None,
    completed_at=None,
    signing_key_id: str | None = None,
    signature_hex: str | None = None,
):
    sets = ["configuration_params = %s"]
    params = [json.dumps(cfg)]
    if status is not None:
        sets.append("status = %s")
        params.append(status)
    if findings is not None:
        sets.append("findings = %s")
        params.append(findings)
    if examiner_notes is not None:
        sets.append("examiner_notes = %s")
        params.append(examiner_notes)
    if completed_at is not None:
        sets.append("completed_at = %s")
        params.append(completed_at)
    if signing_key_id is not None:
        sets.append("signing_key_id = %s")
        params.append(signing_key_id)
    if signature_hex is not None:
        sets.append("signature_hex = %s")
        params.append(signature_hex)

    params.append(exam_id)
    db.execute_query(
        f"UPDATE forensic_examinations SET {', '.join(sets)} WHERE examination_id = %s",
        tuple(params),
        commit=True,
    )


def _record_audit(db, login_id: int, action: str):
    db.execute_query(
        "INSERT INTO audit_logs (login_id, action, ip_address, created_at) VALUES (%s, %s, %s, %s)",
        (login_id, action[:255], request.remote_addr, utc_now_naive()),
        commit=True,
    )


def _reject_if_inactive_allocation(db, alloc: dict | None, login_id: int, action_label: str):
    if not alloc:
        return None
    st = str(alloc.get('status') or '').strip().upper()
    if st in INACTIVE_ALLOCATION_STATUSES:
        record_audit_event(
            login_id,
            f"Blocked {action_label} on inactive/reassigned Order ASG-{alloc['allocated_report_id']:04d} (status={st})",
            category='SECURITY',
            severity='WARNING',
            db=db,
        )
        return jsonify({
            'error': f'Assignment is {st.lower()} and can no longer perform {action_label}',
            'error_code': 'ASSIGNMENT_INACTIVE',
            'assignment_status': st,
        }), 409
    return None


def _load_doctor_assignments(db, doctor: dict, hospital: dict | None):
    raw_allocs = db.execute_query(
        """
        SELECT * FROM allocated_report
        WHERE doctor_id = %s
        ORDER BY allocated_report_id DESC
        """,
        (doctor['doctor_id'],),
        fetchall=True,
    ) or []
    return [build_enriched_assignment(db, a, doctor, hospital) for a in raw_allocs]


@doctor_api.route('/dashboard', methods=['GET'])
@jwt_required(role='doctor')
def dashboard():
    """Returns database-backed summary cards, recent assignments, pending actions, activity, and custody status."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found for this account'}), 404

        assignments = _load_doctor_assignments(db, doctor, hospital)

        total_assigned = len(assignments)
        pending_assignments = len([a for a in assignments if a['assignment_status'] == 'PENDING'])
        in_progress = len([a for a in assignments if a['assignment_status'] in ('ACCEPTED', 'IN_PROGRESS')])
        completed_examinations = len([a for a in assignments if a['assignment_status'] == 'COMPLETED'])
        reports_awaiting_submission = len([
            a for a in assignments
            if a['assignment_status'] != 'CANCELLED'
            and a['report_status'] not in ('SUBMITTED',)
            and (a['verification_status'] == 'VERIFIED' or a['report_status'] in ('DRAFT', 'READY_FOR_REVIEW', 'FINALIZED', 'RETURNED_FOR_CORRECTION'))
        ])

        # Custody check: doctor custody ONLY if explicitly held or explicitly transferred to doctor
        held_reports = db.execute_query(
            "SELECT report_id FROM report WHERE current_custodian_id = %s",
            (login_id,),
            fetchall=True,
        ) or []
        explicit_transfers = db.execute_query(
            """
            SELECT transfer_id, status FROM custody_transfers
            WHERE (destination_custodian_id = %s OR source_custodian_id = %s OR initiated_by_id = %s)
            """,
            (login_id, login_id, login_id),
            fetchall=True,
        ) or []
        pending_incoming_custody = len([t for t in explicit_transfers if t.get('status') == 'PENDING'])
        pending_evidence_returns = len(held_reports)
        has_custody_responsibilities = bool(len(held_reports) > 0 or len(explicit_transfers) > 0)

        # Database-backed pending actions queue
        pending_actions = []
        for a in assignments:
            if a['assignment_status'] == 'CANCELLED':
                continue
            if a['pending_transfer_to_doctor']:
                pending_actions.append({
                    'id': f"custody-in-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'EVIDENCE_RECEIPT',
                    'label': f"Incoming custody transfer ({a['pending_transfer_code'] or a['exhibit_id']}) awaiting receipt acknowledgment",
                    'target_tab': 'handover',
                    'priority': 'high',
                })
            if a['assignment_status'] == 'PENDING':
                pending_actions.append({
                    'id': f"ack-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'ASSIGNMENT_ACK',
                    'label': f"Assignment {a['assignment_code']} ({a['exhibit_id']}) awaiting doctor acknowledgment",
                    'target_tab': 'assignments',
                    'priority': 'high',
                })
            elif a['assignment_status'] == 'ACCEPTED' and not a['examination_id']:
                pending_actions.append({
                    'id': f"start-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': None,
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'START_EXAM',
                    'label': f"Examination not started for {a['exhibit_id']} ({a['fir_no']})",
                    'target_tab': 'review',
                    'priority': 'medium',
                })
            elif a['report_status'] == 'RETURNED_FOR_CORRECTION':
                pending_actions.append({
                    'id': f"corr-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'CORRECTION_REQUIRED',
                    'label': f"Report {a['report_ref'] or a['exhibit_id']} returned by hospital for correction",
                    'target_tab': 'examinations',
                    'priority': 'high',
                })
            elif a['examination_id'] and a['verification_status'] != 'VERIFIED' and a['assignment_status'] != 'COMPLETED':
                pending_actions.append({
                    'id': f"find-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'COMPLETE_FINDINGS',
                    'label': f"Findings / verification pending for {a['examination_id']} ({a['exhibit_id']})",
                    'target_tab': 'examinations',
                    'priority': 'medium',
                })
            elif a['verification_status'] == 'VERIFIED' and a['report_status'] not in ('FINALIZED', 'SUBMITTED'):
                pending_actions.append({
                    'id': f"fin-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'FINALIZE_REPORT',
                    'label': f"Verified examination {a['examination_id']} awaiting report finalization",
                    'target_tab': 'reports',
                    'priority': 'medium',
                })
            elif a['report_status'] == 'FINALIZED':
                pending_actions.append({
                    'id': f"sub-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'SUBMIT_REPORT',
                    'label': f"Finalized report {a['report_ref']} awaiting submission to {a['hospital_name']}",
                    'target_tab': 'reports',
                    'priority': 'high',
                })
            if a['doctor_has_custody']:
                pending_actions.append({
                    'id': f"ret-{a['allocated_report_id']}",
                    'allocated_report_id': a['allocated_report_id'],
                    'examination_id': a['examination_id'],
                    'exhibit_id': a['exhibit_id'],
                    'fir_no': a['fir_no'],
                    'action_type': 'RETURN_EVIDENCE',
                    'label': f"Evidence {a['exhibit_id']} held in doctor custody — eligible for return to {a['hospital_name']}",
                    'target_tab': 'handover',
                    'priority': 'medium',
                })

        # Doctor-scoped recent audit activity
        audit_rows = db.execute_query(
            """
            SELECT log_id, login_id, action, created_at
            FROM audit_logs
            WHERE login_id = %s
            ORDER BY log_id DESC
            LIMIT 12
            """,
            (login_id,),
            fetchall=True,
        ) or []
        recent_activity = [
            {
                'log_id': r['log_id'],
                'action': r['action'],
                'created_at': ensure_utc_iso(r.get('created_at')) if r.get('created_at') else None,
            }
            for r in audit_rows
        ]

        # Backwards-compatible allocated_reports payload plus full new dashboard fields
        return jsonify({
            'doctor': doctor,
            'hospital': hospital,
            'allocated_reports': assignments,
            'recent_assignments': assignments[:5],
            'pending_actions': pending_actions,
            'recent_activity': recent_activity,
            'examination_types': EXAMINATION_TYPES,
            'has_custody_responsibilities': has_custody_responsibilities,
            'metrics': {
                'total_reports': total_assigned,
                'pending_review': pending_assignments,
                'verified_reports': completed_examinations,
                'total_assigned': total_assigned,
                'pending_assignments': pending_assignments,
                'in_progress': in_progress,
                'completed_examinations': completed_examinations,
                'reports_awaiting_submission': reports_awaiting_submission,
                'pending_evidence_returns': pending_evidence_returns,
                'pending_incoming_custody': pending_incoming_custody,
            },
        }), 200
    except Exception as e:
        logger.error(f"Error loading doctor dashboard: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load doctor dashboard'}), 500


@doctor_api.route('/assignments', methods=['GET'])
@jwt_required(role='doctor')
def list_assignments():
    try:
        db = DBConnection()
        doctor, hospital = get_doctor_context(db, request.user['login_id'])
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        assignments = _load_doctor_assignments(db, doctor, hospital)
        return jsonify({'assignments': assignments, 'examination_types': EXAMINATION_TYPES}), 200
    except Exception as e:
        logger.error(f"Error listing doctor assignments: {e}", exc_info=True)
        return jsonify({'error': 'Failed to fetch doctor assignments'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>', methods=['GET'])
@jwt_required(role='doctor')
def get_assignment_detail(allocated_report_id):
    try:
        db = DBConnection()
        doctor, hospital = get_doctor_context(db, request.user['login_id'])
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or access denied'}), 404

        return jsonify({'assignment': build_enriched_assignment(db, alloc, doctor, hospital)}), 200
    except Exception as e:
        logger.error(f"Error getting assignment detail: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load assignment details'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>/accept', methods=['POST'])
@jwt_required(role='doctor')
def accept_assignment(allocated_report_id):
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or unauthorized'}), 404

        current = str(alloc.get('status') or 'PENDING').strip().upper()
        if current == 'ACCEPTED':
            return jsonify({'error': 'Assignment has already been accepted'}), 409
        if current in ('IN_PROGRESS', 'UNDER_EXAMINATION', 'COMPLETED', 'VERIFIED', 'SUBMITTED'):
            return jsonify({'error': f'Assignment is already in state {current}'}), 409
        if current in INACTIVE_ALLOCATION_STATUSES:
            return jsonify({'error': f'Assignment is {current.lower()} and cannot be accepted'}), 409

        db.execute_query(
            "UPDATE allocated_report SET status = 'ACCEPTED' WHERE allocated_report_id = %s",
            (allocated_report_id,),
            commit=True,
        )

        report_row = db.execute_query("SELECT * FROM report WHERE report_id = %s", (alloc['report_id'],), fetchone=True)
        now_utc = utc_now_naive()
        if report_row:
            try:
                db.execute_query(
                    """
                    INSERT INTO chain_of_custody (
                        report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                        action_type, event_timestamp, transfer_status, integrity_status, notes
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        'ALLOCATION_ACCEPTED', %s, 'COMPLETED', 'VERIFIED', %s
                    )
                    """,
                    (
                        alloc['report_id'],
                        report_row['crime_id'],
                        login_id,
                        report_row.get('current_custodian_id'),
                        report_row.get('current_custodian_id'),
                        now_utc,
                        f"Assignment ASG-{allocated_report_id:04d} acknowledged by Dr. {doctor['name']}",
                    ),
                    commit=True,
                )
            except Exception as coc_err:
                logger.warning(f"Audit custody notice on assignment accept: {coc_err}")

        _record_audit(db, login_id, f"Accepted Assignment ASG-{allocated_report_id:04d} (EV-{alloc['report_id']:04d})")

        if hospital and hospital.get('login_id'):
            NotificationService.create_notification(
                recipient_id=hospital['login_id'],
                event_type='ASSIGNMENT_ACCEPTED',
                title='Doctor Accepted Assignment',
                message=f"Dr. {doctor['name']} accepted assignment ASG-{allocated_report_id:04d} (EV-{alloc['report_id']:04d}).",
                category=CATEGORY_COURT_FORENSIC,
                related_entity_type='allocated_report',
                related_entity_id=allocated_report_id,
                sender_name=doctor['name'],
                target_url='/hospital/dashboard',
            )

        updated_alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        return jsonify({
            'message': 'Assignment accepted and acknowledged',
            'assignment': build_enriched_assignment(db, updated_alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error accepting assignment: {e}", exc_info=True)
        return jsonify({'error': 'Failed to accept assignment'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>/decline', methods=['POST'])
@jwt_required(role='doctor')
def decline_assignment(allocated_report_id):
    try:
        data = request.get_json(silent=True) or {}
        reason = str(data.get('reason') or '').strip()
        if len(reason) < 5:
            return jsonify({'error': 'A mandatory decline reason (at least 5 characters) is required'}), 400

        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or unauthorized'}), 404

        current = str(alloc.get('status') or 'PENDING').strip().upper()
        if current not in ('PENDING', 'ACCEPTED'):
            return jsonify({'error': f'Cannot decline assignment once examination status is {current}'}), 409

        db.execute_query(
            "UPDATE allocated_report SET status = 'DECLINED' WHERE allocated_report_id = %s",
            (allocated_report_id,),
            commit=True,
        )

        report_row = db.execute_query("SELECT * FROM report WHERE report_id = %s", (alloc['report_id'],), fetchone=True)
        now_utc = utc_now_naive()
        if report_row:
            db.execute_query(
                """
                INSERT INTO chain_of_custody (
                    report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                    action_type, event_timestamp, transfer_status, integrity_status, notes
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    'ALLOCATION_DECLINED', %s, 'COMPLETED', 'VERIFIED', %s
                )
                """,
                (
                    alloc['report_id'],
                    report_row['crime_id'],
                    login_id,
                    report_row.get('current_custodian_id'),
                    report_row.get('current_custodian_id'),
                    now_utc,
                    json.dumps({'allocated_report_id': allocated_report_id, 'decline_reason': reason}),
                ),
                commit=True,
            )

        _record_audit(db, login_id, f"Declined Assignment ASG-{allocated_report_id:04d}: {reason}")

        if hospital and hospital.get('login_id'):
            NotificationService.create_notification(
                recipient_id=hospital['login_id'],
                event_type='ASSIGNMENT_DECLINED',
                title='Doctor Declined Assignment',
                message=f"Dr. {doctor['name']} declined ASG-{allocated_report_id:04d}: {reason}",
                category=CATEGORY_COURT_FORENSIC,
                related_entity_type='allocated_report',
                related_entity_id=allocated_report_id,
                sender_name=doctor['name'],
                target_url='/hospital/dashboard',
            )

        updated_alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        return jsonify({
            'message': 'Assignment declined with reason logged',
            'assignment': build_enriched_assignment(db, updated_alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error declining assignment: {e}", exc_info=True)
        return jsonify({'error': 'Failed to decline assignment'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>/start', methods=['POST'])
@jwt_required(role='doctor')
def start_assignment_examination(allocated_report_id):
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or unauthorized'}), 404

        current = str(alloc.get('status') or 'PENDING').strip().upper()
        if current in INACTIVE_ALLOCATION_STATUSES:
            _reject_if_inactive_allocation(db, alloc, login_id, 'start examination')
            return jsonify({'error': f'Cannot start examination on a {current.lower()} assignment'}), 409

        data = request.get_json(silent=True) or {}
        req_exam_type = str(data.get('examination_type') or '').strip()

        exam_row, exam_payload, created = _get_or_create_exam_for_allocation(db, alloc, doctor, hospital)
        if not exam_row:
            return jsonify({'error': 'Evidence exhibit not found'}), 404

        if req_exam_type and exam_row.get('status') == 'IN_PROGRESS':
            cfg = exam_payload.get('raw_config') or {}
            cfg['examination_type'] = req_exam_type
            _update_exam_json_and_fields(db, exam_row['examination_id'], cfg)
            db.execute_query(
                "UPDATE forensic_examinations SET purpose = %s WHERE examination_id = %s",
                (req_exam_type[:255], exam_row['examination_id']),
                commit=True,
            )

        if current in ('PENDING', 'ACCEPTED'):
            db.execute_query(
                "UPDATE allocated_report SET status = 'IN_PROGRESS' WHERE allocated_report_id = %s",
                (allocated_report_id,),
                commit=True,
            )

        if created:
            _record_audit(
                db,
                login_id,
                f"Started Medical Examination {exam_row['examination_id']} for ASG-{allocated_report_id:04d} (EV-{alloc['report_id']:04d})",
            )

        updated_alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        return jsonify({
            'message': 'Examination workspace initialized',
            'examination_id': exam_row['examination_id'],
            'assignment': build_enriched_assignment(db, updated_alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error starting examination: {e}", exc_info=True)
        return jsonify({'error': 'Failed to start examination workspace'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>/review', methods=['GET'])
@jwt_required(role='doctor')
def get_evidence_review(allocated_report_id):
    """Returns authorized case info, evidence baseline, attachments, Lab summaries, and Custody Timeline."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or unauthorized'}), 404

        enriched = build_enriched_assignment(db, alloc, doctor, hospital)
        report_id = alloc['report_id']

        lab_summaries = build_lab_context_summary(db, report_id)
        custody_timeline = build_custody_timeline(db, report_id)

        # Verify file presence & non-destructive SHA-256 baseline check
        upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))
        file_name = enriched.get('file_name')
        attachment_available = False
        file_size_bytes = None
        if file_name:
            candidate = os.path.join(upload_folder, file_name)
            if os.path.exists(candidate) and os.path.isfile(candidate):
                attachment_available = True
                try:
                    file_size_bytes = os.path.getsize(candidate)
                except OSError:
                    file_size_bytes = None

        return jsonify({
            'assignment': enriched,
            'case_information': {
                'crime_id': enriched.get('crime_id'),
                'fir_no': enriched.get('fir_no'),
                'crime_type': enriched.get('crime_type'),
                'description': enriched.get('case_description'),
                'date_of_crime': enriched.get('date_of_crime'),
                'venue': enriched.get('venue'),
                'station_name': enriched.get('station_name'),
            },
            'evidence_information': {
                'report_id': report_id,
                'exhibit_id': enriched.get('exhibit_id'),
                'evidence_name': enriched.get('evidence_name'),
                'evidence_type': enriched.get('evidence_type'),
                'category': enriched.get('category'),
                'sha256_hash': enriched.get('sha256_hash'),
                'blockchain_tx_hash': enriched.get('blockchain_tx_hash'),
                'file_name': file_name,
                'file_size_bytes': file_size_bytes,
                'attachment_available': attachment_available,
                'can_download': attachment_available,  # check_report_authorization enforces AllocatedReport for doctor
                'custody_status': enriched.get('custody_status'),
                'current_custodian_name': enriched.get('current_custodian_name'),
                'current_custodian_role': enriched.get('current_custodian_role'),
                'current_custodian_facility': enriched.get('current_custodian_facility'),
                **(enriched.get('evidence_metadata') or {}),
            },
            'laboratory_examinations': lab_summaries,
            'custody_timeline': custody_timeline,
        }), 200
    except Exception as e:
        logger.error(f"Error loading evidence review workspace: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load evidence review details'}), 500


@doctor_api.route('/assignments/<int:allocated_report_id>/review/confirm', methods=['POST'])
@jwt_required(role='doctor')
def confirm_evidence_review(allocated_report_id):
    """Confirms the doctor has reviewed the authorized case & evidence baseline (does NOT transfer custody)."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        if not alloc:
            return jsonify({'error': 'Assignment not found or unauthorized'}), 404

        if str(alloc.get('status') or '').strip().upper() in INACTIVE_ALLOCATION_STATUSES:
            blocked = _reject_if_inactive_allocation(db, alloc, login_id, 'confirm evidence review')
            if blocked:
                return blocked

        exam_row, exam_payload, _ = _get_or_create_exam_for_allocation(db, alloc, doctor, hospital)
        if not exam_row:
            return jsonify({'error': 'Failed to initialize examination record'}), 500

        cfg = exam_payload.get('raw_config') or {}
        now_iso = ensure_utc_iso(utc_now_naive())
        cfg['evidence_reviewed'] = True
        cfg['evidence_review_confirmed_at'] = now_iso
        _update_exam_json_and_fields(db, exam_row['examination_id'], cfg)

        if str(alloc.get('status') or '').upper() in ('PENDING', 'ACCEPTED'):
            db.execute_query(
                "UPDATE allocated_report SET status = 'IN_PROGRESS' WHERE allocated_report_id = %s",
                (allocated_report_id,),
                commit=True,
            )

        _record_audit(
            db,
            login_id,
            f"Confirmed Evidence Review for EV-{alloc['report_id']:04d} (ASG-{allocated_report_id:04d})",
        )

        updated_alloc = _get_doctor_allocation(db, allocated_report_id, doctor['doctor_id'])
        return jsonify({
            'message': 'Evidence review confirmed',
            'confirmed_at': now_iso,
            'assignment': build_enriched_assignment(db, updated_alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error confirming evidence review: {e}", exc_info=True)
        return jsonify({'error': 'Failed to confirm evidence review'}), 500


@doctor_api.route('/examinations', methods=['GET'])
@jwt_required(role='doctor')
def list_examinations():
    """Lists all medical-forensic examinations belonging exclusively to the authenticated doctor."""
    try:
        db = DBConnection()
        doctor, hospital = get_doctor_context(db, request.user['login_id'])
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        assignments = _load_doctor_assignments(db, doctor, hospital)
        return jsonify({
            'examinations': assignments,
            'examination_types': EXAMINATION_TYPES,
        }), 200
    except Exception as e:
        logger.error(f"Error listing doctor examinations: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load doctor examinations'}), 500


@doctor_api.route('/examinations/<examination_id>/save-draft', methods=['POST'])
@jwt_required(role='doctor')
def save_examination_draft(examination_id):
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized: cannot modify another doctor examination'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        alloc_id_guard = (payload.get('raw_config') or {}).get('allocated_report_id')
        if alloc_id_guard:
            guard_alloc = _get_doctor_allocation(db, alloc_id_guard, doctor['doctor_id'])
            if not guard_alloc:
                return jsonify({'error': 'Linked assignment not found or reassigned away from this doctor'}), 403
            blocked = _reject_if_inactive_allocation(db, guard_alloc, login_id, 'save examination draft')
            if blocked:
                return blocked

        report_status = (payload.get('report_doc') or {}).get('status') or 'NONE'
        if exam_row.get('status') == 'COMPLETED' or report_status in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Finalized or submitted examinations are locked and cannot be modified'}), 409

        data = request.get_json(silent=True) or {}
        cfg = payload.get('raw_config') or {}
        findings_data = cfg.get('findings_data') or {}

        exam_type = str(data.get('examination_type') or cfg.get('examination_type') or 'Clinical Injury Examination').strip()
        exam_findings = str(data.get('examination_findings') or '').strip()
        clinical_obs = str(data.get('clinical_observations') or '').strip()
        injury_obs = str(data.get('injury_observations') or '').strip()
        test_results = str(data.get('test_results') or '').strip()
        supporting_notes = str(data.get('supporting_notes') or '').strip()
        limitations = str(data.get('examination_limitations') or '').strip()
        conclusions = str(data.get('conclusions') or '').strip()

        findings_data.update({
            'examination_findings': exam_findings,
            'clinical_observations': clinical_obs,
            'injury_observations': injury_obs,
            'test_results': test_results,
            'supporting_notes': supporting_notes,
            'examination_limitations': limitations,
            'conclusions': conclusions,
        })
        cfg['examination_type'] = exam_type
        cfg['findings_data'] = findings_data

        # Reset verification if findings edited after earlier verification
        if (cfg.get('verification') or {}).get('status') == 'VERIFIED':
            cfg['verification'] = {
                'status': 'NOT_VERIFIED',
                'verified_at': None,
                'verified_by_login_id': None,
                'verified_by_name': None,
                'notes': 'Draft modified after previous verification',
            }

        report_doc = cfg.get('report_doc') or {}
        if report_doc.get('status') in ('NONE', 'RETURNED_FOR_CORRECTION'):
            if not report_doc.get('report_ref'):
                report_doc['report_ref'] = generate_medical_report_ref()
            report_doc['status'] = 'DRAFT'
            report_doc['generated_at'] = report_doc.get('generated_at') or ensure_utc_iso(utc_now_naive())
        cfg['report_doc'] = report_doc

        _update_exam_json_and_fields(
            db,
            examination_id,
            cfg,
            status='IN_PROGRESS',
            findings=exam_findings,
            examiner_notes=clinical_obs,
        )

        alloc_id = cfg.get('allocated_report_id')
        if alloc_id:
            db.execute_query(
                "UPDATE allocated_report SET status = 'IN_PROGRESS' WHERE allocated_report_id = %s AND status IN ('pending', 'PENDING', 'ACCEPTED')",
                (alloc_id,),
                commit=True,
            )

        ev_tag = f"EV-{exam_row['report_id']:04d}" if exam_row.get('report_id') else f"Report #{exam_row.get('report_id')}"
        _record_audit(db, login_id, f"Saved examination draft {examination_id} ({ev_tag})")

        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        return jsonify({
            'message': 'Examination draft saved successfully',
            'examination_id': examination_id,
            'assignment': build_enriched_assignment(db, alloc, doctor, hospital) if alloc else None,
        }), 200
    except Exception as e:
        logger.error(f"Error saving examination draft: {e}", exc_info=True)
        return jsonify({'error': 'Failed to save examination draft'}), 500


@doctor_api.route('/examinations/<examination_id>/verify', methods=['POST'])
@jwt_required(role='doctor')
def verify_examination(examination_id):
    """Explicit doctor verification stage prior to report finalization."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized: cannot verify another doctor examination'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        cfg = payload.get('raw_config') or {}
        alloc_id_guard = cfg.get('allocated_report_id')
        if alloc_id_guard:
            guard_alloc = _get_doctor_allocation(db, alloc_id_guard, doctor['doctor_id'])
            if not guard_alloc:
                return jsonify({'error': 'Linked assignment not found or reassigned away from this doctor'}), 403
            blocked = _reject_if_inactive_allocation(db, guard_alloc, login_id, 'verify examination')
            if blocked:
                return blocked
        report_doc = cfg.get('report_doc') or {}
        if exam_row.get('status') == 'COMPLETED' or report_doc.get('status') in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Examination is already finalized'}), 409

        findings_data = cfg.get('findings_data') or {}
        exam_findings = str(findings_data.get('examination_findings') or exam_row.get('findings') or '').strip()
        conclusions = str(findings_data.get('conclusions') or '').strip()
        if not exam_findings or not conclusions:
            return jsonify({
                'error': 'Examination Findings and Conclusions must be recorded and saved before verification'
            }), 400

        data = request.get_json(silent=True) or {}
        verify_notes = str(data.get('notes') or '').strip()
        now_utc = utc_now_naive()
        now_iso = ensure_utc_iso(now_utc)

        cfg['verification'] = {
            'status': 'VERIFIED',
            'verified_at': now_iso,
            'verified_by_login_id': login_id,
            'verified_by_name': doctor.get('name'),
            'notes': verify_notes,
        }
        if not report_doc.get('report_ref'):
            report_doc['report_ref'] = generate_medical_report_ref()
        report_doc['status'] = 'READY_FOR_REVIEW'
        report_doc['generated_at'] = report_doc.get('generated_at') or now_iso
        cfg['report_doc'] = report_doc

        _update_exam_json_and_fields(db, examination_id, cfg, status='VERIFIED')

        alloc_id = cfg.get('allocated_report_id')
        if alloc_id:
            db.execute_query(
                "INSERT INTO reports_verified (allocate_report_id, status, verified_at) VALUES (%s, %s, %s)",
                (alloc_id, 'doctor_verified', now_utc),
                commit=True,
            )

        _record_audit(db, login_id, f"Verified Medical Examination {examination_id}")

        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        return jsonify({
            'message': 'Examination verified successfully and marked ready for report finalization',
            'verified_at': now_iso,
            'assignment': build_enriched_assignment(db, alloc, doctor, hospital) if alloc else None,
        }), 200
    except Exception as e:
        logger.error(f"Error verifying examination: {e}", exc_info=True)
        return jsonify({'error': 'Failed to verify examination'}), 500


@doctor_api.route('/examinations/<examination_id>/return-to-draft', methods=['POST'])
@jwt_required(role='doctor')
def return_examination_to_draft(examination_id):
    """Permits returning a pre-finalized examination back to Draft for further clinical editing."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        cfg = payload.get('raw_config') or {}
        alloc_id_guard = cfg.get('allocated_report_id')
        if alloc_id_guard:
            guard_alloc = _get_doctor_allocation(db, alloc_id_guard, doctor['doctor_id'])
            if not guard_alloc:
                return jsonify({'error': 'Linked assignment not found or reassigned away from this doctor'}), 403
            blocked = _reject_if_inactive_allocation(db, guard_alloc, login_id, 'return examination to draft')
            if blocked:
                return blocked
        report_doc = cfg.get('report_doc') or {}
        if exam_row.get('status') == 'COMPLETED' or report_doc.get('status') in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Finalized or submitted historical reports cannot be returned to draft'}), 409

        cfg['verification'] = {
            'status': 'NOT_VERIFIED',
            'verified_at': None,
            'verified_by_login_id': None,
            'verified_by_name': None,
            'notes': 'Returned to draft by doctor',
        }
        report_doc['status'] = 'DRAFT'
        cfg['report_doc'] = report_doc
        _update_exam_json_and_fields(db, examination_id, cfg, status='IN_PROGRESS')
        _record_audit(db, login_id, f"Returned Examination {examination_id} to draft")

        alloc_id = cfg.get('allocated_report_id')
        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        return jsonify({
            'message': 'Examination returned to draft status',
            'assignment': build_enriched_assignment(db, alloc, doctor, hospital) if alloc else None,
        }), 200
    except Exception as e:
        logger.error(f"Error returning examination to draft: {e}", exc_info=True)
        return jsonify({'error': 'Failed to return examination to draft'}), 500


@doctor_api.route('/reports', methods=['GET'])
@jwt_required(role='doctor')
def get_reports():
    """Returns medical reports and enriched assignments scoped exclusively to the authenticated doctor."""
    try:
        db = DBConnection()
        doctor, hospital = get_doctor_context(db, request.user['login_id'])
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        assignments = _load_doctor_assignments(db, doctor, hospital)
        return jsonify({'reports': assignments, 'doctor': doctor, 'hospital': hospital}), 200
    except Exception as e:
        logger.error(f"Error listing doctor reports: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load medical reports'}), 500


@doctor_api.route('/reports/<examination_id>/finalize', methods=['POST'])
@jwt_required(role='doctor')
def finalize_report(examination_id):
    """Finalizes a verified medical-forensic examination report, locking it from further edits."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        cfg = payload.get('raw_config') or {}
        alloc_id_guard = cfg.get('allocated_report_id')
        if alloc_id_guard:
            guard_alloc = _get_doctor_allocation(db, alloc_id_guard, doctor['doctor_id'])
            if not guard_alloc:
                return jsonify({'error': 'Linked assignment not found or reassigned away from this doctor'}), 403
            blocked = _reject_if_inactive_allocation(db, guard_alloc, login_id, 'finalize report')
            if blocked:
                return blocked
        verification = cfg.get('verification') or {}
        if verification.get('status') != 'VERIFIED':
            return jsonify({'error': 'Examination must be verified before finalizing the medical report'}), 400

        report_doc = cfg.get('report_doc') or {}
        if report_doc.get('status') in ('FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Medical report has already been finalized'}), 409

        now_utc = utc_now_naive()
        now_iso = ensure_utc_iso(now_utc)
        if not report_doc.get('report_ref'):
            report_doc['report_ref'] = generate_medical_report_ref()
        report_doc['version'] = int(report_doc.get('version') or 1)
        report_doc['status'] = 'FINALIZED'
        report_doc['finalized_at'] = now_iso
        report_doc['generated_at'] = report_doc.get('generated_at') or now_iso
        cfg['report_doc'] = report_doc

        _update_exam_json_and_fields(
            db,
            examination_id,
            cfg,
            status='COMPLETED',
            completed_at=now_utc,
        )

        alloc_id = cfg.get('allocated_report_id')
        if alloc_id:
            db.execute_query(
                "UPDATE allocated_report SET status = 'COMPLETED' WHERE allocated_report_id = %s",
                (alloc_id,),
                commit=True,
            )

        _record_audit(db, login_id, f"Finalized Medical Report {report_doc['report_ref']} ({examination_id})")

        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        return jsonify({
            'message': f"Medical report {report_doc['report_ref']} finalized and locked",
            'report_ref': report_doc['report_ref'],
            'assignment': build_enriched_assignment(db, alloc, doctor, hospital) if alloc else None,
        }), 200
    except Exception as e:
        logger.error(f"Error finalizing medical report: {e}", exc_info=True)
        return jsonify({'error': 'Failed to finalize medical report'}), 500


@doctor_api.route('/reports/<examination_id>/sign', methods=['POST'])
@jwt_required(role='doctor')
def sign_report(examination_id):
    """Digitally signs a finalized medical report using Ed25519 via CIPHORA's KMS & DossierSigner."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        cfg = payload.get('raw_config') or {}
        report_doc = cfg.get('report_doc') or {}
        if report_doc.get('status') not in ('FINALIZED', 'SUBMITTED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Report must be finalized before applying cryptographic digital signature'}), 400

        if (report_doc.get('signature') or {}).get('is_signed'):
            return jsonify({'error': 'Report is already digitally signed'}), 409

        alloc_id = cfg.get('allocated_report_id')
        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        if not alloc:
            return jsonify({'error': 'Linked assignment not found'}), 404
        blocked = _reject_if_inactive_allocation(db, alloc, login_id, 'sign medical report')
        if blocked:
            return blocked
        assignment = build_enriched_assignment(db, alloc, doctor, hospital)

        report_ref = report_doc.get('report_ref') or generate_medical_report_ref()
        report_doc['report_ref'] = report_ref
        _, canonical_json, canonical_bytes, digest = build_canonical_medical_report_payload(
            report_ref, assignment, exam_row, payload, doctor, hospital
        )

        # Real KMS Ed25519 signing (fail-closed if unavailable)
        router = get_agency_router()
        user_ctx = {
            **request.user,
            'hospital_id': doctor.get('hospital_id'),
        }
        try:
            key_id = router.resolve_signing_key_id(user=user_ctx, report=assignment)
            signer = DossierSigner(key_id=key_id)
            sig_meta = signer.sign_manifest_bytes(
                canonical_bytes,
                context={'user': user_ctx, 'report_id': assignment['report_id']},
            )
            # Register public key for subsequent cryptographic verification
            pub_rec = signer._provider.get_public_key(key_id)
            PublicKeyRegistry.register_public_key(key_id=key_id, public_key_material=pub_rec.public_key_bytes)
        except KmsAuthorizationError as auth_err:
            return jsonify({'error': str(auth_err)}), 403
        except (KmsConnectionError, KmsUnavailableError) as kms_err:
            logger.error(f"KMS unavailable while signing doctor report: {kms_err}")
            return jsonify({'error': 'Cryptographic Key Management Service unavailable. Signing aborted.'}), 503
        except (KmsRateLimitError, KmsAuthenticationError, KmsKeyNotFoundError, KmsConfigurationError) as kms_cfg:
            logger.error(f"KMS signing failure: {kms_cfg}")
            return jsonify({'error': 'Digital signing service failed to sign report'}), 500

        if not sig_meta.get('is_signed') or not sig_meta.get('signature_hex'):
            return jsonify({'error': 'Ed25519 signing did not produce a valid signature'}), 500

        signed_at = ensure_utc_iso(utc_now_naive())
        report_doc['signature'] = {
            'is_signed': True,
            'algorithm': sig_meta.get('algorithm', 'Ed25519'),
            'key_id': sig_meta.get('key_id'),
            'fingerprint': sig_meta.get('public_key_fingerprint'),
            'signature_hex': sig_meta.get('signature_hex'),
            'manifest_sha256': digest,
            'canonical_json': canonical_json,
            'signed_at': signed_at,
            'signed_by_name': doctor.get('name'),
        }
        cfg['report_doc'] = report_doc

        _update_exam_json_and_fields(
            db,
            examination_id,
            cfg,
            signing_key_id=str(sig_meta.get('key_id'))[:50],
            signature_hex=str(sig_meta.get('signature_hex'))[:128],
        )

        _record_audit(
            db,
            login_id,
            f"Digitally Signed Report {report_ref} using key {sig_meta.get('key_id')}",
        )

        return jsonify({
            'message': 'Medical report digitally signed with Ed25519',
            'signature': report_doc['signature'],
            'assignment': build_enriched_assignment(db, alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error digitally signing report: {e}", exc_info=True)
        return jsonify({'error': 'Failed to digitally sign medical report'}), 500


@doctor_api.route('/reports/<examination_id>/verify-signature', methods=['GET'])
@jwt_required(role='doctor')
def verify_report_signature(examination_id):
    """Cryptographically verifies the stored Ed25519 signature of a doctor medical report."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, _ = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        sig = (payload.get('report_doc') or {}).get('signature') or {}
        if not sig.get('is_signed') or not sig.get('signature_hex') or not sig.get('canonical_json'):
            return jsonify({'verified': False, 'reason': 'Report has not been digitally signed'}), 200

        is_valid, reason, status_code = DossierSigner.verify_dossier_signature(
            canonical_bytes=sig['canonical_json'].encode('utf-8'),
            signature_hex=sig['signature_hex'],
            key_id=sig.get('key_id'),
            expected_fingerprint=sig.get('fingerprint'),
        )
        return jsonify({
            'verified': bool(is_valid),
            'reason': reason,
            'status_code': status_code,
            'key_id': sig.get('key_id'),
            'fingerprint': sig.get('fingerprint'),
            'signed_at': sig.get('signed_at'),
            'manifest_sha256': sig.get('manifest_sha256'),
        }), 200
    except Exception as e:
        logger.error(f"Error verifying report signature: {e}", exc_info=True)
        return jsonify({'error': 'Signature verification error'}), 500


@doctor_api.route('/reports/<examination_id>/submit', methods=['POST'])
@jwt_required(role='doctor')
def submit_report_to_hospital(examination_id):
    """Submits a finalized medical report to the assigning Hospital without altering evidence custody."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404
        if not hospital:
            return jsonify({'error': 'Assigning Hospital profile not found'}), 404

        exam_row = db.execute_query(
            "SELECT * FROM forensic_examinations WHERE examination_id = %s",
            (examination_id,),
            fetchone=True,
        )
        if not exam_row:
            return jsonify({'error': 'Examination record not found'}), 404
        if exam_row.get('examiner_id') != login_id:
            return jsonify({'error': 'Unauthorized'}), 403

        payload = extract_doctor_exam_payload(exam_row)
        cfg = payload.get('raw_config') or {}
        report_doc = cfg.get('report_doc') or {}

        if report_doc.get('status') in ('SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'):
            return jsonify({'error': 'Medical report has already been submitted to the assigning Hospital'}), 409

        if report_doc.get('status') != 'FINALIZED':
            return jsonify({'error': 'Medical report must be finalized before submission to Hospital'}), 400

        alloc_id = cfg.get('allocated_report_id')
        alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id']) if alloc_id else None
        if not alloc:
            return jsonify({'error': 'Linked assignment not found'}), 404
        blocked = _reject_if_inactive_allocation(db, alloc, login_id, 'submit medical report')
        if blocked:
            return blocked

        now_utc = utc_now_naive()
        now_iso = ensure_utc_iso(now_utc)
        report_ref = report_doc.get('report_ref') or generate_medical_report_ref()
        report_doc['report_ref'] = report_ref
        report_doc['status'] = 'SUBMITTED'
        report_doc['submitted_at'] = now_iso
        report_doc['submitted_to_hospital_id'] = hospital['hospital_id']
        report_doc['submitted_to_hospital_name'] = hospital['name']
        report_doc['submitted_to_login_id'] = hospital['login_id']
        report_doc['hospital_review'] = {
            'status': 'PENDING_HOSPITAL_REVIEW',
            'reviewed_at': None,
            'reviewed_by': None,
            'comments': '',
        }
        cfg['report_doc'] = report_doc

        _update_exam_json_and_fields(db, examination_id, cfg, status='COMPLETED', completed_at=exam_row.get('completed_at') or now_utc)

        # Keep allocated_report synchronized with Hospital view & legacy status expectations
        db.execute_query(
            "UPDATE allocated_report SET status = 'verified' WHERE allocated_report_id = %s",
            (alloc_id,),
            commit=True,
        )
        db.execute_query(
            "INSERT INTO reports_verified (allocate_report_id, status, verified_at) VALUES (%s, %s, %s)",
            (alloc_id, f"submitted:{report_ref}", now_utc),
            commit=True,
        )

        # Non-custody ChainOfCustody submission note (custodian remains strictly unchanged!)
        report_row = db.execute_query("SELECT * FROM report WHERE report_id = %s", (alloc['report_id'],), fetchone=True)
        if report_row:
            findings_preview = str((cfg.get('findings_data') or {}).get('examination_findings') or '')[:180]
            db.execute_query(
                """
                INSERT INTO chain_of_custody (
                    report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                    action_type, event_timestamp, transfer_status, integrity_status, notes
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    'REPORT_SUBMITTED', %s, 'COMPLETED', 'VERIFIED', %s
                )
                """,
                (
                    alloc['report_id'],
                    report_row['crime_id'],
                    login_id,
                    report_row.get('current_custodian_id'),
                    report_row.get('current_custodian_id'),
                    now_utc,
                    f"Medical Report {report_ref} submitted by Dr. {doctor['name']} to {hospital['name']}. Findings: {findings_preview}"[:500],
                ),
                commit=True,
            )

        _record_audit(
            db,
            login_id,
            f"Submitted Medical Report {report_ref} ({examination_id}) to {hospital['name']} (Report #{alloc['report_id']} / EV-{alloc['report_id']:04d})",
        )
        _record_audit(
            db,
            hospital['login_id'],
            f"Hospital report received: {hospital['name']} received medical report {report_ref} ({examination_id}) from Dr. {doctor['name']} (Order #ORD-{alloc_id:04d}, Report #{alloc['report_id']} / EV-{alloc['report_id']:04d})",
        )

        NotificationService.create_notification(
            recipient_id=hospital['login_id'],
            event_type='MEDICAL_REPORT_SUBMITTED',
            title='Medical Report Submitted',
            message=f"Dr. {doctor['name']} submitted medical report {report_ref} for EV-{alloc['report_id']:04d}.",
            category=CATEGORY_COURT_FORENSIC,
            related_entity_type='allocated_report',
            related_entity_id=alloc_id,
            sender_name=doctor['name'],
            target_url='/hospital/dashboard',
        )

        updated_alloc = _get_doctor_allocation(db, alloc_id, doctor['doctor_id'])
        return jsonify({
            'message': f"Medical report {report_ref} submitted to {hospital['name']}",
            'report_ref': report_ref,
            'submitted_at': now_iso,
            'assignment': build_enriched_assignment(db, updated_alloc, doctor, hospital),
        }), 200
    except Exception as e:
        logger.error(f"Error submitting medical report: {e}", exc_info=True)
        return jsonify({'error': 'Failed to submit medical report to hospital'}), 500


@doctor_api.route('/custody-transfers', methods=['GET'])
@jwt_required(role='doctor')
def list_doctor_custody_transfers():
    """Returns custody holds and transfers strictly relevant to the authenticated doctor."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        with db_session() as session:
            transfers = CustodyHandshakeService.list_transfers(
                session=session,
                actor_id=login_id,
                actor_role='doctor',
            )

        held_rows = db.execute_query(
            """
            SELECT r.report_id, r.file_name, r.sha256_hash, r.crime_id, c.fir_no, c.crime_type
            FROM report r
            JOIN crime c ON r.crime_id = c.crime_id
            WHERE r.current_custodian_id = %s
            ORDER BY r.report_id DESC
            """,
            (login_id,),
            fetchall=True,
        ) or []

        from app.services.evidence_status import resolve_evidence_metadata
        held_exhibits = []
        for r in held_rows:
            meta = resolve_evidence_metadata(r['report_id'], r.get('file_name'), db)
            held_exhibits.append({
                'report_id': r['report_id'],
                'exhibit_id': f"EV-{r['report_id']:04d}",
                'evidence_name': meta.get('evidence_name'),
                'evidence_type': meta.get('evidence_type'),
                'fir_no': r.get('fir_no'),
                'crime_type': r.get('crime_type'),
                'sha256_hash': r.get('sha256_hash'),
            })

        return jsonify({
            'has_custody_responsibilities': bool(held_exhibits or transfers),
            'held_exhibits': held_exhibits,
            'transfers': transfers,
            'affiliated_hospital': {
                'hospital_id': hospital['hospital_id'],
                'name': hospital['name'],
                'login_id': hospital['login_id'],
            } if hospital else None,
        }), 200
    except Exception as e:
        logger.error(f"Error listing doctor custody transfers: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load custody transfers'}), 500


@doctor_api.route('/custody-return/<int:report_id>', methods=['POST'])
@jwt_required(role='doctor')
def return_evidence_to_hospital(report_id):
    """Initiates cryptographic handshake return strictly from current-custodian Doctor to their assigning Hospital."""
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, hospital = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404
        if not hospital:
            return jsonify({'error': 'Assigning Hospital profile not found'}), 404

        data = request.get_json(silent=True) or {}
        notes = str(data.get('notes') or f"Returned to {hospital['name']} following medical examination").strip()
        expires_in = int(data.get('expires_in_minutes') or 60)
        upload_folder = os.path.abspath(current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER))

        with db_session() as session:
            result = CustodyHandshakeService.initiate_handshake(
                session=session,
                report_id=report_id,
                actor_id=login_id,
                actor_role='doctor',
                upload_folder=upload_folder,
                destination_login_id=hospital['login_id'],
                destination_station_id=hospital['hospital_id'],
                destination_station_type='hospital',
                expires_in_minutes=expires_in,
                notes=notes,
            )

        return jsonify({
            'message': f"Evidence return handshake initiated to {hospital['name']}",
            'data': result,
        }), 201
    except EvidenceMissingError as eme:
        return jsonify({'error': str(eme)}), 404
    except UnauthorizedTransferError as ute:
        return jsonify({'error': str(ute)}), 403
    except EvidenceIntegrityError as eie:
        return jsonify({'error': str(eie)}), 409
    except CustodyHandshakeError as che:
        return jsonify({'error': str(che)}), 400
    except Exception as e:
        logger.error(f"Error initiating evidence return to hospital: {e}", exc_info=True)
        return jsonify({'error': 'Failed to initiate evidence return'}), 500


@doctor_api.route('/history', methods=['GET'])
@jwt_required(role='doctor')
def examination_history():
    """Returns read-only examination history for the authenticated doctor with search & filters."""
    try:
        db = DBConnection()
        doctor, hospital = get_doctor_context(db, request.user['login_id'])
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        records = _load_doctor_assignments(db, doctor, hospital)

        status_filter = (request.args.get('status') or 'ALL').strip().upper()
        search_q = (request.args.get('search') or '').strip().lower()
        date_from = (request.args.get('date_from') or '').strip()
        date_to = (request.args.get('date_to') or '').strip()

        filtered = []
        for r in records:
            if status_filter != 'ALL' and r['assignment_status'] != status_filter:
                continue
            if search_q:
                haystack = ' '.join([
                    str(r.get('examination_id') or ''),
                    str(r.get('assignment_code') or ''),
                    str(r.get('exhibit_id') or ''),
                    str(r.get('evidence_name') or ''),
                    str(r.get('fir_no') or ''),
                    str(r.get('report_ref') or ''),
                ]).lower()
                if search_q not in haystack:
                    continue
            exam_date = str(r.get('allocated_date') or '')[:10]
            if date_from and exam_date and exam_date < date_from:
                continue
            if date_to and exam_date and exam_date > date_to:
                continue
            filtered.append(r)

        return jsonify({'history': filtered, 'count': len(filtered)}), 200
    except Exception as e:
        logger.error(f"Error loading examination history: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load examination history'}), 500


@doctor_api.route('/activity', methods=['GET'])
@jwt_required(role='doctor')
def doctor_activity():
    try:
        db = DBConnection()
        login_id = request.user['login_id']
        doctor, _ = get_doctor_context(db, login_id)
        if not doctor:
            return jsonify({'error': 'Doctor profile not found'}), 404

        rows = db.execute_query(
            """
            SELECT log_id, login_id, action, created_at
            FROM audit_logs
            WHERE login_id = %s
            ORDER BY log_id DESC
            LIMIT 50
            """,
            (login_id,),
            fetchall=True,
        ) or []
        return jsonify({
            'activity': [
                {
                    'log_id': r['log_id'],
                    'action': r['action'],
                    'created_at': ensure_utc_iso(r.get('created_at')) if r.get('created_at') else None,
                }
                for r in rows
            ]
        }), 200
    except Exception as e:
        logger.error(f"Error loading doctor activity: {e}", exc_info=True)
        return jsonify({'error': 'Failed to load activity history'}), 500


@doctor_api.route('/verify-report/<int:allocated_report_id>', methods=['POST'])
@jwt_required(role='doctor')
def verify_report(allocated_report_id):
    """Legacy verification endpoint preserved with strict doctor ownership & audit integrity."""
    data = request.get_json() or {}
    status = data.get('status', 'verified')

    db = DBConnection()
    doctor_id = get_doctor_id(request.user['login_id'])
    if not doctor_id:
        return jsonify({'error': 'Doctor profile not found'}), 404

    allocated = db.execute_query(
        "SELECT * FROM allocated_report WHERE allocated_report_id = %s AND doctor_id = %s",
        (allocated_report_id, doctor_id),
        fetchone=True,
    )
    if not allocated:
        return jsonify({'error': 'Report not found or unauthorized'}), 404
    blocked = _reject_if_inactive_allocation(db, allocated, request.user['login_id'], 'verify report')
    if blocked:
        return blocked

    db.execute_query(
        "UPDATE allocated_report SET status = %s WHERE allocated_report_id = %s",
        (status, allocated_report_id),
        commit=True,
    )
    db.execute_query(
        "INSERT INTO reports_verified (allocate_report_id, status) VALUES (%s, %s)",
        (allocated_report_id, status),
        commit=True,
    )

    now_utc = utc_now_naive()
    _record_audit(db, request.user['login_id'], f"Verified Report {allocated_report_id}: {status}")

    try:
        report = db.execute_query(
            "SELECT * FROM report WHERE report_id = %s",
            (allocated['report_id'],),
            fetchone=True,
        )
        if report:
            db.execute_query(
                """
                INSERT INTO chain_of_custody (
                    report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                    action_type, event_timestamp, transfer_status, integrity_status, notes
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    'VERIFIED', %s, 'COMPLETED', 'VERIFIED', %s
                )
                """,
                (
                    allocated['report_id'],
                    report['crime_id'],
                    request.user['login_id'],
                    report.get('current_custodian_id'),
                    report.get('current_custodian_id'),
                    now_utc,
                    f"Doctor review completed with status: {status}",
                ),
                commit=True,
            )
    except Exception as e:
        logger.warning(f"Custody recording notice on doctor verify: {e}")

    blockchain_tx = None
    try:
        bc = BlockchainHelper()
        if bc.is_connected():
            report = db.execute_query(
                "SELECT * FROM report WHERE report_id = %s",
                (allocated['report_id'],),
                fetchone=True,
            )
            if report:
                success, tx_hash = bc.add_report(
                    fileid=str(allocated_report_id),
                    lid=str(doctor_id),
                    date=str(datetime.date.today()),
                    description=f'Doctor Verification: {status}',
                    refid=str(allocated['report_id']),
                    status=status,
                    filename=report['file_name'],
                )
                if success:
                    blockchain_tx = tx_hash
    except Exception as e:
        logger.warning(f"Blockchain notice: {e}")

    return jsonify({
        'message': f'Report marked as {status}',
        'blockchain_tx': blockchain_tx,
    })


@doctor_api.route('/blockchain-verify', methods=['GET'])
@jwt_required(role='doctor')
def blockchain_records():
    try:
        bc = BlockchainHelper()
        if not bc.is_connected():
            return jsonify({'error': 'Blockchain not connected. Make sure Ganache is running.'}), 503
        reports = bc.get_all_reports()
        return jsonify({'records': reports})
    except Exception as e:
        logger.error(f"Blockchain verify error: {e}")
        return jsonify({'error': 'Failed to verify blockchain records'}), 500
