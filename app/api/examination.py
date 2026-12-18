"""
CIPHORA Forensic Examination & Reproducibility REST API Blueprint.
Every Trace Matters.

Provides REST endpoints for:
- Registering forensic examinations with methodology, tool, and config tracking.
- Completing examinations with output artifact digests and findings.
- Registering repeat examinations linked to a parent examination.
- Performing multi-factor reproducibility comparisons.
- Generating verifiable cryptographic attestation reports.
"""

import json
import re
import logging
from flask import Blueprint, request, jsonify, current_app
from sqlalchemy import inspect

from app.database import db_session
from app.api.middleware import jwt_required
from app.models.examination import ForensicExamination, ExaminationCorrection
from app.models.evidence import Report
from app.models.case import Crime
from app.models.user import Lab, PoliceStation
from app.services.evidence_status import enrich_examination_dict_sa
from app.services.audit_service import record_audit_event
from app.services.examination_service import (
    ExaminationService,
    ExaminationError,
    ExaminationNotFoundError,
    EvidenceBaselineTamperedError,
    ExaminationStateError
)

logger = logging.getLogger(__name__)

examination_api = Blueprint('examination_api', __name__)


def ensure_examinations_table(engine):
    """Gracefully ensure forensic_examinations and examination_corrections tables exist without altering alembic_version."""
    try:
        insp = inspect(engine)
        table_names = insp.get_table_names()
        if 'forensic_examinations' not in table_names:
            ForensicExamination.__table__.create(bind=engine, checkfirst=True)
        if 'examination_corrections' not in table_names:
            ExaminationCorrection.__table__.create(bind=engine, checkfirst=True)
    except Exception as e:
        logger.warning(f"Could not auto-ensure forensic examination tables: {e}")


def resolve_report_id(raw_val, session) -> tuple[int | None, str | None]:
    """
    Resolves evidence exhibit string or report integer to a valid Report.report_id.
    Accepts:
      - 50
      - "50"
      - "EV-0050", "EV-50", "EV-2026-0050"
    Returns (report_id, exhibit_code_display).
    """
    if raw_val is None:
        return None, None
    if isinstance(raw_val, int):
        return raw_val, f"EV-{raw_val:04d}"

    s = str(raw_val).strip()
    if not s:
        return None, None

    # Direct integer string
    if s.isdigit():
        rep_id = int(s)
        return rep_id, f"EV-{rep_id:04d}"

    # Pattern: EV-0050 or EV-2026-0050 or EV-50
    m = re.search(r'EV(?:-\d{4})?-?(\d+)', s, re.IGNORECASE)
    if m:
        try:
            cand = int(m.group(1))
            rep = session.query(Report).filter(Report.report_id == cand).first()
            if rep:
                return cand, f"EV-{cand:04d}"
            return cand, s.upper()
        except ValueError:
            pass

    # Lookup by filename
    rep = session.query(Report).filter(Report.file_name.ilike(f"%{s}%")).first()
    if rep:
        return rep.report_id, f"EV-{rep.report_id:04d}"

    return None, s


@examination_api.route('/categories', methods=['GET'])
@jwt_required()
def list_examination_categories():
    """
    GET /api/examinations/categories
    Returns accredited multidisciplinary forensic categories and standard schemas.
    """
    categories = ExaminationService.get_categories()
    return jsonify({
        'count': len(categories),
        'categories': categories,
        'category_names': list(categories.keys())
    }), 200


@examination_api.route('/recommend/<raw_report_id>', methods=['GET'])
@jwt_required()
def recommend_examination_discipline(raw_report_id):
    """
    GET /api/examinations/recommend/<raw_report_id>
    Inspects exhibit metadata and recommends forensic discipline, methodology, and tools.
    Specifically recommends Biological / DNA Forensics for EV-0050 (Blood-Stained Shirt).
    """
    with db_session() as session:
        report_id_int, display_code = resolve_report_id(raw_report_id, session)
        if not report_id_int:
            return jsonify({'error': f"Invalid evidence identifier '{raw_report_id}'"}), 400

        report = session.query(Report).filter(Report.report_id == report_id_int).first()
        if not report:
            return jsonify({'error': f"Evidence Report #{report_id_int} not found"}), 404

        # Extract name and type from collection events
        evidence_name = report.file_name
        evidence_type = 'physical'
        description = report.crime.description if report.crime else ''

        if report.custody_events:
            for ev in report.custody_events:
                if ev.action_type == 'COLLECTION' and ev.notes:
                    try:
                        meta = json.loads(ev.notes)
                        evidence_name = meta.get('evidence_name') or evidence_name
                        evidence_type = meta.get('evidence_type') or evidence_type
                        if meta.get('description'):
                            description += f" {meta.get('description')}"
                        break
                    except Exception:
                        pass

        rec = ExaminationService.recommend_category(
            report_id=report_id_int,
            evidence_name=evidence_name,
            evidence_type=evidence_type,
            description=description
        )
        return jsonify(rec), 200


@examination_api.route('', methods=['POST'])
@jwt_required()
def register_examination():
    """
    POST /api/examinations
    Registers a new forensic examination against an evidence exhibit report.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    if role not in ('admin', 'lab', 'police'):
        return jsonify({'error': 'Unauthorized: Only laboratory analysts, police officers, or administrators can register examinations'}), 403

    data = request.get_json(silent=True) or {}
    raw_report_id = data.get('report_id')
    tool_name = (data.get('tool_name') or '').strip()
    tool_version = (data.get('tool_version') or '').strip()
    operating_system = (data.get('operating_system') or '').strip()

    missing = []
    if not raw_report_id and raw_report_id != 0:
        missing.append('report_id')
    if not tool_name:
        missing.append('tool_name')
    if not tool_version:
        missing.append('tool_version')
    if not operating_system:
        missing.append('operating_system')

    if missing:
        field_labels = {
            'report_id': 'Evidence Exhibit ID',
            'tool_name': 'Forensic Tool Name',
            'tool_version': 'Tool Version',
            'operating_system': 'Operating System / Environment'
        }
        names = [field_labels.get(f, f) for f in missing]
        return jsonify({
            'error': f"Missing required fields: {', '.join(names)}.",
            'missing_fields': missing,
            'field': missing[0],
            'code': 'MISSING_REQUIRED_FIELDS'
        }), 400

    with db_session() as session:
        ensure_examinations_table(session.bind)

        # 1. Resolve Report ID from Exhibit Code or Integer
        report_id_int, display_code = resolve_report_id(raw_report_id, session)
        if report_id_int is None:
            return jsonify({
                'error': f"Invalid Evidence Exhibit ID '{raw_report_id}'. Please select an assigned exhibit (e.g. EV-0050 or 50).",
                'field': 'report_id',
                'code': 'INVALID_EXHIBIT_ID'
            }), 400

        # 2. Verify Evidence Report Existence
        report = session.query(Report).filter(Report.report_id == report_id_int).first()
        if not report:
            return jsonify({
                'error': f"Evidence Exhibit {display_code or f'#{report_id_int}'} was not found in the forensic registry.",
                'field': 'report_id',
                'code': 'EVIDENCE_NOT_FOUND'
            }), 404

        # 3. Authorization & Laboratory/Agency Ownership Scoping
        if role == 'lab':
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            lab_id = lab.lab_id if lab else None
            is_assigned = (lab_id is not None and report.lab_id == lab_id)
            is_custodian = (report.current_custodian_id == login_id)
            if not (is_assigned or is_custodian):
                return jsonify({
                    'error': f"Access Denied: Evidence {display_code or f'#{report_id_int}'} is not assigned to or in the custody of your laboratory.",
                    'code': 'UNAUTHORIZED_EXHIBIT_ACCESS'
                }), 403
        elif role == 'police':
            station = session.query(PoliceStation).filter_by(login_id=login_id).first()
            station_id = station.station_id if station else None
            is_station_case = (station_id is not None and report.crime and report.crime.station_id == station_id)
            is_custodian = (report.current_custodian_id == login_id)
            if not (is_station_case or is_custodian):
                return jsonify({
                    'error': f"Access Denied: Evidence {display_code or f'#{report_id_int}'} is not under the jurisdiction of your police station.",
                    'code': 'UNAUTHORIZED_EXHIBIT_ACCESS'
                }), 403

        # 4. Parse & Validate Configuration Parameters JSON
        raw_config = data.get('configuration_params')
        if raw_config is None or raw_config == '':
            configuration_params = {}
        elif isinstance(raw_config, str):
            try:
                configuration_params = json.loads(raw_config)
            except Exception as e:
                return jsonify({
                    'error': f"Invalid JSON in Configuration Parameters: {str(e)}",
                    'field': 'configuration_params',
                    'code': 'INVALID_JSON_CONFIGURATION'
                }), 400
        elif isinstance(raw_config, dict):
            configuration_params = raw_config
        else:
            return jsonify({
                'error': "Configuration Parameters must be a JSON object (key-value dictionary).",
                'field': 'configuration_params',
                'code': 'INVALID_JSON_CONFIGURATION'
            }), 400

        # 5. Prevent Duplicate In-Progress Examination
        existing_active = session.query(ForensicExamination).filter(
            ForensicExamination.report_id == report_id_int,
            ForensicExamination.tool_name == tool_name,
            ForensicExamination.status == 'IN_PROGRESS'
        ).first()
        if existing_active:
            return jsonify({
                'error': f"An active examination ({existing_active.examination_id}) using '{tool_name}' is already in progress for exhibit {display_code or f'#{report_id_int}'}.",
                'code': 'DUPLICATE_ACTIVE_EXAMINATION',
                'existing_examination_id': existing_active.examination_id
            }), 409

        agency_name = (data.get('agency_name') or '').strip()
        if not agency_name:
            if role == 'lab':
                lab = session.query(Lab).filter_by(login_id=login_id).first()
                agency_name = lab.name if lab else "Central Forensic Science Laboratory"
            elif role == 'police':
                station = session.query(PoliceStation).filter_by(login_id=login_id).first()
                agency_name = station.station_name if station else "Police Station"
            else:
                agency_name = "Forensic Laboratory"

        purpose = (data.get('purpose') or '').strip() or "Evidence Acquisition & Forensic Carving"
        methodology = (data.get('methodology') or '').strip() or "NIST SP 800-86 Guide to Integrating Forensic Techniques"
        category = (data.get('category') or data.get('examination_category') or '').strip() or None
        parent_examination_id = data.get('parent_examination_id')

        try:
            storage_dir = current_app.config.get('UPLOAD_FOLDER')
            exam = ExaminationService.register_examination(
                session=session,
                report_id=report_id_int,
                examiner_id=login_id,
                agency_name=agency_name,
                purpose=purpose,
                methodology=methodology,
                tool_name=tool_name,
                tool_version=tool_version,
                operating_system=operating_system,
                configuration_params=configuration_params,
                parent_examination_id=parent_examination_id,
                storage_dir=storage_dir,
                category=category
            )
            record_audit_event(
                login_id,
                f"Registered Forensic Examination {exam.examination_id} on {display_code or f'EV-{report_id_int:04d}'} ({tool_name})",
                category='FORENSIC',
                severity='INFO',
                session=session,
            )
            return jsonify({
                'message': f"Forensic examination registered successfully for Exhibit {display_code or f'#{report_id_int}'}",
                'examination': enrich_examination_dict_sa(exam, session, role, login_id)
            }), 201
        except EvidenceBaselineTamperedError as e:
            return jsonify({
                'error': f"Evidence baseline validation failed: {str(e)}",
                'code': 'BASELINE_TAMPERED'
            }), 409
        except ExaminationNotFoundError as e:
            return jsonify({'error': str(e), 'code': 'EXAMINATION_NOT_FOUND'}), 404
        except ExaminationError as e:
            return jsonify({'error': str(e), 'code': 'EXAMINATION_ERROR'}), 400
        except Exception as e:
            logger.error(f"Error registering examination on Report #{report_id_int}: {e}")
            return jsonify({'error': f"Failed to register examination: {str(e)}"}), 500


@examination_api.route('', methods=['GET'])
@jwt_required()
def list_examinations():
    """
    GET /api/examinations
    Lists examinations scoped to the authenticated user's authorized agency.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    raw_report_id = request.args.get('report_id')
    status = request.args.get('status')
    category_filter = request.args.get('category')
    examiner_id = request.args.get('examiner_id')
    search_q = request.args.get('q', '').strip()

    with db_session() as session:
        ensure_examinations_table(session.bind)
        query = session.query(ForensicExamination).join(Report, ForensicExamination.report_id == Report.report_id)

        # Laboratory and Agency Scoping
        if role == 'lab':
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            lab_id = lab.lab_id if lab else None
            query = query.filter(
                (Report.lab_id == lab_id) |
                (Report.current_custodian_id == login_id) |
                (ForensicExamination.examiner_id == login_id)
            )
        elif role == 'police':
            station = session.query(PoliceStation).filter_by(login_id=login_id).first()
            station_id = station.station_id if station else None
            query = query.join(Crime, Report.crime_id == Crime.crime_id).filter(
                (Crime.station_id == station_id) |
                (Report.current_custodian_id == login_id) |
                (ForensicExamination.examiner_id == login_id)
            )

        if raw_report_id:
            resolved_id, _ = resolve_report_id(raw_report_id, session)
            if resolved_id:
                query = query.filter(ForensicExamination.report_id == resolved_id)

        if status and status.upper() != 'ALL':
            query = query.filter(ForensicExamination.status == status.upper())

        if examiner_id:
            try:
                query = query.filter(ForensicExamination.examiner_id == int(examiner_id))
            except ValueError:
                pass

        if search_q:
            query = query.filter(
                (ForensicExamination.examination_id.ilike(f"%{search_q}%")) |
                (ForensicExamination.tool_name.ilike(f"%{search_q}%")) |
                (ForensicExamination.purpose.ilike(f"%{search_q}%")) |
                (ForensicExamination.methodology.ilike(f"%{search_q}%")) |
                (ForensicExamination.configuration_params.ilike(f"%{search_q}%")) |
                (ForensicExamination.input_sha256.ilike(f"%{search_q}%")) |
                (Report.file_name.ilike(f"%{search_q}%"))
            )
        elif not request.args.get('include_dev', '').lower() in ('true', '1') and not raw_report_id:
            # Clean dashboard default view: hide automated agent scratch/validation records
            query = query.filter(ForensicExamination.agency_name != 'CIPHORA Synthetic Lab')

        query = query.order_by(ForensicExamination.started_at.desc())
        exams = query.limit(200).all()

        if category_filter and category_filter.upper() != 'ALL':
            cf = category_filter.lower()
            exams = [e for e in exams if cf in e.category.lower() or e.category.lower() == cf]

        return jsonify({
            'count': len(exams),
            'examinations': [enrich_examination_dict_sa(e, session, role, login_id) for e in exams]
        }), 200


@examination_api.route('/<string:examination_id>', methods=['GET'])
@jwt_required()
def get_examination_detail(examination_id: str):
    """
    GET /api/examinations/<examination_id>
    Returns detailed examination metadata, configuration, artifacts, and findings.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    with db_session() as session:
        ensure_examinations_table(session.bind)
        exam = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not exam:
            return jsonify({'error': f"Examination '{examination_id}' not found"}), 404

        if exam.report is not None:
            from app.api.evidence import check_report_authorization
            allowed, reason = check_report_authorization(exam.report, user, session)
            if not allowed:
                record_audit_event(
                    login_id,
                    f"Unauthorized access attempt to Examination {examination_id}",
                    category='SECURITY',
                    severity='WARNING',
                    session=session,
                )
                return jsonify({'error': f"Access denied: {reason}"}), 403

        return jsonify({'examination': enrich_examination_dict_sa(exam, session, role, login_id)}), 200


@examination_api.route('/<string:examination_id>', methods=['PATCH', 'PUT'])
@jwt_required()
def correct_examination_metadata_endpoint(examination_id: str):
    """
    PATCH/PUT /api/examinations/<examination_id>
    Controlled metadata correction of registered forensic examination with immutable audit tracking.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')

    if role not in ('lab', 'admin'):
        return jsonify({'error': 'Unauthorized: Only authorized laboratory examiners or administrators can correct examination metadata.'}), 403

    data = request.get_json(silent=True) or {}
    reason = data.get('reason') or data.get('correction_reason')
    if not reason or not isinstance(reason, str) or len(reason.strip()) < 5:
        return jsonify({
            'error': 'A valid correction reason (minimum 5 characters) is mandatory for all examination metadata modifications.',
            'code': 'CORRECTION_REASON_REQUIRED'
        }), 400

    with db_session() as session:
        ensure_examinations_table(session.bind)
        exam = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not exam:
            return jsonify({'error': f"Examination '{examination_id}' not found", 'code': 'EXAMINATION_NOT_FOUND'}), 404

        # Scoping verification: laboratory must own or have custody of the evidence
        if role == 'lab':
            if not login_id:
                return jsonify({
                    'error': 'Unauthorized: A valid login identity is required.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            if not lab or lab.lab_id is None:
                return jsonify({
                    'error': 'Unauthorized: No active laboratory profile associated with this account.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            if not exam.report:
                return jsonify({
                    'error': 'Unauthorized: Associated evidence report not found.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403

            is_lab_authorized = (
                (exam.report.lab_id is not None and exam.report.lab_id == lab.lab_id) or
                (exam.report.current_custodian_id == login_id)
            )
            if not is_lab_authorized:
                return jsonify({
                    'error': 'Unauthorized: You are not authorized to correct examinations for this laboratory or evidence exhibit.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403

            if exam.examiner_id is not None and exam.examiner_id != login_id:
                return jsonify({
                    'error': f'Unauthorized: Examination is assigned to examiner #{exam.examiner_id}.',
                    'code': 'FORBIDDEN_EXAMINER_MISMATCH'
                }), 403

        try:
            updated_exam, changes = ExaminationService.correct_examination_metadata(
                session=session,
                examination_id=examination_id,
                user_id=login_id,
                user_role=role,
                reason=reason,
                updates=data
            )
            record_audit_event(
                login_id,
                f"Corrected Forensic Examination {examination_id} metadata ({len(changes)} field(s)). Reason: {reason.strip()}",
                category='FORENSIC',
                severity='INFO',
                session=session,
            )
            session.commit()
            return jsonify({
                'message': f"Examination {examination_id} metadata corrected successfully with {len(changes)} audit record(s).",
                'examination': enrich_examination_dict_sa(updated_exam, session, role, login_id),
                'changes': changes,
                'correction_reason': reason.strip()
            }), 200
        except ExaminationNotFoundError as e:
            session.rollback()
            return jsonify({'error': str(e), 'code': 'EXAMINATION_NOT_FOUND'}), 404
        except ExaminationStateError as e:
            session.rollback()
            return jsonify({'error': str(e), 'code': 'STATE_CONFLICT'}), 400
        except ExaminationError as e:
            session.rollback()
            return jsonify({'error': str(e), 'code': 'VALIDATION_ERROR'}), 400
        except Exception as e:
            session.rollback()
            logger.error(f"Error correcting examination metadata for {examination_id}: {e}")
            return jsonify({'error': f"Failed to correct examination metadata: {str(e)}", 'code': 'INTERNAL_ERROR'}), 500


@examination_api.route('/<string:examination_id>/corrections', methods=['GET'])
@jwt_required()
def get_examination_corrections_endpoint(examination_id: str):
    """
    GET /api/examinations/<examination_id>/corrections
    Returns the complete immutable forensic audit trail of all metadata corrections.
    """
    with db_session() as session:
        ensure_examinations_table(session.bind)
        exam = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not exam:
            return jsonify({'error': f"Examination '{examination_id}' not found"}), 404

        corrections = exam.get_correction_history()
        return jsonify({
            'examination_id': examination_id,
            'count': len(corrections),
            'corrections': corrections
        }), 200


@examination_api.route('/<string:examination_id>/complete', methods=['POST'])
@jwt_required(role=['admin', 'lab'])
def complete_examination(examination_id: str):
    """
    POST /api/examinations/<examination_id>/complete
    Records output artifacts, findings narrative, and completes the examination.
    Enforces RBAC: only authorized lab examiners and administrators may complete examinations.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')

    if role not in ('admin', 'lab'):
        return jsonify({'error': 'Unauthorized: Only lab analysts or administrators can complete examinations'}), 403

    data = request.get_json(silent=True) or {}
    output_artifacts = data.get('output_artifacts') or []
    findings = data.get('findings') or ""
    examiner_notes = data.get('examiner_notes')
    signing_key_id = data.get('signing_key_id')
    canonical_manifest = data.get('canonical_manifest')

    with db_session() as session:
        ensure_examinations_table(session.bind)

        # Scoping verification: laboratory must own or have custody of the evidence exhibit
        exam_target = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not exam_target:
            return jsonify({'error': f"Examination '{examination_id}' not found"}), 404

        if role == 'lab':
            if not login_id:
                return jsonify({
                    'error': 'Unauthorized: A valid login identity is required to complete examinations.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            if not lab or lab.lab_id is None:
                return jsonify({
                    'error': 'Unauthorized: No active laboratory profile associated with this account.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            if not exam_target.report:
                return jsonify({
                    'error': 'Unauthorized: Associated evidence report not found.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403

            is_lab_authorized = (
                (exam_target.report.lab_id is not None and exam_target.report.lab_id == lab.lab_id) or
                (exam_target.report.current_custodian_id == login_id)
            )
            if not is_lab_authorized:
                return jsonify({
                    'error': 'Unauthorized: You are not authorized to complete examinations for this laboratory or evidence exhibit.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403

            # If an examiner is specifically assigned, only that examiner can complete it
            if exam_target.examiner_id is not None and exam_target.examiner_id != login_id:
                return jsonify({
                    'error': f'Unauthorized: Examination is assigned to examiner #{exam_target.examiner_id}.',
                    'code': 'FORBIDDEN_EXAMINER_MISMATCH'
                }), 403

        try:
            exam = ExaminationService.complete_examination(
                session=session,
                examination_id=examination_id,
                output_artifacts=output_artifacts,
                findings=findings,
                examiner_notes=examiner_notes,
                signing_key_id=signing_key_id,
                canonical_manifest=canonical_manifest
            )
            record_audit_event(
                login_id,
                f"Completed Forensic Examination {examination_id} (artifacts: {len(output_artifacts or [])})",
                category='FORENSIC',
                severity='INFO',
                session=session,
            )
            return jsonify({
                'message': 'Forensic examination completed successfully',
                'examination': enrich_examination_dict_sa(exam, session, role, login_id)
            }), 200
        except ExaminationNotFoundError as e:
            return jsonify({'error': str(e)}), 404
        except ExaminationStateError as e:
            return jsonify({'error': str(e)}), 400
        except Exception as e:
            logger.error(f"Error completing examination {examination_id}: {e}")
            return jsonify({'error': 'Internal server error'}), 500


@examination_api.route('/<string:examination_id>/repeat', methods=['POST'])
@jwt_required()
def register_repeat_examination(examination_id: str):
    """
    POST /api/examinations/<examination_id>/repeat
    Registers a repeat examination for scientific reproducibility testing.
    Inherits target report and defaults tool/environment from the parent examination.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    if role not in ('admin', 'lab', 'police'):
        return jsonify({'error': 'Unauthorized: Only lab analysts, police officers, or administrators can register examinations'}), 403

    data = request.get_json(silent=True) or {}

    with db_session() as session:
        parent = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not parent:
            return jsonify({'error': f"Parent examination '{examination_id}' not found"}), 404

        login_id = user.get('login_id')
        if role == 'lab':
            if not login_id:
                return jsonify({
                    'error': 'Unauthorized: A valid login identity is required.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            lab = session.query(Lab).filter_by(login_id=login_id).first()
            if not lab or lab.lab_id is None:
                return jsonify({
                    'error': 'Unauthorized: No active laboratory profile associated with this account.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            if not parent.report:
                return jsonify({
                    'error': 'Unauthorized: Associated evidence report not found.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403
            is_lab_authorized = (
                (parent.report.lab_id is not None and parent.report.lab_id == lab.lab_id) or
                (parent.report.current_custodian_id == login_id)
            )
            if not is_lab_authorized:
                return jsonify({
                    'error': 'Unauthorized: Evidence exhibit is not assigned to or in the custody of your laboratory.',
                    'code': 'FORBIDDEN_LAB_SCOPE'
                }), 403

        agency_name = data.get('agency_name') or parent.agency_name
        purpose = data.get('purpose') or f"Reproducibility verification of {examination_id}"
        methodology = data.get('methodology') or parent.methodology
        tool_name = data.get('tool_name') or parent.tool_name
        tool_version = data.get('tool_version') or parent.tool_version
        operating_system = data.get('operating_system') or parent.operating_system
        configuration_params = data.get('configuration_params') if 'configuration_params' in data else parent.get_params_dict()

        try:
            repeat_exam = ExaminationService.register_examination(
                session=session,
                report_id=parent.report_id,
                examiner_id=user.get('login_id'),
                agency_name=agency_name,
                purpose=purpose,
                methodology=methodology,
                tool_name=tool_name,
                tool_version=tool_version,
                operating_system=operating_system,
                configuration_params=configuration_params,
                parent_examination_id=examination_id
            )
            record_audit_event(
                login_id,
                f"Registered Repeat Examination {repeat_exam.examination_id} (Parent: {examination_id})",
                category='FORENSIC',
                severity='INFO',
                session=session,
            )
            return jsonify({
                'message': 'Repeat examination registered successfully',
                'parent_examination_id': examination_id,
                'examination': enrich_examination_dict_sa(repeat_exam, session, role, login_id)
            }), 201
        except EvidenceBaselineTamperedError as e:
            return jsonify({'error': str(e), 'code': 'BASELINE_TAMPERED'}), 409
        except Exception as e:
            logger.error(f"Error registering repeat examination: {e}")
            return jsonify({'error': 'Internal server error'}), 500


@examination_api.route('/reproducibility/compare/<string:original_id>/<string:repeat_id>', methods=['GET'])
@jwt_required()
def compare_examinations(original_id: str, repeat_id: str):
    """
    GET /api/examinations/reproducibility/compare/<original_id>/<repeat_id>
    Executes a multi-factor reproducibility comparison between two examinations.
    """
    user = getattr(request, 'user', {})
    login_id = user.get('login_id')
    with db_session() as session:
        orig = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == original_id
        ).first()
        repeat = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == repeat_id
        ).first()

        if not orig:
            return jsonify({'error': f"Original examination '{original_id}' not found"}), 404
        if not repeat:
            return jsonify({'error': f"Repeat examination '{repeat_id}' not found"}), 404

        from app.api.evidence import check_report_authorization
        for item, label in ((orig, original_id), (repeat, repeat_id)):
            if item.report is not None:
                allowed, reason = check_report_authorization(item.report, user, session)
                if not allowed:
                    record_audit_event(
                        login_id,
                        f"Unauthorized reproducibility compare attempt on Examination {label}",
                        category='SECURITY',
                        severity='WARNING',
                        session=session,
                    )
                    return jsonify({'error': f"Access denied: {reason}"}), 403

        report = ExaminationService.compare_examinations(orig, repeat)
        return jsonify(report), 200


@examination_api.route('/<string:examination_id>/attestation', methods=['GET'])
@jwt_required()
def get_attestation(examination_id: str):
    """
    GET /api/examinations/<examination_id>/attestation
    Returns a verifiable, signed judicial attestation report.
    """
    user = getattr(request, 'user', {})
    login_id = user.get('login_id')
    with db_session() as session:
        exam = session.query(ForensicExamination).filter(
            ForensicExamination.examination_id == examination_id
        ).first()
        if not exam:
            return jsonify({'error': f"Examination '{examination_id}' not found"}), 404

        if exam.report is not None:
            from app.api.evidence import check_report_authorization
            allowed, reason = check_report_authorization(exam.report, user, session)
            if not allowed:
                record_audit_event(
                    login_id,
                    f"Unauthorized attestation access attempt on Examination {examination_id}",
                    category='SECURITY',
                    severity='WARNING',
                    session=session,
                )
                return jsonify({'error': f"Access denied: {reason}"}), 403

        report = ExaminationService.generate_attestation_report(exam)
        return jsonify(report), 200

