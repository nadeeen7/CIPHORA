"""
CIPHORA Evidence Continuity & Gap Detection REST API Blueprint.
Every Trace Matters.

Provides REST endpoints for:
- Synthesizing unified chronological evidence custody timelines.
- Running 7-vector continuity gap scans.
- Querying and filtering continuity findings.
- Submitting authorized human reviews and resolutions with non-tampering judicial disclaimers.
"""

import json
import logging
from flask import Blueprint, request, jsonify

from app.database import db_session
from app.api.middleware import jwt_required
from app.models.anomaly import Anomaly, AnomalyReview
from app.models.evidence import Report
from app.models.case import Crime
from app.models.user import PoliceStation
from app.services.audit_service import record_audit_event
from app.services.continuity_service import (
    EvidenceContinuityService,
    ContinuityReportNotFoundError,
    ContinuityFindingNotFoundError,
    ContinuityServiceError,
    NON_TAMPERING_DISCLAIMER
)

logger = logging.getLogger(__name__)

continuity_api = Blueprint('continuity_api', __name__)

_UNIFORM_REPORT_DENIED = 'Access denied: Evidence report is unavailable or not authorized for your account'
_UNIFORM_FINDING_DENIED = 'Access denied: Continuity finding is unavailable or not authorized for your account'
_ALLOWED_CONTINUITY_READ_ROLES = ('admin', 'police', 'hospital', 'doctor', 'lab')


def _is_report_authorized(session, report, user: dict) -> bool:
    """Checks report-level access using the canonical CIPHORA authorization rules."""
    role = (user or {}).get('role')
    login_id = (user or {}).get('login_id')
    if role == 'admin':
        return True
    if role not in _ALLOWED_CONTINUITY_READ_ROLES or report is None:
        return False

    from app.api.evidence import check_report_authorization
    allowed, _ = check_report_authorization(report, user, session)
    if allowed:
        return True

    # Current custodian fallback if custodian holds report prior to profile link synchronization
    if role in ('lab', 'police') and login_id is not None and report.current_custodian_id == login_id:
        return True
    return False


def _is_anomaly_authorized(session, anom, user: dict) -> bool:
    """Checks whether an authenticated user is authorized for the anomaly's underlying report/case."""
    role = (user or {}).get('role')
    login_id = (user or {}).get('login_id')
    if role == 'admin':
        return True
    if role not in _ALLOWED_CONTINUITY_READ_ROLES or anom is None:
        return False

    if anom.report_id is not None:
        report = session.query(Report).filter(Report.report_id == anom.report_id).first()
        return _is_report_authorized(session, report, user)

    if anom.crime_id is not None and role == 'police' and login_id is not None:
        station = session.query(PoliceStation).filter_by(login_id=login_id).first()
        crime = session.query(Crime).filter_by(crime_id=anom.crime_id).first()
        if station and crime and crime.station_id == station.station_id:
            return True

    return False


@continuity_api.route('/timeline/<int:report_id>', methods=['GET'])
@jwt_required()
def get_timeline(report_id: int):
    """
    GET /api/continuity/timeline/<report_id>
    Synthesizes and returns the ordered chronological custody timeline for an evidence report.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')

    with db_session() as session:
        if role != 'admin':
            report = session.query(Report).filter(Report.report_id == report_id).first()
            if not _is_report_authorized(session, report, user):
                record_audit_event(
                    login_id,
                    f"Unauthorized access attempt to Continuity Timeline for Report #{report_id}",
                    category='SECURITY',
                    severity='WARNING',
                )
                return jsonify({'error': _UNIFORM_REPORT_DENIED}), 403

        try:
            timeline = EvidenceContinuityService.build_evidence_timeline(session, report_id)
            return jsonify({
                'report_id': report_id,
                'event_count': len(timeline),
                'timeline': timeline,
                'disclaimer': NON_TAMPERING_DISCLAIMER
            }), 200
        except ContinuityReportNotFoundError as e:
            return jsonify({'error': str(e)}), 404
        except Exception as e:
            logger.error(f"Error fetching timeline for Report #{report_id}: {e}")
            return jsonify({'error': 'Internal server error'}), 500


@continuity_api.route('/scan/<int:report_id>', methods=['POST'])
@jwt_required()
def scan_continuity(report_id: int):
    """
    POST /api/continuity/scan/<report_id>
    Executes the 7-vector continuity gap detection engine and registers findings.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    if role not in ('admin', 'police', 'lab'):
        record_audit_event(
            login_id,
            f"Unauthorized role '{role}' attempted continuity scan on Report #{report_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Unauthorized: Only investigators, analysts, or administrators can run gap scans'}), 403

    with db_session() as session:
        if role != 'admin':
            report = session.query(Report).filter(Report.report_id == report_id).first()
            if not _is_report_authorized(session, report, user):
                record_audit_event(
                    login_id,
                    f"Unauthorized continuity scan attempt on Report #{report_id}",
                    category='SECURITY',
                    severity='WARNING',
                )
                return jsonify({'error': _UNIFORM_REPORT_DENIED}), 403

        try:
            report_data = EvidenceContinuityService.scan_evidence_continuity(session, report_id)
            return jsonify({
                'message': f"Continuity scan completed. Identified {report_data['findings_count']} findings.",
                'scan_report': report_data
            }), 200
        except ContinuityReportNotFoundError as e:
            return jsonify({'error': str(e)}), 404
        except Exception as e:
            logger.error(f"Error executing continuity scan on Report #{report_id}: {e}")
            return jsonify({'error': 'Internal server error'}), 500


@continuity_api.route('/findings', methods=['GET'])
@jwt_required()
def list_findings():
    """
    GET /api/continuity/findings
    Lists continuity gap findings scoped to reports accessible by the authenticated user.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    if role not in _ALLOWED_CONTINUITY_READ_ROLES:
        return jsonify({'error': 'Unauthorized role for continuity findings'}), 403

    report_id = request.args.get('report_id')
    severity = request.args.get('severity')
    status = request.args.get('status')

    with db_session() as session:
        report_id_int = None
        if report_id is not None and str(report_id).strip() != '':
            try:
                report_id_int = int(report_id)
            except ValueError:
                return jsonify({'error': 'Invalid report_id filter'}), 400

            if role != 'admin':
                target_report = session.query(Report).filter(Report.report_id == report_id_int).first()
                if not _is_report_authorized(session, target_report, user):
                    record_audit_event(
                        login_id,
                        f"Unauthorized continuity findings list attempt for Report #{report_id_int}",
                        category='SECURITY',
                        severity='WARNING',
                    )
                    return jsonify({'error': _UNIFORM_REPORT_DENIED}), 403

        query = session.query(Anomaly).filter(
            Anomaly.anomaly_type.like("CONTINUITY_%")
        )
        if report_id_int is not None:
            query = query.filter(Anomaly.report_id == report_id_int)
        if severity:
            query = query.filter(Anomaly.severity == severity.upper())
        if status:
            query = query.filter(Anomaly.status == status.upper())

        query = query.order_by(Anomaly.detected_at.desc())
        if role == 'admin':
            items = query.limit(100).all()
        else:
            items = []
            for anom in query.all():
                if _is_anomaly_authorized(session, anom, user):
                    items.append(anom)
                    if len(items) >= 100:
                        break

        results = []
        for anom in items:
            ctx = anom.get_context_dict()
            results.append({
                'anomaly_id': anom.anomaly_id,
                'gap_type': anom.anomaly_type.replace("CONTINUITY_", ""),
                'severity': anom.severity,
                'risk_score': anom.risk_score,
                'status': anom.status,
                'title': anom.title,
                'description': anom.description,
                'report_id': anom.report_id,
                'detected_at': anom.detected_at.isoformat() if anom.detected_at else None,
                'occurrence_count': anom.occurrence_count,
                'recommended_action': ctx.get('recommended_action'),
                'supporting_records': ctx.get('supporting_records', []),
                'disclaimer': NON_TAMPERING_DISCLAIMER
            })

        return jsonify({
            'count': len(results),
            'findings': results,
            'disclaimer': NON_TAMPERING_DISCLAIMER
        }), 200


@continuity_api.route('/findings/<int:finding_id>', methods=['GET'])
@jwt_required()
def get_finding_detail(finding_id: int):
    """
    GET /api/continuity/findings/<finding_id>
    Returns detailed finding context, supporting evidence records, and review history.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')

    with db_session() as session:
        anom = session.query(Anomaly).filter(Anomaly.anomaly_id == finding_id).first()
        if role != 'admin':
            if not _is_anomaly_authorized(session, anom, user):
                record_audit_event(
                    login_id,
                    f"Unauthorized access attempt to Continuity Finding #{finding_id}",
                    category='SECURITY',
                    severity='WARNING',
                )
                return jsonify({'error': _UNIFORM_FINDING_DENIED}), 403
        elif not anom:
            return jsonify({'error': f"Finding #{finding_id} not found"}), 404

        reviews = session.query(AnomalyReview).filter(
            AnomalyReview.anomaly_id == finding_id
        ).order_by(AnomalyReview.created_at.desc()).all()

        ctx = anom.get_context_dict()
        return jsonify({
            'anomaly_id': anom.anomaly_id,
            'gap_type': anom.anomaly_type.replace("CONTINUITY_", ""),
            'severity': anom.severity,
            'risk_score': anom.risk_score,
            'status': anom.status,
            'title': anom.title,
            'description': anom.description,
            'report_id': anom.report_id,
            'crime_id': anom.crime_id,
            'detected_at': anom.detected_at.isoformat() if anom.detected_at else None,
            'last_occurred_at': anom.last_occurred_at.isoformat() if anom.last_occurred_at else None,
            'occurrence_count': anom.occurrence_count,
            'resolution_notes': anom.resolution_notes,
            'context': ctx,
            'review_history': [
                {
                    'review_id': r.review_id,
                    'reviewer_id': r.reviewer_id,
                    'reviewer_name': r.reviewer.user_name if r.reviewer else 'UNKNOWN',
                    'previous_status': r.previous_status,
                    'new_status': r.new_status,
                    'notes': r.review_notes,
                    'created_at': r.created_at.isoformat() if r.created_at else None
                }
                for r in reviews
            ],
            'disclaimer': NON_TAMPERING_DISCLAIMER
        }), 200


@continuity_api.route('/findings/<int:finding_id>/review', methods=['POST'])
@jwt_required()
def review_finding(finding_id: int):
    """
    POST /api/continuity/findings/<finding_id>/review
    Authorized investigator triage endpoint: update status and record explanatory notes.
    """
    user = getattr(request, 'user', {})
    role = user.get('role')
    login_id = user.get('login_id')
    if role not in ('admin', 'police', 'lab'):
        record_audit_event(
            login_id,
            f"Unauthorized role '{role}' attempted continuity review on Finding #{finding_id}",
            category='SECURITY',
            severity='WARNING',
        )
        return jsonify({'error': 'Unauthorized: Only investigators, analysts, or administrators can review findings'}), 403

    data = request.get_json(silent=True) or {}
    status = data.get('status')
    notes = data.get('notes')

    if not status or not notes:
        return jsonify({'error': 'Missing required fields: status, notes'}), 400

    with db_session() as session:
        if role != 'admin':
            anom = session.query(Anomaly).filter(Anomaly.anomaly_id == finding_id).first()
            if not _is_anomaly_authorized(session, anom, user):
                record_audit_event(
                    login_id,
                    f"Unauthorized continuity finding review attempt on Finding #{finding_id}",
                    category='SECURITY',
                    severity='WARNING',
                )
                return jsonify({'error': _UNIFORM_FINDING_DENIED}), 403

        try:
            result = EvidenceContinuityService.review_finding(
                session=session,
                anomaly_id=finding_id,
                reviewer_id=user.get('login_id'),
                new_status=status,
                notes=notes
            )
            return jsonify({
                'message': f"Continuity finding #{finding_id} reviewed successfully.",
                'review': result,
                'disclaimer': NON_TAMPERING_DISCLAIMER
            }), 200
        except ContinuityFindingNotFoundError as e:
            return jsonify({'error': str(e)}), 404
        except ContinuityServiceError as e:
            return jsonify({'error': str(e)}), 400
        except Exception as e:
            logger.error(f"Error reviewing finding #{finding_id}: {e}")
            return jsonify({'error': 'Internal server error'}), 500
