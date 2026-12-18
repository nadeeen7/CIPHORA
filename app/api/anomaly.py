import logging
from datetime import datetime, timedelta
from flask import Blueprint, request, jsonify
from sqlalchemy import desc, func
from app.database import db_session
from app.api.middleware import jwt_required
from app.models import (
    Anomaly, AnomalyReview, AuditLog, Crime, PoliceStation, Login
)
from app.services.anomaly_detector import AnomalyDetector
from app.services.scan_coordinator import attempt_scan_execution
from app.tz import utc_now_naive

logger = logging.getLogger(__name__)

anomaly_api = Blueprint('anomaly_api', __name__)

def get_user_station_id(session, user_payload):
    """Retrieve station_id for police user."""
    role = user_payload.get('role')
    login_id = user_payload.get('login_id')
    if role in ['police', 'police_station']:
        station = session.query(PoliceStation).filter_by(login_id=login_id).first()
        if station:
            return station.station_id
    return None

def check_anomaly_access(anomaly, user_payload, session):
    """
    Verify if the requesting user has permission to access or review the anomaly.
    - Admin: full access
    - Police / Station: scoped to crimes in their station
    - Others: no access
    """
    role = user_payload.get('role')
    if role == 'admin':
        return True, "Authorized as Administrator"

    if role in ['police', 'police_station']:
        station_id = get_user_station_id(session, user_payload)
        if not station_id:
            return False, "Police station profile not found"
        
        # If anomaly is tied to a crime, verify station matches
        if anomaly.crime_id:
            crime = session.query(Crime).filter_by(crime_id=anomaly.crime_id).first()
            if crime and crime.station_id == station_id:
                return True, f"Authorized for station #{station_id}"
            return False, f"Anomaly belongs to another station"
        
        # If not tied to a specific crime, check if actor belongs to this station
        if anomaly.actor_id:
            station = session.query(PoliceStation).filter_by(station_id=station_id).first()
            if station and station.login_id == anomaly.actor_id:
                return True, "Authorized for station actor"

        return False, "Access denied: Anomaly outside station jurisdiction"

    return False, f"Role '{role}' is not authorized to access forensic anomalies"


@anomaly_api.route('', methods=['GET'])
@jwt_required()
def list_anomalies():
    """
    List anomalies with filtering, pagination, and role-based / station-based scoping.
    """
    role = request.user.get('role')
    if role not in ['admin', 'police', 'police_station']:
        return jsonify({'error': 'Unauthorized: Access restricted to administrators and police stations'}), 403

    status_filter = request.args.get('status', 'active').upper()
    severity_filter = request.args.get('severity', '').upper()
    type_filter = request.args.get('anomaly_type', '').upper()
    crime_id_filter = request.args.get('crime_id', type=int)

    page = max(1, request.args.get('page', default=1, type=int))
    per_page = min(100, max(1, request.args.get('per_page', default=20, type=int)))

    with db_session() as session:
        query = session.query(Anomaly)

        # 1. Police Station Jurisdiction Scoping
        if role in ['police', 'police_station']:
            station_id = get_user_station_id(session, request.user)
            if not station_id:
                return jsonify({'error': 'Police station profile not found'}), 403
            query = query.join(Crime, Anomaly.crime_id == Crime.crime_id).filter(Crime.station_id == station_id)

        # 2. Filter by Status
        if status_filter == 'ACTIVE':
            query = query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']))
        elif status_filter in ['OPEN', 'UNDER_REVIEW', 'RESOLVED', 'FALSE_POSITIVE']:
            query = query.filter(Anomaly.status == status_filter)
        elif status_filter == 'ALL':
            pass  # return all

        # 3. Filter by Severity
        if severity_filter in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            query = query.filter(Anomaly.severity == severity_filter)

        # 4. Filter by Anomaly Type
        if type_filter:
            query = query.filter(Anomaly.anomaly_type == type_filter)

        # 5. Filter by Crime ID
        if crime_id_filter:
            query = query.filter(Anomaly.crime_id == crime_id_filter)

        total = query.count()
        anomalies = query.order_by(
            desc(Anomaly.severity == 'CRITICAL'),
            desc(Anomaly.severity == 'HIGH'),
            desc(Anomaly.last_occurred_at)
        ).offset((page - 1) * per_page).limit(per_page).all()

        return jsonify({
            'total': total,
            'page': page,
            'per_page': per_page,
            'pages': (total + per_page - 1) // per_page if total > 0 else 1,
            'anomalies': [a.to_dict() for a in anomalies]
        }), 200


@anomaly_api.route('/<int:anomaly_id>', methods=['GET'])
@jwt_required()
def get_anomaly_details(anomaly_id):
    """
    Retrieve full anomaly details, including complete review lifecycle and forensic context.
    """
    role = request.user.get('role')
    if role not in ['admin', 'police', 'police_station']:
        return jsonify({'error': 'Unauthorized: Access restricted'}), 403

    with db_session() as session:
        anomaly = session.query(Anomaly).filter_by(anomaly_id=anomaly_id).first()
        if not anomaly:
            return jsonify({'error': 'Anomaly not found'}), 404

        allowed, reason = check_anomaly_access(anomaly, request.user, session)
        if not allowed:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        data = anomaly.to_dict()
        data['reviews'] = [r.to_dict() for r in anomaly.reviews]
        return jsonify({'anomaly': data}), 200


@anomaly_api.route('/<int:anomaly_id>/review', methods=['POST'])
@jwt_required()
def review_anomaly(anomaly_id):
    """
    Review and triage an anomaly:
    - Updates status and resolution notes
    - Enforces append-only immutable review audit log with reviewer name snapshot
    - RESTRICT delete policy protects review history
    """
    role = request.user.get('role')
    if role not in ['admin', 'police', 'police_station']:
        return jsonify({'error': 'Unauthorized: Only administrators and investigators can review anomalies'}), 403

    payload = request.get_json() or {}
    new_status = payload.get('new_status', '').strip().upper()
    review_notes = payload.get('review_notes', '').strip()

    valid_statuses = ['OPEN', 'UNDER_REVIEW', 'RESOLVED', 'FALSE_POSITIVE']
    if new_status not in valid_statuses:
        return jsonify({'error': f"Invalid status. Must be one of: {', '.join(valid_statuses)}"}), 400

    if not review_notes or len(review_notes) < 3:
        return jsonify({'error': 'Review notes are required (minimum 3 characters)'}), 400

    with db_session() as session:
        anomaly = session.query(Anomaly).filter_by(anomaly_id=anomaly_id).first()
        if not anomaly:
            return jsonify({'error': 'Anomaly not found'}), 404

        allowed, reason = check_anomaly_access(anomaly, request.user, session)
        if not allowed:
            return jsonify({'error': f'Access denied: {reason}'}), 403

        old_status = anomaly.status
        now = utc_now_naive()

        # Update Anomaly record
        anomaly.status = new_status
        anomaly.reviewed_by = request.user.get('login_id')
        anomaly.reviewed_at = now
        anomaly.resolution_notes = review_notes

        # Create immutable AnomalyReview audit record with reviewer_name snapshot
        review_entry = AnomalyReview(
            anomaly_id=anomaly.anomaly_id,
            reviewer_id=request.user.get('login_id'),
            reviewer_name=request.user.get('username') or f"User #{request.user.get('login_id')}",
            previous_status=old_status,
            new_status=new_status,
            review_notes=review_notes,
            created_at=now
        )
        session.add(review_entry)

        # Audit log entry
        session.add(AuditLog(
            login_id=request.user.get('login_id'),
            action=(
                f"ANOMALY_TRIAGE: Anomaly #{anomaly_id} ({anomaly.anomaly_type}) "
                f"transitioned from {old_status} to {new_status}"
            ),
            ip_address=request.remote_addr
        ))

        session.commit()
        logger.info(f"Anomaly #{anomaly_id} updated: {old_status} -> {new_status} by {request.user.get('username')}")

        return jsonify({
            'message': f"Anomaly #{anomaly_id} successfully transitioned to {new_status}",
            'anomaly': anomaly.to_dict(),
            'review': review_entry.to_dict()
        }), 200


@anomaly_api.route('/metrics', methods=['GET'])
@jwt_required()
def anomaly_metrics():
    """
    Get forensic intelligence metrics for dashboard charts and alert counters.
    """
    role = request.user.get('role')
    if role not in ['admin', 'police', 'police_station']:
        return jsonify({'error': 'Unauthorized: Access restricted'}), 403

    with db_session() as session:
        base_query = session.query(Anomaly)

        if role in ['police', 'police_station']:
            station_id = get_user_station_id(session, request.user)
            if not station_id:
                return jsonify({'error': 'Police station profile not found'}), 403
            base_query = base_query.join(Crime, Anomaly.crime_id == Crime.crime_id).filter(Crime.station_id == station_id)

        # Active anomalies count
        total_open = base_query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW'])).count()

        # Severity breakdown of active anomalies
        critical_count = base_query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']), Anomaly.severity == 'CRITICAL').count()
        high_count = base_query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']), Anomaly.severity == 'HIGH').count()
        medium_count = base_query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']), Anomaly.severity == 'MEDIUM').count()
        low_count = base_query.filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']), Anomaly.severity == 'LOW').count()

        # Resolved count
        resolved_count = base_query.filter(Anomaly.status == 'RESOLVED').count()
        false_positive_count = base_query.filter(Anomaly.status == 'FALSE_POSITIVE').count()

        # Type breakdown (all active)
        type_counts = dict(
            session.query(Anomaly.anomaly_type, func.count(Anomaly.anomaly_id))
            .filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW']))
            .group_by(Anomaly.anomaly_type)
            .all()
        )

        # 24h count
        since_24h = utc_now_naive() - timedelta(hours=24)
        count_24h = base_query.filter(Anomaly.detected_at >= since_24h).count()

        # Average risk score
        avg_risk = session.query(func.avg(Anomaly.risk_score)).filter(Anomaly.status.in_(['OPEN', 'UNDER_REVIEW'])).scalar()
        avg_risk = round(float(avg_risk), 2) if avg_risk is not None else 0.0

        return jsonify({
            'metrics': {
                'total_active': total_open,
                'critical_count': critical_count,
                'high_count': high_count,
                'medium_count': medium_count,
                'low_count': low_count,
                'resolved_count': resolved_count,
                'false_positive_count': false_positive_count,
                'detected_last_24h': count_24h,
                'average_risk_score': avg_risk,
                'by_type': type_counts
            }
        }), 200


@anomaly_api.route('/scan', methods=['POST'])
@jwt_required()
def trigger_scan():
    """
    On-demand forensic anomaly detection scan protected by concurrency locking
    and rate-limiting cooldown.
    """
    role = request.user.get('role')
    if role not in ['admin', 'police', 'police_station']:
        return jsonify({'error': 'Unauthorized: Only administrators and investigators can run detection scans'}), 403

    station_id = None
    if role in ['police', 'police_station']:
        with db_session() as session:
            station_id = get_user_station_id(session, request.user)
            if not station_id:
                return jsonify({'error': 'Police station profile not found'}), 403

    with db_session() as session:
        resp_body, status_code, headers = attempt_scan_execution(
            session=session,
            user_id=request.user.get('login_id'),
            station_id=station_id,
            ip_address=request.remote_addr,
            run_scan_fn=AnomalyDetector.run_full_scan
        )
        response = jsonify(resp_body)
        for h_key, h_val in headers.items():
            response.headers[h_key] = h_val
        return response, status_code
