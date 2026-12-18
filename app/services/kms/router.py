"""
CIPHORA Multi-Agency Cryptographic Key Router & Authorization Engine.
Every Trace Matters.

Enforces server-side sovereign key derivation and strict jurisdictional
isolation between police stations, forensic laboratories, and medical examiners.
"""

import os
import yaml
import logging
from typing import Optional, Dict, Any, Tuple

from app.services.kms.base import (
    KmsAuthorizationError,
    KmsConfigurationError
)

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = os.path.join(os.getcwd(), 'config', 'kms_providers.yaml')


class AgencyKeyRouter:
    """
    Authorizes and resolves cryptographic signing keys based on authenticated
    agency context. Prevents cross-agency key impersonation.
    """

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or os.environ.get('CIPHORA_KMS_CONFIG_PATH', DEFAULT_CONFIG_PATH)
        self._agency_mappings: Dict[str, Any] = {}
        self._load_configuration()

    def _load_configuration(self):
        """Loads agency-to-key mappings from YAML or falls back to standard conventions."""
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8') as f:
                    data = yaml.safe_load(f) or {}
                self._agency_mappings = data.get('agency_keys', {})
                logger.info(f"Loaded agency key mappings from {self.config_path}")
                return
            except Exception as e:
                logger.warning(f"Failed to load KMS config from {self.config_path}: {e}")

        # Default standard mapping conventions
        self._agency_mappings = {
            'police_stations': {},
            'laboratories': {},
            'hospitals': {},
            'court': {'key_name': 'ciphora-court-district'}
        }

    def resolve_signing_key_id(
        self,
        user: Dict[str, Any],
        report: Any,
        requested_key_id: Optional[str] = None
    ) -> str:
        """
        Derives and strictly authorizes the signing key ID for a dossier issuance request.
        Ignores or strictly validates any client-supplied key ID against the caller's jurisdiction.

        Args:
            user: Authenticated user dict from JWT (login_id, type, station_id, etc.).
            report: Report model or dictionary containing case/station attribution.
            requested_key_id: Optional key ID requested by client.

        Returns:
            Authorized key ID string.

        Raises:
            KmsAuthorizationError: If the caller is not authorized to sign with the derived/requested key.
        """
        if not user or not isinstance(user, dict):
            raise KmsAuthorizationError("Missing authenticated user context for cryptographic signing")

        user_type = str(user.get('role') or user.get('type') or '').lower()
        login_id = user.get('login_id')

        # 1. Determine authorized agency key ID by caller type
        derived_key_id: str

        if user_type == 'police':
            station_id = user.get('station_id')
            if not station_id and report:
                if hasattr(report, 'crime') and report.crime:
                    station_id = getattr(report.crime, 'station_id', None)
                elif hasattr(report, 'station_id'):
                    station_id = getattr(report, 'station_id', None)
                elif isinstance(report, dict):
                    station_id = report.get('station_id')

            if not station_id and login_id:
                try:
                    from app.models import PoliceStation
                    from app.db import db_session
                    with db_session() as session:
                        ps = session.query(PoliceStation).filter_by(login_id=login_id).first()
                        if ps:
                            station_id = ps.station_id
                except Exception:
                    pass

            if not station_id:
                raise KmsAuthorizationError("Police user must have a valid station_id to issue certified dossiers")

            # Check config override or standard convention
            custom_map = self._agency_mappings.get('police_stations', {}).get(int(station_id), {})
            derived_key_id = custom_map.get('key_name', f"ciphora-police-station{station_id}")

        elif user_type == 'lab':
            lab_id = user.get('lab_id')
            if not lab_id and report:
                lab_id = getattr(report, 'lab_id', None)
            if not lab_id and login_id:
                try:
                    from app.models import Lab
                    from app.db import db_session
                    with db_session() as session:
                        lb = session.query(Lab).filter_by(login_id=login_id).first()
                        if lb:
                            lab_id = lb.lab_id
                except Exception:
                    pass
            lab_id = lab_id or 1

            custom_map = self._agency_mappings.get('laboratories', {}).get(int(lab_id), {})
            derived_key_id = custom_map.get('key_name', f"ciphora-lab-{lab_id}")

        elif user_type in ('doctor', 'hospital'):
            hosp_id = user.get('hospital_id')
            if not hosp_id and login_id:
                try:
                    from app.models import Hospital
                    from app.db import db_session
                    with db_session() as session:
                        hp = session.query(Hospital).filter_by(login_id=login_id).first()
                        if hp:
                            hosp_id = hp.hospital_id
                except Exception:
                    pass
            hosp_id = hosp_id or 1

            custom_map = self._agency_mappings.get('hospitals', {}).get(int(hosp_id), {})
            derived_key_id = custom_map.get('key_name', f"ciphora-hospital-{hosp_id}")

        elif user_type == 'admin':
            court_map = self._agency_mappings.get('court', {})
            court_key = court_map.get('key_name', 'ciphora-court-district')

            # Admin can sign as court authority or station authority
            if requested_key_id and str(requested_key_id).strip() == court_key:
                derived_key_id = court_key
            else:
                report_station = None
                if report:
                    if hasattr(report, 'crime') and report.crime:
                        report_station = getattr(report.crime, 'station_id', None)
                    elif hasattr(report, 'station_id'):
                        report_station = getattr(report, 'station_id', None)
                    elif isinstance(report, dict):
                        report_station = report.get('station_id')

                if report_station:
                    custom_map = self._agency_mappings.get('police_stations', {}).get(int(report_station), {})
                    derived_key_id = custom_map.get('key_name', f"ciphora-police-station{report_station}")
                else:
                    derived_key_id = court_key

        else:
            raise KmsAuthorizationError(f"User role '{user_type}' is not authorized to execute digital signing operations")

        # 2. Strict Anti-Spoofing: If client requested a specific key ID, it MUST match derived key ID
        if requested_key_id and str(requested_key_id).strip():
            clean_req = str(requested_key_id).strip()
            # Allow legacy default in dev/test only
            is_dev = os.environ.get('FLASK_ENV') != 'production' and os.environ.get('CIPHORA_PRODUCTION') != '1'
            if is_dev and clean_req == 'ciphora-ed25519-2026-v1':
                return clean_req

            if clean_req != derived_key_id:
                raise KmsAuthorizationError(
                    f"Jurisdictional violation: User role '{user_type}' is not permitted to sign "
                    f"with key '{clean_req}'. Authorized key is '{derived_key_id}'."
                )

        return derived_key_id
