"""
CIPHORA Timezone & Datetime Utilities.
Every Trace Matters.

Provides safe, modern Python 3.12+ timezone handling while preserving full
compatibility with legacy TIMESTAMP WITHOUT TIME ZONE database columns
across PostgreSQL, MySQL, and SQLite.
"""

from datetime import datetime, timezone
from typing import Optional, Union
from zoneinfo import ZoneInfo

# Indian Standard Time (IST, UTC+05:30) zone definition
IST_ZONE = ZoneInfo("Asia/Calcutta")

# Verified historical chain_of_custody IDs recorded prior to the UTC standardization,
# where PostgreSQL raw CURRENT_TIMESTAMP was stored as IST wall-clock time.
VERIFIED_LEGACY_IST_COLLECTION_IDS = {23, 24, 42}


def utc_now() -> datetime:
    """
    Returns the current time as a timezone-aware UTC datetime.
    Use for in-memory business logic, duration calculations, and manifest timestamps.
    """
    return datetime.now(timezone.utc)


def utc_now_naive() -> datetime:
    """
    Returns the current time as a naive datetime representing UTC.
    Essential for default values in SQLAlchemy TIMESTAMP WITHOUT TIME ZONE columns
    to avoid schema conflicts or offset comparison errors on PostgreSQL/SQLite.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def ensure_naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """
    Safely converts an aware or naive datetime into a naive UTC datetime.
    """
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def ensure_aware_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """
    Safely converts a naive datetime (established by CIPHORA convention as UTC)
    into a timezone-aware datetime in timezone.utc.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_datetime_safe(dt_input: Optional[Union[datetime, str]]) -> Optional[datetime]:
    """
    Safely parses a datetime instance or ISO-8601 string into a datetime object.
    Supports space- and T-delimiters, Z suffixes, explicit UTC offsets (+/-HH:MM),
    and naive datetime strings.
    Returns None for None, empty strings, or unparseable inputs without inventing timestamps.
    """
    if dt_input is None:
        return None
    if isinstance(dt_input, datetime):
        return dt_input
    if isinstance(dt_input, str):
        clean = dt_input.strip()
        if not clean:
            return None
        # Convert trailing 'Z' / 'z' to '+00:00' for universal ISO parsing across Python versions
        if clean.endswith(('Z', 'z')):
            clean = clean[:-1] + '+00:00'
        try:
            return datetime.fromisoformat(clean)
        except (ValueError, TypeError):
            return None
    return None


def normalize_custody_event_datetime(
    dt: Optional[Union[datetime, str]],
    action_type: Optional[str] = None,
    custody_id: Optional[int] = None
) -> Optional[datetime]:
    """
    Provenance-aware normalization for chain_of_custody event timestamps.
    Safely normalizes naive historical timestamps to timezone-aware UTC datetimes.

    - Accepts either a datetime object or an ISO-8601 string.
    - If dt is already timezone-aware, converts to UTC.
    - If custody_id in VERIFIED_LEGACY_IST_COLLECTION_IDS and action_type == 'COLLECTION':
      the timestamp was recorded under the legacy IST CURRENT_TIMESTAMP convention.
      Attaches Asia/Calcutta tzinfo and converts to UTC.
    - Otherwise, preserves CIPHORA's standard convention treating naive datetimes as UTC.
    """
    if dt is None:
        return None
    parsed = parse_datetime_safe(dt)
    if parsed is None:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc)
    if action_type == 'COLLECTION' and custody_id in VERIFIED_LEGACY_IST_COLLECTION_IDS:
        aware_ist = parsed.replace(tzinfo=IST_ZONE)
        return aware_ist.astimezone(timezone.utc)
    return parsed.replace(tzinfo=timezone.utc)


def serialize_custody_event_iso(
    dt: Optional[Union[datetime, str]],
    action_type: Optional[str] = None,
    custody_id: Optional[int] = None
) -> Optional[str]:
    """
    Serializes a chain_of_custody timestamp (datetime or string) to canonical
    ISO-8601 UTC string format ending with 'Z', applying provenance-aware normalization.
    """
    normalized = normalize_custody_event_datetime(dt, action_type=action_type, custody_id=custody_id)
    if normalized is None:
        return None
    return normalized.isoformat().replace('+00:00', 'Z')


def ensure_utc_iso(
    dt: Optional[Union[datetime, str]],
    action_type: Optional[str] = None,
    custody_id: Optional[int] = None
) -> Optional[str]:
    """
    Serializes a datetime or ISO string to canonical ISO-8601 UTC string format with trailing 'Z'.
    Format: YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DDTHH:MM:SS.ffffffZ
    If custody provenance parameters (action_type, custody_id) are provided,
    delegates to serialize_custody_event_iso() for provenance-aware normalization.
    """
    if dt is None:
        return None
    if action_type is not None or custody_id is not None:
        return serialize_custody_event_iso(dt, action_type=action_type, custody_id=custody_id)
    parsed = parse_datetime_safe(dt)
    if parsed is None:
        return None
    if parsed.tzinfo is not None:
        aware_utc = parsed.astimezone(timezone.utc)
    else:
        aware_utc = parsed.replace(tzinfo=timezone.utc)
    return aware_utc.isoformat().replace('+00:00', 'Z')

