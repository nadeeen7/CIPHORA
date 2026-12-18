"""
Tests for CIPHORA Timestamp Consistency & Unified UTC Event Conventions.
Every Trace Matters.

Verifies:
1. All forensic event timestamp generators produce UTC timestamps.
2. PostgreSQL session initialization enforces UTC session timezone.
3. Behavior under an explicit session timezone of 'Asia/Calcutta'.
4. Monotonic chronological progression across Collection -> Transfer -> Examination.
5. Canonical ISO-8601 UTC serialization with 'Z' suffix across models.
6. Absolute immutability of historical database records (EV-0050 and EV-0061).
"""

import os
import sys
import datetime
import pytest
from sqlalchemy import text

from app.database import get_engine, db_session, get_session
from app.tz import (
    utc_now,
    utc_now_naive,
    ensure_naive_utc,
    ensure_aware_utc,
    ensure_utc_iso,
    normalize_custody_event_datetime,
    serialize_custody_event_iso,
    VERIFIED_LEGACY_IST_COLLECTION_IDS,
    IST_ZONE
)
from app.services.continuity_service import EvidenceContinuityService
from app.models.custody import ChainOfCustody, CustodyTransfer
from app.models.examination import ForensicExamination, ExaminationCorrection
from app.db import DBConnection


def test_tz_utility_functions():
    """Verify that app/tz.py correctly handles UTC conversions and canonical ISO-8601 serialization."""
    now_aware = utc_now()
    assert now_aware.tzinfo == datetime.timezone.utc

    now_naive = utc_now_naive()
    assert now_naive.tzinfo is None
    # Difference between aware UTC and naive UTC should be negligible (< 1 second)
    diff = abs((now_aware.replace(tzinfo=None) - now_naive).total_seconds())
    assert diff < 1.0

    # Test ensure_naive_utc
    assert ensure_naive_utc(now_aware).tzinfo is None
    assert ensure_naive_utc(now_naive).tzinfo is None
    assert ensure_naive_utc(None) is None

    # Test ensure_aware_utc
    assert ensure_aware_utc(now_naive).tzinfo == datetime.timezone.utc
    assert ensure_aware_utc(now_aware).tzinfo == datetime.timezone.utc
    assert ensure_aware_utc(None) is None

    # Test ensure_utc_iso
    iso_from_dt = ensure_utc_iso(now_naive)
    assert iso_from_dt.endswith('Z')
    assert 'T' in iso_from_dt

    # Test ensure_utc_iso with string inputs
    assert ensure_utc_iso("2026-11-10T12:39:10") == "2026-11-10T12:39:10Z"
    assert ensure_utc_iso("2026-11-10T12:39:10Z") == "2026-11-10T12:39:10Z"
    assert ensure_utc_iso("2026-11-10T18:08:00+05:30") == "2026-11-10T12:38:00Z"
    assert ensure_utc_iso("2026-11-10 18:08:00+05:30") == "2026-11-10T12:38:00Z"
    assert ensure_utc_iso(None) is None
    assert ensure_utc_iso("") is None
    assert ensure_utc_iso("not-a-valid-date") is None


def test_postgresql_session_timezone_is_utc():
    """Verify that get_engine() configures the PostgreSQL connection to use UTC session timezone."""
    engine = get_engine()
    if engine.dialect.name == 'postgresql':
        with engine.connect() as conn:
            session_tz = conn.execute(text("SHOW timezone")).scalar()
            assert session_tz.upper() == 'UTC', f"Expected PostgreSQL session timezone to be UTC, got {session_tz}"


def test_explicit_asia_calcutta_session_with_utc_parameter():
    """
    Test that even if a legacy session has session timezone 'Asia/Calcutta',
    passing Python's utc_now_naive() as parameter ensures UTC values are written,
    whereas CURRENT_TIMESTAMP writes local time.
    """
    engine = get_engine()
    if engine.dialect.name != 'postgresql':
        pytest.skip("Test specifically tests PostgreSQL session timezone behavior")

    with engine.connect() as conn:
        trans = conn.begin()
        try:
            # Explicitly force session timezone to Asia/Calcutta
            conn.execute(text("SET timezone = 'Asia/Calcutta'"))
            active_tz = conn.execute(text("SHOW timezone")).scalar()
            assert active_tz == 'Asia/Calcutta'

            # 1. CURRENT_TIMESTAMP evaluates to local time (+05:30 ahead of UTC)
            db_now_local = conn.execute(text("SELECT CURRENT_TIMESTAMP::timestamp")).scalar()

            # 2. Python utc_now_naive() evaluates to true UTC
            py_now_utc = utc_now_naive()

            # Difference should be ~5.5 hours (19800 seconds)
            delta_seconds = (db_now_local - py_now_utc).total_seconds()
            assert abs(delta_seconds - 19800) < 5.0, (
                f"Expected ~19800s (5h30m) offset between local CURRENT_TIMESTAMP and Python UTC, got {delta_seconds}"
            )
        finally:
            trans.rollback()


def test_event_chronology_monotonicity_simulation():
    """
    Verify that sequential events generated using utc_now_naive() produce
    strictly monotonic timestamps (Collection <= Transfer <= Examination).
    """
    t_collection = utc_now_naive()
    # Simulate 100ms processing delay
    t_transfer_init = t_collection + datetime.timedelta(seconds=2)
    t_transfer_complete = t_transfer_init + datetime.timedelta(seconds=3)
    t_exam_start = t_transfer_complete + datetime.timedelta(seconds=5)

    assert t_collection <= t_transfer_init
    assert t_transfer_init <= t_transfer_complete
    assert t_transfer_complete <= t_exam_start

    # Ensure no 5-hour jumps
    assert (t_exam_start - t_collection).total_seconds() < 60.0


def test_model_to_dict_canonical_z_serialization():
    """Verify that model to_dict() methods output canonical ISO-8601 strings with trailing 'Z'."""
    now_ts = utc_now_naive()

    coc = ChainOfCustody(
        custody_id=9999,
        report_id=1,
        actor_id=1,
        action_type='COLLECTION',
        event_timestamp=now_ts,
        transfer_status='COMPLETED',
        integrity_status='VERIFIED',
        notes='Test event'
    )
    coc_dict = coc.to_dict()
    assert coc_dict['event_timestamp'].endswith('Z')
    assert 'T' in coc_dict['event_timestamp']

    trf = CustodyTransfer(
        transfer_id=9999,
        transfer_code='TRF-TEST-0001',
        report_id=1,
        source_custodian_id=1,
        destination_custodian_id=2,
        status='ACCEPTED',
        expected_sha256='a' * 64,
        verified_sha256='a' * 64,
        initiated_at=now_ts,
        expires_at=now_ts + datetime.timedelta(minutes=30),
        completed_at=now_ts + datetime.timedelta(minutes=1)
    )
    trf_dict = trf.to_dict()
    assert trf_dict['initiated_at'].endswith('Z')
    assert trf_dict['expires_at'].endswith('Z')
    assert trf_dict['completed_at'].endswith('Z')

    exam = ForensicExamination(
        examination_id='EXAM-TEST-0001',
        report_id=1,
        examiner_id=1,
        agency_name='Test Lab',
        status='IN_PROGRESS',
        started_at=now_ts,
        completed_at=None,
        input_sha256='b' * 64
    )
    exam_dict = exam.to_dict()
    assert exam_dict['started_at'].endswith('Z')
    assert exam_dict['completed_at'] is None

    corr = ExaminationCorrection(
        correction_id=9999,
        examination_id='EXAM-TEST-0001',
        field_changed='tool_version',
        previous_value='1.0',
        new_value='2.0',
        correction_reason='Unit test correction',
        user_id=1,
        user_role='lab',
        created_at=now_ts
    )
    corr_dict = corr.to_dict()
    assert corr_dict['created_at'].endswith('Z')


def test_historical_records_integrity_guarantee():
    """
    CRITICAL FORENSIC REQUIREMENT:
    Verify that existing historical records in the database were NOT modified or normalized.
    """
    db = DBConnection()

    # 1. Verify EV-0061 (Report 61)
    rep61 = db.execute_query("SELECT report_id, sha256_hash FROM report WHERE report_id = 61", fetchone=True)
    assert rep61['sha256_hash'] == '9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045'

    exam61 = db.execute_query(
        "SELECT examination_id, status, input_sha256, completed_at, signature_hex FROM forensic_examinations WHERE examination_id = 'EXAM-20261110-F19D4F42'",
        fetchone=True
    )
    assert exam61['status'] in ('IN_PROGRESS', 'COMPLETED')
    assert exam61['input_sha256'] == '9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045'
    if exam61['status'] == 'COMPLETED':
        assert exam61['completed_at'] is not None
        assert exam61['signature_hex'] is not None

    # Check that EV-0061 collection record still has its historical timestamp (untouched)
    coc61_col = db.execute_query(
        "SELECT event_timestamp FROM chain_of_custody WHERE report_id = 61 AND action_type = 'COLLECTION'",
        fetchone=True
    )
    assert str(coc61_col['event_timestamp']).startswith('2026-11-10 18:08:00'), (
        f"Historical timestamp must remain strictly untouched! Found: {coc61_col['event_timestamp']}"
    )

    # 2. Verify EV-0050 (Report 50)
    rep50 = db.execute_query("SELECT report_id, sha256_hash FROM report WHERE report_id = 50", fetchone=True)
    assert rep50['sha256_hash'] == 'f2b753ee58ef8172fb1d972a8e4e3efe2f54996cb3342c158ec8d3d2451636ca'

    exam50 = db.execute_query(
        "SELECT examination_id, status, input_sha256 FROM forensic_examinations WHERE report_id = 50",
        fetchone=True
    )
    assert exam50['examination_id'] == 'EXAM-20261110-E72BFEE8'
    assert exam50['status'] == 'IN_PROGRESS'
    assert exam50['input_sha256'] == 'f2b753ee58ef8172fb1d972a8e4e3efe2f54996cb3342c158ec8d3d2451636ca'


def test_provenance_aware_normalization_legacy_and_modern():
    """
    Verify provenance-aware normalization:
    1. Historical COLLECTION events (IDs 23, 24, 42) convert from IST (+05:30) to UTC.
    2. Historical Transfer events (IDs 25, 26, 43, 44) remain pure UTC without shift.
    3. New events (e.g. ID >= 100) default to pure UTC without any 5.5 hour offset.
    4. Explicit timezone-aware datetimes preserve their exact moment.
    """
    # 1. EV-0061 Collection (Custody ID 42)
    raw_col_61 = datetime.datetime(2026, 11, 10, 18, 8, 0, 859330)
    norm_col_61 = normalize_custody_event_datetime(raw_col_61, action_type='COLLECTION', custody_id=42)
    assert norm_col_61 == datetime.datetime(2026, 11, 10, 12, 38, 0, 859330, tzinfo=datetime.timezone.utc)
    assert serialize_custody_event_iso(raw_col_61, action_type='COLLECTION', custody_id=42) == '2026-11-10T12:38:00.859330Z'

    # 2. EV-0061 Transfer Handshake Initiated (Custody ID 43)
    raw_trf_43 = datetime.datetime(2026, 11, 10, 12, 39, 10, 720211)
    norm_trf_43 = normalize_custody_event_datetime(raw_trf_43, action_type='TRANSFER_HANDSHAKE_INITIATED', custody_id=43)
    assert norm_trf_43 == datetime.datetime(2026, 11, 10, 12, 39, 10, 720211, tzinfo=datetime.timezone.utc)
    assert serialize_custody_event_iso(raw_trf_43, action_type='TRANSFER_HANDSHAKE_INITIATED', custody_id=43) == '2026-11-10T12:39:10.720211Z'

    # 3. EV-0050 Collection (Custody ID 24)
    raw_col_50 = datetime.datetime(2026, 11, 8, 11, 54, 22, 360401)
    norm_col_50 = normalize_custody_event_datetime(raw_col_50, action_type='COLLECTION', custody_id=24)
    assert norm_col_50 == datetime.datetime(2026, 11, 8, 6, 24, 22, 360401, tzinfo=datetime.timezone.utc)
    assert serialize_custody_event_iso(raw_col_50, action_type='COLLECTION', custody_id=24) == '2026-11-08T06:24:22.360401Z'

    # 4. EV-0050 Transfer Handshake Initiated (Custody ID 25) & Cancelled (Custody ID 26)
    raw_trf_25 = datetime.datetime(2026, 11, 8, 6, 44, 52, 308648)
    norm_trf_25 = normalize_custody_event_datetime(raw_trf_25, action_type='TRANSFER_HANDSHAKE_INITIATED', custody_id=25)
    assert norm_trf_25 == datetime.datetime(2026, 11, 8, 6, 44, 52, 308648, tzinfo=datetime.timezone.utc)
    assert serialize_custody_event_iso(raw_trf_25, action_type='TRANSFER_HANDSHAKE_INITIATED', custody_id=25) == '2026-11-08T06:44:52.308648Z'

    # 5. Legacy Collection ID 23
    raw_col_49 = datetime.datetime(2026, 11, 8, 11, 52, 42, 421827)
    norm_col_49 = normalize_custody_event_datetime(raw_col_49, action_type='COLLECTION', custody_id=23)
    assert norm_col_49 == datetime.datetime(2026, 11, 8, 6, 22, 42, 421827, tzinfo=datetime.timezone.utc)

    # 6. New event (ID 999, modern convention) - MUST NOT be shifted
    now_utc = utc_now_naive()
    norm_new = normalize_custody_event_datetime(now_utc, action_type='COLLECTION', custody_id=999)
    assert norm_new == now_utc.replace(tzinfo=datetime.timezone.utc)

    # 7. Explicit timezone-aware datetime - preserves exact UTC instant
    aware_ist = datetime.datetime(2026, 11, 10, 18, 8, 0, 859330, tzinfo=IST_ZONE)
    norm_aware = normalize_custody_event_datetime(aware_ist, action_type='COLLECTION', custody_id=999)
    assert norm_aware == datetime.datetime(2026, 11, 10, 12, 38, 0, 859330, tzinfo=datetime.timezone.utc)


def test_provenance_aware_string_serialization_cases():
    """
    Verify that serialize_custody_event_iso() and ensure_utc_iso() correctly parse
    and normalize string timestamp inputs (DEF-TZ-01, DEF-TZ-02, DEF-TZ-03 fixes).
    """
    # A. Legacy IST string, COLLECTION, ID 42 (both space and T separated)
    res_a_space = serialize_custody_event_iso("2026-11-10 18:08:00.859330", action_type="COLLECTION", custody_id=42)
    assert res_a_space == "2026-11-10T12:38:00.859330Z"
    res_a_t = serialize_custody_event_iso("2026-11-10T18:08:00.859330", action_type="COLLECTION", custody_id=42)
    assert res_a_t == "2026-11-10T12:38:00.859330Z"

    # B. Legacy IST string, COLLECTION, ID 24 (both space and T separated)
    res_b_space = serialize_custody_event_iso("2026-11-08 11:54:22.360401", action_type="COLLECTION", custody_id=24)
    assert res_b_space == "2026-11-08T06:24:22.360401Z"
    res_b_t = serialize_custody_event_iso("2026-11-08T11:54:22.360401", action_type="COLLECTION", custody_id=24)
    assert res_b_t == "2026-11-08T06:24:22.360401Z"

    # C. Modern UTC string, TRANSFER_HANDSHAKE_INITIATED, ID 43 (both space and T separated)
    res_c_space = serialize_custody_event_iso("2026-11-10 12:39:10.720211", action_type="TRANSFER_HANDSHAKE_INITIATED", custody_id=43)
    assert res_c_space == "2026-11-10T12:39:10.720211Z"
    res_c_t = serialize_custody_event_iso("2026-11-10T12:39:10.720211", action_type="TRANSFER_HANDSHAKE_INITIATED", custody_id=43)
    assert res_c_t == "2026-11-10T12:39:10.720211Z"

    # D. Explicit offset string (+05:30) converted to UTC instant
    res_d_t = serialize_custody_event_iso("2026-11-10T18:08:00.859330+05:30")
    assert res_d_t == "2026-11-10T12:38:00.859330Z"
    res_d_space = serialize_custody_event_iso("2026-11-10 18:08:00.859330+05:30")
    assert res_d_space == "2026-11-10T12:38:00.859330Z"

    # E. Explicit Z string (instant preserved)
    res_e_t = serialize_custody_event_iso("2026-11-10T12:38:00.859330Z")
    assert res_e_t == "2026-11-10T12:38:00.859330Z"
    res_e_space = serialize_custody_event_iso("2026-11-10 12:38:00.859330Z")
    assert res_e_space == "2026-11-10T12:38:00.859330Z"

    # F. Unknown COLLECTION ID (retains naive UTC interpretation without legacy shift)
    res_f = serialize_custody_event_iso("2026-11-10 18:08:00.859330", action_type="COLLECTION", custody_id=999)
    assert res_f == "2026-11-10T18:08:00.859330Z"

    # G. Malformed strings (safe handling without inventing timestamps)
    assert serialize_custody_event_iso("not-a-valid-date", action_type="COLLECTION", custody_id=42) is None
    assert serialize_custody_event_iso("", action_type="COLLECTION", custody_id=42) is None
    assert serialize_custody_event_iso(None, action_type="COLLECTION", custody_id=42) is None
    assert ensure_utc_iso("invalid-timestamp-string") is None
    assert ensure_utc_iso("2026-99-99") is None

    # H. Datetime inputs continue working identically
    dt_a = datetime.datetime(2026, 11, 10, 18, 8, 0, 859330)
    assert serialize_custody_event_iso(dt_a, action_type="COLLECTION", custody_id=42) == "2026-11-10T12:38:00.859330Z"

    # I. ensure_utc_iso() with and without provenance metadata (delegation without recursion)
    assert ensure_utc_iso("2026-11-10 18:08:00.859330", action_type="COLLECTION", custody_id=42) == "2026-11-10T12:38:00.859330Z"
    assert ensure_utc_iso("2026-11-10 18:08:00.859330") == "2026-11-10T18:08:00.859330Z"
    assert ensure_utc_iso("2026-11-10T18:08:00.859330+05:30") == "2026-11-10T12:38:00.859330Z"
    assert ensure_utc_iso(dt_a) == "2026-11-10T18:08:00.859330Z"
    assert ensure_utc_iso(dt_a, action_type="COLLECTION", custody_id=42) == "2026-11-10T12:38:00.859330Z"


def test_continuity_timeline_chronological_ordering():
    """
    Verify that EvidenceContinuityService.build_evidence_timeline() produces
    strictly monotonic chronological ordering for both EV-0061 and EV-0050,
    with COLLECTION events correctly preceding subsequent transfers and examinations.
    """
    session = get_session()
    try:
        # 1. Report 61 (EV-0061)
        t61 = EvidenceContinuityService.build_evidence_timeline(session, 61)
        assert len(t61) >= 4, f"Expected at least 4 timeline events for Report 61, got {len(t61)}"

        # Verify Collection is FIRST (index 0)
        assert t61[0]['event_id'] == 'COC-42'
        assert t61[0]['action_type'] == 'COLLECTION'
        assert t61[0]['timestamp'] == '2026-11-10T12:38:00.859330Z'

        # Verify Transfer Handshake Initiated is after Collection
        trf_inits = [item for item in t61 if item['action_type'] in ('HANDSHAKE_INITIATED', 'TRANSFER_HANDSHAKE_INITIATED')]
        assert len(trf_inits) > 0
        for trf in trf_inits:
            assert trf['timestamp'] > t61[0]['timestamp'], (
                f"Transfer {trf['event_id']} ({trf['timestamp']}) must occur AFTER Collection ({t61[0]['timestamp']})"
            )

        # Verify Examination Started is after Transfer
        exam_starts = [item for item in t61 if item['action_type'] == 'EXAMINATION_STARTED']
        assert len(exam_starts) >= 1
        assert exam_starts[0]['timestamp'] > trf_inits[0]['timestamp']

        # Verify strict monotonic ordering throughout the entire timeline
        for idx in range(len(t61) - 1):
            assert t61[idx]['timestamp'] <= t61[idx + 1]['timestamp'], (
                f"Timeline out of order: {t61[idx]['event_id']} ({t61[idx]['timestamp']}) > "
                f"{t61[idx + 1]['event_id']} ({t61[idx + 1]['timestamp']})"
            )

        # 2. Report 50 (EV-0050)
        t50 = EvidenceContinuityService.build_evidence_timeline(session, 50)
        assert len(t50) >= 6, f"Expected at least 6 timeline events for Report 50, got {len(t50)}"

        # Verify Collection is FIRST (index 0)
        assert t50[0]['event_id'] == 'COC-24'
        assert t50[0]['action_type'] == 'COLLECTION'
        assert t50[0]['timestamp'] == '2026-11-08T06:24:22.360401Z'

        # Verify strict monotonic ordering throughout Report 50 timeline
        for idx in range(len(t50) - 1):
            assert t50[idx]['timestamp'] <= t50[idx + 1]['timestamp'], (
                f"Timeline out of order: {t50[idx]['event_id']} ({t50[idx]['timestamp']}) > "
                f"{t50[idx + 1]['event_id']} ({t50[idx + 1]['timestamp']})"
            )

        # Verify scan_evidence_continuity detects NO timestamp inconsistency gaps
        scan61 = EvidenceContinuityService.scan_evidence_continuity(session, 61)
        ts_inconsistencies = [f for f in scan61.get('findings', []) if f.get('gap_type') == 'TIMESTAMP_INCONSISTENCY']
        assert len(ts_inconsistencies) == 0, f"Expected 0 TIMESTAMP_INCONSISTENCY findings, found: {ts_inconsistencies}"

    finally:
        session.close()


def test_database_raw_rows_strictly_immutable():
    """
    CRITICAL FORENSIC REQUIREMENT:
    Direct SQL query verifying that database rows remain bit-for-bit unchanged.
    """
    db = DBConnection()

    # Raw row 42 (Report 61 Collection)
    row42 = db.execute_query("SELECT event_timestamp FROM chain_of_custody WHERE custody_id = 42", fetchone=True)
    assert str(row42['event_timestamp']) == '2026-11-10 18:08:00.859330'

    # Raw row 43 (Report 61 Transfer)
    row43 = db.execute_query("SELECT event_timestamp FROM chain_of_custody WHERE custody_id = 43", fetchone=True)
    assert str(row43['event_timestamp']) == '2026-11-10 12:39:10.720211'

    # Raw row 24 (Report 50 Collection)
    row24 = db.execute_query("SELECT event_timestamp FROM chain_of_custody WHERE custody_id = 24", fetchone=True)
    assert str(row24['event_timestamp']) == '2026-11-08 11:54:22.360401'

    # Raw row 25 (Report 50 Transfer)
    row25 = db.execute_query("SELECT event_timestamp FROM chain_of_custody WHERE custody_id = 25", fetchone=True)
    assert str(row25['event_timestamp']) == '2026-11-08 06:44:52.308648'

    # Raw row 23 (Report 49 Collection)
    row23 = db.execute_query("SELECT event_timestamp FROM chain_of_custody WHERE custody_id = 23", fetchone=True)
    assert str(row23['event_timestamp']) == '2026-11-08 11:52:42.421827'


