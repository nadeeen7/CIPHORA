"""
Tests for CIPHORA Enhanced Reproducibility Engine & Multi-Tier Artifact Verification.
Every Trace Matters.

Verifies:
1. Separation of artifact types (FORENSIC_EXTRACT, PRESENTATION_REPORT, CANONICAL_MANIFEST).
2. Presentation report structural normalization: different generation timestamps do not cause false divergence.
3. Different workspace container names do not cause false divergence.
4. Different operator case notes do not cause false divergence.
5. Genuine forensic extract hash changes produce ARTIFACT_DIVERGENT.
6. Different canonical manifests (differing file hashes, missing carved files) are detected as ARTIFACT_DIVERGENT.
7. Substantive analytical conclusions matched with identical extracts and manifests yields reproducible verdict.
8. Findings narrative copy-pasting cannot override divergent forensic extracts.
9. Backward compatibility: legacy examinations without canonical manifests or accessible report content
   safely report ARTIFACT_DIVERGENT with INSUFFICIENT_DATA rather than false reproducibility.
10. STRUCTURALLY_REPRODUCIBLE verdict is awarded when substantive outputs match but presentation metadata differs.
"""

import os
import json
import uuid
import hashlib
from datetime import date, datetime, timedelta, timezone
import pytest
import jwt
from tests.conftest import TEST_SECRET_KEY
from app.database import db_session
from app.models import Report, Crime, Lab, Login, PoliceStation
from app.models.examination import ForensicExamination
from app.services.examination_service import (
    ExaminationService,
    EvidenceBaselineTamperedError,
    ExaminationNotFoundError,
    ExaminationStateError
)
from app.services.canonical_manifest import (
    OUTPUT_TYPE_FORENSIC_EXTRACT,
    OUTPUT_TYPE_PRESENTATION_REPORT,
    OUTPUT_TYPE_CANONICAL_MANIFEST,
    classify_artifact_type,
    build_canonical_forensic_manifest,
    serialize_canonical_manifest,
    hash_canonical_manifest,
    compare_canonical_manifests,
    compare_findings,
    scan_physical_extracted_artifacts,
    extract_manifest_from_autopsy_workspace
)
from app.services.html_report_normalizer import (
    normalize_html_report,
    compare_html_reports,
    find_report_file_in_workspace,
    read_report_file_safely,
    is_drive_or_filesystem_root,
    is_path_contained,
    MAX_REPORT_FILE_SIZE,
    MAX_SEARCH_DEPTH
)


def make_jwt(login_id: int, role: str, username: str, secret: str = TEST_SECRET_KEY) -> str:
    payload = {
        'login_id': login_id,
        'role': role,
        'user_name': username,
        'exp': datetime.now(timezone.utc) + timedelta(hours=2)
    }
    return jwt.encode(payload, secret, algorithm='HS256')


@pytest.fixture
def exam_test_env(app):
    """Creates prerequisite database entities for examination tests."""
    with db_session() as session:
        examiner = Login(user_name='forensic_examiner_enh', password='pw', type='lab', status='approved')
        police_officer = Login(user_name='detective_smith_enh', password='pw', type='police', status='approved')
        admin_user = Login(user_name='admin_director_enh', password='pw', type='admin', status='approved')
        doctor_user = Login(user_name='doctor_user_enh', password='pw', type='doctor', status='approved')
        other_examiner = Login(user_name='other_examiner_enh', password='pw', type='lab', status='approved')
        session.add_all([examiner, police_officer, admin_user, doctor_user, other_examiner])
        session.flush()

        station = PoliceStation(
            station_name="Metro Central Forensics Enh",
            place="Metro", post="Metro", pin=123456, district="Metro", state="State",
            phone_no="555-0100", email_id="station_enh@police.gov", login_id=police_officer.login_id
        )
        session.add(station)
        session.flush()

        crime = Crime(
            crime_type="Digital Sabotage", station_id=station.station_id,
            date_of_crime=date.today(),
            description="Server intrusion and memory extraction", fir_no="FIR-EXAM-ENH-001",
            venue_place="Server Room B", venue_city="Metro", venue_state="State"
        )
        session.add(crime)
        session.flush()

        lab = Lab(name="Cyber Forensic Lab Enh", phone_no="555-0200", email_id="lab_enh@alpha.gov", login_id=examiner.login_id)
        other_lab = Lab(name="Other Lab Enh", phone_no="555-0300", email_id="other_lab@alpha.gov", login_id=other_examiner.login_id)
        session.add_all([lab, other_lab])
        session.flush()

        # Create physical test file in upload folder
        upload_folder = app.config['UPLOAD_FOLDER']
        test_filename = 'disk_image_enh_test.dd'
        file_path = os.path.join(upload_folder, test_filename)
        test_content = b"FORENSIC_RAW_DISK_EVIDENCE_BYTES_PHASE_7_ENH_TEST"
        with open(file_path, 'wb') as f:
            f.write(test_content)

        expected_sha256 = hashlib.sha256(test_content).hexdigest()

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=test_filename,
            sha256_hash=expected_sha256,
            status='registered'
        )
        session.add(report)
        session.commit()

        return {
            'report_id': report.report_id,
            'examiner_id': examiner.login_id,
            'examiner_username': examiner.user_name,
            'police_id': police_officer.login_id,
            'police_username': police_officer.user_name,
            'admin_id': admin_user.login_id,
            'admin_username': admin_user.user_name,
            'doctor_id': doctor_user.login_id,
            'doctor_username': doctor_user.user_name,
            'other_examiner_id': other_examiner.login_id,
            'other_examiner_username': other_examiner.user_name,
            'expected_sha256': expected_sha256,
            'filename': test_filename,
            'upload_folder': upload_folder
        }


def test_artifact_classification():
    """Verifies safe and correct categorization of forensic outputs."""
    assert classify_artifact_type("memory_dump.raw") == OUTPUT_TYPE_FORENSIC_EXTRACT
    assert classify_artifact_type("evidence.bin") == OUTPUT_TYPE_FORENSIC_EXTRACT
    assert classify_artifact_type("report.html") == OUTPUT_TYPE_PRESENTATION_REPORT
    assert classify_artifact_type("summary.pdf") == OUTPUT_TYPE_PRESENTATION_REPORT
    assert classify_artifact_type("canonical_manifest.json") == OUTPUT_TYPE_CANONICAL_MANIFEST
    assert classify_artifact_type("custom.dat", explicit_type="FORENSIC_EXTRACT") == OUTPUT_TYPE_FORENSIC_EXTRACT
    assert classify_artifact_type("custom.dat", explicit_type="PRESENTATION_REPORT") == OUTPUT_TYPE_PRESENTATION_REPORT


def test_html_report_timestamp_and_workspace_normalization():
    """Verifies that dynamic report timestamps, case names, and notes do not alter substantive hash."""
    html1 = """
    <html>
    <head><title>Autopsy Forensic Report for case DEMO-2026-001</title></head>
    <body>
    <div id="pageHeaderFooter">CIPHORA - DEMO-2026-001</div>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:04:09</p>
    <table>
      <tr><td>Case:</td><td>DEMO-2026-001</td></tr>
      <tr><td>Case Number:</td><td>DEMO-2026-001</td></tr>
      <tr><td>Notes:</td><td>Original operator setup notes.</td></tr>
    </table>
    <h2>Software Information:</h2>
    <table><tr><td>Autopsy Version:</td><td>4.23.1</td></tr></table>
    <h2>Image Information:</h2><p>LogicalFileSet1</p>
    </body></html>
    """

    html2 = """
    <html>
    <head><title>Autopsy Forensic Report for case DEMO-2026-001-REPEAT</title></head>
    <body>
    <div id="pageHeaderFooter">CIPHORA - DEMO-2026-001-REPEAT</div>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:21:44</p>
    <table>
      <tr><td>Case:</td><td>DEMO-2026-001-REPEAT</td></tr>
      <tr><td>Case Number:</td><td>DEMO-2026-001 </td></tr>
      <tr><td>Notes:</td><td>Secondary repeat run notes.</td></tr>
    </table>
    <h2>Software Information:</h2>
    <table><tr><td>Autopsy Version:</td><td>4.23.1</td></tr></table>
    <h2>Image Information:</h2><p>LogicalFileSet1</p>
    </body></html>
    """

    res = compare_html_reports(html1, html2, known_workspaces=["DEMO-2026-001", "DEMO-2026-001-REPEAT"])
    assert res['raw_match'] is False
    assert res['structural_match'] is True
    assert res['presentation_metadata_diverged'] is True


def test_html_report_substantive_difference_detected():
    """Verifies that actual substantive forensic discrepancies in HTML tables are flagged as divergent."""
    html_orig = """
    <html>
    <head><title>Autopsy Forensic Report for case CASE-A</title></head>
    <body>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:04:09</p>
    <h2>Software Information:</h2>
    <table><tr><td>Autopsy Version:</td><td>4.23.1</td></tr></table>
    <h2>Image Information:</h2><p>LogicalFileSet1</p>
    </body></html>
    """

    # Substantive discrepancy: Ingest module version diverged
    html_mod = """
    <html>
    <head><title>Autopsy Forensic Report for case CASE-B</title></head>
    <body>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:21:44</p>
    <h2>Software Information:</h2>
    <table><tr><td>Autopsy Version:</td><td>4.19.3</td></tr></table>
    <h2>Image Information:</h2><p>LogicalFileSet1</p>
    </body></html>
    """

    res = compare_html_reports(html_orig, html_mod)
    assert res['raw_match'] is False
    assert res['structural_match'] is False


def test_structurally_reproducible_verdict_with_reports(app, exam_test_env):
    """Verifies that identical findings with ephemeral presentation metadata differences yield STRUCTURALLY_REPRODUCIBLE."""
    report_html_1 = """
    <html>
    <head><title>Autopsy Forensic Report for case RUN-01</title></head>
    <body>
    <div id="pageHeaderFooter">CIPHORA - RUN-01</div>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:00:00</p>
    <table><tr><td>Case:</td><td>RUN-01</td></tr></table>
    <h2>Evidence Result</h2><p>SHA-256: 9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045</p>
    </body></html>
    """

    report_html_2 = """
    <html>
    <head><title>Autopsy Forensic Report for case RUN-02</title></head>
    <body>
    <div id="pageHeaderFooter">CIPHORA - RUN-02</div>
    <p class="subheadding">HTML Report Generated on 2026/11/11 13:30:00</p>
    <table><tr><td>Case:</td><td>RUN-02</td></tr></table>
    <h2>Evidence Result</h2><p>SHA-256: 9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045</p>
    </body></html>
    """

    with db_session() as session:
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Validation",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={"case": "RUN-01"},
            storage_dir=exam_test_env['upload_folder']
        )
        norm1 = normalize_html_report(report_html_1)
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=[{
                "filename": "report.html",
                "sha256": norm1['raw_sha256'],
                "normalized_sha256": norm1['normalized_sha256'],
                "content": report_html_1,
                "filesize_bytes": len(report_html_1),
                "artifact_type": "PRESENTATION_REPORT"
            }],
            findings="Baseline SHA-256 verified as 9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045"
        )

        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Validation",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={"case": "RUN-01"},
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        norm2 = normalize_html_report(report_html_2)
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=[{
                "filename": "report.html",
                "sha256": norm2['raw_sha256'],
                "normalized_sha256": norm2['normalized_sha256'],
                "content": report_html_2,
                "filesize_bytes": len(report_html_2),
                "artifact_type": "PRESENTATION_REPORT"
            }],
            findings="Independent run verified baseline 9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045"
        )

        comparison = ExaminationService.compare_examinations(exam1, exam2)
        assert comparison['reproducibility_verdict'] == 'STRUCTURALLY_REPRODUCIBLE'
        assert comparison['structural_match'] is True
        assert comparison['deterministic_match'] is False
        assert comparison['comparison_matrix']['reports_structural_match'] is True


def test_genuine_extract_divergence_fails_despite_identical_narrative(app, exam_test_env):
    """Verifies that copying findings narrative cannot override divergent bit-level forensic extracts."""
    with db_session() as session:
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Memory Extraction",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux",
            configuration_params={"plugin": "pslist"},
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=[{
                "filename": "extracted_memory.raw",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "filesize_bytes": 1024,
                "artifact_type": "FORENSIC_EXTRACT"
            }],
            findings="Suspicious injected process detected."
        )

        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Memory Extraction",
            methodology="NIST",
            tool_name="Volatility3",
            tool_version="2.5.0",
            operating_system="Linux",
            configuration_params={"plugin": "pslist"},
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        # Divergent raw extract hash, but identical narrative copied
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=[{
                "filename": "extracted_memory.raw",
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "filesize_bytes": 1024,
                "artifact_type": "FORENSIC_EXTRACT"
            }],
            findings="Suspicious injected process detected."
        )

        comparison = ExaminationService.compare_examinations(exam1, exam2)
        assert comparison['reproducibility_verdict'] == 'ARTIFACT_DIVERGENT'
        assert comparison['comparison_matrix']['extracts_match'] is False


def test_canonical_manifest_divergence_detection(app, exam_test_env):
    """Verifies that divergence in canonical manifest file records produces ARTIFACT_DIVERGENT."""
    with db_session() as session:
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Ingest Manifest",
            methodology="NIST",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        m1 = build_canonical_forensic_manifest(
            input_sha256="9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045",
            tool_name="Autopsy",
            tool_version="4.23.1",
            extracted_files=[{"filename": "evidence.txt", "size_bytes": 100, "sha256": "1111111111111111111111111111111111111111111111111111111111111111"}]
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=[],
            findings="Processed evidence.txt",
            canonical_manifest=m1
        )

        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Ingest Manifest",
            methodology="NIST",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        # Different file hash in manifest
        m2 = build_canonical_forensic_manifest(
            input_sha256="9f18c939bed89ff2943ef5849c81680c766459c192682b339ff128cfffc37045",
            tool_name="Autopsy",
            tool_version="4.23.1",
            extracted_files=[{"filename": "evidence.txt", "size_bytes": 100, "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}]
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=[],
            findings="Processed evidence.txt",
            canonical_manifest=m2
        )

        comparison = ExaminationService.compare_examinations(exam1, exam2)
        assert comparison['reproducibility_verdict'] == 'ARTIFACT_DIVERGENT'
        assert comparison['comparison_matrix']['manifests_match'] is False


def test_legacy_backward_compatibility_insufficient_data(app, exam_test_env):
    """Verifies that legacy examinations with differing raw report hashes and no accessible content report ARTIFACT_DIVERGENT with INSUFFICIENT_DATA."""
    with db_session() as session:
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Legacy",
            methodology="Standard",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={"case": "legacy_case"},
            storage_dir=exam_test_env['upload_folder']
        )
        # Legacy: no normalized_sha256 and no content
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=[{
                "filename": "report.html",
                "sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "filesize_bytes": 500,
                "artifact_type": "PRESENTATION_REPORT"
            }],
            findings="Legacy run"
        )

        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Legacy",
            methodology="Standard",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={"case": "legacy_case"},
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam2.examination_id,
            output_artifacts=[{
                "filename": "report.html",
                "sha256": "4444444444444444444444444444444444444444444444444444444444444444",
                "filesize_bytes": 500,
                "artifact_type": "PRESENTATION_REPORT"
            }],
            findings="Legacy run"
        )

        comparison = ExaminationService.compare_examinations(exam1, exam2)
        # Must not silently claim reproducible
        assert comparison['reproducibility_verdict'] == 'ARTIFACT_DIVERGENT'
        assert comparison['comparison_reliability'] == 'INSUFFICIENT_DATA'


def test_completion_api_rbac(client, exam_test_env):
    """
    Verifies RBAC enforcement on POST /api/examinations/<examination_id>/complete:
    - 401 Unauthorized for unauthenticated requests.
    - 403 Forbidden for unauthorized roles (police, doctor/guest).
    - 403 Forbidden for lab examiner attempting to complete an unassigned evidence exhibit.
    - 200 OK for assigned lab examiner.
    - 200 OK for administrator.
    """
    token_admin = make_jwt(exam_test_env['admin_id'], 'admin', exam_test_env['admin_username'])
    token_lab = make_jwt(exam_test_env['examiner_id'], 'lab', exam_test_env['examiner_username'])
    token_other_lab = make_jwt(exam_test_env['other_examiner_id'], 'lab', exam_test_env['other_examiner_username'])
    token_police = make_jwt(exam_test_env['police_id'], 'police', exam_test_env['police_username'])
    token_doctor = make_jwt(exam_test_env['doctor_id'], 'doctor', exam_test_env['doctor_username'])

    headers_admin = {'Authorization': f'Bearer {token_admin}', 'Content-Type': 'application/json'}
    headers_lab = {'Authorization': f'Bearer {token_lab}', 'Content-Type': 'application/json'}
    headers_other_lab = {'Authorization': f'Bearer {token_other_lab}', 'Content-Type': 'application/json'}
    headers_police = {'Authorization': f'Bearer {token_police}', 'Content-Type': 'application/json'}
    headers_doctor = {'Authorization': f'Bearer {token_doctor}', 'Content-Type': 'application/json'}

    # Register an in-progress examination
    with db_session() as session:
        exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensic Lab Enh",
            purpose="RBAC Test",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        exam_id = exam.examination_id

    payload = {
        'output_artifacts': [{'filename': 'out.bin', 'sha256': '1111111111111111111111111111111111111111111111111111111111111111', 'filesize_bytes': 100}],
        'findings': 'Completed by RBAC test'
    }

    # 1. Unauthenticated request -> 401
    res = client.post(f"/api/examinations/{exam_id}/complete", data=json.dumps(payload), content_type='application/json')
    assert res.status_code == 401

    # 2. Police role -> 403
    res = client.post(f"/api/examinations/{exam_id}/complete", headers=headers_police, data=json.dumps(payload))
    assert res.status_code == 403

    # 3. Doctor/Guest role -> 403
    res = client.post(f"/api/examinations/{exam_id}/complete", headers=headers_doctor, data=json.dumps(payload))
    assert res.status_code == 403

    # 4. Other Lab role (unauthorized scope) -> 403
    res = client.post(f"/api/examinations/{exam_id}/complete", headers=headers_other_lab, data=json.dumps(payload))
    assert res.status_code == 403

    # 5. Assigned Lab examiner -> 200 OK
    res = client.post(f"/api/examinations/{exam_id}/complete", headers=headers_lab, data=json.dumps(payload))
    assert res.status_code == 200
    assert res.get_json()['examination']['status'] == 'COMPLETED'

    # Register second examination for Admin completion test
    with db_session() as session:
        exam2 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Cyber Forensic Lab Enh",
            purpose="Admin RBAC Test",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        exam2_id = exam2.examination_id

    # 6. Admin user -> 200 OK
    res = client.post(f"/api/examinations/{exam2_id}/complete", headers=headers_admin, data=json.dumps(payload))
    assert res.status_code == 200
    assert res.get_json()['examination']['status'] == 'COMPLETED'


def test_workspace_path_containment_and_hardening(tmp_path):
    """
    Verifies that find_report_file_in_workspace enforces strict workspace boundaries:
    - Rejects drive roots (C:\\, C:/, /)
    - Rejects path traversal (../)
    - Rejects directory-traversing filenames
    - Enforces MAX_SEARCH_DEPTH limit (stops descent beyond depth 5)
    - Returns canonical absolute path for valid files
    """
    ws = tmp_path / "case_workspace"
    ws.mkdir()
    reports_dir = ws / "Reports" / "SubReport"
    reports_dir.mkdir(parents=True)
    report_file = reports_dir / "report.html"
    report_file.write_text("<html>Report Content</html>", encoding="utf-8")

    # 1. Valid file inside workspace Reports subfolder
    found = find_report_file_in_workspace(str(ws), "report.html")
    assert found is not None
    assert os.path.samefile(found, str(report_file))

    # 2. Reject drive roots and root filesystem
    assert find_report_file_in_workspace("C:\\") is None
    assert find_report_file_in_workspace("C:/") is None
    assert find_report_file_in_workspace("/") is None
    assert find_report_file_in_workspace("") is None
    assert find_report_file_in_workspace(None) is None

    # 3. Reject invalid/traversing filenames
    assert find_report_file_in_workspace(str(ws), "../secret.txt") is None
    assert find_report_file_in_workspace(str(ws), "subdir/report.html") is None
    assert find_report_file_in_workspace(str(ws), "") is None

    # 4. Verify depth limit (MAX_SEARCH_DEPTH = 5)
    deep_dir = ws
    for i in range(7):
        deep_dir = deep_dir / f"depth_{i}"
    deep_dir.mkdir(parents=True)
    deep_file = deep_dir / "deep_report.html"
    deep_file.write_text("<html>Deep Content</html>", encoding="utf-8")

    # Should not be found because depth exceeds MAX_SEARCH_DEPTH (5)
    assert find_report_file_in_workspace(str(ws), "deep_report.html") is None


def test_report_resource_limits_and_binary_rejection(tmp_path):
    """
    Verifies resource limits on report files:
    - Files exceeding MAX_REPORT_FILE_SIZE (10MB) are rejected without loading.
    - Files containing binary null bytes are rejected.
    - Valid reports within limits are safely read.
    """
    ws = tmp_path / "resource_test"
    ws.mkdir()

    # 1. Valid report within limit
    valid_file = ws / "valid.html"
    valid_file.write_text("<html>Normal Report</html>", encoding="utf-8")
    content = read_report_file_safely(str(valid_file))
    assert content == "<html>Normal Report</html>"

    # 2. Binary null-byte corruption
    corrupt_file = ws / "corrupt.html"
    corrupt_file.write_bytes(b"<html>Binary \x00 Null Bytes</html>")
    assert read_report_file_safely(str(corrupt_file)) is None

    # 3. Oversized file boundary test
    assert read_report_file_safely(str(valid_file), max_size_bytes=5) is None
    assert read_report_file_safely(str(valid_file), max_size_bytes=100) == "<html>Normal Report</html>"


def test_canonical_manifest_filename_collision_resolution():
    """
    Verifies that canonical manifests properly distinguish files sharing identical basenames
    in different relative paths (e.g. system32/cmd.exe vs syswow64/cmd.exe).
    """
    files1 = [
        {"filename": "cmd.exe", "path": "windows/system32/cmd.exe", "size_bytes": 1000, "sha256": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"},
        {"filename": "cmd.exe", "path": "windows/syswow64/cmd.exe", "size_bytes": 1000, "sha256": "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222"}
    ]

    m1 = build_canonical_forensic_manifest(
        input_sha256="input_hash_12345",
        tool_name="Autopsy",
        tool_version="4.23.1",
        extracted_files=files1
    )

    # 1. Verify both files are preserved in formatted manifest without collision
    assert len(m1['extracted_files']) == 2
    paths = [f.get('path') for f in m1['extracted_files']]
    assert "windows/system32/cmd.exe" in paths
    assert "windows/syswow64/cmd.exe" in paths

    # 2. Compare identical manifests with duplicate basenames
    m2 = build_canonical_forensic_manifest(
        input_sha256="input_hash_12345",
        tool_name="Autopsy",
        tool_version="4.23.1",
        extracted_files=files1
    )
    comp = compare_canonical_manifests(m1, m2)
    assert comp['canonical_match'] is True
    assert len(comp['discrepancies']) == 0

    # 3. Divergence in only ONE of the duplicate-basename files
    files2_divergent = [
        {"filename": "cmd.exe", "path": "windows/system32/cmd.exe", "size_bytes": 1000, "sha256": "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"},
        {"filename": "cmd.exe", "path": "windows/syswow64/cmd.exe", "size_bytes": 1000, "sha256": "cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333"}
    ]
    m3 = build_canonical_forensic_manifest(
        input_sha256="input_hash_12345",
        tool_name="Autopsy",
        tool_version="4.23.1",
        extracted_files=files2_divergent
    )
    comp2 = compare_canonical_manifests(m1, m3)
    assert comp2['canonical_match'] is False
    assert len(comp2['discrepancies']) == 1
    mismatch_keys = list(comp2['discrepancies'][0]['hash_mismatches'].keys())
    assert "windows/syswow64/cmd.exe" in mismatch_keys


def test_decision_hierarchy_and_functionally_reproducible(app, exam_test_env):
    """
    Verifies that the verdict decision hierarchy evaluates correctly:
    - FUNCTIONALLY_REPRODUCIBLE is awarded when outputs & substantive facts match
      despite non-critical operational parameter differences (e.g. threads: 4 vs threads: 8)
      or minor tool patch version differences (4.23.0 vs 4.23.1).
    - BASELINE_COMPROMISED when input SHA-256 changes.
    - PARAMETER_DIVERGENT when critical configuration parameters diverge.
    - ARTIFACT_DIVERGENT when outputs differ under identical parameters.
    """
    with db_session() as session:
        # Base examination
        exam1 = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Hierarchy Test",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.0",
            operating_system="Windows 11",
            configuration_params={"threads": 4, "verbose": False},
            storage_dir=exam_test_env['upload_folder']
        )
        artifacts = [{"filename": "extracted.bin", "sha256": "9999999999999999999999999999999999999999999999999999999999999999", "filesize_bytes": 2048, "artifact_type": "FORENSIC_EXTRACT"}]
        findings_text = "Verified critical registry hive data."
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam1.examination_id,
            output_artifacts=artifacts,
            findings=findings_text
        )

        # 1. FUNCTIONALLY_REPRODUCIBLE with non-critical operational parameter difference (threads: 8) and patch version (4.23.1)
        exam_func = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Hierarchy Test Repeat",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",  # patch version difference
            operating_system="Windows 11",
            configuration_params={"threads": 8, "verbose": True},  # approved non-critical parameters
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam_func.examination_id,
            output_artifacts=artifacts,
            findings=findings_text
        )

        comp_func = ExaminationService.compare_examinations(exam1, exam_func)
        assert comp_func['reproducibility_verdict'] == 'FUNCTIONALLY_REPRODUCIBLE'

        # 2. PARAMETER_DIVERGENT when critical configuration parameters diverge (e.g. carve_depth: 5)
        exam_param = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="Forensic Lab",
            purpose="Hierarchy Test Repeat Param",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.0",
            operating_system="Windows 11",
            configuration_params={"carve_depth": 5},  # critical parameter
            parent_examination_id=exam1.examination_id,
            storage_dir=exam_test_env['upload_folder']
        )
        ExaminationService.complete_examination(
            session=session,
            examination_id=exam_param.examination_id,
            output_artifacts=artifacts,
            findings=findings_text
        )

        comp_param = ExaminationService.compare_examinations(exam1, exam_param)
        assert comp_param['reproducibility_verdict'] == 'PARAMETER_DIVERGENT'

        # 3. BASELINE_COMPROMISED when input baseline hash differs
        exam1.input_sha256 = "compromised_baseline_hash_00000000000000000000000000000000"
        comp_base = ExaminationService.compare_examinations(exam1, exam_func)
        assert comp_base['reproducibility_verdict'] == 'BASELINE_COMPROMISED'


# ==============================================================================
# AUDIT REMEDIATION TESTS: FIND-01, FIND-02, FIND-03, SECTION 8, SECTION 13
# ==============================================================================

def test_find_01_same_evidence_copy_level_baseline_tamper(exam_test_env, tmp_path):
    """
    FIND-01 Remediation Test:
    Verifies same-evidence copy-level baseline tamper detection:
    - Same registered evidence item EV-TEST-BASE.
    - Preserved original baseline SHA-256.
    - Unchanged copy registers successfully.
    - 1-byte mutation on copy raises EvidenceBaselineTamperedError.
    - Multi-byte mutation on copy raises EvidenceBaselineTamperedError.
    - Missing physical file on disk raises EvidenceBaselineTamperedError.
    - Incorrect baseline hash raises EvidenceBaselineTamperedError.
    - Empty file (0-bytes) raises EvidenceBaselineTamperedError.
    - Input hash mismatch results in BASELINE_COMPROMISED verdict.
    """
    storage_dir = tmp_path / "evidence_storage"
    storage_dir.mkdir()

    # 1. Create original synthetic training evidence
    original_bytes = b"SYNTHETIC TRAINING ONLY \xe2\x80\x94 NOT CRIMINAL EVIDENCE -- BASELINE RAW DD IMAGE 001"
    evidence_fn = "SYNTHETIC_EV_BASELINE.dd"
    orig_path = storage_dir / evidence_fn
    orig_path.write_bytes(original_bytes)

    baseline_sha256 = hashlib.sha256(original_bytes).hexdigest()

    with db_session() as session:
        existing_report = session.query(Report).filter_by(report_id=exam_test_env['report_id']).first()
        report = Report(
            crime_id=existing_report.crime_id,
            lab_id=existing_report.lab_id,
            file_name=evidence_fn,
            sha256_hash=baseline_sha256,
            status='registered'
        )
        session.add(report)
        session.commit()
        report_id = report.report_id
        examiner_id = exam_test_env['examiner_id']

        # Test A: Unchanged copy registers successfully
        exam_orig = ExaminationService.register_examination(
            session=session,
            report_id=report_id,
            examiner_id=examiner_id,
            agency_name="Validation Lab",
            purpose="Baseline Acquisition",
            methodology="Standard Scientific Method",
            tool_name="Autopsy",
            tool_version="4.23.0",
            operating_system="Windows 11",
            storage_dir=str(storage_dir)
        )
        assert exam_orig.input_sha256 == baseline_sha256
        assert exam_orig.status == 'IN_PROGRESS'

        # Test B: 1-byte mutation on copy -> EvidenceBaselineTamperedError
        mutated_1byte = bytearray(original_bytes)
        mutated_1byte[30] ^= 0x01  # flip 1 bit / byte
        assert bytes(mutated_1byte) != original_bytes
        orig_path.write_bytes(bytes(mutated_1byte))

        with pytest.raises(EvidenceBaselineTamperedError) as exc_1b:
            ExaminationService.register_examination(
                session=session,
                report_id=report_id,
                examiner_id=examiner_id,
                agency_name="Validation Lab",
                purpose="Tamper Test 1-byte",
                methodology="Standard Scientific Method",
                tool_name="Autopsy",
                tool_version="4.23.0",
                operating_system="Windows 11",
                storage_dir=str(storage_dir)
            )
        assert "diverged from baseline" in str(exc_1b.value)

        # Test C: Multi-byte mutation on copy -> EvidenceBaselineTamperedError
        mutated_multibyte = b"CORRUPTED_MULTI_BYTE_TRAINING_PAYLOAD_TAMPERED"
        orig_path.write_bytes(mutated_multibyte)

        with pytest.raises(EvidenceBaselineTamperedError) as exc_mb:
            ExaminationService.register_examination(
                session=session,
                report_id=report_id,
                examiner_id=examiner_id,
                agency_name="Validation Lab",
                purpose="Tamper Test Multi-byte",
                methodology="Standard Scientific Method",
                tool_name="Autopsy",
                tool_version="4.23.0",
                operating_system="Windows 11",
                storage_dir=str(storage_dir)
            )
        assert "diverged from baseline" in str(exc_mb.value)

        # Test D: Empty file (0-bytes) -> EvidenceBaselineTamperedError
        orig_path.write_bytes(b"")
        with pytest.raises(EvidenceBaselineTamperedError) as exc_empty:
            ExaminationService.register_examination(
                session=session,
                report_id=report_id,
                examiner_id=examiner_id,
                agency_name="Validation Lab",
                purpose="Tamper Test Empty",
                methodology="Standard Scientific Method",
                tool_name="Autopsy",
                tool_version="4.23.0",
                operating_system="Windows 11",
                storage_dir=str(storage_dir)
            )
        assert "diverged from baseline" in str(exc_empty.value)

        # Test E: Missing source file on disk -> EvidenceBaselineTamperedError
        orig_path.unlink()
        with pytest.raises(EvidenceBaselineTamperedError) as exc_miss:
            ExaminationService.register_examination(
                session=session,
                report_id=report_id,
                examiner_id=examiner_id,
                agency_name="Validation Lab",
                purpose="Tamper Test Missing",
                methodology="Standard Scientific Method",
                tool_name="Autopsy",
                tool_version="4.23.0",
                operating_system="Windows 11",
                storage_dir=str(storage_dir)
            )
        assert "not found on disk" in str(exc_miss.value)

        # Restore original bytes
        orig_path.write_bytes(original_bytes)

        # Test F: Incorrect baseline hash recorded on report -> EvidenceBaselineTamperedError
        report.sha256_hash = "deadbeef" * 8
        session.commit()

        with pytest.raises(EvidenceBaselineTamperedError) as exc_bad_base:
            ExaminationService.register_examination(
                session=session,
                report_id=report_id,
                examiner_id=examiner_id,
                agency_name="Validation Lab",
                purpose="Tamper Test Bad Baseline",
                methodology="Standard Scientific Method",
                tool_name="Autopsy",
                tool_version="4.23.0",
                operating_system="Windows 11",
                storage_dir=str(storage_dir)
            )
        assert "diverged from baseline" in str(exc_bad_base.value)

        # Test G: BASELINE_COMPROMISED verdict when compared
        exam_repeat = ForensicExamination(
            examination_id=ExaminationService.generate_examination_id(),
            report_id=report_id,
            examiner_id=examiner_id,
            agency_name="Validation Lab",
            purpose="Repeat Run",
            methodology="Standard Scientific Method",
            tool_name="Autopsy",
            tool_version="4.23.0",
            operating_system="Windows 11",
            configuration_params="{}",
            input_sha256=hashlib.sha256(mutated_1byte).hexdigest(),
            status='COMPLETED'
        )
        comp = ExaminationService.compare_examinations(exam_orig, exam_repeat)
        assert comp['reproducibility_verdict'] == 'BASELINE_COMPROMISED'
        assert any(d['factor'] == 'INPUT_BASELINE_HASH' and d['severity'] == 'CRITICAL' for d in comp['discrepancies'])


def test_find_02_physical_extracted_artifact_verification(tmp_path):
    """
    FIND-02 Remediation Test:
    Verifies physical extracted file scanning, hashing, manifest integration,
    and byte-level divergence detection using actual files on disk.
    """
    # 1. Setup workspace with real physical files
    ws_orig = tmp_path / "workspace_orig"
    export_orig = ws_orig / "Export"
    export_orig.mkdir(parents=True)

    file1_content = b"MFT_EXTRACTED_RAW_RECORDS_SYNTHETIC_DATA_001"
    file2_content = b"REGISTRY_SYSTEM_HIVE_KEYS_CONTROLLED_RECORD"
    file3_content = b"BROWSER_HISTORY_SQLITE_SYNTHETIC_URLS_LIST"

    (export_orig / "mft_extracted.bin").write_bytes(file1_content)
    (export_orig / "registry_system.hive").write_bytes(file2_content)
    (export_orig / "browser_history.sqlite").write_bytes(file3_content)

    # 2. Test scan_physical_extracted_artifacts directly
    physical_files, issues = scan_physical_extracted_artifacts(str(export_orig))
    assert len(physical_files) == 3
    assert len(issues) == 0

    p_map = {f['filename']: f for f in physical_files}
    assert p_map['mft_extracted.bin']['sha256'] == hashlib.sha256(file1_content).hexdigest()
    assert p_map['mft_extracted.bin']['size_bytes'] == len(file1_content)
    assert p_map['mft_extracted.bin']['source_type'] == 'PHYSICAL_FILE'
    assert p_map['registry_system.hive']['sha256'] == hashlib.sha256(file2_content).hexdigest()
    assert p_map['browser_history.sqlite']['sha256'] == hashlib.sha256(file3_content).hexdigest()

    # 3. Test workspace manifest extraction with physical artifacts
    manifest_orig = extract_manifest_from_autopsy_workspace(str(ws_orig))
    assert manifest_orig is not None
    assert manifest_orig['has_physical_artifacts'] is True
    assert manifest_orig['physical_artifacts_count'] == 3

    # 4. Create identical repeat workspace
    ws_repeat = tmp_path / "workspace_repeat"
    export_repeat = ws_repeat / "Export"
    export_repeat.mkdir(parents=True)

    (export_repeat / "mft_extracted.bin").write_bytes(file1_content)
    (export_repeat / "registry_system.hive").write_bytes(file2_content)
    (export_repeat / "browser_history.sqlite").write_bytes(file3_content)

    manifest_repeat = extract_manifest_from_autopsy_workspace(str(ws_repeat))
    comp_match = compare_canonical_manifests(
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_orig['extracted_files']),
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_repeat['extracted_files'])
    )
    assert comp_match['files_match'] is True
    assert comp_match['canonical_match'] is True

    # 5. Mutate 1 physical artifact in repeat workspace
    mutated_file2 = file2_content + b"_MUTATED_APPENDED_BYTES"
    (export_repeat / "registry_system.hive").write_bytes(mutated_file2)

    manifest_mutated = extract_manifest_from_autopsy_workspace(str(ws_repeat))
    comp_mutated = compare_canonical_manifests(
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_orig['extracted_files']),
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_mutated['extracted_files'])
    )
    assert comp_mutated['files_match'] is False
    assert comp_mutated['canonical_match'] is False
    assert 'registry_system.hive' in comp_mutated['discrepancies'][0]['hash_mismatches']
    assert 'registry_system.hive' in comp_mutated['discrepancies'][0]['size_mismatches']

    # 6. Delete 1 physical artifact in repeat workspace
    (export_repeat / "browser_history.sqlite").unlink()

    manifest_deleted = extract_manifest_from_autopsy_workspace(str(ws_repeat))
    comp_deleted = compare_canonical_manifests(
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_orig['extracted_files']),
        build_canonical_forensic_manifest("abc123hash", "Autopsy", "4.23.0", extracted_files=manifest_deleted['extracted_files'])
    )
    assert comp_deleted['files_match'] is False
    assert 'browser_history.sqlite' in comp_deleted['discrepancies'][0]['missing_files']

    # 7. Add unexpected zero-byte file
    (export_repeat / "unexpected_empty.dat").write_bytes(b"")
    p_files_zero, p_issues_zero = scan_physical_extracted_artifacts(str(export_repeat))
    assert any(i['issue'] == 'ZERO_BYTE_FILE' for i in p_issues_zero)


def test_find_03_laboratory_authorization_and_ownership_matrix(client, exam_test_env):
    """
    FIND-03 Remediation Test:
    Exhaustively tests the laboratory authorization and ownership matrix:
    - Assigned examiner in correct laboratory -> 200 OK.
    - Assigned examiner mismatch in correct laboratory -> 403 FORBIDDEN_EXAMINER_MISMATCH.
    - Unassigned examination in correct laboratory -> 200 OK.
    - Unassigned examination attempted by other laboratory -> 403 FORBIDDEN_LAB_SCOPE.
    - Account with lab role but missing Lab record -> 403 FORBIDDEN_LAB_SCOPE.
    - Missing report record -> 403 / 404.
    - Cross-lab repeat registration -> 403 FORBIDDEN_LAB_SCOPE.
    - Cross-lab metadata correction -> 403 FORBIDDEN_LAB_SCOPE.
    """
    token_lab = make_jwt(exam_test_env['examiner_id'], 'lab', exam_test_env['examiner_username'])
    token_other_lab = make_jwt(exam_test_env['other_examiner_id'], 'lab', exam_test_env['other_examiner_username'])
    headers_lab = {'Authorization': f'Bearer {token_lab}', 'Content-Type': 'application/json'}
    headers_other_lab = {'Authorization': f'Bearer {token_other_lab}', 'Content-Type': 'application/json'}

    # Register an UNASSIGNED examination (examiner_id=None) belonging to Lab 1
    with db_session() as session:
        unassigned_exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=None,  # unassigned
            agency_name="Cyber Forensic Lab Enh",
            purpose="Unassigned Scoping Test",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        unassigned_id = unassigned_exam.examination_id

    payload = {
        'output_artifacts': [{'filename': 'res.bin', 'sha256': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}],
        'findings': 'Completed by lab analyst'
    }

    # 1. Other laboratory user attempting to complete unassigned exam -> MUST BE 403 FORBIDDEN
    res_other = client.post(f"/api/examinations/{unassigned_id}/complete", headers=headers_other_lab, data=json.dumps(payload))
    assert res_other.status_code == 403
    assert res_other.get_json()['code'] == 'FORBIDDEN_LAB_SCOPE'

    # Verify examination status was NOT modified
    with db_session() as session:
        e = session.query(ForensicExamination).filter_by(examination_id=unassigned_id).first()
        assert e.status == 'IN_PROGRESS'

    # 2. Correct laboratory user completing unassigned exam -> 200 OK
    res_correct = client.post(f"/api/examinations/{unassigned_id}/complete", headers=headers_lab, data=json.dumps(payload))
    assert res_correct.status_code == 200
    assert res_correct.get_json()['examination']['status'] == 'COMPLETED'

    # 3. Assigned examiner mismatch test
    with db_session() as session:
        # Create user 2 in the SAME laboratory
        same_lab_analyst = Login(user_name=f'same_lab_analyst_{uuid.uuid4().hex[:6]}', password='pw', type='lab', status='approved')
        session.add(same_lab_analyst)
        session.flush()

        assigned_exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=same_lab_analyst.login_id,  # specifically assigned to analyst 2
            agency_name="Cyber Forensic Lab Enh",
            purpose="Assigned Examiner Test",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        assigned_id = assigned_exam.examination_id

    # Analyst 1 attempts to complete exam assigned specifically to Analyst 2 -> 403 FORBIDDEN_EXAMINER_MISMATCH
    res_mismatch = client.post(f"/api/examinations/{assigned_id}/complete", headers=headers_lab, data=json.dumps(payload))
    assert res_mismatch.status_code == 403
    assert res_mismatch.get_json()['code'] == 'FORBIDDEN_EXAMINER_MISMATCH'

    # 4. User with lab role but no Lab profile record
    with db_session() as session:
        orphan_lab_user = Login(user_name=f'orphan_lab_{uuid.uuid4().hex[:6]}', password='pw', type='lab', status='approved')
        session.add(orphan_lab_user)
        session.commit()
        orphan_token = make_jwt(orphan_lab_user.login_id, 'lab', orphan_lab_user.user_name)
        headers_orphan = {'Authorization': f'Bearer {orphan_token}', 'Content-Type': 'application/json'}

    res_orphan = client.post(f"/api/examinations/{unassigned_id}/complete", headers=headers_orphan, data=json.dumps(payload))
    assert res_orphan.status_code == 403
    assert res_orphan.get_json()['code'] == 'FORBIDDEN_LAB_SCOPE'

    # 5. Cross-lab repeat registration
    res_repeat = client.post(f"/api/examinations/{unassigned_id}/repeat", headers=headers_other_lab, data=json.dumps({}))
    assert res_repeat.status_code == 403
    assert res_repeat.get_json()['code'] == 'FORBIDDEN_LAB_SCOPE'

    # 6. Cross-lab metadata correction
    res_corr = client.patch(
        f"/api/examinations/{unassigned_id}",
        headers=headers_other_lab,
        data=json.dumps({'reason': 'Attempted unauthorized correction', 'purpose': 'Hacked'})
    )
    assert res_corr.status_code == 403
    assert res_corr.get_json()['code'] == 'FORBIDDEN_LAB_SCOPE'


def test_section_8_parameter_criticality_and_tool_version_policy():
    """
    SECTION 8 Security Review Test:
    Verifies separation of CONTAINER_PRESENTATION_KEYS from OPERATIONAL_EXECUTION_KEYS,
    and semantic version comparison policy.
    """
    # 1. Container presentation metadata keys
    assert ExaminationService.is_container_metadata_only(
        {'external_workspace_path': '/path/a', 'case': 'Case-01'},
        {'external_workspace_path': '/path/b', 'case': 'Case-02'}
    ) is True

    # 2. Concurrency / Operational keys (threads, workers) are NOT container metadata
    assert ExaminationService.is_container_metadata_only(
        {'threads': 4, 'workers': 2},
        {'threads': 8, 'workers': 4}
    ) is False

    # But they are recognized as non-critical execution parameters for functional reproducibility
    assert ExaminationService.check_parameter_criticality(
        {'threads': 4, 'buffer_size': 4096},
        {'threads': 8, 'buffer_size': 8192}
    ) is True

    # 3. Substantive analytical settings (carve depth, algorithm) are critical
    assert ExaminationService.check_parameter_criticality(
        {'carve_unallocated': True, 'carve_depth': 5},
        {'carve_unallocated': True, 'carve_depth': 10}
    ) is False

    # 4. Tool version comparison policy: minor and patch versions
    assert ExaminationService.is_minor_version_or_patch("4.23.0", "4.23.1") is True
    assert ExaminationService.is_minor_version_or_patch("v2.5.1", "v2.5.2") is True
    assert ExaminationService.is_minor_version_or_patch("4.23.0", "4.24.0") is False  # minor upgrade
    assert ExaminationService.is_minor_version_or_patch("4.23.0", "5.0.0") is False   # major upgrade


def test_section_13_dashboard_clean_default_view(client, exam_test_env):
    """
    SECTION 13 Remediation Test:
    Verifies that the default examinations listing hides automated agent scratch/validation records
    (agency_name == 'CIPHORA Synthetic Lab') while preserving original OG records,
    and returns all records when include_dev=true or when searched.
    """
    token_admin = make_jwt(exam_test_env['admin_id'], 'admin', exam_test_env['admin_username'])
    headers_admin = {'Authorization': f'Bearer {token_admin}'}

    # Register one automated agent scratch record
    with db_session() as session:
        dev_exam = ExaminationService.register_examination(
            session=session,
            report_id=exam_test_env['report_id'],
            examiner_id=exam_test_env['examiner_id'],
            agency_name="CIPHORA Synthetic Lab",
            purpose="[SYNTHETIC TRAINING] Automated Agent Run",
            methodology="ISO 27037",
            tool_name="Autopsy",
            tool_version="4.23.1",
            operating_system="Windows 11",
            configuration_params={},
            storage_dir=exam_test_env['upload_folder']
        )
        dev_id = dev_exam.examination_id

    # 1. Default listing without include_dev -> excludes CIPHORA Synthetic Lab
    res_default = client.get("/api/examinations", headers=headers_admin)
    assert res_default.status_code == 200
    default_ids = [e['examination_id'] for e in res_default.get_json()['examinations']]
    assert dev_id not in default_ids

    # 2. Listing with include_dev=true -> includes CIPHORA Synthetic Lab
    res_all = client.get("/api/examinations?include_dev=true", headers=headers_admin)
    assert res_all.status_code == 200
    all_ids = [e['examination_id'] for e in res_all.get_json()['examinations']]
    assert dev_id in all_ids

    # 3. Direct lookup by ID still works seamlessly
    res_direct = client.get(f"/api/examinations/{dev_id}", headers=headers_admin)
    assert res_direct.status_code == 200
    assert res_direct.get_json()['examination']['examination_id'] == dev_id

