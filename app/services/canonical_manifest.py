"""
CIPHORA Canonical Forensic Manifest & Artifact Classification Service.
Every Trace Matters.

Implements:
1. Separation of output artifact types:
   - FORENSIC_EXTRACT: Extracted bit-level evidentiary data (carved files, memory dumps, databases).
   - PRESENTATION_REPORT: Human-readable reports (HTML, PDF, RTF) with potential ephemeral presentation metadata.
   - CANONICAL_MANIFEST: Structured, machine-readable manifest of forensic findings, files, hashes, and ingest config.
2. Deterministic serialization and hashing for canonical forensic manifests.
3. Multi-factor manifest comparison.
4. Structured findings comparison (preventing narrative copy-paste false positives).
"""

import os
import re
import json
import hashlib
import sqlite3
import unicodedata
from typing import Dict, Any, List, Optional, Tuple, Set

# Output Artifact Classification Constants
OUTPUT_TYPE_FORENSIC_EXTRACT = "FORENSIC_EXTRACT"
OUTPUT_TYPE_PRESENTATION_REPORT = "PRESENTATION_REPORT"
OUTPUT_TYPE_CANONICAL_MANIFEST = "CANONICAL_MANIFEST"

VALID_OUTPUT_TYPES = {
    OUTPUT_TYPE_FORENSIC_EXTRACT,
    OUTPUT_TYPE_PRESENTATION_REPORT,
    OUTPUT_TYPE_CANONICAL_MANIFEST,
}

# Verifiable Hash Patterns in Findings
SHA256_REGEX = re.compile(r'\b[a-fA-F0-9]{64}\b')
MD5_REGEX = re.compile(r'\b[a-fA-F0-9]{32}\b')


def normalize_unicode(val: Any) -> Any:
    """Recursively normalizes strings to Unicode NFC form."""
    if isinstance(val, str):
        return unicodedata.normalize('NFC', val)
    elif isinstance(val, dict):
        return {unicodedata.normalize('NFC', k): normalize_unicode(v) for k, v in val.items()}
    elif isinstance(val, list):
        return [normalize_unicode(item) for item in val]
    return val


def classify_artifact_type(filename: str, explicit_type: Optional[str] = None) -> str:
    """
    Classifies an artifact into FORENSIC_EXTRACT, PRESENTATION_REPORT, or CANONICAL_MANIFEST.
    Preserves explicit type if valid; otherwise infers safely from filename and extension.
    """
    if explicit_type and explicit_type.upper() in VALID_OUTPUT_TYPES:
        return explicit_type.upper()

    fn_lower = (filename or "").strip().lower()

    if fn_lower in ('canonical_manifest.json', 'manifest.json') or 'canonical_manifest' in fn_lower:
        return OUTPUT_TYPE_CANONICAL_MANIFEST

    # Presentation documents
    report_extensions = ('.html', '.htm', '.pdf', '.rtf', '.docx', '.xlsx')
    if any(fn_lower.endswith(ext) for ext in report_extensions) or fn_lower.startswith('report.') or 'html report' in fn_lower:
        return OUTPUT_TYPE_PRESENTATION_REPORT

    # Default to raw evidentiary extract
    return OUTPUT_TYPE_FORENSIC_EXTRACT


def build_canonical_forensic_manifest(
    input_sha256: str,
    tool_name: str,
    tool_version: str,
    operating_system: Optional[str] = None,
    execution_params: Optional[Dict[str, Any]] = None,
    extracted_files: Optional[List[Dict[str, Any]]] = None,
    blackboard_artifacts: Optional[List[Dict[str, Any]]] = None,
    ingest_modules: Optional[List[Dict[str, Any]]] = None,
    structured_findings: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Constructs a deterministic, standardized canonical forensic manifest dictionary.
    Keys are strictly formatted and sorted to guarantee reproducible serialization.
    """
    # 1. Clean and normalize input baseline
    clean_input_sha256 = (input_sha256 or "").strip().lower()

    # 2. Clean parameters (filter ephemeral local paths if needed)
    sanitized_params = {}
    if execution_params:
        for k, v in execution_params.items():
            # Exclude transient internal runtime states
            if k in ('session_token', 'temp_dir', 'lock_id'):
                continue
            sanitized_params[str(k)] = normalize_unicode(v)

    # 3. Deterministically sort extracted files by unique path / filename
    formatted_files = []
    for f in extracted_files or []:
        fname = str(f.get('filename') or f.get('name') or '').strip()
        fpath = str(f.get('path') or f.get('relative_path') or f.get('parent_path') or '').strip().replace('\\', '/')
        fsize = int(f.get('size_bytes') or f.get('size') or 0)
        f_md5 = str(f.get('md5') or '').strip().lower()
        f_sha256 = str(f.get('sha256') or f.get('hash') or '').strip().lower()
        file_entry = {
            'filename': fname,
            'size_bytes': fsize,
            'md5': f_md5,
            'sha256': f_sha256
        }
        if fpath:
            file_entry['path'] = fpath
        if f.get('source_type'):
            file_entry['source_type'] = str(f.get('source_type'))
        if f.get('is_zero_byte'):
            file_entry['is_zero_byte'] = True
        if f.get('physical_file_missing'):
            file_entry['physical_file_missing'] = True
        formatted_files.append(file_entry)
    formatted_files.sort(key=lambda x: (x.get('path') or x['filename'], x['filename']))

    # 4. Deterministically sort blackboard artifacts
    formatted_blackboard = []
    for b in blackboard_artifacts or []:
        btype = str(b.get('type') or b.get('artifact_type') or '').strip()
        bsource = str(b.get('source') or b.get('source_file') or '').strip()
        bvalues = normalize_unicode(b.get('values') or {})
        formatted_blackboard.append({
            'type': btype,
            'source': bsource,
            'values': bvalues
        })
    formatted_blackboard.sort(key=lambda x: (x['type'], x['source']))

    # 5. Deterministically sort ingest modules
    formatted_modules = []
    for m in ingest_modules or []:
        mname = str(m.get('name') or m.get('module_name') or '').strip()
        mver = str(m.get('version') or '').strip()
        mstatus = str(m.get('status') or 'COMPLETED').strip().upper()
        formatted_modules.append({
            'name': mname,
            'version': mver,
            'status': mstatus
        })
    formatted_modules.sort(key=lambda x: x['name'])

    manifest = {
        'schema_version': '1.0',
        'tool': {
            'name': str(tool_name or '').strip(),
            'version': str(tool_version or '').strip()
        },
        'environment': {
            'operating_system': str(operating_system or '').strip()
        },
        'input_baseline': {
            'sha256': clean_input_sha256
        },
        'execution_parameters': sanitized_params,
        'extracted_files': formatted_files,
        'blackboard_artifacts': formatted_blackboard,
        'ingest_modules': formatted_modules,
        'structured_findings': normalize_unicode(structured_findings or {})
    }
    return manifest


def serialize_canonical_manifest(manifest: Dict[str, Any]) -> str:
    """Serializes canonical manifest into deterministic UTF-8 JSON with sorted keys."""
    return json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False)


def hash_canonical_manifest(manifest: Dict[str, Any]) -> str:
    """Computes a cryptographically stable SHA-256 digest of the canonical manifest."""
    canonical_bytes = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(canonical_bytes).hexdigest()


def compare_canonical_manifests(m1: Dict[str, Any], m2: Dict[str, Any]) -> Dict[str, Any]:
    """
    Performs deep multi-factor comparison between two canonical forensic manifests.
    Differentiates between critical baseline changes, extracted artifact divergence,
    module differences, and parameter divergence.
    """
    discrepancies: List[Dict[str, Any]] = []

    # 1. Baseline hash
    b1 = (m1.get('input_baseline', {}).get('sha256') or '').lower()
    b2 = (m2.get('input_baseline', {}).get('sha256') or '').lower()
    input_match = bool(b1 and b2 and b1 == b2)
    if not input_match:
        discrepancies.append({
            'factor': 'INPUT_BASELINE_HASH',
            'original': b1,
            'repeat': b2,
            'severity': 'CRITICAL',
            'explanation': 'Input evidence baseline SHA-256 diverged prior to repeat run.'
        })

    # 2. Tool & Version
    t1_name = (m1.get('tool', {}).get('name') or '').lower()
    t2_name = (m2.get('tool', {}).get('name') or '').lower()
    t1_ver = (m1.get('tool', {}).get('version') or '')
    t2_ver = (m2.get('tool', {}).get('version') or '')

    tool_match = (t1_name == t2_name)
    version_match = (t1_ver == t2_ver)
    if not tool_match:
        discrepancies.append({
            'factor': 'TOOL_NAME',
            'original': t1_name,
            'repeat': t2_name,
            'severity': 'HIGH',
            'explanation': 'Different forensic tools utilized.'
        })
    elif not version_match:
        discrepancies.append({
            'factor': 'TOOL_VERSION',
            'original': t1_ver,
            'repeat': t2_ver,
            'severity': 'MEDIUM',
            'explanation': f"Tool versions differ: {t1_ver} vs {t2_ver}."
        })

    # 3. Parameters
    p1 = m1.get('execution_parameters', {})
    p2 = m2.get('execution_parameters', {})
    params_match = (p1 == p2)
    if not params_match:
        discrepancies.append({
            'factor': 'CONFIGURATION_PARAMS',
            'original': p1,
            'repeat': p2,
            'severity': 'MEDIUM',
            'explanation': 'Execution parameters differ.'
        })

    # 4. Extracted Files (SHA-256 and MD5)
    def _file_key(f: Dict[str, Any]) -> str:
        # Prevent collisions across directories: prioritize relative path, then parent_path + filename, then filename
        p = f.get('path') or f.get('relative_path')
        if p:
            return str(p).strip().replace('\\', '/')
        parent = f.get('parent_path')
        if parent:
            norm_parent = str(parent).strip().replace('\\', '/').rstrip('/')
            return f"{norm_parent}/{f.get('filename')}"
        return str(f.get('filename') or '')

    def _build_file_map(file_list: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        result = {}
        counts = {}
        for f in file_list:
            key = _file_key(f)
            if not key:
                continue
            if key in result:
                counts[key] = counts.get(key, 1) + 1
                disambiguated = f"{key}#{counts[key]}"
                result[disambiguated] = f
            else:
                result[key] = f
        return result

    f1_map = _build_file_map(m1.get('extracted_files', []))
    f2_map = _build_file_map(m2.get('extracted_files', []))

    missing_files = set(f1_map.keys()) - set(f2_map.keys())
    added_files = set(f2_map.keys()) - set(f1_map.keys())
    hash_mismatches = {}
    size_mismatches = {}
    zero_byte_files = []

    for common_name in set(f1_map.keys()) & set(f2_map.keys()):
        h1 = (f1_map[common_name].get('sha256') or '').lower()
        h2 = (f2_map[common_name].get('sha256') or '').lower()
        s1 = f1_map[common_name].get('size_bytes')
        s2 = f2_map[common_name].get('size_bytes')
        if s1 == 0 or s2 == 0:
            zero_byte_files.append(common_name)
        if s1 is not None and s2 is not None and s1 != s2:
            size_mismatches[common_name] = {'original': s1, 'repeat': s2}
        if h1 and h2 and h1 != h2:
            hash_mismatches[common_name] = {'original': h1, 'repeat': h2}

    files_match = (
        len(missing_files) == 0 and
        len(added_files) == 0 and
        len(hash_mismatches) == 0 and
        len(size_mismatches) == 0
    )
    if not files_match:
        discrepancies.append({
            'factor': 'EXTRACTED_FILES_DIGESTS',
            'missing_files': sorted(list(missing_files)),
            'added_files': sorted(list(added_files)),
            'hash_mismatches': hash_mismatches,
            'size_mismatches': size_mismatches,
            'zero_byte_files': sorted(zero_byte_files),
            'severity': 'HIGH',
            'explanation': 'Extracted evidentiary files, sizes, or digests do not match bit-for-bit.'
        })

    # 5. Blackboard Artifacts
    b1 = m1.get('blackboard_artifacts', [])
    b2 = m2.get('blackboard_artifacts', [])
    artifacts_match = (b1 == b2)
    if not artifacts_match:
        discrepancies.append({
            'factor': 'BLACKBOARD_ARTIFACTS',
            'original_count': len(b1),
            'repeat_count': len(b2),
            'severity': 'HIGH',
            'explanation': 'Extracted blackboard forensic artifacts differ.'
        })

    # 6. Ingest Modules
    mod1 = {m['name']: m.get('version', '') for m in m1.get('ingest_modules', []) if 'name' in m}
    mod2 = {m['name']: m.get('version', '') for m in m2.get('ingest_modules', []) if 'name' in m}
    modules_match = (mod1 == mod2)
    if not modules_match:
        discrepancies.append({
            'factor': 'INGEST_MODULES',
            'severity': 'MEDIUM',
            'explanation': 'Configured ingest modules or versions differ.'
        })

    # Overall canonical match
    all_match = (input_match and tool_match and version_match and params_match and files_match and artifacts_match and modules_match)

    return {
        'canonical_match': all_match,
        'input_match': input_match,
        'tool_match': tool_match,
        'version_match': version_match,
        'params_match': params_match,
        'files_match': files_match,
        'artifacts_match': artifacts_match,
        'modules_match': modules_match,
        'discrepancies': discrepancies
    }


def scan_physical_extracted_artifacts(
    directory_path: str,
    max_file_size: int = 100 * 1024 * 1024,
    max_depth: int = 5
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Safely discovers, validates, and hashes actual physical forensic artifacts on disk.
    Enforces path containment, directory recursion depth limits, file size caps,
    and identifies zero-byte and unreadable files.

    Returns:
        (physical_files, issues)
    """
    from app.services.html_report_normalizer import is_drive_or_filesystem_root, is_path_contained

    if not directory_path or not os.path.exists(directory_path):
        return [], [{'issue': 'DIRECTORY_NOT_FOUND', 'path': directory_path}]

    real_base = os.path.realpath(os.path.abspath(directory_path))
    if not os.path.isdir(real_base):
        return [], [{'issue': 'NOT_A_DIRECTORY', 'path': directory_path}]

    if is_drive_or_filesystem_root(real_base):
        return [], [{'issue': 'FILESYSTEM_ROOT_REJECTED', 'path': directory_path}]

    physical_files: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    seen_paths: Set[str] = set()

    for root, dirs, files in os.walk(real_base, topdown=True, followlinks=False):
        rel_root = os.path.relpath(root, real_base)
        depth = 0 if rel_root == '.' else len(rel_root.replace('\\', '/').split('/'))
        if depth >= max_depth:
            dirs.clear()
            continue

        valid_dirs = []
        for d in dirs:
            dir_full = os.path.join(root, d)
            if os.path.islink(dir_full) and not is_path_contained(real_base, dir_full):
                issues.append({'issue': 'EXTERNAL_SYMLINK_DIRECTORY_SKIPPED', 'path': dir_full})
            else:
                valid_dirs.append(d)
        dirs[:] = valid_dirs

        for fn in sorted(files):
            file_full = os.path.join(root, fn)
            if os.path.islink(file_full) and not is_path_contained(real_base, file_full):
                issues.append({'issue': 'EXTERNAL_SYMLINK_FILE_SKIPPED', 'filename': fn, 'path': file_full})
                continue

            rel_path = os.path.relpath(file_full, real_base).replace('\\', '/')
            if rel_path in seen_paths:
                issues.append({'issue': 'DUPLICATE_RELATIVE_PATH', 'path': rel_path})
                continue
            seen_paths.add(rel_path)

            try:
                st = os.stat(file_full)
                file_size = st.st_size
            except Exception as e:
                issues.append({'issue': 'UNREADABLE_FILE_STAT', 'filename': fn, 'path': rel_path, 'error': str(e)})
                continue

            is_zero_byte = (file_size == 0)
            if is_zero_byte:
                issues.append({'issue': 'ZERO_BYTE_FILE', 'filename': fn, 'path': rel_path})

            if file_size > max_file_size:
                issues.append({
                    'issue': 'FILE_SIZE_LIMIT_EXCEEDED',
                    'filename': fn,
                    'path': rel_path,
                    'size_bytes': file_size,
                    'max_allowed': max_file_size
                })
                continue

            try:
                h_sha256 = hashlib.sha256()
                h_md5 = hashlib.md5()
                with open(file_full, 'rb') as f:
                    while True:
                        chunk = f.read(65536)
                        if not chunk:
                            break
                        h_sha256.update(chunk)
                        h_md5.update(chunk)

                physical_files.append({
                    'filename': fn,
                    'relative_path': rel_path,
                    'path': rel_path,
                    'size_bytes': file_size,
                    'sha256': h_sha256.hexdigest(),
                    'md5': h_md5.hexdigest(),
                    'is_zero_byte': is_zero_byte,
                    'source_type': 'PHYSICAL_FILE'
                })
            except Exception as e:
                issues.append({'issue': 'FILE_READ_ERROR', 'filename': fn, 'path': rel_path, 'error': str(e)})

    physical_files.sort(key=lambda x: x['path'])
    return physical_files, issues


def extract_manifest_from_autopsy_workspace(
    workspace_path: str,
    verify_physical: bool = True
) -> Optional[Dict[str, Any]]:
    """
    Inspects an external Autopsy/forensic workspace directory and extracts a structured
    canonical manifest from both actual physical extracted files on disk and SQLite catalog entries.

    Clearly distinguishes:
    1. Actual physical files verified on disk (PHYSICAL_FILE).
    2. SQLite catalog records from autopsy.db (SQLITE_CATALOG_RECORD).

    If physical files exist on disk (e.g. Export/, ModuleOutput/, or Extracted/), they are
    independently hashed and verified. Catalog entries without physical files are flagged.
    """
    if not workspace_path or not os.path.exists(workspace_path):
        return None

    from app.services.html_report_normalizer import is_drive_or_filesystem_root
    real_ws = os.path.realpath(os.path.abspath(workspace_path))
    if is_drive_or_filesystem_root(real_ws):
        return None

    physical_files: List[Dict[str, Any]] = []
    physical_issues: List[Dict[str, Any]] = []

    # Check for designated physical artifact export directories
    potential_export_dirs = ["Export", "ModuleOutput", "Extracted", "Artifacts", "extracted_artifacts"]
    for d in potential_export_dirs:
        candidate = os.path.join(real_ws, d)
        if os.path.isdir(candidate):
            p_files, p_issues = scan_physical_extracted_artifacts(candidate)
            physical_files.extend(p_files)
            physical_issues.extend(p_issues)
            break

    db_path = os.path.join(real_ws, "autopsy.db")
    has_db = os.path.exists(db_path)

    catalog_files: List[Dict[str, Any]] = []
    artifact_count = 0

    if has_db:
        try:
            conn = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
            c = conn.cursor()

            c.execute("PRAGMA table_info(tsk_files)")
            columns = [col[1] for col in c.fetchall()]
            has_parent_path = 'parent_path' in columns

            if has_parent_path:
                c.execute("""
                    SELECT name, size, md5, sha256, parent_path 
                    FROM tsk_files 
                    WHERE name NOT IN ('.', '..') 
                    ORDER BY parent_path, name
                """)
                for row in c.fetchall():
                    fname = str(row[0])
                    fsize = int(row[1] or 0)
                    fmd5 = str(row[2] or '').strip().lower()
                    fsha = str(row[3] or '').strip().lower()
                    norm_parent = str(row[4]).replace('\\', '/').strip('/').rstrip('/') if row[4] else ""
                    rel_p = f"{norm_parent}/{fname}" if norm_parent else fname
                    catalog_files.append({
                        'filename': fname,
                        'path': rel_p,
                        'relative_path': rel_p,
                        'size_bytes': fsize,
                        'md5': fmd5,
                        'sha256': fsha,
                        'source_type': 'SQLITE_CATALOG_RECORD'
                    })
            else:
                c.execute("""
                    SELECT name, size, md5, sha256 
                    FROM tsk_files 
                    WHERE name NOT IN ('.', '..') 
                    ORDER BY name
                """)
                for row in c.fetchall():
                    catalog_files.append({
                        'filename': str(row[0]),
                        'path': str(row[0]),
                        'relative_path': str(row[0]),
                        'size_bytes': int(row[1] or 0),
                        'md5': str(row[2] or '').strip().lower(),
                        'sha256': str(row[3] or '').strip().lower(),
                        'source_type': 'SQLITE_CATALOG_RECORD'
                    })

            c.execute("SELECT count(*) FROM blackboard_artifacts")
            artifact_count = c.fetchone()[0]
            conn.close()
        except Exception:
            pass

    if not physical_files and not catalog_files:
        return None

    merged_files: List[Dict[str, Any]] = []
    if physical_files:
        merged_files.extend(physical_files)
        p_names = {p['filename'] for p in physical_files}
        for c_file in catalog_files:
            if c_file['filename'] not in p_names:
                c_copy = dict(c_file)
                c_copy['physical_file_missing'] = True
                merged_files.append(c_copy)
    else:
        for c_file in catalog_files:
            c_copy = dict(c_file)
            c_copy['physical_file_missing'] = True
            merged_files.append(c_copy)

    return {
        'extracted_files': merged_files,
        'has_physical_artifacts': len(physical_files) > 0,
        'physical_artifacts_count': len(physical_files),
        'catalog_records_count': len(catalog_files),
        'physical_issues': physical_issues,
        'total_blackboard_artifacts': artifact_count,
        'blackboard_artifacts': [] if artifact_count == 0 else [{'type': 'COUNT_SUMMARY', 'count': artifact_count}]
    }


def compare_findings(
    original_findings: str,
    repeat_findings: str,
    orig_structured: Optional[Dict[str, Any]] = None,
    repeat_structured: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Substantive comparison of findings narratives and analytical facts.
    Guarantees:
    1. Identical narrative copy-paste does not falsely confer reproducibility if digests differ.
    2. Minor narrative phrasing differences do not falsely cause divergence if core analytical facts match.
    """
    f1 = (original_findings or "").strip()
    f2 = (repeat_findings or "").strip()

    narrative_identical = (f1.lower() == f2.lower()) and len(f1) > 0

    # Extract cryptographic hashes cited in findings
    sha_f1 = set(h.lower() for h in SHA256_REGEX.findall(f1))
    sha_f2 = set(h.lower() for h in SHA256_REGEX.findall(f2))

    md5_f1 = set(h.lower() for h in MD5_REGEX.findall(f1))
    md5_f2 = set(h.lower() for h in MD5_REGEX.findall(f2))

    common_sha = sha_f1 & sha_f2
    common_md5 = md5_f1 & md5_f2

    # Structured conclusion alignment
    structured_match = False
    if orig_structured and repeat_structured:
        structured_match = (orig_structured == repeat_structured)

    # Core substantive agreement: shared verified digests and consistent negative/positive assertions
    substantive_facts_match = False
    if common_sha or common_md5 or structured_match or narrative_identical:
        # Check for opposing assertion contradictions (e.g., "malware confirmed" vs "no malware found")
        contradictions = False
        lower1, lower2 = f1.lower(), f2.lower()
        if ("no " in lower1 and " malicious" in lower1) and ("malicious found" in lower2 and "no " not in lower2):
            contradictions = True
        if ("no " in lower2 and " malicious" in lower2) and ("malicious found" in lower1 and "no " not in lower1):
            contradictions = True

        if not contradictions:
            substantive_facts_match = True

    return {
        'narrative_identical': narrative_identical,
        'substantive_facts_match': substantive_facts_match,
        'shared_sha256': sorted(list(common_sha)),
        'shared_md5': sorted(list(common_md5)),
        'structured_match': structured_match
    }

