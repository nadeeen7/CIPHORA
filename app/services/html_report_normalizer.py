"""
CIPHORA HTML Presentation Report Structural Normalizer.
Every Trace Matters.

Implements safe structural normalization for forensic presentation reports (Autopsy, etc.).
Decouples ephemeral report presentation metadata (timestamps, case workspace display names,
setup notes) from substantive forensic analytical findings, extracted file tables,
module versions, and ingest history.
"""

import os
import re
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)

MAX_REPORT_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit for forensic presentation reports
MAX_SEARCH_DEPTH = 5  # Maximum directory traversal depth inside workspace


def is_drive_or_filesystem_root(path_str: str) -> bool:
    """
    Checks if a path string points to a root filesystem or drive root.
    Handles Windows drive roots (e.g. C:\\, C:/, C:), UNC roots, and POSIX / root.
    """
    if not path_str or not isinstance(path_str, str):
        return True
    cleaned = path_str.strip()
    if not cleaned:
        return True

    try:
        resolved = os.path.realpath(os.path.abspath(cleaned))
    except Exception:
        return True

    # Windows drive root check: e.g. C:\ or C:
    drive, tail = os.path.splitdrive(resolved)
    if drive and tail in ('\\', '/', ''):
        return True

    # POSIX / root or generic root
    if resolved in ('/', '\\'):
        return True

    return False


def is_path_contained(parent_dir: str, target_path: str) -> bool:
    """
    Verifies that target_path is strictly contained within parent_dir.
    Resolves symlinks, relative traversal segments, and case canonicalization.
    """
    try:
        real_parent = os.path.realpath(os.path.abspath(parent_dir))
        real_target = os.path.realpath(os.path.abspath(target_path))
        # Ensure target starts with parent path
        common = os.path.commonpath([real_parent, real_target])
        return common == real_parent
    except (ValueError, Exception):
        # ValueError happens on Windows if paths are on different drives
        return False


def read_report_file_safely(file_path: str, max_size_bytes: int = MAX_REPORT_FILE_SIZE) -> Optional[str]:
    """
    Safely reads an HTML report file with strict resource limits and validation:
    - Rejects files exceeding max_size_bytes without reading them into memory.
    - Decodes with errors='replace'.
    - Rejects binary corruption / null bytes.
    - Returns None if the file cannot be read safely.
    """
    if not file_path or not isinstance(file_path, str):
        return None

    try:
        real_path = os.path.realpath(os.path.abspath(file_path))
        if not os.path.isfile(real_path):
            return None

        size = os.path.getsize(real_path)
        if size > max_size_bytes:
            logger.warning(f"Report file {file_path} rejected: size ({size} bytes) exceeds limit ({max_size_bytes} bytes)")
            return None

        with open(real_path, 'rb') as f:
            raw_bytes = f.read(max_size_bytes + 1)
            if len(raw_bytes) > max_size_bytes:
                return None

        # Check for null bytes indicating binary file or corrupt data
        if b'\x00' in raw_bytes:
            logger.warning(f"Report file {file_path} contains binary null bytes, rejecting")
            return None

        text = raw_bytes.decode('utf-8', errors='replace')
        return text
    except Exception as e:
        logger.warning(f"Error reading report file {file_path}: {e}")
        return None


TIMESTAMP_PATTERNS = [
    # Autopsy standard: HTML Report Generated on 2026/11/11 13:04:09
    re.compile(r'HTML Report Generated on \d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}', re.IGNORECASE),
    # Common ISO timestamp: 2026-11-11T13:04:09Z or 2026-11-11 13:04:09
    re.compile(r'Generated on:?\s*\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?', re.IGNORECASE),
    # General report date
    re.compile(r'Report Date:?\s*\d{4}[-/]\d{2}[-/]\d{2}', re.IGNORECASE)
]


def normalize_html_report(
    html_content: str,
    known_workspace_names: Optional[List[str]] = None
) -> Dict[str, Any]:
    """
    Normalizes presentation metadata in forensic HTML reports while strictly preserving
    all substantive analytical tables, ingest history, module versions, and findings.
    """
    if not html_content:
        return {
            'normalized_content': '',
            'normalized_sha256': hashlib.sha256(b'').hexdigest(),
            'raw_sha256': hashlib.sha256(b'').hexdigest(),
            'extracted_presentation_metadata': {}
        }

    raw_bytes = html_content.encode('utf-8')
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    extracted_metadata = {
        'timestamps': [],
        'workspace_names': [],
        'notes': []
    }

    text = html_content.replace('\r\n', '\n').replace('\r', '\n')

    # 1. Extract and normalize dynamic generation timestamps
    for pat in TIMESTAMP_PATTERNS:
        matches = pat.findall(text)
        if matches:
            extracted_metadata['timestamps'].extend(matches)
            text = pat.sub('HTML Report Generated on [GENERATION_TIMESTAMP]', text)

    # 2. Extract and normalize Autopsy <title> case title
    title_match = re.search(r'<title>Autopsy Forensic Report for case (.*?)</title>', text, flags=re.IGNORECASE)
    if title_match:
        extracted_metadata['workspace_names'].append(title_match.group(1).strip())
        text = re.sub(
            r'<title>Autopsy Forensic Report for case .*?</title>',
            '<title>Autopsy Forensic Report for case [CASE_NAME]</title>',
            text,
            flags=re.IGNORECASE
        )

    # 3. Extract and normalize header/footer case banner
    banner_match = re.search(r'<div id="pageHeaderFooter">CIPHORA - (.*?)</div>', text, flags=re.IGNORECASE)
    if banner_match:
        extracted_metadata['workspace_names'].append(banner_match.group(1).strip())
        text = re.sub(
            r'<div id="pageHeaderFooter">CIPHORA - .*?</div>',
            '<div id="pageHeaderFooter">CIPHORA - [CASE_NAME]</div>',
            text,
            flags=re.IGNORECASE
        )

    # 4. Extract and normalize case summary table container name & number
    case_row_match = re.search(r'<tr>\s*<td>Case:</td>\s*<td>(.*?)</td>\s*</tr>', text, flags=re.IGNORECASE)
    if case_row_match:
        extracted_metadata['workspace_names'].append(case_row_match.group(1).strip())
        text = re.sub(
            r'<tr>\s*<td>Case:</td>\s*<td>.*?</td>\s*</tr>',
            '<tr><td>Case:</td><td>[CASE_NAME]</td></tr>',
            text,
            flags=re.IGNORECASE
        )

    case_num_match = re.search(r'<tr>\s*<td>Case Number:</td>\s*<td>(.*?)</td>\s*</tr>', text, flags=re.IGNORECASE)
    if case_num_match:
        extracted_metadata['workspace_names'].append(case_num_match.group(1).strip())
        text = re.sub(
            r'<tr>\s*<td>Case Number:</td>\s*<td>.*?</td>\s*</tr>',
            '<tr><td>Case Number:</td><td>[CASE_NUMBER]</td></tr>',
            text,
            flags=re.IGNORECASE
        )

    # 5. Extract and normalize operator setup notes
    notes_match = re.search(r'<tr>\s*<td>Notes:</td>\s*<td>(.*?)</td>\s*</tr>', text, flags=re.IGNORECASE | re.DOTALL)
    if notes_match:
        extracted_metadata['notes'].append(notes_match.group(1).strip())
        text = re.sub(
            r'<tr>\s*<td>Notes:</td>\s*<td>.*?</td>\s*</tr>',
            '<tr><td>Notes:</td><td>[OPERATOR_CASE_NOTES]</td></tr>',
            text,
            flags=re.IGNORECASE | re.DOTALL
        )

    # 6. Normalize known workspace names if explicitly provided (e.g. from case config)
    for ws in (known_workspace_names or []):
        if ws and len(ws) > 3:
            text = text.replace(ws, '[CASE_NAME]')

    # 7. Normalize multiple whitespaces within HTML markup
    text = re.sub(r'[ \t]+', ' ', text)
    cleaned_text = '\n'.join(line.strip() for line in text.split('\n') if line.strip())

    normalized_sha256 = hashlib.sha256(cleaned_text.encode('utf-8')).hexdigest()

    return {
        'normalized_content': cleaned_text,
        'normalized_sha256': normalized_sha256,
        'raw_sha256': raw_sha256,
        'extracted_presentation_metadata': extracted_metadata
    }


def compare_html_reports(
    html1: str,
    html2: str,
    known_workspaces: Optional[List[str]] = None
) -> Dict[str, Any]:
    """
    Compares two HTML reports. Differentiates raw bit-level match from structural parity
    where divergence is confirmed to be solely presentation metadata.
    """
    norm1 = normalize_html_report(html1, known_workspaces)
    norm2 = normalize_html_report(html2, known_workspaces)

    raw_match = (norm1['raw_sha256'] == norm2['raw_sha256'])
    structural_match = (norm1['normalized_sha256'] == norm2['normalized_sha256'])

    presentation_metadata_diverged = (not raw_match) and structural_match

    return {
        'raw_match': raw_match,
        'structural_match': structural_match,
        'presentation_metadata_diverged': presentation_metadata_diverged,
        'raw_sha256_orig': norm1['raw_sha256'],
        'raw_sha256_repeat': norm2['raw_sha256'],
        'normalized_sha256_orig': norm1['normalized_sha256'],
        'normalized_sha256_repeat': norm2['normalized_sha256'],
        'metadata_orig': norm1['extracted_presentation_metadata'],
        'metadata_repeat': norm2['extracted_presentation_metadata']
    }


def find_report_file_in_workspace(
    workspace_path: str,
    filename: str = "report.html",
    max_depth: int = MAX_SEARCH_DEPTH
) -> Optional[str]:
    """
    Locates an HTML report or summary file inside an external forensic workspace on disk.
    Hardened against:
    - Root or drive-level traversals (rejects C:\\, /, etc.)
    - Path traversal attacks (../ escapes)
    - Symlink escapes pointing outside workspace
    - Deep or unbounded recursive directory structures (max_depth=5)
    - Invalid or directory-traversing filenames
    """
    if not workspace_path or not isinstance(workspace_path, str):
        return None
    ws_clean = workspace_path.strip()
    if not ws_clean:
        return None

    # 1. Reject drive or filesystem roots
    if is_drive_or_filesystem_root(ws_clean):
        logger.warning(f"Rejected search in root/drive directory: {ws_clean}")
        return None

    # 2. Canonical resolution
    try:
        real_ws = os.path.realpath(os.path.abspath(ws_clean))
    except Exception:
        return None

    if not os.path.isdir(real_ws):
        return None

    # Re-check canonicalized path against root
    if is_drive_or_filesystem_root(real_ws):
        return None

    # 3. Validate target filename (must be pure basename, no path separators or traversal)
    if not filename or not isinstance(filename, str):
        return None
    fn_clean = filename.strip()
    if not fn_clean or os.path.basename(fn_clean) != fn_clean or '..' in fn_clean or '/' in fn_clean or '\\' in fn_clean:
        logger.warning(f"Rejected invalid or traversing filename: {filename}")
        return None

    # 4. Determine search root (Reports/ subdirectory if present and contained, else workspace root)
    reports_dir = os.path.join(real_ws, "Reports")
    if os.path.isdir(reports_dir) and is_path_contained(real_ws, reports_dir):
        search_root = reports_dir
    else:
        search_root = real_ws

    search_root_real = os.path.realpath(search_root)
    base_depth = len(os.path.abspath(search_root_real).split(os.sep))

    try:
        for root, dirs, files in os.walk(search_root_real):
            root_real = os.path.realpath(root)
            # Ensure current directory is strictly contained in workspace
            if not is_path_contained(real_ws, root_real):
                dirs.clear()
                continue

            current_depth = len(os.path.abspath(root_real).split(os.sep)) - base_depth
            if current_depth >= max_depth:
                dirs.clear()  # Do not descend deeper than max_depth

            if fn_clean in files:
                candidate = os.path.join(root_real, fn_clean)
                candidate_real = os.path.realpath(candidate)
                if is_path_contained(real_ws, candidate_real) and os.path.isfile(candidate_real):
                    return candidate_real
    except Exception as e:
        logger.warning(f"Error traversing workspace {workspace_path}: {e}")
        return None

    return None

