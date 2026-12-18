"""
CIPHORA Forensic Court Dossier Storage Service.
Every Trace Matters.

Handles immutable artifact persistence, traversal-safe path resolution,
and pre-write / pre-download SHA-256 verification for certified court dossiers.
"""

import os
import uuid
import hashlib
import logging
from typing import Tuple, Optional
from flask import current_app
from app.config import Config
from app.services.integrity_checker import calculate_sha256, is_safe_path

logger = logging.getLogger(__name__)


class DossierStorageError(Exception):
    """Base exception for dossier storage and retrieval failures."""
    pass


class DossierTamperedError(DossierStorageError):
    """Raised when on-disk artifact SHA-256 fails to match the certified baseline."""
    pass


def get_dossier_storage_dir() -> str:
    """Returns absolute path to the dossiers upload directory, ensuring it exists."""
    upload_folder = os.path.abspath(
        current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)
        if current_app else Config.UPLOAD_FOLDER
    )
    dossier_dir = os.path.join(upload_folder, 'dossiers')
    os.makedirs(dossier_dir, exist_ok=True)
    return dossier_dir


def save_dossier_pdf(pdf_bytes: bytes, filename_prefix: str = 'dossier') -> Tuple[str, str]:
    """
    Saves binary PDF exhibit to disk under uploads/dossiers/ with immediate verification.

    Returns:
        Tuple of (relative_file_path, pdf_sha256)
    """
    if not pdf_bytes:
        raise ValueError("Cannot store empty dossier PDF payload")

    expected_sha256 = hashlib.sha256(pdf_bytes).hexdigest().lower()
    dossier_dir = get_dossier_storage_dir()
    upload_folder = os.path.abspath(
        current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)
        if current_app else Config.UPLOAD_FOLDER
    )

    clean_prefix = "".join(c for c in filename_prefix if c.isalnum() or c in ('_', '-')) or 'dossier'
    filename = f"{clean_prefix}_{uuid.uuid4().hex}.pdf"
    rel_path = os.path.join('dossiers', filename).replace('\\', '/')
    abs_path = os.path.join(dossier_dir, filename)

    if not is_safe_path(upload_folder, rel_path):
        raise DossierStorageError(f"Path traversal detected for destination: {rel_path}")

    # Write file
    with open(abs_path, 'wb') as f:
        f.write(pdf_bytes)

    # Immediate read-back verification
    try:
        on_disk_sha256 = calculate_sha256(abs_path).lower()
        if on_disk_sha256 != expected_sha256:
            if os.path.exists(abs_path):
                os.remove(abs_path)
            raise DossierStorageError(
                f"Immediate post-write digest mismatch! Expected {expected_sha256}, got {on_disk_sha256}"
            )
    except Exception as e:
        if os.path.exists(abs_path):
            os.remove(abs_path)
        raise DossierStorageError(f"Failed to verify written dossier artifact: {str(e)}")

    logger.info(f"Dossier PDF artifact stored safely at {rel_path} [SHA256: {expected_sha256}]")
    return rel_path, expected_sha256


def resolve_dossier_filepath(relative_path: str) -> str:
    """
    Validates and resolves a relative dossier path to an absolute path.
    Prevents path traversal attacks.
    """
    if not relative_path:
        raise DossierStorageError("Empty dossier path provided")

    upload_folder = os.path.abspath(
        current_app.config.get('UPLOAD_FOLDER', Config.UPLOAD_FOLDER)
        if current_app else Config.UPLOAD_FOLDER
    )

    if not is_safe_path(upload_folder, relative_path):
        raise DossierStorageError(f"Path traversal detected: {relative_path}")

    abs_path = os.path.abspath(os.path.join(upload_folder, relative_path))
    if not abs_path.startswith(upload_folder):
        raise DossierStorageError(f"Resolved path escaped upload root: {abs_path}")

    return abs_path


def get_dossier_pdf_bytes(relative_path: str, expected_sha256: Optional[str] = None) -> bytes:
    """
    Retrieves dossier PDF artifact bytes with optional tamper verification.
    """
    abs_path = resolve_dossier_filepath(relative_path)

    if not os.path.exists(abs_path) or not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Dossier artifact not found on disk: {relative_path}")

    with open(abs_path, 'rb') as f:
        data = f.read()

    if expected_sha256:
        actual_sha256 = hashlib.sha256(data).hexdigest().lower()
        if actual_sha256 != expected_sha256.lower():
            logger.critical(
                f"TAMPER DETECTED: Dossier artifact {relative_path} failed digest check! "
                f"Expected: {expected_sha256}, Found: {actual_sha256}"
            )
            raise DossierTamperedError(
                f"Stored dossier artifact corrupted or tampered on disk: expected {expected_sha256}, got {actual_sha256}"
            )

    return data


def verify_dossier_artifact_on_disk(relative_path: str, expected_sha256: str) -> dict:
    """
    Verifies physical artifact presence and hash match without raising exceptions.
    """
    result = {
        'exists': False,
        'matched': False,
        'disk_sha256': None,
        'error': None
    }
    try:
        abs_path = resolve_dossier_filepath(relative_path)
        if not os.path.exists(abs_path) or not os.path.isfile(abs_path):
            result['error'] = 'File missing from storage'
            return result

        result['exists'] = True
        actual_hash = calculate_sha256(abs_path).lower()
        result['disk_sha256'] = actual_hash
        result['matched'] = (actual_hash == expected_sha256.lower())
        if not result['matched']:
            result['error'] = 'Hash mismatch (artifact tampered or corrupted)'
    except Exception as e:
        result['error'] = str(e)

    return result

