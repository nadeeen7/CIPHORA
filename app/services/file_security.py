"""
CIPHORA Evidence & Exhibit Upload Security Helper.
Every Trace Matters.

Treats all user-supplied files as untrusted input:
- Enforces extension allowlist + actual magic-byte / file-content verification
- Rejects native executables/scripts disguised as forensic documents or images
- Enforces configurable max upload size before saving
- Confines output file paths safely inside UPLOAD_FOLDER (path-traversal protection)
"""

import os
from typing import Iterable, Optional, Tuple
from werkzeug.utils import secure_filename

DEFAULT_MAX_EVIDENCE_BYTES = int(os.environ.get('CIPHORA_MAX_EVIDENCE_UPLOAD_BYTES', str(50 * 1024 * 1024)))

# Executable signatures that must never masquerade as standard documents/images
_DISALLOWED_MAGIC_PREFIXES = (
    b'MZ',           # Windows PE / EXE / DLL
    b'\x7fELF',      # Linux ELF binary
    b'\xca\xfe\xba\xbe',  # Mach-O / Java class
    b'#!/',          # Shell script shebang
)

_IMAGE_DOC_MAGIC = {
    'pdf': (b'%PDF-',),
    'png': (b'\x89PNG\r\n\x1a\n',),
    'jpg': (b'\xff\xd8\xff',),
    'jpeg': (b'\xff\xd8\xff',),
    'zip': (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'),
    'docx': (b'PK\x03\x04',),
    'gz': (b'\x1f\x8b',),
    '7z': (b"7z\xbc\xaf'\x1c",),
}

_TEXT_LIKE_EXT = {'txt', 'csv', 'json', 'log'}


def validate_uploaded_file(
    file_storage,
    allowed_extensions: Iterable[str],
    *,
    max_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
) -> Tuple[bool, str, str]:
    """
    Validates an uploaded Werkzeug FileStorage safely before saving to disk.
    Returns `(is_valid, error_message, sanitized_filename)`.
    """
    if not file_storage or not getattr(file_storage, 'filename', None):
        return False, 'No valid file provided.', ''

    raw_name = str(file_storage.filename).strip()
    if '\x00' in raw_name or '/' in raw_name or '\\' in raw_name or '..' in raw_name:
        safe_check = secure_filename(os.path.basename(raw_name))
        if not safe_check:
            return False, 'Invalid or unsafe filename.', ''
    safe_name = secure_filename(raw_name)
    if not safe_name or '.' not in safe_name:
        return False, 'File must include a valid extension.', ''

    ext = safe_name.rsplit('.', 1)[1].lower()
    allowed = {e.lower() for e in allowed_extensions}
    if ext not in allowed:
        return False, f'File extension .{ext} is not permitted.', ''

    # Determine stream size without buffering huge uploads into memory
    stream = file_storage.stream
    pos = stream.tell()
    try:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(0)
        if size <= 0:
            return False, 'Uploaded file is empty.', ''
        if size > max_bytes:
            return False, f'Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).', ''

        header = stream.read(32)
    finally:
        stream.seek(pos)

    # Disallow native executables disguised as documents/images/text
    if ext not in {'bin', 'img', 'dd', 'raw', 'e01', 'iso', 'vmdk'}:
        for prefix in _DISALLOWED_MAGIC_PREFIXES:
            if header.startswith(prefix):
                return False, 'Disallowed executable content detected in uploaded file.', ''

    expected_magic = _IMAGE_DOC_MAGIC.get(ext)
    if expected_magic:
        if not any(header.startswith(m) for m in expected_magic):
            return False, f'File content signature does not match .{ext} format.', ''

    if ext in _TEXT_LIKE_EXT and b'\x00' in header:
        return False, f'Binary content detected inside .{ext} file.', ''

    return True, '', safe_name


def safe_upload_target(upload_folder: str, filename_stored: str) -> Optional[str]:
    """Ensures resolved upload destination remains strictly inside `upload_folder`."""
    base_abs = os.path.abspath(upload_folder)
    target_abs = os.path.abspath(os.path.join(base_abs, filename_stored))
    if not (target_abs == base_abs or target_abs.startswith(base_abs + os.sep)):
        return None
    return target_abs
