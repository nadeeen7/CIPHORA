"""
CIPHORA Centralized Security & Forensic Audit Logging Service.
Every Trace Matters.

Ensures consistent server-side audit logging across all user roles
(admin, police, hospital, doctor, lab), deterministic UTC timestamps,
trusted proxy IP resolution, sensitive-data redaction, and logical
distinction between AUTH, FORENSIC, ADMIN, and SECURITY events.
"""

import ipaddress
import logging
import os
import re
from typing import Optional, Tuple

from flask import has_request_context, request

from app.tz import utc_now_naive

logger = logging.getLogger(__name__)

# Patterns redacted before persistence in audit action descriptions
_REDACT_PATTERNS = [
    (re.compile(r'(?i)(bearer\s+)[A-Za-z0-9\-_\.=]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(password|passwd|pwd|secret|token|private_key)\s*[:=]\s*\S+'), r'\1=[REDACTED]'),
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----'), '[REDACTED_PRIVATE_KEY]'),
]

VALID_CATEGORIES = {'AUTH', 'FORENSIC', 'SECURITY', 'ADMIN'}
VALID_SEVERITIES = {'INFO', 'WARNING', 'CRITICAL'}


def sanitize_ip_address(raw_ip: Optional[str]) -> str:
    """Validates and normalizes an IPv4 or IPv6 address safely (max 45 chars)."""
    if not raw_ip:
        return 'unknown'
    candidate = str(raw_ip).strip().split('%')[0]
    try:
        ip_obj = ipaddress.ip_address(candidate)
        return str(ip_obj)[:45]
    except ValueError:
        return 'unknown'


def get_trusted_client_ip() -> str:
    """
    Extracts the client IP safely.
    Only trusts X-Forwarded-For / X-Real-IP when CIPHORA_TRUSTED_PROXY_COUNT > 0
    to prevent header-spoofing bypasses on rate limits and audit trails.
    """
    if not has_request_context():
        return '127.0.0.1'

    remote_addr = sanitize_ip_address(getattr(request, 'remote_addr', None) or '127.0.0.1')
    try:
        trusted_hops = int(os.environ.get('CIPHORA_TRUSTED_PROXY_COUNT', '0') or '0')
    except ValueError:
        trusted_hops = 0

    if trusted_hops > 0:
        xff = request.headers.get('X-Forwarded-For', '')
        if xff:
            parts = [p.strip() for p in xff.split(',') if p.strip()]
            if parts:
                # Select client IP taking trusted proxy hop count from right
                idx = max(0, len(parts) - trusted_hops)
                parsed = sanitize_ip_address(parts[idx])
                if parsed != 'unknown':
                    return parsed
        x_real = request.headers.get('X-Real-IP', '')
        if x_real:
            parsed = sanitize_ip_address(x_real)
            if parsed != 'unknown':
                return parsed

    return remote_addr if remote_addr != 'unknown' else '127.0.0.1'


def redact_sensitive_text(text: str, max_len: int = 250) -> str:
    """Removes potential tokens, credentials, and private keys, and enforces DB column width."""
    if not text:
        return ''
    cleaned = str(text).replace('\r', ' ').replace('\n', ' ').strip()
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len - 3] + '...'
    return cleaned


def classify_audit_action(action: str) -> Tuple[str, str]:
    """
    Classifies any audit action (including historical records) into:
    - category: AUTH | SECURITY | ADMIN | FORENSIC
    - severity: INFO | WARNING | CRITICAL
    """
    low = (action or '').lower()

    # Security events & access denials
    security_critical_kw = (
        'tamper', 'hash mismatch', 'integrity mismatch', 'broken seal',
        'unauthorized', 'forbidden', 'permission denied', 'rate limit',
        'lockout', 'locked account', 'signature verification failed',
        'revoked dossier', 'recovery rejected', 'replay', 'role mismatch'
    )
    if any(k in low for k in security_critical_kw):
        sev = 'CRITICAL' if any(c in low for c in ('tamper', 'hash mismatch', 'broken seal', 'replay')) else 'WARNING'
        return 'SECURITY', sev

    if 'failed login' in low or 'invalid password' in low or 'rejected' in low or 'declined' in low:
        return 'SECURITY', 'WARNING'

    # Forensic workflow events (must be checked before generic terms like 'registered')
    forensic_kw = (
        'evidence', 'case:', 'fir', 'exhibit', 'custody', 'transfer', 'handshake',
        'examination', 'forensic', 'dossier', 'intake', 'allocate', 'report ',
        'blockchain', 'merkle'
    )
    if any(k in low for k in forensic_kw):
        return 'FORENSIC', 'INFO'

    # Authentication & account lifecycle events
    auth_kw = (
        'login', 'logged out', 'logout', 'password', 'account registration',
        'registration submitted', 'approved police', 'approved hospital',
        'approved lab', 'approved doctor', 'approved admin', 'approved user',
        'rejected user', 'deactivated user', 're-activated user', 'activated user',
        'session'
    )
    if any(k in low for k in auth_kw):
        return 'AUTH', 'INFO'

    # Administrative actions
    admin_kw = (
        'admin', 'recovery', 'federation', 'merkle batch', 'system', 'config',
        'integrity check', 'integrity audit'
    )
    if any(k in low for k in admin_kw):
        return 'ADMIN', 'INFO'

    return 'FORENSIC', 'INFO'


def record_audit_event(
    login_id: Optional[int],
    action: str,
    *,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    role: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    db=None,
    session=None,
    commit: bool = True,
) -> bool:
    """
    Records a server-side audit event with guaranteed UTC timestamp and sanitized IP.
    Works with either a SQLAlchemy session (`session`) or DBConnection (`db`), or creates
    a scoped DBConnection if neither is supplied.

    Note: Target table `audit_logs` has columns `(log_id, login_id, action, ip_address, created_at)`.
    `action` is kept concise and readable within VARCHAR(255) without mutating historical rows.
    """
    safe_action = redact_sensitive_text(action, max_len=250)
    if not safe_action:
        return False

    # Add concise structured target hint only if not already embedded and fits comfortably
    if target_type and target_id and f"{target_type}" not in safe_action.lower() and len(safe_action) < 210:
        safe_action = redact_sensitive_text(f"{safe_action} [{target_type}:{target_id}]", max_len=250)

    resolved_ip = sanitize_ip_address(ip_address) if ip_address else get_trusted_client_ip()
    if resolved_ip == 'unknown':
        resolved_ip = '127.0.0.1'

    now_utc = utc_now_naive()

    try:
        if session is not None:
            from app.models.audit import AuditLog
            session.add(AuditLog(
                login_id=login_id,
                action=safe_action,
                ip_address=resolved_ip,
                created_at=now_utc,
            ))
            return True

        if db is None:
            from app.db import DBConnection
            db = DBConnection()

        db.execute_query(
            "INSERT INTO audit_logs (login_id, action, ip_address, created_at) VALUES (%s, %s, %s, %s)",
            (login_id, safe_action, resolved_ip, now_utc),
            commit=commit,
        )
        return True
    except Exception as exc:
        logger.warning(f"Audit log persistence warning for login_id={login_id}: {exc}")
        return False
