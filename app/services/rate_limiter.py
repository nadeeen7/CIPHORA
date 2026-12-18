"""
CIPHORA Configurable Rate Limiting & Abuse Protection Service.
Every Trace Matters.

Supports:
- Multi-worker safe SQLite WAL shared storage (default), Redis (optional), or in-memory store
- Sliding-window per-IP and per-account+IP rate limiting
- Standard HTTP 429 responses with Retry-After headers
- Server-side SECURITY audit logging on abuse / limit breaches
- Environment-configurable thresholds via CIPHORA_*_RATE_LIMIT
"""

import logging
import os
import sqlite3
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

from flask import current_app, has_app_context, jsonify

from app.services.audit_service import get_trusted_client_ip, record_audit_event

logger = logging.getLogger(__name__)

_MEM_LOCK = threading.Lock()
_MEM_STORE: Dict[str, List[float]] = {}

_SQLITE_LOCK = threading.Lock()
_DEFAULT_SQLITE_PATH = os.path.join(tempfile.gettempdir(), 'ciphora_rate_limits.sqlite')


def parse_rate_limit(raw_val: Optional[str], default_max: int, default_window: int = 60) -> Tuple[int, int]:
    """
    Parses rate limit spec strings:
      - "5/60" or "5/60s" -> (5, 60)
      - "30/min" or "30/m" -> (30, 60)
      - "10/5min" -> (10, 300)
      - "20/hr" or "20/h" -> (20, 3600)
      - "30" -> (30, default_window)
    """
    if not raw_val:
        return default_max, default_window
    raw = str(raw_val).strip().lower()
    if '/' not in raw:
        try:
            return max(1, int(raw)), default_window
        except ValueError:
            return default_max, default_window

    count_part, period_part = raw.split('/', 1)
    try:
        max_req = max(1, int(count_part.strip()))
    except ValueError:
        return default_max, default_window

    p = period_part.strip()
    if p in ('s', 'sec', 'second', 'seconds'):
        win = 1
    elif p in ('m', 'min', 'minute', 'minutes'):
        win = 60
    elif p in ('h', 'hr', 'hour', 'hours'):
        win = 3600
    elif p.endswith('min'):
        try:
            win = max(1, int(p[:-3]) * 60)
        except ValueError:
            win = default_window
    elif p.endswith('s'):
        try:
            win = max(1, int(p[:-1]))
        except ValueError:
            win = default_window
    else:
        try:
            win = max(1, int(p))
        except ValueError:
            win = default_window

    return max_req, win


def get_rate_limit_storage_info() -> dict:
    """Returns non-secret description of the active rate-limiter storage backend."""
    uri = (os.environ.get('CIPHORA_RATE_LIMIT_STORAGE_URI') or 'auto').strip()
    if uri.startswith('memory://'):
        return {'backend': 'memory', 'multi_worker_safe': False}
    if uri.startswith(('redis://', 'rediss://')):
        try:
            import redis  # noqa: F401
            return {'backend': 'redis', 'multi_worker_safe': True}
        except ImportError:
            return {'backend': 'sqlite_wal_fallback', 'multi_worker_safe': True}
    return {'backend': 'sqlite_wal', 'multi_worker_safe': True}


def get_rate_limit_policy_summary() -> dict:
    """Returns effective configurable thresholds for diagnostics and security verification."""
    return {
        'storage': get_rate_limit_storage_info(),
        'thresholds': {
            'login': os.environ.get('CIPHORA_LOGIN_RATE_LIMIT', '5/60'),
            'login_ip': os.environ.get('CIPHORA_LOGIN_IP_RATE_LIMIT', '20/60'),
            'register': os.environ.get('CIPHORA_REGISTER_RATE_LIMIT', '5/300'),
            'password_change': os.environ.get('CIPHORA_PASSWORD_RATE_LIMIT', '5/300'),
            'public_lookup': os.environ.get('CIPHORA_PUBLIC_LOOKUP_RATE_LIMIT', '30/60'),
            'public_upload': os.environ.get('CIPHORA_PUBLIC_UPLOAD_RATE_LIMIT', '10/60'),
            'sensitive_api': os.environ.get('CIPHORA_SENSITIVE_RATE_LIMIT', '20/60'),
            'federation': os.environ.get('CIPHORA_FEDERATION_RATE_LIMIT', '20/60'),
            'federation_ip': os.environ.get('CIPHORA_FEDERATION_IP_RATE_LIMIT', '30/60'),
            'federation_export': os.environ.get('CIPHORA_FEDERATION_EXPORT_RATE_LIMIT', '30/60'),
        },
    }


def _resolve_sqlite_path() -> str:
    uri = (os.environ.get('CIPHORA_RATE_LIMIT_STORAGE_URI') or '').strip()
    if uri.startswith('sqlite:///'):
        path = uri[len('sqlite:///'):]
        if path:
            return path
    return os.environ.get('CIPHORA_RATE_LIMIT_DB') or _DEFAULT_SQLITE_PATH


def _check_memory(key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int, int]:
    now = time.time()
    cutoff = now - window_seconds
    with _MEM_LOCK:
        if len(_MEM_STORE) > 500:
            stale = [k for k, v in _MEM_STORE.items() if not v or max(v) <= cutoff]
            for sk in stale:
                _MEM_STORE.pop(sk, None)

        timestamps = [t for t in _MEM_STORE.get(key, []) if t > cutoff]
        if len(timestamps) >= max_requests:
            retry_after = max(1, int(timestamps[0] + window_seconds - now) + 1)
            _MEM_STORE[key] = timestamps
            return False, retry_after, 0

        timestamps.append(now)
        _MEM_STORE[key] = timestamps
        return True, 0, max(0, max_requests - len(timestamps))


def _check_sqlite(key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int, int]:
    db_path = _resolve_sqlite_path()
    now = time.time()
    cutoff = now - window_seconds

    with _SQLITE_LOCK:
        conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS rate_hits ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "bucket_key TEXT NOT NULL, "
                "hit_ts REAL NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS ix_rate_hits_key_ts ON rate_hits (bucket_key, hit_ts)")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM rate_hits WHERE bucket_key = ? AND hit_ts <= ?", (key, cutoff))
            rows = conn.execute(
                "SELECT hit_ts FROM rate_hits WHERE bucket_key = ? ORDER BY hit_ts ASC",
                (key,)
            ).fetchall()

            if len(rows) >= max_requests:
                oldest = float(rows[0][0])
                retry_after = max(1, int(oldest + window_seconds - now) + 1)
                conn.execute("COMMIT")
                return False, retry_after, 0

            conn.execute("INSERT INTO rate_hits (bucket_key, hit_ts) VALUES (?, ?)", (key, now))
            conn.execute("COMMIT")
            return True, 0, max(0, max_requests - (len(rows) + 1))
        except Exception as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            logger.warning(f"SQLite rate limiter fallback to memory: {exc}")
            return _check_memory(key, max_requests, window_seconds)
        finally:
            conn.close()


def _check_redis(uri: str, key: str, max_requests: int, window_seconds: int) -> Optional[Tuple[bool, int, int]]:
    try:
        import redis
        client = redis.from_url(uri, socket_connect_timeout=1.5, socket_timeout=1.5)
        now = time.time()
        cutoff = now - window_seconds
        redis_key = f"ciphora:rl:{key}"
        pipe = client.pipeline()
        pipe.zremrangebyscore(redis_key, 0, cutoff)
        pipe.zcard(redis_key)
        _, current_count = pipe.execute()
        if int(current_count) >= max_requests:
            oldest = client.zrange(redis_key, 0, 0, withscores=True)
            oldest_ts = float(oldest[0][1]) if oldest else now
            retry_after = max(1, int(oldest_ts + window_seconds - now) + 1)
            return False, retry_after, 0
        member = f"{now}:{os.getpid()}:{threading.get_ident()}"
        pipe2 = client.pipeline()
        pipe2.zadd(redis_key, {member: now})
        pipe2.expire(redis_key, window_seconds + 5)
        pipe2.execute()
        return True, 0, max(0, max_requests - (int(current_count) + 1))
    except Exception as exc:
        logger.warning(f"Redis rate limiter unavailable ({exc}); falling back to SQLite WAL")
        return None


def is_rate_limiting_active() -> bool:
    """Determines if rate limiting should enforce in the active Flask runtime."""
    if os.environ.get('CIPHORA_RATE_LIMIT_DISABLED') == '1':
        return False
    if has_app_context():
        if current_app.config.get('RATE_LIMIT_ENABLED') is True:
            return True
        if current_app.config.get('TESTING'):
            return os.environ.get('CIPHORA_ENFORCE_RATE_LIMIT_IN_TESTS') == '1'
    return True


def check_rate_limit(
    scope: str,
    max_requests: int,
    window_seconds: int = 60,
    identifier: Optional[str] = None,
) -> Tuple[bool, int, int]:
    """
    Evaluates sliding-window limit for `(scope, identifier or trusted_client_ip)`.
    Returns `(allowed, retry_after_seconds, remaining)`.
    """
    if not is_rate_limiting_active():
        return True, 0, max_requests

    client_id = identifier or get_trusted_client_ip()
    key = f"{scope}:{client_id}"
    uri = (os.environ.get('CIPHORA_RATE_LIMIT_STORAGE_URI') or 'auto').strip()

    if uri.startswith('memory://'):
        return _check_memory(key, max_requests, window_seconds)
    if uri.startswith(('redis://', 'rediss://')):
        res = _check_redis(uri, key, max_requests, window_seconds)
        if res is not None:
            return res

    return _check_sqlite(key, max_requests, window_seconds)


def enforce_rate_limit(
    scope: str,
    env_key: str,
    default_limit: str,
    identifier: Optional[str] = None,
    actor_login_id: Optional[int] = None,
    message: Optional[str] = None,
):
    """
    Helper for Flask routes.
    Returns `None` when allowed, or a `(Response, 429)` tuple with `Retry-After`
    when the configurable threshold is exceeded (recording a SECURITY audit log).
    """
    default_max, default_win = parse_rate_limit(default_limit, 20, 60)
    raw_cfg = os.environ.get(env_key, default_limit)
    if has_app_context() and current_app.config.get(env_key):
        raw_cfg = str(current_app.config.get(env_key))
    max_req, window_sec = parse_rate_limit(raw_cfg, default_max, default_win)

    allowed, retry_after, _ = check_rate_limit(scope, max_req, window_sec, identifier=identifier)
    if allowed:
        return None

    try:
        record_audit_event(
            actor_login_id,
            f"Rate Limit Exceeded [{scope}] from IP {get_trusted_client_ip()} ({max_req}/{window_sec}s)",
            category='SECURITY',
            severity='WARNING',
        )
    except Exception:
        pass

    resp = jsonify({
        'error': message or 'Too many requests. Please wait before retrying.',
        'error_code': 'RATE_LIMIT_EXCEEDED',
        'retry_after': retry_after,
    })
    resp.headers['Retry-After'] = str(retry_after)
    resp.headers['X-RateLimit-Limit'] = str(max_req)
    resp.headers['X-RateLimit-Window'] = str(window_sec)
    return resp, 429


def reset_rate_limiter() -> None:
    """Clears rate-limit buckets cleanly (used in automated security tests)."""
    with _MEM_LOCK:
        _MEM_STORE.clear()
    db_path = _resolve_sqlite_path()
    if os.path.exists(db_path):
        with _SQLITE_LOCK:
            try:
                conn = sqlite3.connect(db_path, timeout=5.0)
                conn.execute("DELETE FROM rate_hits")
                conn.commit()
                conn.close()
            except Exception:
                pass
