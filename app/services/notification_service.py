import json
import logging
from datetime import datetime, timezone, timedelta
from app.db import DBConnection

logger = logging.getLogger(__name__)

# Standardized Categories
CATEGORY_USER_MGMT = 'User Management'
CATEGORY_CASE_MGMT = 'Case Management'
CATEGORY_EVIDENCE_MGMT = 'Evidence Management'
CATEGORY_CUSTODY_TRANSFERS = 'Custody Transfers'
CATEGORY_CUSTODY_RECOVERY = 'Custody Recovery'
CATEGORY_COURT_FORENSIC = 'Court & Forensic'

VALID_CATEGORIES = [
    CATEGORY_USER_MGMT,
    CATEGORY_CASE_MGMT,
    CATEGORY_EVIDENCE_MGMT,
    CATEGORY_CUSTODY_TRANSFERS,
    CATEGORY_CUSTODY_RECOVERY,
    CATEGORY_COURT_FORENSIC,
]

def format_relative_time(dt):
    """Format a datetime object into a concise human-readable relative time."""
    if not dt:
        return 'Just now'
    if isinstance(dt, str):
        try:
            # Handle ISO string format
            dt = datetime.fromisoformat(dt.replace('Z', '+00:00'))
        except Exception:
            return dt

    now = datetime.now(timezone.utc) if dt.tzinfo else datetime.now()
    diff = now - dt

    seconds = int(diff.total_seconds())
    if seconds < 0:
        return 'Just now'
    if seconds < 60:
        return 'Just now'
    elif seconds < 3600:
        m = seconds // 60
        return f"{m}m ago"
    elif seconds < 86400:
        h = seconds // 3600
        return f"{h}h ago"
    elif seconds < 604800:
        d = seconds // 86400
        return f"{d}d ago"
    else:
        return dt.strftime('%d %b %Y')

def parse_notification_record(record):
    """Decode raw notification row into structured dictionary."""
    if not record:
        return None

    raw_msg = record.get('message') or ''
    created_at = record.get('created_at')
    
    parsed = {
        'id': record.get('notification_id'),
        'login_id': record.get('login_id'),
        'is_read': bool(record.get('is_read')),
        'created_at': created_at.isoformat() if hasattr(created_at, 'isoformat') else str(created_at),
        'relative_time': format_relative_time(created_at),
        'title': 'Notification',
        'message': raw_msg,
        'category': 'General',
        'event_type': 'NOTIFICATION',
        'related_entity_type': None,
        'related_entity_id': None,
        'sender_name': 'System',
        'target_url': None,
        'metadata': {}
    }

    if isinstance(raw_msg, str) and raw_msg.strip().startswith('{') and raw_msg.strip().endswith('}'):
        try:
            data = json.loads(raw_msg)
            if isinstance(data, dict):
                parsed['title'] = data.get('title') or data.get('t') or parsed['title']
                parsed['message'] = data.get('message') or data.get('m') or raw_msg
                parsed['category'] = data.get('category') or data.get('c') or parsed['category']
                parsed['event_type'] = data.get('event_type') or data.get('e') or parsed['event_type']
                parsed['related_entity_type'] = data.get('related_entity_type')
                parsed['related_entity_id'] = data.get('related_entity_id') or data.get('r')
                parsed['sender_name'] = data.get('sender_name') or data.get('s') or parsed['sender_name']
                parsed['target_url'] = data.get('target_url') or data.get('u')
                parsed['metadata'] = data.get('metadata') or {}
        except Exception as e:
            logger.debug(f"JSON decode skipped for notification {record.get('notification_id')}: {e}")
    else:
        # Intelligent classification for legacy plain text rows
        lower = str(raw_msg).lower()
        if 'custody transfer' in lower or 'handshake' in lower:
            parsed['category'] = CATEGORY_CUSTODY_TRANSFERS
            parsed['title'] = 'Custody Transfer'
            parsed['target_url'] = '/police/dashboard?tab=custody'
        elif 'reinstatement' in lower or 'recovery' in lower:
            parsed['category'] = CATEGORY_CUSTODY_RECOVERY
            parsed['title'] = 'Custody Recovery'
            parsed['target_url'] = '/admin/dashboard?tab=recovery'
        elif 'fir' in lower or 'case' in lower:
            parsed['category'] = CATEGORY_CASE_MGMT
            parsed['title'] = 'Case Management'
            parsed['target_url'] = '/police/dashboard?tab=cases'
        elif 'evidence' in lower or 'exhibit' in lower or 'sha-256' in lower:
            parsed['category'] = CATEGORY_EVIDENCE_MGMT
            parsed['title'] = 'Evidence Management'
            parsed['target_url'] = '/police/dashboard?tab=evidence'
        elif 'approved' in lower or 'rejected' in lower or 'user' in lower:
            parsed['category'] = CATEGORY_USER_MGMT
            parsed['title'] = 'User Management'
            parsed['target_url'] = '/admin/dashboard?tab=users'

    return parsed

class NotificationService:
    @staticmethod
    def create_notification(
        recipient_id: int,
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None
    ) -> bool:
        """Create a structured, deduplicated notification for a recipient."""
        if not recipient_id:
            return False

        db = DBConnection()
        try:
            # 1. Deduplication check within the last 60 seconds
            recent = db.execute_query(
                "SELECT notification_id, message, created_at FROM notifications "
                "WHERE login_id = %s ORDER BY created_at DESC LIMIT 5",
                (recipient_id,),
                fetchall=True
            ) or []

            now = datetime.now()
            for r in recent:
                created = r.get('created_at')
                created_dt = None
                if isinstance(created, datetime):
                    created_dt = created
                elif isinstance(created, str):
                    try:
                        created_dt = datetime.fromisoformat(created.replace('Z', '+00:00'))
                    except Exception:
                        try:
                            created_dt = datetime.strptime(created.split('.')[0], '%Y-%m-%d %H:%M:%S')
                        except Exception:
                            created_dt = None

                if created_dt:
                    diff = abs((now - created_dt).total_seconds())
                    if diff < 60:
                        parsed = parse_notification_record(r)
                        if (parsed.get('event_type') == event_type and
                            (not related_entity_id or str(parsed.get('related_entity_id')) == str(related_entity_id)) and
                            parsed.get('title') == title):
                            logger.info(f"Deduplicated notification {event_type} for login_id {recipient_id}")
                            return True

            # 2. Serialize compact structured payload (strictly adhering to varchar(255))
            payload = {
                't': title[:45],
                'm': message[:110],
                'c': category[:25],
                'e': event_type[:25],
                's': sender_name[:25],
                'r': str(related_entity_id) if related_entity_id is not None else '',
                'u': (target_url or '')[:45]
            }
            json_str = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)
            if len(json_str) > 250:
                overflow = len(json_str) - 247
                payload['m'] = message[:max(20, len(payload['m']) - overflow)] + '...'
                json_str = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)

            # 3. Insert into notifications table
            db.execute_query(
                "INSERT INTO notifications (login_id, message, is_read, created_at) "
                "VALUES (%s, %s, FALSE, %s)",
                (recipient_id, json_str, datetime.now()),
                commit=True
            )
            return True
        except Exception as e:
            logger.error(f"Failed to create notification for login_id {recipient_id}: {e}")
            return False

    @staticmethod
    def notify_admins(
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None
    ):
        """Broadcast notification to all active system administrators."""
        db = DBConnection()
        admins = db.execute_query(
            "SELECT login_id FROM login WHERE role = 'admin' AND status = 'approved'",
            fetchall=True
        ) or []

        # If no approved admin found, fallback to any admin
        if not admins:
            admins = db.execute_query(
                "SELECT login_id FROM login WHERE role = 'admin'",
                fetchall=True
            ) or []

        for admin in admins:
            NotificationService.create_notification(
                recipient_id=admin['login_id'],
                event_type=event_type,
                title=title,
                message=message,
                category=category,
                related_entity_type=related_entity_type,
                related_entity_id=related_entity_id,
                sender_name=sender_name,
                target_url=target_url,
                metadata=metadata
            )

    @staticmethod
    def notify_role(
        role: str,
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None,
        exclude_login_id: int = None
    ):
        """Send notification to all active users with the given role."""
        db = DBConnection()
        users = db.execute_query(
            "SELECT login_id FROM login WHERE role = %s AND status = 'approved'",
            (role,),
            fetchall=True
        ) or []

        for u in users:
            lid = u['login_id']
            if exclude_login_id and lid == exclude_login_id:
                continue
            NotificationService.create_notification(
                recipient_id=lid,
                event_type=event_type,
                title=title,
                message=message,
                category=category,
                related_entity_type=related_entity_type,
                related_entity_id=related_entity_id,
                sender_name=sender_name,
                target_url=target_url,
                metadata=metadata
            )

    @staticmethod
    def notify_station(
        station_id: int,
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None,
        exclude_login_id: int = None
    ):
        """Send notification to all officers in the given station jurisdiction."""
        db = DBConnection()
        # Find officers linked directly or all approved police officers if single station
        direct = db.execute_query(
            "SELECT login_id FROM police_station WHERE station_id = %s",
            (station_id,),
            fetchall=True
        ) or []
        
        all_police = db.execute_query(
            "SELECT login_id FROM login WHERE role = 'police' AND status = 'approved'",
            fetchall=True
        ) or []

        recipients = set()
        for r in direct:
            if r.get('login_id'):
                recipients.add(r['login_id'])
        for r in all_police:
            recipients.add(r['login_id'])

        if exclude_login_id:
            recipients.discard(exclude_login_id)

        for lid in recipients:
            NotificationService.create_notification(
                recipient_id=lid,
                event_type=event_type,
                title=title,
                message=message,
                category=category,
                related_entity_type=related_entity_type,
                related_entity_id=related_entity_id,
                sender_name=sender_name,
                target_url=target_url,
                metadata=metadata
            )

    @staticmethod
    def notify_lab(
        lab_id: int,
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None,
        exclude_login_id: int = None
    ):
        """Send notification to forensic laboratory technicians."""
        NotificationService.notify_role(
            role='lab',
            event_type=event_type,
            title=title,
            message=message,
            category=category,
            related_entity_type=related_entity_type,
            related_entity_id=related_entity_id,
            sender_name=sender_name,
            target_url=target_url,
            metadata=metadata,
            exclude_login_id=exclude_login_id
        )

    @staticmethod
    def notify_hospital(
        hospital_id: int,
        event_type: str,
        title: str,
        message: str,
        category: str,
        related_entity_type: str = None,
        related_entity_id: any = None,
        sender_name: str = 'System',
        target_url: str = None,
        metadata: dict = None,
        exclude_login_id: int = None
    ):
        """Send notification to hospital admins and doctors."""
        for r in ['hospital', 'doctor']:
            NotificationService.notify_role(
                role=r,
                event_type=event_type,
                title=title,
                message=message,
                category=category,
                related_entity_type=related_entity_type,
                related_entity_id=related_entity_id,
                sender_name=sender_name,
                target_url=target_url,
                metadata=metadata,
                exclude_login_id=exclude_login_id
            )

    @staticmethod
    def get_user_notifications(
        login_id: int,
        category: str = None,
        unread_only: bool = False,
        limit: int = 50,
        offset: int = 0
    ):
        """Retrieve decoded notifications with filtering and unread count."""
        db = DBConnection()

        # Query all notifications for user to compute accurate total and unread
        rows = db.execute_query(
            "SELECT * FROM notifications WHERE login_id = %s ORDER BY created_at DESC",
            (login_id,),
            fetchall=True
        ) or []

        decoded = []
        total_unread = 0
        for r in rows:
            p = parse_notification_record(r)
            if not p['is_read']:
                total_unread += 1

            # Filter by category if requested
            if category and category.upper() != 'ALL' and p['category'].lower() != category.lower():
                continue

            # Filter by unread_only if requested
            if unread_only and p['is_read']:
                continue

            decoded.append(p)

        total_filtered = len(decoded)
        paged = decoded[offset : offset + limit]

        return {
            'notifications': paged,
            'total': total_filtered,
            'unread_count': total_unread
        }

    @staticmethod
    def get_unread_count(login_id: int) -> int:
        """Get the current count of unread notifications for a user."""
        db = DBConnection()
        result = db.execute_query(
            "SELECT count(*) as unread FROM notifications WHERE login_id = %s AND is_read = FALSE",
            (login_id,),
            fetchone=True
        )
        return int(result['unread']) if result and 'unread' in result else 0

    @staticmethod
    def mark_as_read(login_id: int, notification_id: int) -> bool:
        """Mark a specific notification as read."""
        db = DBConnection()
        db.execute_query(
            "UPDATE notifications SET is_read = TRUE WHERE notification_id = %s AND login_id = %s",
            (notification_id, login_id),
            commit=True
        )
        return True

    @staticmethod
    def mark_all_read(login_id: int, category: str = None) -> bool:
        """Mark all notifications as read for a user (optionally by category)."""
        db = DBConnection()
        if category and category.upper() != 'ALL':
            # Needs parsing to match category
            rows = db.execute_query(
                "SELECT notification_id, message FROM notifications WHERE login_id = %s AND is_read = FALSE",
                (login_id,),
                fetchall=True
            ) or []
            ids_to_mark = []
            for r in rows:
                p = parse_notification_record(r)
                if p['category'].lower() == category.lower():
                    ids_to_mark.append(r['notification_id'])
            for nid in ids_to_mark:
                db.execute_query(
                    "UPDATE notifications SET is_read = TRUE WHERE notification_id = %s AND login_id = %s",
                    (nid, login_id),
                    commit=True
                )
        else:
            db.execute_query(
                "UPDATE notifications SET is_read = TRUE WHERE login_id = %s",
                (login_id,),
                commit=True
            )
        return True

    @staticmethod
    def delete_notification(login_id: int, notification_id: int) -> bool:
        """Delete / dismiss a specific notification."""
        db = DBConnection()
        db.execute_query(
            "DELETE FROM notifications WHERE notification_id = %s AND login_id = %s",
            (notification_id, login_id),
            commit=True
        )
        return True


def notify_admins_in_session(session, message: str, fallback_login_id: int | None = None) -> int:
    """
    Queue admin Notification rows within an active SQLAlchemy session by resolving
    actual admin Login IDs instead of assuming login_id=1 exists.
    """
    from app.models import Login, Notification

    safe_message = (str(message) if message is not None else '')[:255]
    if not safe_message:
        return 0

    admin_rows = session.query(Login.login_id).filter(
        Login.type == 'admin',
        Login.status == 'approved',
    ).all()
    if not admin_rows:
        admin_rows = session.query(Login.login_id).filter(Login.type == 'admin').all()

    recipient_ids = []
    seen = set()
    for row in admin_rows:
        lid = row[0] if isinstance(row, tuple) else getattr(row, 'login_id', row)
        if lid and lid not in seen:
            seen.add(lid)
            recipient_ids.append(lid)

    if not recipient_ids and fallback_login_id is not None:
        fb_row = session.query(Login.login_id).filter_by(login_id=fallback_login_id).first()
        if fb_row:
            recipient_ids.append(fallback_login_id)

    for lid in recipient_ids:
        session.add(Notification(login_id=lid, message=safe_message))
    return len(recipient_ids)
