import pytest
import json
from datetime import datetime
from app.services.notification_service import (
    NotificationService,
    CATEGORY_USER_MGMT,
    CATEGORY_CASE_MGMT,
    CATEGORY_EVIDENCE_MGMT,
    CATEGORY_CUSTODY_TRANSFERS,
    CATEGORY_CUSTODY_RECOVERY,
    CATEGORY_COURT_FORENSIC,
    format_relative_time,
    parse_notification_record
)
from tests.conftest import make_jwt
from app.db import DBConnection
from app.api.auth import record_session

def test_relative_time_formatting():
    """Verify relative time formatting helper."""
    assert format_relative_time(None) == 'Just now'
    now = datetime.now()
    assert format_relative_time(now) == 'Just now'

def test_parse_legacy_and_json_notification():
    """Verify parsing of legacy plain text and structured JSON messages."""
    legacy_row = {
        'notification_id': 101,
        'login_id': 1,
        'message': 'Plain legacy notification string',
        'is_read': False,
        'created_at': datetime.now()
    }
    parsed_legacy = parse_notification_record(legacy_row)
    assert parsed_legacy['id'] == 101
    assert parsed_legacy['title'] == 'Notification'
    assert parsed_legacy['message'] == 'Plain legacy notification string'
    assert parsed_legacy['category'] == 'General'

    json_payload = json.dumps({
        'title': 'Test Alert',
        'message': 'Structured message content',
        'category': CATEGORY_CUSTODY_TRANSFERS,
        'event_type': 'TRANSFER_INITIATED',
        'sender_name': 'Officer Test',
        'target_url': '/police/dashboard?tab=custody'
    })
    json_row = {
        'notification_id': 102,
        'login_id': 1,
        'message': json_payload,
        'is_read': True,
        'created_at': datetime.now()
    }
    parsed_json = parse_notification_record(json_row)
    assert parsed_json['id'] == 102
    assert parsed_json['title'] == 'Test Alert'
    assert parsed_json['message'] == 'Structured message content'
    assert parsed_json['category'] == CATEGORY_CUSTODY_TRANSFERS
    assert parsed_json['is_read'] is True
    assert parsed_json['target_url'] == '/police/dashboard?tab=custody'

def test_notification_service_crud_and_deduplication(app, seed_users):
    """Test full CRUD operations and deduplication in NotificationService."""
    police_login_id = seed_users['police_login_id']

    # 1. Create notification
    created = NotificationService.create_notification(
        recipient_id=police_login_id,
        event_type='TEST_EVENT',
        title='Exhibit Seized',
        message='Exhibit EV-9999 seized',
        category=CATEGORY_EVIDENCE_MGMT,
        related_entity_type='report',
        related_entity_id=9999,
        sender_name='Inspector Morse',
        target_url='/police/dashboard?tab=evidence'
    )
    assert created is True

    # 2. Verify deduplication within 60s
    dedup = NotificationService.create_notification(
        recipient_id=police_login_id,
        event_type='TEST_EVENT',
        title='Exhibit Seized',
        message='Exhibit EV-9999 seized duplicate attempt',
        category=CATEGORY_EVIDENCE_MGMT,
        related_entity_type='report',
        related_entity_id=9999,
        sender_name='Inspector Morse',
        target_url='/police/dashboard?tab=evidence'
    )
    assert dedup is True

    # 3. Retrieve notifications and unread count
    data = NotificationService.get_user_notifications(police_login_id)
    assert data['total'] >= 1
    assert data['unread_count'] >= 1
    found = [n for n in data['notifications'] if n['title'] == 'Exhibit Seized']
    assert len(found) == 1
    notif_id = found[0]['id']

    # 4. Mark as read
    NotificationService.mark_as_read(police_login_id, notif_id)
    unread_after = NotificationService.get_unread_count(police_login_id)
    assert unread_after == data['unread_count'] - 1

    # 5. Delete notification
    NotificationService.delete_notification(police_login_id, notif_id)
    data_after_del = NotificationService.get_user_notifications(police_login_id)
    assert not any(n['id'] == notif_id for n in data_after_del['notifications'])

def test_notification_api_endpoints(client, seed_users):
    """Test REST API endpoints for notifications."""
    login_id = seed_users['police_login_id']
    token = make_jwt(login_id, 'police', 'officer_smith')
    record_session(DBConnection(), login_id, token)
    headers = {'Authorization': f'Bearer {token}'}

    # Create test notifications
    NotificationService.create_notification(
        recipient_id=login_id,
        event_type='API_TEST_1',
        title='API Alert 1',
        message='First API notification',
        category=CATEGORY_CASE_MGMT,
        related_entity_id=101
    )
    NotificationService.create_notification(
        recipient_id=login_id,
        event_type='API_TEST_2',
        title='API Alert 2',
        message='Second API notification',
        category=CATEGORY_USER_MGMT,
        related_entity_id=102
    )

    # GET /api/user/notifications
    res = client.get('/api/user/notifications', headers=headers)
    assert res.status_code == 200
    data = res.get_json()
    assert 'notifications' in data
    assert 'unread_count' in data
    assert data['total'] >= 2

    # GET /api/user/notifications with category filter
    res_cat = client.get(f'/api/user/notifications?category={CATEGORY_CASE_MGMT}', headers=headers)
    assert res_cat.status_code == 200
    cat_items = res_cat.get_json()['notifications']
    assert all(n['category'] == CATEGORY_CASE_MGMT for n in cat_items)

    # GET /api/user/notifications/unread-count
    res_count = client.get('/api/user/notifications/unread-count', headers=headers)
    assert res_count.status_code == 200
    assert res_count.get_json()['unread_count'] >= 2

    # POST /api/user/notifications/<id>/read
    target_id = cat_items[0]['id']
    res_read = client.post(f'/api/user/notifications/{target_id}/read', headers=headers)
    assert res_read.status_code == 200

    # POST /api/user/notifications/read-all
    res_read_all = client.post('/api/user/notifications/read-all', json={}, headers=headers)
    assert res_read_all.status_code == 200

    count_check = client.get('/api/user/notifications/unread-count', headers=headers)
    assert count_check.get_json()['unread_count'] == 0

    # DELETE /api/user/notifications/<id>
    res_del = client.delete(f'/api/user/notifications/{target_id}', headers=headers)
    assert res_del.status_code == 200
