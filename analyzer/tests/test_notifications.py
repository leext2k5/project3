import base64
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from py_vapid import Vapid
from requests import Response

from app.db import connect, init_db
from app.notifications import NotificationService, endpoint_id, public_key


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")
        self.addCleanup(self.conn.close)
        init_db(self.conn)
        env = patch.dict("os.environ", {"NOTIFY_SMTP_HOST": "mail.example.test", "NOTIFY_EMAIL_FROM": "waf@example.test",
                                       "NOTIFY_EMAIL_TO": "operator@example.test"})
        self.addCleanup(env.stop)
        env.start()
        self.service = NotificationService(":memory:")

    def group(self, rule_ids="942100"):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.conn:
            return self.conn.execute(
                "INSERT INTO alert_groups (group_key, rule_ids, first_seen, last_seen) VALUES (?, ?, ?, ?)",
                ("group", rule_ids, now, now),
            ).lastrowid

    def test_sends_only_new_alerts_and_keeps_cursor(self):
        self.group()
        self.service.initialize(self.conn)
        self.group("")
        alert = self.group()
        with patch.object(self.service, "send_email") as send:
            self.service.run_once(self.conn)
            self.service.run_once(self.conn)
        send.assert_called_once_with(1, f"/groups/{alert}")
        self.assertEqual(self.conn.execute("SELECT last_group_id FROM notification_targets").fetchone()[0], alert)

    def test_retry_preserves_unsent_email(self):
        self.service.initialize(self.conn)
        self.group()
        with patch.object(self.service, "send_email", side_effect=OSError):
            self.service.run_once(self.conn)
        retry = self.conn.execute("SELECT failures, last_group_id FROM notification_targets").fetchone()
        self.assertEqual(tuple(retry), (1, 0))
        self.assertTrue(self.service.status(self.conn)["email_retrying"])

    def test_push_subscription_and_delivery(self):
        key = Vapid()
        key.generate_keys()
        self.service.vapid_key = key
        endpoint = "https://fcm.googleapis.com/fcm/send/example"
        subscription = {"endpoint": endpoint, "keys": {"p256dh": public_key(key),
                        "auth": base64.urlsafe_b64encode(bytes(16)).decode().rstrip("=")}}
        self.service.add_subscription(self.conn, subscription)
        group_id = self.group()
        with patch.object(self.service, "send_push") as push:
            self.service.run_once(self.conn)
        push.assert_called_once_with(subscription, 1, group_id)
        self.service.remove_subscription(self.conn, endpoint)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM notification_targets").fetchone()[0], 0)

    def test_web_push_uses_configured_key_and_encrypted_body(self):
        key = Vapid()
        key.generate_keys()
        private = key.private_key.private_numbers().private_value.to_bytes(32, "big")
        with patch.dict("os.environ", {"NOTIFY_VAPID_SUBJECT": "mailto:operator@example.test",
                                       "NOTIFY_VAPID_PRIVATE_KEY": base64.urlsafe_b64encode(private).decode().rstrip("=")}):
            service = NotificationService(":memory:")
        self.assertEqual(public_key(service.vapid_key), public_key(key))
        endpoint = "https://fcm.googleapis.com/fcm/send/example"
        subscription = {"endpoint": endpoint, "keys": {"p256dh": public_key(key),
                        "auth": base64.urlsafe_b64encode(bytes(16)).decode().rstrip("=")}}
        response = Response()
        response.status_code = 201
        response._content = b""
        with patch("app.notifications.PushSession.post", return_value=response) as post:
            service.send_push(subscription, 1, 42)
        self.assertEqual(post.call_args.args, (endpoint,))
        self.assertEqual(post.call_args.kwargs["headers"]["content-encoding"], "aes128gcm")
        self.assertNotIn(b"group_id", post.call_args.kwargs["data"])

    def test_push_endpoint_must_be_supported(self):
        for endpoint in ("http://fcm.googleapis.com/example", "https://example.test/example"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                endpoint_id(endpoint)
