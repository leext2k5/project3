"""Thông báo gộp cho nhóm WAF mới qua SMTP hoặc Web Push."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import smtplib
import sqlite3
import ssl
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from threading import Event
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from py_vapid import Vapid
from pywebpush import WebPushException, webpush
from requests import Session
from requests.exceptions import RequestException

from .db import connect
from .queries import ALERT_GROUP

log = logging.getLogger(__name__)
PUSH_HOSTS = {"fcm.googleapis.com", "updates.push.services.mozilla.com"}
PUSH_SUFFIXES = (".notify.windows.com", ".push.apple.com")
MAX_SUBSCRIPTIONS = 20
DELIVERY_INTERVAL = 30


def endpoint_id(endpoint: str) -> str:
    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.port not in (None, 443) or url.fragment or not url.path or len(endpoint) > 2048
            or any(ch.isspace() or ord(ch) < 33 or ch == "\\" for ch in endpoint)
            or (url.hostname not in PUSH_HOSTS and not url.hostname.endswith(PUSH_SUFFIXES))):
        raise ValueError("Địa chỉ dịch vụ Web Push chưa được hỗ trợ")
    return "push:" + hashlib.sha256(endpoint.encode()).hexdigest()


def validate_keys(keys: dict) -> None:
    def decode(value: str) -> bytes:
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)

    public = decode(keys["p256dh"])
    auth = decode(keys["auth"])
    if len(public) != 65 or len(auth) != 16:
        raise ValueError("Khóa Web Push sai định dạng")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public)


def public_key(key: Vapid) -> str:
    raw = key.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class PushSession(Session):
    def post(self, url, **kwargs):
        endpoint_id(url)
        return super().post(url, allow_redirects=False, **kwargs)


class NotificationService:
    def __init__(self, db_path: Path | str):
        self.db_path = db_path
        self.smtp_host = os.environ.get("NOTIFY_SMTP_HOST", "")
        self.email_from = os.environ.get("NOTIFY_EMAIL_FROM", "")
        self.email_to = os.environ.get("NOTIFY_EMAIL_TO", "")
        self.smtp_user = os.environ.get("NOTIFY_SMTP_USER", "")
        self.smtp_password = os.environ.get("NOTIFY_SMTP_PASSWORD", "")
        port = os.environ.get("NOTIFY_SMTP_PORT", "587")
        self.smtp_port = int(port) if port.isascii() and port.isdecimal() and len(port) <= 5 else 0
        self.email_id = ("email:" + hashlib.sha256(self.email_to.encode()).hexdigest()
                         if self.smtp_host and self.email_from and self.email_to and 0 < self.smtp_port <= 65535 else None)
        self.dashboard_url = os.environ.get("NOTIFY_DASHBOARD_URL", "http://localhost:8000").rstrip("/")
        self.vapid_subject = os.environ.get("NOTIFY_VAPID_SUBJECT", "").strip()
        self.vapid_key = None
        private_key = os.environ.get("NOTIFY_VAPID_PRIVATE_KEY", "").strip()
        if private_key and self.vapid_subject:
            try:
                self.vapid_key = Vapid.from_string(private_key)
            except (ValueError, TypeError):
                log.warning("Khóa VAPID không hợp lệ")

    def status(self, conn: sqlite3.Connection) -> dict:
        email = conn.execute("SELECT failures FROM notification_targets WHERE id = ?", (self.email_id,)).fetchone()
        return {"email_enabled": bool(self.email_id), "email_retrying": bool(email and email[0]),
                "push_public_key": public_key(self.vapid_key) if self.vapid_key else None}

    def add_subscription(self, conn: sqlite3.Connection, subscription: dict) -> None:
        target = endpoint_id(subscription["endpoint"])
        validate_keys(subscription["keys"])
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            if not conn.execute("SELECT 1 FROM notification_targets WHERE id = ?", (target,)).fetchone():
                count = conn.execute("SELECT count(*) FROM notification_targets WHERE channel = 'push'").fetchone()[0]
                if count >= MAX_SUBSCRIPTIONS:
                    raise ValueError("Đã đạt số đăng ký Web Push tối đa")
            conn.execute(
                "INSERT INTO notification_targets (id, channel, subscription, last_group_id) "
                "VALUES (?, 'push', ?, (SELECT coalesce(max(id), 0) FROM alert_groups)) "
                "ON CONFLICT(id) DO UPDATE SET subscription = excluded.subscription, failures = 0, next_attempt = 0",
                (target, json.dumps(subscription)),
            )

    def remove_subscription(self, conn: sqlite3.Connection, endpoint: str) -> None:
        with conn:
            conn.execute("DELETE FROM notification_targets WHERE id = ?", (endpoint_id(endpoint),))

    def initialize(self, conn: sqlite3.Connection) -> None:
        if self.email_id:
            with conn:
                conn.execute(
                    "INSERT OR IGNORE INTO notification_targets (id, channel, last_group_id) "
                    "VALUES (?, 'email', (SELECT coalesce(max(id), 0) FROM alert_groups))", (self.email_id,),
                )

    def send_email(self, count: int, path: str) -> None:
        message = EmailMessage()
        message["From"], message["To"] = self.email_from, self.email_to
        message["Subject"] = "AI-WAF Lab · Nhóm cảnh báo mới"
        message.set_content(f"Có {count} nhóm cảnh báo WAF mới.\n{self.dashboard_url}{path}\n")
        context = ssl.create_default_context()
        if self.smtp_port == 465:
            smtp = smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=8, context=context)
        else:
            smtp = smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=8)
        with smtp:
            if self.smtp_port != 465:
                smtp.starttls(context=context)
            if self.smtp_user:
                smtp.login(self.smtp_user, self.smtp_password)
            smtp.send_message(message)

    def send_push(self, subscription: dict, count: int, group_id: int | None) -> None:
        with PushSession() as session:
            response = webpush(subscription_info=subscription, vapid_private_key=self.vapid_key,
                               vapid_claims={"sub": self.vapid_subject}, ttl=300, timeout=8,
                               data=json.dumps({"count": count, "group_id": group_id}), requests_session=session)
            if not 200 <= response.status_code < 300:
                raise WebPushException("Web Push chưa được chấp nhận", response=response)

    def deliver(self, conn: sqlite3.Connection, target: sqlite3.Row, count: int, latest: int) -> None:
        group_id = latest if count == 1 else None
        path = f"/groups/{group_id}" if group_id else "/groups?status=new&alerts_only=1"
        try:
            if target["channel"] == "email":
                self.send_email(count, path)
            else:
                self.send_push(json.loads(target["subscription"]), count, group_id)
        except (OSError, RequestException, ValueError, WebPushException) as exc:
            response = getattr(exc, "response", None)
            with conn:
                if target["channel"] == "push" and response is not None and response.status_code in (404, 410):
                    conn.execute("DELETE FROM notification_targets WHERE id = ?", (target["id"],))
                else:
                    delay = min(1800, DELIVERY_INTERVAL * 2 ** min(target["failures"], 6))
                    conn.execute("UPDATE notification_targets SET failures = failures + 1, next_attempt = ? WHERE id = ?",
                                 (time.time() + delay, target["id"]))
                    log.warning("Gửi thông báo %s lỗi (%s)", target["channel"], type(exc).__name__)
            return
        with conn:
            conn.execute("UPDATE notification_targets SET last_group_id = ?, failures = 0, next_attempt = ? WHERE id = ?",
                         (latest, time.time() + DELIVERY_INTERVAL, target["id"]))

    def run_once(self, conn: sqlite3.Connection) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
        targets = conn.execute(
            "SELECT * FROM notification_targets WHERE next_attempt <= ? AND (id = ? OR (channel = 'push' AND ?))",
            (time.time(), self.email_id, bool(self.vapid_key)),
        ).fetchall()
        for target in targets:
            count, latest = conn.execute(
                f"SELECT count(*), max(g.id) FROM alert_groups g WHERE g.id > ? AND g.status = 'new' "
                f"AND g.last_seen >= ? AND {ALERT_GROUP}", (target["last_group_id"], cutoff),
            ).fetchone()
            if count:
                self.deliver(conn, target, count, latest)

    def run_forever(self, stop: Event) -> None:
        with closing(connect(self.db_path)) as conn:
            while not stop.is_set():
                try:
                    self.run_once(conn)
                except sqlite3.Error:
                    conn.rollback()
                    log.exception("Lỗi SQLite khi gửi thông báo")
                stop.wait(5)


def main() -> None:
    key = Vapid()
    key.generate_keys()
    value = key.private_key.private_numbers().private_value.to_bytes(32, "big")
    print("NOTIFY_VAPID_PRIVATE_KEY=" + base64.urlsafe_b64encode(value).decode().rstrip("="))


if __name__ == "__main__":
    main()
