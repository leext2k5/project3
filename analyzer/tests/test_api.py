"""Kiểm thử API và dashboard. Cần FastAPI + httpx: chạy trong container analyzer.

    docker compose exec analyzer python -m unittest discover -s tests -t .
"""

import tempfile
import time
import unittest
from pathlib import Path

from tests.helpers import msg, record, write_log

try:
    from fastapi.testclient import TestClient
except ImportError:  # chạy trên máy không cài FastAPI
    TestClient = None

XSS = ("attack-xss", "paranoia-level/1")
MARKUP = "<i>hello</i>"           # chuỗi HTML vô hại: nếu hiện nguyên văn là dashboard không escape
MARKUP_URI = "/search?q=%3Ci%3Ehello%3C%2Fi%3E"


@unittest.skipIf(TestClient is None, "cần FastAPI (chạy trong container analyzer)")
class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import config, main
        from app.ai import AIService

        main.app.state.ai_override = AIService(provider=None)  # không gọi API AI thật khi kiểm thử
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        config.LOG_PATH = d / "modsec_audit.json"
        config.DB_PATH = d / "analyzer.db"
        write_log(config.LOG_PATH, [
            record("x1", 0, uri=MARKUP_URI,
                   headers={"Host": "localhost:8080", "User-Agent": f"ua {MARKUP}"},
                   messages=[msg("941100", data=f"Matched Data: {MARKUP} found within ARGS:q: {MARKUP}",
                                 tags=XSS)]),
            record("x2", 1, uri="/healthz",
                   messages=[msg("920350", "REQUEST_HEADERS:Host", severity="4", tags=("attack-protocol",))]),
        ])
        cls.client = TestClient(main.app, base_url="http://localhost:8000")
        cls.client.__enter__()  # chạy lifespan -> khởi động collector
        for _ in range(50):
            if cls.client.get("/api/latest").json()["count"] == 2:
                break
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        cls.tmp.cleanup()

    def group_id(self, rule: str) -> int:
        return self.client.get("/api/groups", params={"rule": rule}).json()["items"][0]["id"]

    # ------------------------------------------------------------- API
    def test_collector_ingested(self):
        h = self.client.get("/api/health").json()
        self.assertEqual(h["latest"]["count"], 2)
        self.assertEqual(h["collector"]["bad_lines"], 0)

    def test_dashboard_revision_changes_when_status_changes(self):
        gid = self.group_id("920350")
        first = self.client.get("/api/latest").json()
        try:
            self.client.post(f"/api/groups/{gid}/status", json={"status": "confirmed"}).raise_for_status()
            second = self.client.get("/api/latest").json()
            self.assertEqual(first["count"], second["count"])
            self.assertNotEqual(first["revision"], second["revision"])
        finally:
            self.client.post(f"/api/groups/{gid}/status", json={"status": "new"})

    def test_notifications_page_loads_without_external_configuration(self):
        response = self.client.get("/notifications")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Web Push", response.text)
        self.assertEqual(self.client.get("/notification-worker.js").status_code, 200)

    def test_stats_and_lists(self):
        s = self.client.get("/api/stats").json()
        self.assertEqual((s["events"], s["alerts"]), (2, 2))
        self.assertEqual(self.client.get("/api/events", params={"rule": "941100"}).json()["total"], 1)
        self.assertEqual(self.client.get("/api/groups/999999").status_code, 404)
        self.assertEqual(self.client.get("/api/stats", params={"range": "1y"}).status_code, 422)

    def test_status_update(self):
        gid = self.group_id("920350")
        r = self.client.post(f"/api/groups/{gid}/status", json={"status": "false_positive", "note": "healthcheck"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "false_positive")
        bad = self.client.post(f"/api/groups/{gid}/status", json={"status": "deleted"})
        self.assertEqual(bad.status_code, 422)
        self.client.post(f"/api/groups/{gid}/status", json={"status": "new"})

    # ------------------------------------------------------------- bảo vệ dashboard
    def test_log_data_is_escaped(self):
        eid = self.client.get("/api/events", params={"rule": "941100"}).json()["items"][0]["id"]
        for url in (f"/events/{eid}", f"/groups/{self.group_id('941100')}", "/events", "/"):
            html = self.client.get(url).text
            self.assertNotIn(MARKUP, html, url)
        html = self.client.get(f"/events/{eid}").text
        self.assertIn("&lt;i&gt;hello&lt;/i&gt;", html)

    def test_security_headers(self):
        r = self.client.get("/")
        self.assertIn("script-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-frame-options"], "DENY")

    def test_cross_origin_post_rejected(self):
        gid = self.group_id("920350")
        r = self.client.post(f"/api/groups/{gid}/status", json={"status": "confirmed"},
                             headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status_code, 403)
        ok = self.client.post(f"/api/groups/{gid}/status", json={"status": "new"},
                              headers={"Origin": "http://localhost:8000"})
        self.assertEqual(ok.status_code, 200)

    def test_form_post_rejected(self):
        # Form HTML của trang khác chỉ gửi được urlencoded/multipart/text-plain, không gửi được JSON
        gid = self.group_id("920350")
        r = self.client.post(f"/api/groups/{gid}/status", content='{"status": "confirmed"}',
                             headers={"Content-Type": "text/plain"})
        self.assertEqual(r.status_code, 422)

    def test_dns_rebinding_rejected(self):
        r = self.client.get("/api/stats", headers={"Host": "attacker.example"})
        self.assertEqual(r.status_code, 400)

    def test_pages_render(self):
        for url in ("/", "/?range=24h", "/groups", "/groups?status=new&rule=920350", "/events",
                    "/events?q=%25&alerts_only=1", "/groups?status=bogus&rule=abc"):
            self.assertEqual(self.client.get(url).status_code, 200, url)
        self.assertEqual(self.client.get("/groups/999999").status_code, 404)


if __name__ == "__main__":
    unittest.main()
