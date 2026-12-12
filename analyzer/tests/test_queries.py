import tempfile
import unittest
from pathlib import Path

from tests.helpers import msg, record, write_log
from app import queries
from app.collector import Collector

XSS = ("attack-xss", "paranoia-level/1")


class QueriesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        log = d / "modsec_audit.json"
        write_log(log, [
            record("e1", 0, uri="/search?q=a", messages=[msg("942100")], status=403, interrupted=True),
            record("e2", 1, uri="/search?q=b", messages=[msg("942100")], status=403, interrupted=True),
            record("e3", 2, uri="/feedback", method="POST", messages=[msg("941100", tags=XSS)]),
            record("e4", 3, uri="/product?id=50%25_off", ip="10.0.0.5"),
        ])
        cls.c = Collector(d / "a.db", log)
        cls.c.poll_once()
        cls.conn = cls.c.conn

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def test_stats(self):
        s = queries.stats(self.conn)
        self.assertEqual((s["events"], s["alerts"], s["blocked"]), (4, 3, 2))
        self.assertEqual(dict(s["by_category"]), {"SQL Injection": 2, "Cross-Site Scripting": 1})
        self.assertEqual(s["top_rules"][0]["rule_id"], "942100")
        self.assertEqual(s["groups_by_status"]["new"], s["groups"])
        self.assertEqual(s["alert_groups_by_status"]["new"], 2)
        self.assertEqual(queries.list_groups(self.conn, {"alerts_only": "1"})[1], 2)

    def test_group_filters(self):
        rows, total = queries.list_groups(self.conn, {"rule": "942100"})
        self.assertEqual((total, rows[0]["event_count"]), (1, 2))
        _, total = queries.list_groups(self.conn, {"category": "Cross-Site Scripting"})
        self.assertEqual(total, 1)
        _, total = queries.list_groups(self.conn, {"blocked": "1"})
        self.assertEqual(total, 1)
        _, total = queries.list_groups(self.conn, {"rule": "9421"})  # không khớp một phần mã luật
        self.assertEqual(total, 0)

    def test_event_filters(self):
        _, total = queries.list_events(self.conn, {"alerts_only": "1"})
        self.assertEqual(total, 3)
        _, total = queries.list_events(self.conn, {"ip": "10.0.0.5"})
        self.assertEqual(total, 1)
        # % và _ trong từ khóa được hiểu theo nghĩa đen
        rows, total = queries.list_events(self.conn, {"q": "%25_off"})
        self.assertEqual((total, rows[0]["id"]), (1, "e4"))
        _, total = queries.list_events(self.conn, {"q": "%"})
        self.assertEqual(total, 1)

    def test_group_detail_and_status(self):
        rows, _ = queries.list_groups(self.conn, {"rule": "942100"})
        gid = rows[0]["id"]
        g = queries.get_group(self.conn, gid)
        self.assertEqual(len(g["events"]), 2)
        self.assertEqual(g["rules"][0]["rule_id"], "942100")
        self.assertEqual(g["ai_analysis"], [])
        updated = queries.set_group_status(self.conn, gid, "false_positive", "  thử  ")
        self.assertEqual((updated["status"], updated["note"]), ("false_positive", "thử"))
        with self.assertRaises(ValueError):
            queries.set_group_status(self.conn, gid, "deleted")
        self.assertIsNone(queries.set_group_status(self.conn, 99999, "new"))
        queries.set_group_status(self.conn, gid, "new")

    def test_timeline(self):
        t = queries.timeline(self.conn, None, 7)
        self.assertEqual(sum(p["alerts"] for p in t["points"]), 3)
        self.assertEqual(sum(p["blocked"] for p in t["points"]), 2)


if __name__ == "__main__":
    unittest.main()
