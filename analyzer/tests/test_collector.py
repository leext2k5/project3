import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from tests.helpers import msg, record, write_log
from app.collector import Collector

REPO = Path(__file__).resolve().parents[2]
SQLI = ("attack-sqli", "paranoia-level/1")


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.log = d / "modsec_audit.json"
        self.db = d / "analyzer.db"
        self.c = Collector(self.db, self.log, gap=timedelta(minutes=10))

    def tearDown(self):
        self.c.conn.close()
        self.tmp.cleanup()

    def count(self, table: str) -> int:
        return self.c.conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]

    # ------------------------------------------------------------- không ghi trùng
    def test_no_duplicates_on_repoll_and_restart(self):
        write_log(self.log, [record("a1", 0), record("a2", 1), record("a3", 2)])
        self.assertEqual(self.c.poll_once(), 3)
        self.assertEqual(self.c.poll_once(), 0)
        restarted = Collector(self.db, self.log)
        self.assertEqual(restarted.poll_once(), 0)
        restarted.conn.close()
        self.assertEqual(self.count("events"), 3)

    def test_reingest_whole_file_is_idempotent(self):
        write_log(self.log, [record("a1", 0, messages=[msg("942100")])])
        self.c.poll_once()
        # Xóa vị trí đã đọc -> đọc lại từ đầu: không thêm sự kiện, không cộng lại vào nhóm
        self.c.conn.execute("DELETE FROM collector_state")
        self.assertEqual(self.c.poll_once(), 0)
        self.assertEqual(self.c.conn.execute("SELECT event_count FROM alert_groups").fetchone()[0], 1)

    def test_appended_lines_are_read(self):
        write_log(self.log, [record("a1", 0)])
        self.c.poll_once()
        write_log(self.log, [record("a2", 1)], mode="ab")
        self.assertEqual(self.c.poll_once(), 1)

    # ------------------------------------------------------------- tệp bị cắt / thay thế
    def test_truncated_log(self):
        write_log(self.log, [record("a1", 0), record("a2", 1)])
        self.c.poll_once()
        self.log.write_bytes(b"")  # như waf-mode.sh clear-logs
        self.c.poll_once()
        write_log(self.log, [record("b1", 5)], mode="ab")
        self.assertEqual(self.c.poll_once(), 1)
        self.assertEqual(self.c.stats["resets"], 1)
        self.assertEqual(self.count("events"), 3)

    def test_replaced_by_longer_file_between_polls(self):
        # Bị xóa rồi ghi lại vượt vị trí cũ trước lần đọc kế tiếp: kích thước không giảm,
        # chỉ phát hiện được nhờ dòng đầu tiên đã khác
        write_log(self.log, [record("a1", 0)])
        self.c.poll_once()
        write_log(self.log, [record("b1", 5), record("b2", 6), record("b3", 7)])
        self.assertEqual(self.c.poll_once(), 3)
        self.assertEqual(self.count("events"), 4)

    # ------------------------------------------------------------- dòng dở dang / hỏng
    def test_partial_line_waits_for_newline(self):
        full = json.dumps(record("p1", 0))
        self.log.write_text(full[:40])
        self.assertEqual(self.c.poll_once(), 0)
        with open(self.log, "a") as fh:
            fh.write(full[40:] + "\n")
        self.assertEqual(self.c.poll_once(), 1)

    def test_bad_line_is_skipped(self):
        self.log.write_bytes(b"not json\n")
        write_log(self.log, [record("ok1", 0)], mode="ab")
        self.assertEqual(self.c.poll_once(), 1)
        self.assertEqual(self.c.stats["bad_lines"], 1)

    def test_missing_log_file(self):
        self.assertEqual(self.c.poll_once(), 0)
        self.assertEqual(self.c.status()["source"], "waiting")

    def test_reports_missing_log_after_ingesting_and_recovers(self):
        write_log(self.log, [record("seen")])
        self.c.poll_once()
        self.assertEqual(self.c.status()["source"], "ready")
        self.log.unlink()
        self.c.poll_once()
        self.assertEqual(self.c.status()["source"], "error")
        write_log(self.log, [record("seen"), record("new")])
        self.assertEqual(self.c.poll_once(), 1)
        self.assertEqual(self.c.status()["source"], "ready")

    def test_bad_timestamp_does_not_leave_partial_event(self):
        invalid = record("invalid-time", messages=[msg("942100")])
        invalid["transaction"]["time_stamp"] = "invalid date"
        write_log(self.log, [invalid, record("valid")])
        self.assertEqual(self.c.poll_once(), 1)
        self.assertEqual(self.c.stats["bad_lines"], 1)
        self.assertEqual(self.count("events"), 1)
        self.assertEqual(self.count("rule_matches"), 0)
        self.assertEqual(self.c.poll_once(), 0)

    def test_backend_403_is_not_a_waf_block(self):
        write_log(self.log, [record("ordinary-403", status=403, interrupted=False)])
        self.c.poll_once()
        self.assertEqual(self.c.conn.execute("SELECT blocked FROM events").fetchone()[0], 0)

    # ------------------------------------------------------------- gộp nhóm
    def test_grouping(self):
        m = [msg("920350", "REQUEST_HEADERS:Host", severity="4", tags=("attack-protocol",))]
        recs = [record(f"n{i}", i, uri="/healthz", messages=m) for i in range(5)]   # cách nhau 1 phút
        recs.append(record("n-late", 4 + 11, uri="/healthz", messages=m))           # cách 11 phút
        recs.append(record("other-rule", 1, uri="/healthz", messages=[msg("942100")]))
        recs.append(record("other-ip", 1, ip="10.0.0.9", uri="/healthz", messages=m))
        write_log(self.log, recs)
        self.c.poll_once()
        rows = self.c.conn.execute(
            "SELECT client_ip, rule_ids, event_count FROM alert_groups ORDER BY id").fetchall()
        self.assertEqual([tuple(r) for r in rows], [
            ("172.21.0.1", "920350", 5),
            ("172.21.0.1", "920350", 1),   # quá khoảng gộp -> nhóm mới
            ("172.21.0.1", "942100", 1),   # khác bộ luật
            ("10.0.0.9", "920350", 1),     # khác IP
        ])

    def test_group_counters(self):
        m = [msg("942100", data="Matched Data: x found within ARGS:q: x")]
        write_log(self.log, [
            record("g1", 0, messages=m, status=403, interrupted=True),
            record("g2", 1, messages=m, status=200, engine="DetectionOnly"),
        ])
        self.c.poll_once()
        g = self.c.conn.execute("SELECT * FROM alert_groups").fetchone()
        self.assertEqual((g["event_count"], g["blocked_count"], g["max_score"]), (2, 1, 5))
        self.assertEqual(json.loads(g["categories"]), ["SQL Injection"])

    # ------------------------------------------------------------- dữ liệu nhạy cảm
    def test_secrets_never_reach_database(self):
        secrets = ["S3cret-Value-123", "SessionSecret999", "QWxhZGRpbjpvcGVu", "Tok3nValue"]
        write_log(self.log, [record(
            "s1", 0, method="POST", uri="/login?token=Tok3nValue",
            headers={"Host": "localhost:8080", "User-Agent": "unit-test",
                     "Content-Type": "application/x-www-form-urlencoded",
                     "Cookie": "sid=SessionSecret999", "Authorization": "Basic QWxhZGRpbjpvcGVu"},
            body="username=alice&password=S3cret-Value-123",
            messages=[msg("942100", "ARGS:password",
                          data="Matched Data: S3 found within ARGS:password: S3cret-Value-123")],
        )])
        self.c.poll_once()
        dump = "\n".join(self.c.conn.iterdump())
        for s in secrets:
            self.assertNotIn(s, dump)
        self.assertIn("username=alice", dump)  # dữ liệu không nhạy cảm vẫn giữ
        self.assertEqual(self.c.conn.execute("SELECT redacted FROM events").fetchone()[0], 1)

    # ------------------------------------------------------------- log thật của Giai đoạn 1
    def test_real_phase1_log_noise_collapses(self):
        real = REPO / "evidence" / "audit_truoc_khi_sua_healthcheck.json"
        if not real.exists():
            self.skipTest("không có tệp evidence")
        self.log.write_bytes(real.read_bytes())
        total = sum(1 for ln in real.read_bytes().splitlines() if ln.strip())
        self.assertEqual(self.c.poll_once(), total)
        healthz = self.c.conn.execute(
            "SELECT count(*), sum(event_count) FROM alert_groups WHERE path = '/healthz'").fetchone()
        self.assertEqual(healthz[0], 1)          # một nhóm duy nhất
        self.assertGreaterEqual(healthz[1], 50)  # chứa toàn bộ bản ghi nhiễu


if __name__ == "__main__":
    unittest.main()
