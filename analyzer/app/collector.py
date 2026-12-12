"""Collector: đọc audit log của WAF liên tục và đưa vào CSDL.

Mỗi dòng mới trong logs/waf/modsec_audit.json đi qua 4 bước:
  1. chuẩn hóa  — dùng lại normalize() của scripts/parse_audit.py (Giai đoạn 1)
  2. che        — Redactor che mật khẩu, Cookie, Authorization
  3. lưu        — INSERT OR IGNORE theo unique_id: đọc lại một dòng cũ không tạo bản ghi trùng
  4. gộp nhóm   — cùng IP + endpoint + bộ luật, cách nhau <= GROUP_GAP -> cùng một nhóm

Vị trí đã đọc (offset) được lưu trong collector_state. Khi khởi động lại, collector đọc
tiếp từ đó. Nếu tệp bị cắt ngắn (waf-mode.sh clear-logs) hoặc bị thay bằng tệp khác
(inode đổi), collector đọc lại từ đầu; nhờ unique_id nên không bao giờ ghi trùng.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from parse_audit import header, normalize

from . import config
from .db import connect, init_db
from .redact import Redactor

log = logging.getLogger("analyzer.collector")

MAX_URI = 4096
MAX_HEADER_VALUE = 1024


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_event(record: dict, raw_line: bytes) -> tuple[dict, list[dict]]:
    """Một transaction của ModSecurity -> (dòng events, các dòng rule_matches), đã che dữ liệu."""
    e = normalize(record)
    tx = record.get("transaction", record)
    req = tx.get("request", {}) or {}
    headers = req.get("headers", {}) or {}

    event_time = _parse_time(e["time"])
    if event_time.utcoffset() is None:
        raise ValueError("Thiếu múi giờ trong thời điểm của audit log")

    r = Redactor()
    uri = r.uri(e["uri"]) or ""
    red_headers = {k: v[:MAX_HEADER_VALUE] for k, v in r.headers(headers).items()}
    body = r.body(e["request_body"], header(headers, "Content-Type"))
    matches = [{
        "rule_id": m["id"],
        "msg": m["msg"],
        "severity": m["severity"],
        "score": m["score"],
        "paranoia_level": m["paranoia_level"],
        "category": m["category"],
        "variable": m["variable"],
        "data": r.rule_data(m["data"], m["variable"]),
        "tags": json.dumps(m["tags"], ensure_ascii=False),
    } for m in e["rules"]]

    # unique_id luôn có trong log ModSecurity; dự phòng bằng hash của cả dòng
    event_id = e["id"] or "sha256:" + hashlib.sha256(raw_line).hexdigest()[:32]
    event = {
        "id": str(event_id),
        "time": event_time.astimezone(timezone.utc).isoformat(),
        "client_ip": e["client_ip"],
        "method": e["method"],
        "uri": uri[:MAX_URI],
        "path": uri.split("?", 1)[0][:MAX_URI],
        "host": e["host"],
        "user_agent": (e["user_agent"] or "")[:MAX_HEADER_VALUE],
        "request_headers": json.dumps(red_headers, ensure_ascii=False),
        "request_body": body,
        "status": e["status"],
        "engine": e["engine"],
        "blocked": int(e["blocked"]),
        "anomaly_score": e["anomaly_score"] or 0,
        "categories": json.dumps(e["categories"], ensure_ascii=False),
        "rule_ids": ",".join(sorted({m["rule_id"] for m in matches}, key=_rule_sort_key)),
        "redacted": int(r.count > 0),
    }
    return event, matches


def _rule_sort_key(rule_id: str):
    return (0, int(rule_id)) if rule_id.isdigit() else (1, rule_id)


def _parse_time(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


def assign_group(conn: sqlite3.Connection, event: dict, gap: timedelta) -> int:
    key = f"{event['client_ip']}|{event['path']}|{event['rule_ids']}"
    t = _parse_time(event["time"])
    row = conn.execute(
        "SELECT id, first_seen, last_seen, categories FROM alert_groups "
        "WHERE group_key = ? ORDER BY last_seen DESC LIMIT 1",
        (key,),
    ).fetchone()
    if row and _parse_time(row["first_seen"]) - gap <= t <= _parse_time(row["last_seen"]) + gap:
        cats = sorted(set(json.loads(row["categories"])) | set(json.loads(event["categories"])))
        conn.execute(
            "UPDATE alert_groups SET "
            "  first_seen = min(first_seen, ?), last_seen = max(last_seen, ?),"
            "  event_count = event_count + 1, blocked_count = blocked_count + ?,"
            "  max_score = max(max_score, ?), categories = ? "
            "WHERE id = ?",
            (event["time"], event["time"], event["blocked"], event["anomaly_score"],
             json.dumps(cats, ensure_ascii=False), row["id"]),
        )
        return row["id"]
    cur = conn.execute(
        "INSERT INTO alert_groups (group_key, client_ip, path, rule_ids, categories, first_seen,"
        " last_seen, event_count, blocked_count, max_score) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
        (key, event["client_ip"], event["path"], event["rule_ids"], event["categories"],
         event["time"], event["time"], event["blocked"], event["anomaly_score"]),
    )
    return cur.lastrowid


def ingest_line(conn: sqlite3.Connection, raw_line: bytes, gap: timedelta = config.GROUP_GAP) -> bool:
    """Trả True nếu dòng tạo ra một sự kiện mới. Dòng hỏng hoặc đã có -> False."""
    raw_line = raw_line.strip()
    if not raw_line:
        return False
    record = json.loads(raw_line.decode("utf-8", errors="replace"))
    event, matches = build_event(record, raw_line)
    event["ingested_at"] = utcnow()
    cols = ", ".join(event)
    cur = conn.execute(
        f"INSERT INTO events ({cols}) VALUES ({', '.join('?' * len(event))}) ON CONFLICT(id) DO NOTHING",
        tuple(event.values()),
    )
    if cur.rowcount == 0:
        return False  # unique_id đã có: không cộng lại vào nhóm
    conn.executemany(
        "INSERT INTO rule_matches (event_id, rule_id, msg, severity, score, paranoia_level,"
        " category, variable, data, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(event["id"], m["rule_id"], m["msg"], m["severity"], m["score"], m["paranoia_level"],
          m["category"], m["variable"], m["data"], m["tags"]) for m in matches],
    )
    group_id = assign_group(conn, event, gap)
    conn.execute("UPDATE events SET group_id = ? WHERE id = ?", (group_id, event["id"]))
    return True


class Collector:
    def __init__(self, db_path: Path | str, log_path: Path, gap: timedelta = config.GROUP_GAP):
        self.db_path = db_path
        self.log_path = Path(log_path)
        self.gap = gap
        self.conn = connect(db_path)
        init_db(self.conn)
        # Trạng thái để /api/health hiển thị
        self.stats = {"started_at": utcnow(), "last_poll": None, "ingested": 0,
                      "bad_lines": 0, "resets": 0, "last_error": None,
                      "source": "waiting", "source_error": None}
        self._last_poll = time.monotonic()
        self._seen_log = bool(self._state().get("inode"))

    def status(self) -> dict:
        stats = self.stats.copy()
        if time.monotonic() - self._last_poll > max(10, 3 * config.POLL_INTERVAL):
            stats.update(source="error", source_error="Bộ thu log đã ngừng cập nhật")
        return stats

    def _state(self) -> dict:
        return dict(self.conn.execute("SELECT key, value FROM collector_state").fetchall())

    def _save_state(self, offset: int, inode: int, head: str) -> None:
        self.conn.executemany(
            "INSERT INTO collector_state (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [("offset", str(offset)), ("inode", str(inode)), ("head", head), ("updated_at", utcnow())],
        )

    @staticmethod
    def _head(fh) -> str:
        """Hash của dòng đầu tiên. Dòng đầu chỉ đổi khi tệp bị cắt ngắn hoặc bị thay thế."""
        fh.seek(0)
        first = fh.readline(65536)
        return hashlib.sha256(first).hexdigest()[:16] if first.endswith(b"\n") else ""

    def poll_once(self) -> int:
        """Đọc phần log mới, trả số sự kiện mới được thêm."""
        self.stats["last_poll"] = utcnow()
        self._last_poll = time.monotonic()
        try:
            fh = open(self.log_path, "rb")
        except FileNotFoundError:
            if self._seen_log:
                self.stats.update(source="error", source_error="Không tìm thấy audit log đã theo dõi")
            else:
                self.stats.update(source="waiting", source_error=None)
            return 0
        with fh:
            st = os.fstat(fh.fileno())
            head = self._head(fh)
            state = self._state()
            offset = int(state.get("offset", 0))
            same_file = (state.get("inode") == str(st.st_ino) and st.st_size >= offset
                         and (not state.get("head") or state.get("head") == head))
            reset = not same_file and bool(state.get("inode"))
            if not same_file:
                # Tệp mới, bị cắt ngắn (clear-logs) hoặc bị thay thế: đọc lại từ đầu.
                # Dòng nào đã có trong CSDL sẽ bị bỏ qua nhờ unique_id.
                offset = 0
            fh.seek(offset)
            chunk = fh.read(st.st_size - offset)

        new = bad = 0
        last_error = None
        # Chỉ xử lý dòng đã kết thúc bằng \n; dòng dở dang (WAF đang ghi) để lần sau
        end = chunk.rfind(b"\n") + 1
        if end or not same_file or head != state.get("head"):
            with self.conn:
                if not self.conn.in_transaction:
                    self.conn.execute("BEGIN")
                for line in chunk[:end].splitlines():
                    self.conn.execute("SAVEPOINT audit_line")
                    try:
                        new += ingest_line(self.conn, line, self.gap)
                    except (ValueError, KeyError, TypeError, AttributeError, OverflowError,
                            sqlite3.IntegrityError, sqlite3.ProgrammingError) as exc:
                        self.conn.execute("ROLLBACK TO audit_line")
                        bad += 1
                        last_error = type(exc).__name__
                    self.conn.execute("RELEASE audit_line")
                self._save_state(offset + end, st.st_ino, head)
        if reset:
            self.stats["resets"] += 1
            log.info("Log bị cắt ngắn hoặc thay thế, đọc lại từ đầu")
        self._seen_log = True
        self.stats.update(source="ready", source_error=None)
        if bad:
            self.stats["bad_lines"] += bad
            self.stats["last_error"] = last_error
        self.stats["ingested"] += new
        return new

    def run_forever(self, stop: threading.Event, interval: float = config.POLL_INTERVAL) -> None:
        log.info("Collector bắt đầu theo dõi %s", self.log_path)
        while not stop.is_set():
            try:
                n = self.poll_once()
                if n:
                    log.info("Thêm %d sự kiện mới", n)
            except (OSError, sqlite3.Error) as exc:
                self.conn.rollback()
                error = f"Không thể thu thập audit log ({type(exc).__name__})"
                if self.stats["source_error"] != error:
                    log.exception("%s", error)
                self.stats.update(source="error", source_error=error)
            stop.wait(interval)


def main() -> None:
    """Chạy collector độc lập (không có API): python -m app.collector"""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    c = Collector(config.DB_PATH, config.LOG_PATH)
    try:
        c.run_forever(threading.Event())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
