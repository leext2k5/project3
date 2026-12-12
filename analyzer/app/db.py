"""Cấu trúc CSDL SQLite.

    events        1 dòng = 1 transaction trong audit log (đã che dữ liệu nhạy cảm)
    rule_matches  các luật CRS khớp với từng sự kiện (n-1 với events)
    alert_groups  sự kiện gộp theo IP + endpoint + bộ luật + khoảng thời gian; người quản trị
                  xử lý ở mức nhóm (mới / xác nhận tấn công / báo nhầm / bỏ qua)
    ai_analysis   kết quả AI phân tích một nhóm (Giai đoạn 3); mỗi lần phân tích một dòng,
                  kể cả lần lỗi (để biết vì sao AI không có kết quả)
    collector_state  vị trí đã đọc trong tệp log, để khởi động lại không đọc lại từ đầu
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 2

GROUP_STATUSES = ("new", "confirmed", "false_positive", "ignored")

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_groups (
    id              INTEGER PRIMARY KEY,
    group_key       TEXT NOT NULL,              -- client_ip|path|rule_ids
    client_ip       TEXT,
    path            TEXT,
    rule_ids        TEXT NOT NULL,              -- "942100,942190" (đã sắp xếp), "" nếu không có luật
    categories      TEXT NOT NULL DEFAULT '[]', -- JSON
    first_seen      TEXT NOT NULL,              -- ISO 8601 UTC
    last_seen       TEXT NOT NULL,
    event_count     INTEGER NOT NULL DEFAULT 0,
    blocked_count   INTEGER NOT NULL DEFAULT 0,
    max_score       INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'confirmed', 'false_positive', 'ignored')),
    note            TEXT,
    status_updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_groups_key ON alert_groups (group_key, last_seen);
CREATE INDEX IF NOT EXISTS idx_groups_last_seen ON alert_groups (last_seen);

CREATE TABLE IF NOT EXISTS events (
    id              TEXT PRIMARY KEY,           -- unique_id của ModSecurity -> chống ghi trùng
    time            TEXT NOT NULL,              -- ISO 8601 UTC
    client_ip       TEXT,
    method          TEXT,
    uri             TEXT,                       -- URI thô (đã che tham số nhạy cảm)
    path            TEXT,                       -- URI bỏ query string
    host            TEXT,
    user_agent      TEXT,
    request_headers TEXT,                       -- JSON, đã che Cookie/Authorization
    request_body    TEXT,                       -- đã che, cắt bớt nếu quá dài
    status          INTEGER,
    engine          TEXT,                       -- Enabled | DetectionOnly
    blocked         INTEGER NOT NULL,
    anomaly_score   INTEGER NOT NULL DEFAULT 0,
    categories      TEXT NOT NULL DEFAULT '[]', -- JSON
    rule_ids        TEXT NOT NULL,
    redacted        INTEGER NOT NULL DEFAULT 0, -- 1 nếu đã che ít nhất một giá trị
    group_id        INTEGER REFERENCES alert_groups (id),
    ingested_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events (time);
CREATE INDEX IF NOT EXISTS idx_events_group ON events (group_id);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events (client_ip);

CREATE TABLE IF NOT EXISTS rule_matches (
    id              INTEGER PRIMARY KEY,
    event_id        TEXT NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    rule_id         TEXT NOT NULL,
    msg             TEXT,
    severity        TEXT,
    score           INTEGER,
    paranoia_level  INTEGER,
    category        TEXT,
    variable        TEXT,                       -- biến bị khớp, ví dụ ARGS:q
    data            TEXT,                       -- dữ liệu khớp (đã che nếu là biến nhạy cảm)
    tags            TEXT                        -- JSON
);
CREATE INDEX IF NOT EXISTS idx_matches_event ON rule_matches (event_id);
CREATE INDEX IF NOT EXISTS idx_matches_rule ON rule_matches (rule_id);

CREATE TABLE IF NOT EXISTS ai_analysis (
    id              INTEGER PRIMARY KEY,
    group_id        INTEGER NOT NULL REFERENCES alert_groups (id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,
    model           TEXT,
    verdict         TEXT,                       -- attack | false_positive | uncertain
    attack_type     TEXT,
    confidence      REAL,
    explanation     TEXT,
    recommendation  TEXT,
    raw_response    TEXT,
    error           TEXT,
    -- thêm ở phiên bản 2 (Giai đoạn 3)
    severity        TEXT,                       -- high | medium | low | info
    evidence        TEXT,                       -- JSON: danh sách bằng chứng
    prompt_version  TEXT,
    trigger         TEXT,                       -- auto | manual
    latency_ms      INTEGER,
    tokens          INTEGER,
    raw_verdict     TEXT,                       -- kết luận gốc của AI trước chốt chặn phía server
    flags           TEXT                        -- JSON: prompt_injection, fp_overridden
);
CREATE INDEX IF NOT EXISTS idx_ai_group ON ai_analysis (group_id);
CREATE INDEX IF NOT EXISTS idx_ai_created ON ai_analysis (created_at);

CREATE TABLE IF NOT EXISTS collector_state (
    key             TEXT PRIMARY KEY,
    value           TEXT
);

CREATE TABLE IF NOT EXISTS notification_targets (
    id              TEXT PRIMARY KEY,
    channel         TEXT NOT NULL CHECK (channel IN ('email', 'push')),
    subscription    TEXT,
    last_group_id   INTEGER NOT NULL,
    next_attempt    REAL NOT NULL DEFAULT 0,
    failures        INTEGER NOT NULL DEFAULT 0
);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: một kết nối có thể được tạo ở thread này và dùng ở thread khác
    # của threadpool FastAPI; mỗi request vẫn dùng kết nối riêng
    conn = sqlite3.connect(str(path), timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


# Cột thêm vào ai_analysis ở phiên bản 2: CSDL tạo từ Giai đoạn 2 được bổ sung bằng ALTER TABLE
AI_COLUMNS_V2 = {"severity": "TEXT", "evidence": "TEXT", "prompt_version": "TEXT", "trigger": "TEXT",
                 "latency_ms": "INTEGER", "tokens": "INTEGER", "raw_verdict": "TEXT", "flags": "TEXT"}


def _migrate(conn: sqlite3.Connection) -> None:
    have = {r["name"] for r in conn.execute("PRAGMA table_info(ai_analysis)")}
    for name, typ in AI_COLUMNS_V2.items():
        if name not in have:
            conn.execute(f"ALTER TABLE ai_analysis ADD COLUMN {name} {typ}")


def init_db(conn: sqlite3.Connection) -> None:
    # WAL: collector ghi trong khi API đọc mà không khóa nhau
    conn.execute("PRAGMA journal_mode = WAL")
    # Bảng cũ được bổ sung cột trước, rồi mới tạo index trên cột mới
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'ai_analysis'").fetchone():
        _migrate(conn)
    conn.executescript(SCHEMA)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()
