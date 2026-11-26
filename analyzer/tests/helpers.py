"""Tạo bản ghi audit log giả theo đúng cấu trúc JSON của ModSecurity v3 để kiểm thử."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Chạy từ repo: python3 -m unittest discover -s analyzer/tests -t analyzer
ANALYZER_DIR = Path(__file__).resolve().parents[1]
if str(ANALYZER_DIR) not in sys.path:
    sys.path.insert(0, str(ANALYZER_DIR))

BASE_TIME = datetime(2026, 11, 16, 7, 0, 0, tzinfo=timezone.utc)


def ts(minutes: float = 0) -> str:
    """Thời điểm theo định dạng time_stamp của ModSecurity."""
    return (BASE_TIME + timedelta(minutes=minutes)).strftime("%a %b %d %H:%M:%S %Y")


def msg(rule_id: str, variable: str = "ARGS:q", data: str = "", severity: str = "2",
        tags=("attack-sqli", "paranoia-level/1"), message: str = "Test rule") -> dict:
    return {
        "message": message,
        "details": {
            "ruleId": rule_id,
            "match": f"Matched \"Operator `Rx' with parameter `x' against variable `{variable}' (Value: `v' )",
            "data": data,
            "severity": severity,
            "tags": ["modsecurity", *tags, "OWASP_CRS"],
        },
    }


def record(uid: str, minutes: float = 0, ip: str = "172.21.0.1", method: str = "GET",
           uri: str = "/search?q=laptop", headers: dict | None = None, body: str | None = None,
           messages=(), status: int = 200, interrupted: bool = False, engine: str = "Enabled") -> dict:
    req = {"method": method, "uri": uri,
           "headers": headers or {"Host": "localhost:8080", "User-Agent": "unit-test"}}
    if body is not None:
        req["body"] = body
    return {"transaction": {
        "client_ip": ip, "time_stamp": ts(minutes), "unique_id": uid, "is_interrupted": interrupted,
        "request": req, "response": {"http_code": status, "headers": {}, "body": ""},
        "producer": {"secrules_engine": engine}, "messages": list(messages),
    }}


def line(rec: dict) -> bytes:
    return (json.dumps(rec, ensure_ascii=False) + "\n").encode()


def write_log(path: Path, records, mode: str = "wb") -> None:
    with open(path, mode) as fh:
        for r in records:
            fh.write(line(r))
