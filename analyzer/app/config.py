"""Cấu hình đọc từ biến môi trường (đặt trong docker-compose.yml)."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

# Audit log do WAF ghi, analyzer chỉ đọc (mount :ro)
LOG_PATH = Path(os.environ.get("ANALYZER_LOG_PATH", "/logs/modsec_audit.json"))
DB_PATH = Path(os.environ.get("ANALYZER_DB_PATH", "/data/analyzer.db"))

# Collector kiểm tra log mới sau mỗi khoảng này (giây)
POLL_INTERVAL = float(os.environ.get("ANALYZER_POLL_INTERVAL", "1"))

# Hai sự kiện cùng IP + endpoint + bộ luật, cách nhau không quá khoảng này thì vào cùng một nhóm
GROUP_GAP = timedelta(minutes=int(os.environ.get("ANALYZER_GROUP_GAP_MINUTES", "10")))

# Dashboard hiển thị giờ theo múi giờ này (Việt Nam: +7); CSDL luôn lưu UTC
DISPLAY_UTC_OFFSET = int(os.environ.get("ANALYZER_DISPLAY_UTC_OFFSET", "7"))
