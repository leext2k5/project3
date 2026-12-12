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
ANOMALY_INBOUND = int(os.environ.get("ANOMALY_INBOUND", "5"))

# --------------------------------------------------------------------------- AI (Giai đoạn 3)
# groq: gọi API tương thích OpenAI (mặc định Groq) | mock: kết quả giả lập, không gọi mạng
# (kiểm thử, demo khi không có Internet) | off: tắt AI
AI_PROVIDER = os.environ.get("AI_PROVIDER", "off").strip().lower()
AI_BASE_URL = os.environ.get("AI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
AI_MODEL = os.environ.get("AI_MODEL", "openai/gpt-oss-120b")
# Khóa đọc từ secrets.env (env_file trong docker-compose.yml, không có trên git)
AI_API_KEY = os.environ.get("AI_API_KEY") or os.environ.get("GROQ_API_KEY", "")
# Tự phân tích nhóm mới trong thread nền; tắt thì chỉ phân tích khi bấm nút trên dashboard
AI_AUTO = os.environ.get("AI_AUTO", "1") == "1"
# Giới hạn tự đặt, thấp hơn hạn mức của gói miễn phí (Groq: 1.000 request/ngày)
AI_DAILY_LIMIT = int(os.environ.get("AI_DAILY_LIMIT", "300"))
AI_TIMEOUT = float(os.environ.get("AI_TIMEOUT", "30"))
# Mức suy luận của model gpt-oss: low | medium | high (cao hơn = tốn token hơn)
AI_REASONING_EFFORT = os.environ.get("AI_REASONING_EFFORT", "low")
