"""Analyzer: thu thập audit log của WAF, lưu vào SQLite, cung cấp API và dashboard (Giai đoạn 2)."""

import sys
from pathlib import Path

# Dùng lại scripts/parse_audit.py của Giai đoạn 1. Trong container tệp này được copy cạnh
# thư mục app/ (đã nằm trong sys.path); khi chạy test từ repo thì thêm thư mục scripts/.
_scripts = Path(__file__).resolve().parents[2] / "scripts"
if (_scripts / "parse_audit.py").is_file() and str(_scripts) not in sys.path:
    sys.path.append(str(_scripts))
