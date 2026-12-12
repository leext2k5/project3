"""Che dữ liệu nhạy cảm trước khi lưu vào CSDL.

Audit log chứa nguyên văn request: mật khẩu trong form đăng nhập, Cookie phiên,
header Authorization. Những giá trị này không được lưu vào CSDL, không hiện trên
dashboard và không được gửi cho dịch vụ AI bên ngoài (Giai đoạn 3).

Nguyên tắc: giữ TÊN (tên tham số, tên cookie, kiểu xác thực) vì cần cho phân tích,
thay GIÁ TRỊ bằng [REDACTED:n] với n là độ dài gốc (dấu hiệu bất thường: mật khẩu dài
vài trăm ký tự). Che cả khi giá trị đó là payload tấn công: không phân biệt được
mật khẩu thật có ký tự lạ (báo nhầm) với payload, nên an toàn là che hết; tên biến
và luật khớp vẫn cho biết tấn công nhắm vào trường nào.

Chỉ dùng thư viện chuẩn.
"""

from __future__ import annotations

import json
import re
from urllib.parse import unquote_plus

# Thành phần của tên tham số (tách theo - _ . [ ]) trùng một trong các từ này -> nhạy cảm.
# So theo thành phần chứ không theo chuỗi con, để "author", "bypass", "keyword" không bị che nhầm.
SENSITIVE_WORDS = {
    "password", "passwd", "pass", "pwd", "passphrase", "secret", "token", "apikey",
    "auth", "authorization", "session", "sessionid", "sid", "otp", "pin", "cvv", "cvc",
    "credential", "credentials", "jwt", "csrf", "xsrf",
}
# Tên ghép không có dấu phân cách
SENSITIVE_COMPOUNDS = ("password", "passwd", "secret", "token", "apikey", "sessionid", "credential")

SENSITIVE_HEADERS = {
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}

# Body lưu tối đa chừng này ký tự (multipart có thể kèm cả tệp)
MAX_BODY = 8192
MAX_DATA = 2048

REDACTED_PREFIX = "[REDACTED"
_SPLIT_RE = re.compile(r"[-_.\[\]]+")
# Dùng cho chuỗi tự do (dữ liệu khớp, body không rõ định dạng): password=... / "token": "..."
_KV_TEXT_RE = re.compile(
    r"""(?P<key>["']?(?P<name>[A-Za-z0-9_.\-\[\]]{2,64})["']?\s*(?P<sep>=|:)\s*)"""
    r"""(?P<q>["']?)(?P<val>[^&"'\s,;}]+)""",
)
_MULTIPART_PART_RE = re.compile(
    r'(?P<head>Content-Disposition:[^\r\n]*?\bname="(?P<name>[^"]*)"[^\r\n]*\r?\n'
    r"(?:[^\r\n]+\r?\n)*\r?\n)(?P<val>.*?)(?=\r?\n--)",
    re.S | re.I,
)


def mask(value: str) -> str:
    return f"[REDACTED:{len(value)}]"


def is_sensitive_name(name: str) -> bool:
    n = (name or "").lower()
    parts = [p for p in _SPLIT_RE.split(n) if p]
    if any(p in SENSITIVE_WORDS for p in parts):
        return True
    # Thêm tên đã bỏ dấu phân cách: api_key -> apikey, pass_word -> password
    return any(c in p for p in [*parts, "".join(parts)] for c in SENSITIVE_COMPOUNDS)


def is_sensitive_variable(variable: str) -> bool:
    """Biến của ModSecurity: ARGS:password, ARGS_POST:json.user.pwd, REQUEST_COOKIES:sid,
    REQUEST_HEADERS:Authorization, ..."""
    collection, _, name = (variable or "").partition(":")
    collection = collection.upper()
    if collection.endswith("_NAMES"):  # chỉ là tên (ARGS_NAMES, REQUEST_COOKIES_NAMES)
        return False
    if collection == "REQUEST_COOKIES":
        return True
    if collection == "REQUEST_HEADERS":
        return name.lower() in SENSITIVE_HEADERS
    return bool(name) and is_sensitive_name(name)


class Redactor:
    """Ghi nhận đã che bao nhiêu giá trị, để đánh dấu cột events.redacted."""

    def __init__(self) -> None:
        self.count = 0

    def _mask(self, value: str) -> str:
        if value.startswith(REDACTED_PREFIX):
            return value
        self.count += 1
        return mask(value)

    # ------------------------------------------------------------------ query / form
    def query(self, qs: str) -> str:
        out = []
        for pair in qs.split("&"):
            name, eq, value = pair.partition("=")
            if eq and value and is_sensitive_name(unquote_plus(name)):
                pair = f"{name}={self._mask(value)}"
            out.append(pair)
        return "&".join(out)

    def uri(self, uri: str | None) -> str | None:
        if not uri or "?" not in uri:
            return uri
        path, _, qs = uri.partition("?")
        return f"{path}?{self.query(qs)}"

    # ------------------------------------------------------------------ headers
    def headers(self, headers: dict | None) -> dict:
        out = {}
        for k, v in (headers or {}).items():
            v = str(v)
            lk = k.lower()
            if lk in ("cookie", "set-cookie"):
                v = self.cookie(v)
            elif lk in ("authorization", "proxy-authorization"):
                scheme, sp, cred = v.partition(" ")
                v = f"{scheme} {self._mask(cred)}" if sp and cred else self._mask(v)
            elif lk in SENSITIVE_HEADERS:
                v = self._mask(v)
            out[k] = v
        return out

    def cookie(self, raw: str) -> str:
        parts = []
        for item in raw.split(";"):
            name, eq, value = item.partition("=")
            parts.append(f"{name}={self._mask(value)}" if eq and value else item)
        return ";".join(parts)

    # ------------------------------------------------------------------ body
    def body(self, body: str | None, content_type: str = "") -> str:
        if not body:
            return body or ""
        ct = (content_type or "").lower()
        if "application/x-www-form-urlencoded" in ct:
            body = self.query(body)
        elif "json" in ct:
            body = self._json_body(body)
        elif "multipart/form-data" in ct:
            body = _MULTIPART_PART_RE.sub(self._multipart_part, body)
        # Lớp dự phòng cho mọi định dạng: chuỗi dạng password=... hoặc "token": "..."
        body = self.text(body)
        if len(body) > MAX_BODY:
            body = body[:MAX_BODY] + f"\n...[cắt bớt, tổng {len(body)} ký tự]"
        return body

    def _json_body(self, body: str) -> str:
        try:
            doc = json.loads(body)
        except ValueError:
            return body  # JSON hỏng (có thể là payload) -> để lớp text() xử lý
        return json.dumps(self._json_value(doc), ensure_ascii=False)

    def _json_value(self, node, key: str = ""):
        if key and is_sensitive_name(key) and node not in (None, ""):
            value = json.dumps(node, ensure_ascii=False) if isinstance(node, (dict, list)) else str(node)
            return self._mask(value)
        if isinstance(node, dict):
            return {k: self._json_value(v, k) for k, v in node.items()}
        if isinstance(node, list):
            return [self._json_value(v) for v in node]
        return node

    def _multipart_part(self, m: re.Match) -> str:
        if is_sensitive_name(m.group("name")) and m.group("val"):
            return m.group("head") + self._mask(m.group("val"))
        return m.group(0)

    def text(self, s: str) -> str:
        def repl(m: re.Match) -> str:
            if not is_sensitive_name(m.group("name")):
                return m.group(0)
            return f"{m.group('key')}{m.group('q')}{self._mask(m.group('val'))}"

        return _KV_TEXT_RE.sub(repl, s)

    # ------------------------------------------------------------------ rule match
    def rule_data(self, data: str, variable: str) -> str:
        """Dữ liệu khớp của luật. CRS thường ghi: 'Matched Data: X found within ARGS:pw: <giá trị>'."""
        if not data:
            return data or ""
        found = re.search(r"found within ([^\s:]+:[^\s:]+):", data)
        if is_sensitive_variable(variable) or (found and is_sensitive_variable(found.group(1))):
            var = variable or (found.group(1) if found else "")
            self.count += 1
            data = f"[REDACTED:{len(data)}] (dữ liệu khớp trong {var})"
        else:
            data = self.text(data)
        return data[:MAX_DATA]
