#!/usr/bin/env python3
"""
Kiểm tra chức năng các luật tự viết trong waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.

Mỗi luật có ca vi phạm (luật phải khớp, request bị chặn) và ca hợp lệ (luật không được khớp).
Đây là kiểm thử "luật chạy đúng đặc tả", KHÔNG dùng để tính Precision/Recall: các ca do chính
người viết luật soạn. Đo hiệu quả thì dùng bộ độc lập datasets/holdout_v1.jsonl.

Nhóm "trình duyệt thật" gửi đủ header của Chrome và cookie phiên Flask: bộ mẫu replay không có
cookie hay header Sec-*, nên có thể che mất báo nhầm do header hoặc cookie gây ra.

    python3 scripts/check_custom_rules.py        # cần WAF_MODE=On

Chỉ dùng thư viện chuẩn.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_audit import DEFAULT_LOG, normalize  # noqa: E402

MARKER = "custom-rules-check/1.0"
FORM = "application/x-www-form-urlencoded"
BOUNDARY = "----customrulescheck"
CHROME_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CHROME_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
              "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
    "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "max-age=0",
    "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"macOS"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}


def upload(filename: str) -> tuple[str, str]:
    body = (f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="name"\r\n\r\nKhách\r\n'
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="content"\r\n\r\nGửi kèm tệp\r\n'
            f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="attachment"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n{'nội dung tệp' if filename else ''}\r\n"
            f"--{BOUNDARY}--\r\n")
    return body, f"multipart/form-data; boundary={BOUNDARY}"


def fb(**fields) -> str:
    return urlencode({"name": "Khách", "email": "", "content": "Góp ý", **fields})


def build_cases() -> list[dict]:
    """(mô tả, method, path, body, content-type, luật, luật phải khớp?, mã HTTP mong đợi, giả lập trình duyệt?)"""
    c = [
        ("Tên đăng nhập có khoảng trắng", "POST", "/login", urlencode({"username": "nguyen van an", "password": "x"}), FORM, "1000101", True, {403}, False),
        ("Tên đăng nhập là email", "POST", "/login", urlencode({"username": "alice@example.com", "password": "x"}), FORM, "1000101", False, {200}, False),
        ("Danh mục viết hoa có khoảng trắng", "GET", "/search?q=x&category=" + quote("Laptop Pro"), None, None, "1000102", True, {403}, False),
        ("Danh mục dạng slug", "GET", "/search?q=x&category=phu-kien", None, None, "1000102", False, {200}, False),
        ("Kiểu hiển thị viết hoa", "GET", "/product?id=1&view=Specs", None, None, "1000103", True, {403}, False),
        ("Kiểu hiển thị lạ nhưng đúng định dạng", "GET", "/product?id=1&view=reviews", None, None, "1000103", False, {200}, False),
        ("PUT vào /search", "PUT", "/search?q=x", "", FORM, "1000104", True, {403}, False),
        ("DELETE vào /product", "DELETE", "/product?id=1", None, None, "1000104", True, {403}, False),
        ("GET /search", "GET", "/search?q=x", None, None, "1000104", False, {200}, False),
        ("PUT vào /login", "PUT", "/login", "", FORM, "1000105", True, {403}, False),
        ("POST /login", "POST", "/login", urlencode({"username": "bob", "password": "x"}), FORM, "1000105", False, {200}, False),
        ("GET /api/feedback", "GET", "/api/feedback", None, None, "1000106", True, {403}, False),
        ("POST /api/feedback dạng text/plain", "POST", "/api/feedback", '{"content": "x"}', "text/plain", "1000107", True, {403}, False),
        ("POST /api/feedback JSON có charset", "POST", "/api/feedback", '{"content": "ok"}', "application/json; charset=utf-8", "1000107", False, {201}, False),
        ("Đính kèm tệp .exe", "POST", "/feedback", *upload("hoa-don.exe"), "1000108", True, {403}, False),
        ("Đính kèm tệp đuôi kép .pdf.php", "POST", "/feedback", *upload("hoa-don.pdf.php"), "1000108", True, {403}, False),
        ("Đính kèm tệp .txt", "POST", "/feedback", *upload("hoa-don.txt"), "1000108", False, {302}, False),
        ("Không chọn tệp (tên rỗng)", "POST", "/feedback", *upload(""), "1000108", False, {302}, False),
        ("Email thiếu @", "POST", "/feedback", fb(email="abc"), FORM, "1000109", True, {403}, False),
        ("Email có dấu +", "POST", "/feedback", fb(email="a+b@example.com"), FORM, "1000109", False, {302}, False),
        ("API: email sai định dạng", "POST", "/api/feedback", json.dumps({"email": "x", "content": "ok"}), "application/json", "1000109", True, {403}, False),
        # Trình duyệt thật: header Chrome + cookie phiên
        ("Trình duyệt: mở /login", "GET", "/login", None, None, None, None, {200}, True),
        ("Trình duyệt: đăng nhập", "POST", "/login", urlencode({"username": "alice", "password": "alice123"}), FORM, None, None, {200}, True),
        ("Trình duyệt: mật khẩu nhiều ký tự đặc biệt", "POST", "/login", urlencode({"username": "nguyen.van_an", "password": "Tr0ng#Pass'2026!"}), FORM, None, None, {200}, True),
        ("Trình duyệt: xem sản phẩm có ref", "GET", "/product?id=2&view=specs&ref=homepage", None, None, None, None, {200}, True),
        ("Trình duyệt: ref là URL có query string", "GET", "/product?id=3&ref=" + quote("email?utm_source=newsletter&utm_campaign=11-11"), None, None, None, None, {200}, True),
    ]
    keys = ("name", "method", "path", "body", "ctype", "rule", "fire", "expect", "browser")
    return [dict(zip(keys, x)) for x in c]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(base: str, case: dict, cid: str, cookie: str | None) -> tuple[int | str, str | None]:
    body = case["body"]
    req = urllib.request.Request(base + case["path"], data=body.encode() if body is not None else None,
                                 method=case["method"])
    if case["browser"]:
        for k, v in CHROME_HEADERS.items():
            req.add_header(k, v)
        req.add_header("User-Agent", f"{CHROME_UA} {MARKER} case={cid}")
        req.add_header("Referer", base + case["path"].split("?")[0])
        if case["method"] == "POST":
            req.add_header("Origin", base)
        if cookie:
            req.add_header("Cookie", cookie)
    else:
        req.add_header("User-Agent", f"Mozilla/5.0 {MARKER} case={cid}")
        req.add_header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
    if case["ctype"]:
        req.add_header("Content-Type", case["ctype"])
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=10) as resp:
            return resp.status, resp.headers.get("Set-Cookie")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Set-Cookie")
    except (urllib.error.URLError, OSError) as exc:
        return f"lỗi kết nối: {exc}", None


def session_cookie(base: str) -> str | None:
    """Lấy cookie phiên Flask thật: gửi một góp ý hợp lệ, Flask đặt cookie để hiện thông báo flash."""
    case = {"method": "POST", "path": "/feedback", "body": fb(content="Cảm ơn shop"), "ctype": FORM, "browser": False}
    _, set_cookie = send(base, case, "C000", None)
    return set_cookie.split(";", 1)[0] if set_cookie else None


def main() -> int:
    ap = argparse.ArgumentParser(description="Kiểm tra chức năng các luật WAF tự viết")
    ap.add_argument("--base-url", default="http://localhost:8080")
    ap.add_argument("--log", type=Path, default=DEFAULT_LOG)
    args = ap.parse_args()
    base = args.base_url.rstrip("/")

    cookie = session_cookie(base)
    offset = args.log.stat().st_size if args.log.exists() else 0
    cases = build_cases()
    statuses = {}
    for i, c in enumerate(cases, 1):
        statuses[f"C{i:03d}"] = send(base, c, f"C{i:03d}", cookie)[0]
    time.sleep(1)

    fired: dict[str, list[str]] = {}
    with args.log.open(encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            try:
                e = normalize(json.loads(line))
            except json.JSONDecodeError:
                continue
            ua = e["user_agent"] or ""
            if MARKER in ua:
                fired[ua.rsplit("case=", 1)[1]] = [r["id"] for r in e["rules"]]

    print(f"Cookie phiên Flask cho nhóm trình duyệt: {'có' if cookie else 'KHÔNG lấy được'}")
    failures = 0
    for i, c in enumerate(cases, 1):
        cid = f"C{i:03d}"
        rules = fired.get(cid, [])
        status = statuses[cid]
        ok = status in c["expect"]
        if c["rule"] is not None:
            ok = ok and ((c["rule"] in rules) == c["fire"])
        failures += not ok
        want = "-" if c["rule"] is None else f"{c['rule']} {'khớp' if c['fire'] else 'không khớp'}"
        print(f"  [{'OK' if ok else 'SAI'}] {cid} {status!s:<4} mong đợi {sorted(c['expect'])} | {want:<20} | "
              f"luật khớp: {', '.join(rules) or '-'}  · {c['name']}")
    print(f"\n=== {len(cases) - failures}/{len(cases)} ca đúng như mong đợi ===")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
