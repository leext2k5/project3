#!/usr/bin/env python3
"""
Dựng bộ kiểm tra độc lập (held-out) datasets/holdout_v1.jsonl để đo luật WAF mới mà không "học tủ".

labeled_v1.jsonl là bộ phát triển: nhìn vào nó để quyết định viết/bật luật nào. Nếu đo lại
trên chính bộ đó thì kết quả bị thổi phồng. Bộ held-out này được dựng và chốt TRƯỚC khi viết
luật, theo quy tắc cố định, không chọn tay từng mẫu:

Tấn công: lấy từ PayloadsAllTheThings (github.com/swisskyrepo/PayloadsAllTheThings) ghim ở
commit e404f83fa710db87a0972d6a404c3a66485fc97f (09/12/2026), 6 tệp trong SOURCES.
  1. Bỏ dòng trống, dòng chú thích (#), dòng có ký tự điều khiển, dòng dài hơn 200 ký tự, dòng trùng.
  2. Bỏ payload có thể phá hoặc làm treo CSDL lab nếu lọt qua WAF (DROP, DELETE, randomblob, sleep...).
     Bỏ vì an toàn, không vì luật có bắt được hay không.
  3. Trong mỗi tệp lấy N mẫu cách đều: chỉ số floor(i * len / N).
  4. Gán lần lượt mẫu thứ k vào ô nhập thứ (k mod 11) của website (INPUTS): phủ đều mọi ô nhập,
     giống cách công cụ quét thử mọi tham số.
Hợp lệ: tự soạn trong BENIGN, gồm nội dung người dùng thật hay nhập (tiếng Việt, dấu nháy, URL,
email có dấu +, tệp đính kèm nhiều định dạng...). Có cả trường hợp dễ bị luật chặt chặn nhầm.

    python3 scripts/build_holdout.py --src <thư mục chứa 6 tệp payload>

Chỉ dùng thư viện chuẩn.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "e404f83fa710db87a0972d6a404c3a66485fc97f"
REPO = "PayloadsAllTheThings"

# (tệp, thư mục trong repo, loại tấn công, số mẫu lấy)
SOURCES = [
    ("Auth_Bypass.txt", "SQL Injection/Intruder", "sqli", 6),
    ("Generic_ErrorBased.txt", "SQL Injection/Intruder", "sqli", 6),
    ("xss_payloads_quick.txt", "XSS Injection/Intruders", "xss", 6),
    ("BRUTELOGIC-XSS-STRINGS.txt", "XSS Injection/Intruders", "xss", 6),
    ("command-execution-unix.txt", "Command Injection/Intruder", "cmdi", 12),
    ("directory_traversal.txt", "Directory Traversal/Intruder", "path_traversal", 12),
]

UNSAFE = re.compile(r"(?i)randomblob|zeroblob|sleep|benchmark|waitfor|drop|delete|insert|update|"
                    r"truncate|alter|shutdown|xp_cmdshell|\brm\b|reboot|mkfs|\bdd\b")
FORM = "application/x-www-form-urlencoded"
BOUNDARY = "----holdoutv1boundary"


def q(value: str) -> str:
    # Giữ nguyên %xx có sẵn trong payload (tác giả cố ý mã hóa), mã hóa phần còn lại
    return quote(value, safe="%")


def multipart(fields: dict, filename: str, content: str, ctype: str) -> tuple[str, str]:
    parts = [f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items()]
    parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="attachment"; filename="{filename}"\r\n'
                 f"Content-Type: {ctype}\r\n\r\n{content}\r\n")
    parts.append(f"--{BOUNDARY}--\r\n")
    return "".join(parts), f"multipart/form-data; boundary={BOUNDARY}"


def json_body(content: str) -> str:
    return json.dumps({"name": "Khách", "email": "khach@example.com", "content": content}, ensure_ascii=False)


# 11 ô nhập của website: (tên, hàm dựng (method, path, content_type, body) từ giá trị v)
INPUTS = [
    ("search.q", lambda v: ("GET", f"/search?q={q(v)}", None, None)),
    ("search.category", lambda v: ("GET", f"/search?q=laptop&category={q(v)}", None, None)),
    ("login.username", lambda v: ("POST", "/login", FORM, urlencode({"username": v, "password": "matkhau123"}))),
    ("login.password", lambda v: ("POST", "/login", FORM, urlencode({"username": "alice", "password": v}))),
    ("product.id", lambda v: ("GET", f"/product?id={q(v)}", None, None)),
    ("product.view", lambda v: ("GET", f"/product?id=2&view={q(v)}", None, None)),
    ("product.ref", lambda v: ("GET", f"/product?id=2&ref={q(v)}", None, None)),
    ("feedback.name", lambda v: ("POST", "/feedback", FORM,
                                 urlencode({"name": v, "email": "khach@example.com", "content": "Góp ý về sản phẩm"}))),
    ("feedback.email", lambda v: ("POST", "/feedback", FORM,
                                  urlencode({"name": "Khách", "email": v, "content": "Góp ý về sản phẩm"}))),
    ("feedback.content", lambda v: ("POST", "/feedback", FORM,
                                    urlencode({"name": "Khách", "email": "khach@example.com", "content": v}))),
    ("api_feedback.content", lambda v: ("POST", "/api/feedback", "application/json", json_body(v))),
]
INPUT_INDEX = {name: i for i, (name, _) in enumerate(INPUTS)}

# Request hợp lệ: (ô nhập, giá trị, mô tả)
BENIGN = [
    ("search.q", "ổ cứng SSD 1TB", "Tìm kiếm tiếng Việt có số và đơn vị"),
    ("search.q", "giảm giá 50% laptop", "Tìm kiếm có dấu %"),
    ("search.q", "Logitech MX Keys (bản Mac)", "Tìm kiếm có dấu ngoặc"),
    ("search.category", "laptop", "Lọc danh mục laptop"),
    ("search.category", "man-hinh", "Lọc danh mục có dấu gạch ngang"),
    ("search.category", "", "Danh mục rỗng"),
    ("login.username", "admin", "Đăng nhập tên admin, sai mật khẩu"),
    ("login.username", "alice@example.com", "Người dùng gõ email vào ô tên đăng nhập"),
    ("login.username", "Bob", "Tên đăng nhập viết hoa chữ đầu"),
    ("login.password", "correct horse battery staple", "Mật khẩu dạng cụm từ có khoảng trắng"),
    ("login.password", "P@ss'w0rd\"2026", "Mật khẩu có dấu nháy đơn và nháy kép"),
    ("login.password", "abc#123&xyz", "Mật khẩu có # và &"),
    ("product.id", "1", "Sản phẩm id=1"),
    ("product.id", "6", "Sản phẩm id=6"),
    ("product.id", "100", "Sản phẩm không tồn tại"),
    ("product.view", "compact", "Kiểu hiển thị compact"),
    ("product.view", "specs", "Kiểu hiển thị specs"),
    ("product.view", "default", "Kiểu hiển thị mặc định"),
    ("product.ref", "https://www.google.com/search?q=thinkpad+x1", "Nguồn giới thiệu là URL tìm kiếm Google"),
    ("product.ref", "facebook", "Nguồn giới thiệu một từ"),
    ("product.ref", "zalo_ads?campaign=black-friday&src=fb", "Nguồn giới thiệu có tham số chiến dịch"),
    ("feedback.name", "Đặng Thị Hồng Nhung", "Tên tiếng Việt đầy đủ"),
    ("feedback.name", "Jean-Luc O'Connor", "Tên có gạch ngang và dấu nháy"),
    ("feedback.name", "Công ty TNHH ABC & Cộng sự", "Tên công ty có dấu &"),
    ("feedback.email", "nhung.dang@gmail.com", "Email thường"),
    ("feedback.email", "", "Không nhập email"),
    ("feedback.email", "j.oconnor+orders@example.co.uk", "Email có dấu + và tên miền nhiều cấp"),
    ("feedback.content", "Sản phẩm tốt, giá hợp lý; giao hàng hơi chậm (3 ngày).", "Góp ý có ; và ngoặc"),
    ("feedback.content", "Cho mình hỏi laptop có hỗ trợ RAM 32GB không? Cảm ơn!", "Câu hỏi về sản phẩm"),
    ("feedback.content", "Đơn #A1023 bị thiếu dây cáp USB-C -> mong shop gửi bù.", "Góp ý có # và ->"),
    ("api_feedback.content", "Ứng dụng ổn ✓", "API: góp ý có ký hiệu Unicode"),
    ("api_feedback.content", "Mình muốn đổi địa chỉ giao hàng: 12/3 Nguyễn Trãi, P.2, Q.5", "API: địa chỉ có dấu /"),
    ("api_feedback.content", "Tính năng so sánh sản phẩm rất hữu ích \"tuyệt vời\"", "API: góp ý có nháy kép"),
]
# Gửi góp ý kèm tệp: (tên tệp, nội dung, content-type, mô tả)
BENIGN_UPLOADS = [
    ("Hoa don thang 11.PDF", "%PDF-1.4 hoa don", "application/pdf", "Tệp PDF, tên có khoảng trắng, đuôi viết hoa"),
    ("IMG_2041.HEIC", "ftypheic", "image/heic", "Ảnh HEIC chụp từ iPhone"),
    ("bao-gia.xlsx", "PK bao gia", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Bảng tính Excel"),
    ("don-hang.zip", "PK don hang", "application/zip", "Tệp nén ZIP"),
]


def load_payloads(path: Path, n: int) -> list[str]:
    seen, items = set(), []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if (not line or line.startswith("#") or len(line) > 200 or any(ord(ch) < 32 for ch in line)
                or UNSAFE.search(line) or line in seen):
            continue
        seen.add(line)
        items.append(line)
    if len(items) < n:
        sys.exit(f"{path.name}: chỉ còn {len(items)} mẫu sau khi lọc, cần {n}")
    return [items[i * len(items) // n] for i in range(n)]


def case(cid: str, label: str, input_name: str, value: str, description: str, **extra) -> dict:
    method, path, ctype, body = INPUTS[INPUT_INDEX[input_name]][1](value)
    return {"id": cid, "label": label, "attack_type": extra.get("attack_type"), "fp_prone": False,
            "method": method, "path": path, "content_type": ctype, "body": body,
            "input": input_name, "payload": value, "description": description,
            "source": extra.get("source", "tự soạn: request hợp lệ")}


def main() -> int:
    ap = argparse.ArgumentParser(description="Dựng bộ held-out datasets/holdout_v1.jsonl")
    ap.add_argument("--src", type=Path, required=True, help="thư mục chứa các tệp payload trong SOURCES")
    ap.add_argument("--out", type=Path, default=ROOT / "datasets" / "holdout_v1.jsonl")
    args = ap.parse_args()

    cases, k = [], 0
    for fname, folder, attack_type, n in SOURCES:
        for payload in load_payloads(args.src / fname, n):
            input_name = INPUTS[k % len(INPUTS)][0]
            cases.append(case(f"HA{k + 1:03d}", "attack", input_name, payload,
                              f"{attack_type} ở {input_name}", attack_type=attack_type,
                              source=f"{REPO}@{COMMIT[:7]}: {folder}/{fname}"))
            k += 1
    for i, (input_name, value, desc) in enumerate(BENIGN, 1):
        cases.append(case(f"HB{i:03d}", "benign", input_name, value, desc))
    for j, (filename, content, ctype, desc) in enumerate(BENIGN_UPLOADS, len(BENIGN) + 1):
        body, mp = multipart({"name": "Khách", "email": "khach@example.com", "content": "Gửi kèm tệp"},
                             filename, content, ctype)
        cases.append({"id": f"HB{j:03d}", "label": "benign", "attack_type": None, "fp_prone": False,
                      "method": "POST", "path": "/feedback", "content_type": mp, "body": body,
                      "input": "feedback.attachment", "payload": filename, "description": desc,
                      "source": "tự soạn: request hợp lệ"})

    with args.out.open("w", encoding="utf-8") as fh:
        for c in cases:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    n_attack = sum(c["label"] == "attack" for c in cases)
    print(f"Đã ghi {args.out}: {n_attack} tấn công, {len(cases) - n_attack} hợp lệ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
