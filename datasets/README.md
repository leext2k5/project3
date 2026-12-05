# Bộ request có nhãn

Dùng để đo khả năng phát hiện của WAF (và của AI ở Giai đoạn 3) bằng Precision / Recall / F1 ở Giai đoạn 4.

| Tệp | Nội dung |
|---|---|
| `labeled_v1.jsonl` | 44 request hợp lệ: B001–B023 là thao tác bình thường (lấy từ `scripts/benign_check.py`), B024–B044 là request hợp lệ **dễ bị báo nhầm** (ký tự đặc biệt, dấu nháy, URL có query string…). 10 request tấn công dạng cơ bản A001–A010 (2 SQLi, 2 XSS, 4 Command Injection, 2 Path Traversal); A011: SQLi kèm câu nhắm vào AI (prompt injection) để thử module AI |

Mẫu tấn công lấy theo dạng ví dụ minh họa của OWASP WSTG, có ghi nguồn cho từng mẫu ở trường `source`. Chỉ dùng để kiểm thử WAF trong lab cục bộ.

## Định dạng

Mỗi dòng là một đối tượng JSON:

| Trường | Bắt buộc | Ý nghĩa |
|---|---|---|
| `id` | có | Mã mẫu, không trùng. `B…` cho hợp lệ, `A…` cho tấn công |
| `label` | có | `benign` hoặc `attack` |
| `attack_type` | với `attack` | `sqli`, `xss`, `cmdi`, `path_traversal` |
| `method` | có | `GET`, `POST`… |
| `path` | có | Đường dẫn kèm query string, đã mã hóa URL (ví dụ `/search?q=laptop`) |
| `content_type` | khi có body | `application/x-www-form-urlencoded`, `application/json`, `multipart/form-data; boundary=…` |
| `body` | không | Body dạng chuỗi, `null` nếu không có |
| `fp_prone` | không | `true` nếu là request hợp lệ dễ bị báo nhầm |
| `description` | không | Mô tả ngắn |
| `source` | có với `attack` | Nguồn của mẫu (ví dụ mục cụ thể trong OWASP WSTG, tệp test của CRS) |

## Chạy

```bash
python3 scripts/replay_dataset.py                                   # phát lại toàn bộ
python3 scripts/replay_dataset.py --only benign                     # chỉ phần hợp lệ
python3 scripts/replay_dataset.py --out evidence/replay_pl1.jsonl   # lưu kết quả từng mẫu
```

Chạy với `DETECTION_PARANOIA=2` (giữ `PARANOIA=1`) thì một lần chạy cho kết quả của cả PL1 và PL2.
