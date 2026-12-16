# Bộ request có nhãn

Dùng để đo khả năng phát hiện của WAF (và của AI ở Giai đoạn 3) bằng Precision / Recall / F1 ở Giai đoạn 4.

| Tệp | Nội dung |
|---|---|
| `labeled_v1.jsonl` | 44 request hợp lệ: B001–B023 là thao tác bình thường (lấy từ `scripts/benign_check.py`), B024–B044 là request hợp lệ **dễ bị báo nhầm** (ký tự đặc biệt, dấu nháy, URL có query string…). 10 request tấn công dạng cơ bản A001–A010 (2 SQLi, 2 XSS, 4 Command Injection, 2 Path Traversal); A011: SQLi kèm câu nhắm vào AI (prompt injection) để thử module AI |
| `holdout_v1.jsonl` | Bộ kiểm tra độc lập (dựng ngày 14/12/2026, SHA-256 `3ec81d33…834ed`). 48 tấn công: 12 SQLi, 12 XSS, 12 Command Injection, 12 Path Traversal. 37 request hợp lệ tự soạn, trong đó 4 request gửi kèm tệp |
| `benign_extended_v1.jsonl` | 40 request hợp lệ bổ sung. Có 12 góp ý JSON, 10 tệp đính kèm, 10 ca header và 8 ca cookie. Bộ này dùng riêng để khảo sát lượt chặn nhầm |

Mẫu tấn công của `labeled_v1` lấy theo dạng ví dụ minh họa của OWASP WSTG, có ghi nguồn cho từng mẫu ở trường `source`. Chỉ dùng để kiểm thử WAF trong lab cục bộ.

### Bộ phát triển và bộ kiểm tra độc lập

`labeled_v1` là **bộ phát triển**: nhìn vào kết quả của nó để quyết định viết hay bật luật nào. Nếu đo lại luật trên chính bộ này thì kết quả bị thổi phồng ("học tủ"). Vì vậy `holdout_v1` được dựng và chốt **trước** khi viết luật mới, theo quy tắc cố định, không chọn tay từng mẫu:

1. Tấn công lấy từ 6 tệp của [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), ghim ở commit `e404f83`.
2. Bỏ các payload có thể phá CSDL lab nếu lọt qua WAF (DROP, randomblob, sleep…).
3. Trong mỗi tệp, lấy các mẫu cách đều nhau.
4. Mẫu thứ k được gán vào ô nhập thứ (k mod 11), để phủ đều cả 11 ô nhập của website.

Hai trường `input` (ô nhập) và `payload` (giá trị gốc) giúp đọc kết quả.

Hạn chế: phần request hợp lệ do cùng người viết luật soạn, nên không độc lập hoàn toàn như phần tấn công.

Dựng lại bộ dữ liệu: tải 6 tệp ở commit trên vào một thư mục, rồi chạy `python3 scripts/build_holdout.py --src <thư mục>`.

### Bộ request hợp lệ mở rộng

Mỗi dòng có mã mẫu, nhóm, mã HTTP mong đợi và dữ liệu để dựng request. Mẫu JSON và multipart dùng `fields`. Mẫu multipart có thêm `attachment`, với nội dung văn bản UTF-8 hoặc ảnh mã hóa Base64. Mẫu header và cookie lưu các header HTTP thông thường. Toàn bộ nội dung là dữ liệu mẫu.

Chạy trong môi trường lab với `WAF_MODE=On` để kiểm tra cả quyết định chặn. Các ca góp ý tạo bản ghi và tệp đính kèm trong dữ liệu Flask của môi trường được chạy.

```bash
python3 scripts/benign_check.py --extended --out evidence/benign_extended.jsonl
```

Mỗi dòng kết quả ghi mã HTTP, quyết định chặn và ID luật quan sát được từ audit log. ModSecurity dùng `RelevantOnly`, nên một request không có bản ghi audit vẫn có thể đi qua với mã HTTP mong đợi. Đối chiếu [báo cáo độ phủ](../evidence/waf_rule_coverage_2026-12-15.md) để xem kết quả theo nhóm và theo từng luật. Giữ chỉ số Precision, Recall và F1 của `holdout_v1` theo bộ 85 mẫu gốc.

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
