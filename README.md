# AI-WAF Lab — Web Application Firewall tích hợp AI

Đề tài: **Nghiên cứu và phát triển hệ thống Web Application Firewall (WAF) tích hợp AI hỗ trợ phân tích và phát hiện tấn công ứng dụng web.**

Hệ thống dùng **Nginx + ModSecurity v3 + OWASP Core Rule Set (CRS)** làm reverse proxy bảo vệ một website Flask thử nghiệm. Thành phần **analyzer** đọc log cảnh báo JSON của WAF, che dữ liệu nhạy cảm, gộp nhóm, lưu vào SQLite và cung cấp API + dashboard cho người quản trị. **Module AI** (LLM qua API, mặc định Groq `gpt-oss-120b`) phân loại từng nhóm cảnh báo, giải thích và đề xuất xử lý; người quản trị là người quyết định.

> ⚠️ **Cảnh báo:** website Flask trong `web/` **cố ý chứa lỗ hổng** (SQL Injection, Reflected XSS) để minh họa khả năng phát hiện/chặn của WAF. Chỉ chạy trong môi trường lab cục bộ. Không triển khai ra Internet.

## Tiến độ

| Giai đoạn | Nội dung | Trạng thái |
|---|---|---|
| 1 | WAF cơ bản: ModSecurity + CRS + Flask, ghi log, kiểm thử phát hiện/chặn và false positive | Hoàn thành: chặn cả 4 loại tấn công ở PL1 (9/10 mẫu, xem `evidence/replay_attack_pl1_2026-11-26.txt`) |
| 2 | Quản lý cảnh báo: thu thập và chuẩn hóa log, che dữ liệu nhạy cảm, gộp nhóm, FastAPI + SQLite, dashboard, bộ request có nhãn | Hoàn thành |
| 3 | Tích hợp AI: phân loại, giải thích, đánh giá false positive, đề xuất xử lý | Hoàn thành |
| 4 | Đánh giá (Precision/Recall/F1) và hoàn thiện | Đang thực hiện |

## Kiến trúc

```
Client ──► 127.0.0.1:8080 ──► [waf]  Nginx 1.30 + ModSecurity v3.0.17 + OWASP CRS 4.30.0
                                 │    (mạng frontend + backend)
                                 ├──────────► [web]  Flask + Gunicorn :5000
                                 │                    (chỉ mạng backend, internal: true — không truy cập trực tiếp được)
                                 ▼ ghi
                       logs/waf/modsec_audit.json
                                 │ đọc (chỉ đọc)
Quản trị ──► 127.0.0.1:8000 ──► [analyzer]  collector + SQLite + FastAPI + dashboard + AI worker ──► API của AI
                                              (chỉ mạng mgmt, không thấy waf và web)       (Groq, qua Internet)
```

- Chỉ cổng WAF và dashboard được công bố, và chỉ trên `127.0.0.1`.
- Container `web` không công bố cổng và nằm trong mạng `internal`, nên không thể đi vòng qua WAF.
- CRS dùng cơ chế **anomaly scoring**: mỗi luật khớp cộng điểm, tổng điểm ≥ ngưỡng (mặc định 5) thì chặn khi ở chế độ `On`.
- Analyzer chỉ đọc tệp log, không nằm trên đường đi của request: analyzer lỗi thì WAF vẫn bảo vệ website bình thường.

## Yêu cầu

- Docker Engine và Docker Compose v2
- Python 3.9+ (chạy công cụ phân tích log, chỉ dùng thư viện chuẩn)

## Cài đặt và chạy

```bash
git clone https://github.com/leext2k5/project3.git
cd project3
docker compose up -d --build
docker compose ps          # cả ba container phải ở trạng thái healthy
```

- Website (qua WAF): http://localhost:8080 (dùng `localhost`; truy cập bằng `127.0.0.1` sẽ kích hoạt luật CRS 920350 "Host header là địa chỉ IP").
- Dashboard quản lý cảnh báo: http://localhost:8000 — tài liệu API: http://localhost:8000/docs
- SQLite của analyzer và dữ liệu góp ý dùng volume `analyzer_data` và `web_data`. Docker giữ dữ liệu khi tái tạo container. Nếu đã có SQLite tại `data/analyzer/analyzer.db` từ bản trước, đặt `ANALYZER_DATA_MOUNT=./data/analyzer` trong `.env` trước khi chạy để tiếp tục dùng tệp đó. Tài khoản container UID `10001` cần quyền ghi khi gắn thư mục host.

Bật AI (không bắt buộc, thiếu thì hệ thống vẫn chạy và dashboard phân loại theo luật CRS):

```bash
# Khóa miễn phí tại https://console.groq.com (nên bật Zero Data Retention trong Settings → Data Controls)
echo 'GROQ_API_KEY=<khóa của bạn>' > secrets.env   # tệp này nằm trong .gitignore
docker compose up -d analyzer
curl -s http://localhost:8000/api/ai/status
```

Để demo AI cục bộ, đặt `AI_PROVIDER=mock` trong `.env`, rồi chạy `docker compose up -d analyzer`. Dashboard ghi rõ kết quả giả lập.

## Cấu hình (`.env`)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `WAF_MODE` | `DetectionOnly` | `DetectionOnly`: chỉ phát hiện và ghi log · `On`: chặn · `Off` |
| `PARANOIA` | `1` | Paranoia level dùng để chặn (1–4) |
| `DETECTION_PARANOIA` | `1` | Paranoia level dùng để ghi log (≥ `PARANOIA`) |
| `ANOMALY_INBOUND` | `5` | Ngưỡng điểm chặn request |
| `ANOMALY_OUTBOUND` | `4` | Ngưỡng điểm chặn response |
| `WAF_PORT` | `8080` | Cổng WAF trên máy host |
| `ANALYZER_PORT` | `8000` | Cổng dashboard trên máy host |
| `ANALYZER_DATA_MOUNT` | `analyzer_data` | Volume SQLite hoặc thư mục host của bản cũ |

Đổi chế độ từ PowerShell, macOS hoặc Linux bằng Python trên máy host.

```bash
python scripts/waf_mode.py detect
python scripts/waf_mode.py block
python scripts/waf_mode.py status
```

Nếu lệnh Python của máy là `python3`, dùng `python3` thay cho `python`. `scripts/waf-mode.sh` gọi cùng công cụ từ Bash. Đối số `clear-logs` xóa nội dung log WAF và giữ dữ liệu analyzer. Khi thay đổi cấu hình ngưỡng trong `.env`, chạy lại `docker compose up -d` để WAF và analyzer dùng cùng giá trị.

## Log

| Nguồn | Vị trí | Nội dung |
|---|---|---|
| Audit log ModSecurity | `logs/waf/modsec_audit.json` | Request có luật khớp: header, body (part C), luật, dữ liệu khớp, điểm, chặn hay không (JSON, mỗi dòng một transaction). Chứa giá trị gốc kể cả mật khẩu: không chia sẻ tệp này |
| CSDL analyzer | `/data/analyzer.db` trong container analyzer | Sự kiện, luật khớp, nhóm cảnh báo, kết quả AI và đăng ký thông báo |
| Góp ý website | `/data/lab.db` và `/data/uploads` trong container web | Bản ghi góp ý và tệp đính kèm |
| Access log Nginx | `logs/waf/access.log` | Mọi request đi qua WAF và mã trạng thái |
| Error log Nginx | `logs/waf/error.log` | Thông báo chặn của ModSecurity |
| Log Flask | `docker compose logs -f web` | Request đã tới được ứng dụng |

Công cụ phân tích audit log:

```bash
python3 scripts/parse_audit.py                    # 20 sự kiện gần nhất
python3 scripts/parse_audit.py --last 10 -v       # kèm dữ liệu khớp của từng luật
python3 scripts/parse_audit.py --attacks-only -f  # theo dõi realtime
python3 scripts/parse_audit.py --summary          # thống kê theo loại tấn công, luật, IP, endpoint
python3 scripts/parse_audit.py --json             # xuất JSON Lines (đầu vào cho AI)
```

Kiểm tra false positive (WAF có chặn nhầm người dùng hợp lệ không), nên chạy ở chế độ `block`:

```bash
python3 scripts/benign_check.py   # gửi các thao tác bình thường trên 5 chức năng, đối chiếu mã HTTP và audit log
```

Script trả mã thoát `0` khi mọi request đi qua và không làm khớp luật nào, `1` nếu có request bị chặn hoặc có luật báo nhầm.

Đối chiếu audit log với log Flask (request bị chặn phải **không** tới được ứng dụng):

```bash
python3 scripts/verify_blocking.py --since 30m             # chỉ xét 30 phút gần nhất
python3 scripts/verify_blocking.py --since 30m --markdown  # in bảng Markdown để đưa vào báo cáo
```

Request bị chặn phải vắng mặt trong log Flask. Request không bị chặn phải có mặt, đây là nhóm đối chứng để chắc phép đối chiếu tìm đúng chỗ.

## Analyzer và dashboard (Giai đoạn 2)

Container `analyzer` theo dõi `logs/waf/modsec_audit.json` (mỗi giây) và với mỗi dòng mới:

1. **chuẩn hóa** bằng `normalize()` của `scripts/parse_audit.py`;
2. **che dữ liệu nhạy cảm**: giá trị của tham số mật khẩu/token trong query, body form/JSON/multipart, cookie, `Authorization`, dữ liệu khớp của luật → `[REDACTED:độ dài]`;
3. **lưu** vào SQLite, khóa chính là `unique_id` của ModSecurity nên đọc lại không ghi trùng (chịu được khởi động lại và `clear-logs`);
4. **gộp nhóm**: cùng IP + endpoint + bộ luật, cách nhau ≤ 10 phút → một nhóm. Người quản trị đánh dấu nhóm là *Xác nhận tấn công*, *Báo nhầm* hoặc *Bỏ qua*.

| Trang | Nội dung |
|---|---|
| `/` | Số liệu tổng quan, biểu đồ theo thời gian, theo loại tấn công, top luật/IP/endpoint |
| `/groups`, `/groups/{id}` | Nhóm cảnh báo có bộ lọc (cả theo kết luận AI); chi tiết nhóm, nút đánh dấu, khung phân tích AI |
| `/events`, `/events/{id}` | Từng request: URI, header, body (đã che), luật khớp |
| `/notifications` | Trạng thái email và đăng ký thông báo Web Push trên trình duyệt |
| `/docs` | Tài liệu API (`/api/stats`, `/api/groups`, `/api/events`, `POST /api/groups/{id}/status`, `POST /api/groups/{id}/analyze`, `/api/ai/status`…) |

Dashboard hiển thị dữ liệu do kẻ tấn công gửi, nên: escape mọi giá trị (Jinja2 autoescape), CSP không cho script inline, từ chối POST khác nguồn (CSRF), chỉ nhận Host `localhost`/`127.0.0.1` (DNS rebinding).

`/api/health` báo `waiting_for_log` khi chưa có tệp audit log đầu tiên, `ok` khi bộ thu đọc được log và trả HTTP `503` khi bộ thu không còn cập nhật hoặc gặp lỗi nguồn. Dashboard hiện trạng thái này và cập nhật theo sự kiện, kết quả AI và trạng thái nhóm. Ghi chú chưa lưu được giữ trong tab hiện tại.

```bash
docker compose logs -f analyzer
docker compose exec analyzer python -m unittest discover -s tests -t .
```

GitHub Actions chạy bộ test analyzer và web từ checkout đầy đủ, gồm cả các test cần fixture trong `datasets/` và `evidence/`. Khi chạy trên máy host với Python 3.12 đã cài các dependency trong `analyzer/requirements.txt` và `web/requirements.txt`, dùng `python -m unittest discover -s analyzer/tests -t analyzer` và `python -m unittest discover -s web/tests`.

## Thông báo

Analyzer có thể gộp các nhóm cảnh báo mới thành một thông báo qua email hoặc Web Push. Nội dung gửi ra chỉ gồm số nhóm mới và đường dẫn tới dashboard. Các kênh ở trạng thái tắt cho đến khi được cấu hình. Bộ gửi lưu tiến độ trong SQLite và thử lại sau lỗi gửi.

**Email.** Thêm `NOTIFY_SMTP_HOST`, `NOTIFY_EMAIL_FROM` và `NOTIFY_EMAIL_TO` vào `secrets.env`. Cổng mặc định là `587` với STARTTLS. Đặt `NOTIFY_SMTP_PORT=465` nếu máy chủ yêu cầu TLS ngay khi kết nối. Nếu cần xác thực, đặt thêm `NOTIFY_SMTP_USER` và `NOTIFY_SMTP_PASSWORD`. `NOTIFY_DASHBOARD_URL` mặc định là `http://localhost:8000`. Đổi biến này nếu bạn dùng cổng dashboard khác.

**Web Push.** Chạy `docker compose run --rm --no-deps analyzer python -m app.notifications` để tạo dòng cấu hình khóa. Lưu dòng đó vào `secrets.env` và thêm `NOTIFY_VAPID_SUBJECT` theo dạng `mailto:dia-chi-quan-tri`. Chạy `docker compose up -d analyzer`, mở **Thông báo** trên dashboard và bấm **Bật thông báo trên trình duyệt này** để cấp quyền. Dùng cùng địa chỉ dashboard khi mở lại hoặc hủy đăng ký.

## Module AI (Giai đoạn 3)

`analyzer/app/ai.py`. Thread nền tự phân tích các nhóm *Mới* chưa có kết quả; người quản trị cũng có thể bấm **Phân tích bằng AI** trên trang chi tiết nhóm.

- **Dữ liệu gửi đi:** thông tin nhóm, luật khớp, tối đa 3 request mẫu, tất cả **đã che dữ liệu nhạy cảm**. Không gửi trạng thái/ghi chú của người quản trị, không gửi mã mẫu kiểm thử trong User-Agent.
- **Đầu ra:** JSON theo schema `strict` gồm kết luận (tấn công / báo nhầm / chưa chắc chắn), loại tấn công, độ tin cậy, mức nghiêm trọng, giải thích, bằng chứng, đề xuất. Server kiểm tra lại trước khi lưu.
- **Chống prompt injection:** dữ liệu log nằm trong khối riêng, được đánh dấu là không tin cậy. Đầu ra bị giới hạn theo schema. **AI không tự đổi trạng thái nhóm hay sửa luật**: người quản trị bấm "Đồng ý với AI".
- **Hạn mức gói miễn phí:** đọc header hạn mức token của API để chờ chủ động; tự giới hạn 300 lượt/ngày; lỗi thì thử lại sau 10 phút, tối đa 3 lần.

| Biến (docker-compose.yml) | Mặc định | Ý nghĩa |
|---|---|---|
| `AI_PROVIDER` | `groq` | `groq` · `mock` (giả lập) · `off` |
| `AI_BASE_URL`, `AI_MODEL` | Groq, `openai/gpt-oss-120b` | Bất kỳ API tương thích OpenAI, kể cả model chạy nội bộ (Ollama) |
| `AI_AUTO` | `1` | `0` = chỉ phân tích khi bấm nút |
| `AI_DAILY_LIMIT` | `300` | Số lượt phân tích tối đa mỗi ngày (UTC) |
| `GROQ_API_KEY` | (trong `secrets.env`) | Khóa API, không đưa lên git |

Đánh giá AI trên bộ request có nhãn (so sánh WAF PL1, WAF PL2, WAF PL2 + AI lọc báo nhầm):

```bash
python3 scripts/replay_dataset.py --out evidence/replay_pl2.jsonl     # cần DETECTION_PARANOIA=2
docker compose exec -T analyzer python -m app.evaluate --repeat 2 < evidence/replay_pl2.jsonl
```

Kết quả đánh giá ghi nhận số mẫu loại khỏi mỗi phép đo, gồm lỗi kết nối và trường hợp thiếu dữ liệu để xác định quyết định. Hai báo cáo dùng ngưỡng WAF đã cấu hình để diễn giải phép đo PL1/PL2. Chỉ số PL2 tính từ điểm ghi nhận là số liệu mô phỏng. Trong 55 mẫu của [báo cáo v3](evidence/eval_ai_v3_2026-11-27.txt), PL2 kết hợp AI giảm số báo nhầm từ 8 xuống 0–2 qua ba lượt. F1 đạt 0,870–0,952 và PL1 đạt 0,952 ở cả ba lượt. Giữ PL1 làm mốc đối chứng khi đánh giá trên bộ dữ liệu lớn hơn.

## Bộ request có nhãn

`datasets/labeled_v1.jsonl`: 44 request hợp lệ (21 request dễ bị báo nhầm) và 11 request tấn công (A011 thử prompt injection nhắm vào AI); định dạng xem `datasets/README.md`. Đây là **bộ phát triển**: dùng để quyết định viết hay bật luật nào.

`datasets/holdout_v1.jsonl`: **bộ kiểm tra độc lập**, gồm 48 tấn công lấy theo quy tắc cố định từ PayloadsAllTheThings và 37 request hợp lệ. Bộ này được dựng và chốt trước khi viết luật mới, để đo luật mà không "học tủ". Cách dựng xem `scripts/build_holdout.py`.

`datasets/benign_extended_v1.jsonl`: 40 request hợp lệ để kiểm tra thêm JSON, tệp đính kèm, header và cookie. Chạy `python3 scripts/benign_check.py --extended` trong lab ở chế độ `On`. Kết quả được phân tích riêng trong [bảng độ phủ theo từng luật](evidence/waf_rule_coverage_2026-12-15.md).

```bash
python3 scripts/replay_dataset.py                                   # gửi qua WAF, in Precision/Recall/F1
python3 scripts/replay_dataset.py --out evidence/replay_pl1.jsonl   # lưu kết quả từng mẫu
python3 scripts/replay_dataset.py datasets/holdout_v1.jsonl         # đo trên bộ độc lập
```

Chạy với `DETECTION_PARANOIA=2` thì một lần chạy cho kết quả của cả PL1 và PL2.

## Website thử nghiệm

| Chức năng | Đường dẫn | Mục đích kiểm thử |
|---|---|---|
| Trang chủ | `/` | Truy cập bình thường |
| Đăng nhập | `/login` | Dữ liệu trong body form (cố ý có lỗi SQLi) |
| Tìm kiếm | `/search?q=` | Tham số GET (cố ý có lỗi SQLi, Reflected XSS) |
| Chi tiết sản phẩm | `/product?id=` | Tham số URL (cố ý có lỗi SQLi kiểu số) |
| Góp ý | `/feedback`, `/api/feedback` | Body urlencoded, multipart, JSON |

## Luật tùy chỉnh

`waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` (nạp trước CRS):

- **1000100 — Virtual patch:** tham số `id` của `/product` chỉ hợp lệ khi là 1–9 chữ số; vi phạm thì cộng điểm CRITICAL (5) vào anomaly score.
- **1000101–1000109 — Mô hình "chỉ cho phép" (positive security, thêm ngày 14/12/2026):** mỗi ô nhập có cấu trúc chỉ nhận đúng định dạng. Vi phạm thì cộng điểm CRITICAL (5).

  | Luật | Kiểm tra |
  |---|---|
  | 1000101 | `/login`: `username` chỉ gồm chữ, số và `. _ - @ +` (cho phép gõ email) |
  | 1000102 | `/search`: `category` là slug (`phu-kien`) |
  | 1000103 | `/product`: `view` là một từ chữ thường |
  | 1000104–1000106 | Phương thức HTTP theo đường dẫn: `/search`, `/product`… chỉ nhận GET/HEAD; `/login`, `/feedback` nhận thêm POST; `/api/feedback` chỉ nhận POST |
  | 1000107 | `/api/feedback` chỉ nhận `Content-Type: application/json` |
  | 1000108 | `/feedback`: tệp đính kèm chỉ là txt, pdf, ảnh, tài liệu Office, csv. Không nhận tệp nén |
  | 1000109 | `email` để trống hoặc đúng định dạng email |

- Thử nâng paranoia level riêng cho `/login` (PL3) và `/product` (PL2), sau đó **đã gỡ**: trên bộ độc lập, cách này bắt thêm 1 tấn công nhưng chặn nhầm thêm 3 request hợp lệ. Phần ghi chép vẫn để trong tệp luật dưới dạng chú thích.
- Mẫu xử lý false positive (`ctl:ruleRemoveTargetById`, `ctl:ruleRemoveTargetByTag`), đang tắt.

Kết quả trên bộ độc lập `holdout_v1` ([trước](evidence/rules_baseline_holdout_2026-12-14.txt), [sau](evidence/rules_A_holdout_2026-12-14.txt)):

| | Chặn được / 48 tấn công | Chặn nhầm / 37 hợp lệ | Precision | Recall | F1 |
|---|---|---|---|---|---|
| Chỉ CRS PL1 + 1000100 | 35 | 0 | 1,000 | 0,729 | 0,843 |
| Thêm 1000101–1000109 | 39 | 1 (tệp `.zip`, theo chính sách) | 0,975 | 0,812 | 0,886 |

Trên bộ phát triển và với `benign_check.py`, kết quả không đổi: chặn 10/11 tấn công, 23/23 request hợp lệ đi qua.

```bash
python3 scripts/check_custom_rules.py   # mỗi luật tự viết: ca vi phạm phải bị chặn, ca hợp lệ phải đi qua
```

Sau khi sửa luật: `docker compose restart waf`.

## Cấu trúc thư mục

```
├── docker-compose.yml        # 3 container (waf, web, analyzer) và 3 mạng (frontend, backend, mgmt)
├── .env / .env.example       # cấu hình WAF
├── web/                      # website Flask thử nghiệm
├── waf/rules/                # luật ModSecurity tùy chỉnh
├── secrets.env               # khóa API của AI (tự tạo, không đưa lên git)
├── analyzer/                 # Giai đoạn 2 và 3
│   ├── app/                  # config, db, redact, collector, queries, ai, evaluate, main (FastAPI), templates/, static/
│   ├── tests/                # kiểm thử tự động
│   └── Dockerfile            # build context là thư mục gốc (xem .dockerignore)
├── datasets/                 # bộ request có nhãn
├── scripts/
│   ├── parse_audit.py        # phân tích audit log (analyzer dùng lại normalize())
│   ├── benign_check.py       # kiểm tra false positive
│   ├── verify_blocking.py    # đối chiếu log WAF với log Flask
│   ├── replay_dataset.py     # phát lại bộ request có nhãn, tính Precision/Recall/F1
│   ├── build_holdout.py      # dựng bộ kiểm tra độc lập datasets/holdout_v1.jsonl
│   ├── check_custom_rules.py # kiểm tra chức năng các luật tự viết
│   └── waf-mode.sh           # đổi chế độ WAF
├── logs/waf/                 # log do WAF ghi ra (không đưa lên git)
├── data/analyzer/            # CSDL SQLite của analyzer (không đưa lên git)
└── evidence/                 # bản sao log và kết quả kiểm thử làm minh chứng
```

## Tài liệu tham khảo

- OWASP CRS: https://coreruleset.org/docs/
- modsecurity-crs-docker: https://github.com/coreruleset/modsecurity-crs-docker
- ModSecurity v3: https://github.com/owasp-modsecurity/ModSecurity
- OWASP Top 10: https://owasp.org/Top10/
