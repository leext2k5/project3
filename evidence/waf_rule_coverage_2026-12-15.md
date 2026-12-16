# Độ phủ luật WAF và kiểm tra request hợp lệ

Ngày 15/12/2026, bộ `benign_extended_v1` được chạy qua OWASP CRS 4.30.0 ở PL1 cùng luật `1000100` và nhóm A. WAF chạy ở chế độ `On`, với ngưỡng 5 cho request và 4 cho response. Lần chạy dùng dịch vụ WAF và Flask riêng với vùng lưu góp ý riêng.

## Kết quả với request hợp lệ

| Nhóm | Số ca | Đúng mã HTTP | Bị chặn | Request có luật khớp trong audit |
|---|---:|---:|---:|---:|
| JSON | 12 | 12 | 0 | 0 |
| Tệp đính kèm multipart | 10 | 10 | 0 | 0 |
| Header | 10 | 10 | 0 | 0 |
| Cookie | 8 | 8 | 0 | 0 |
| **Tổng** | **40** | **40** | **0** | **0** |

Mã mong đợi là `201` khi API lưu góp ý JSON, `302` khi form góp ý chuyển hướng sau khi lưu và `200` khi đọc trang hoặc API. Bộ kiểm tra cơ bản cũng đạt **23/23** trong cùng môi trường. Xem [dữ liệu 40 ca](../datasets/benign_extended_v1.jsonl) và [kết quả từng ca](benign_extended_2026-12-15.jsonl).

## Độ phủ từng luật tùy chỉnh

Hai cột holdout đếm số request có ID luật trong audit log của cấu hình A trên bộ 85 mẫu. Một request có thể đóng góp vào nhiều hàng. Cột ca riêng ghi số ca có xác nhận trực tiếp rằng luật khớp và chặn, hoặc không khớp và cho qua. Cột cuối đếm các ca hợp lệ mới đi qua có endpoint và trường đầu vào hoặc phương thức thuộc phạm vi luật. Cả 40 ca mới đều đi qua và không ghi nhận luật khớp.

| ID luật | Phạm vi kiểm tra | Tấn công khớp trên holdout | Hợp lệ khớp trên holdout | Ca riêng chặn / qua | Ca hợp lệ mới thuộc phạm vi |
|---|---|---:|---:|---:|---:|
| `1000100` | ID sản phẩm | 4 | 0 | 0 / 0 | 4 |
| `1000101` | Tên đăng nhập | 5 | 0 | 1 / 1 | 0 |
| `1000102` | Mã danh mục tìm kiếm | 5 | 0 | 1 / 1 | 0 |
| `1000103` | Chế độ hiển thị sản phẩm | 4 | 0 | 1 / 1 | 2 |
| `1000104` | Phương thức của các trang đọc | 0 | 0 | 2 / 1 | 13 |
| `1000105` | Phương thức của đăng nhập và góp ý | 0 | 0 | 1 / 1 | 15 |
| `1000106` | Phương thức của API góp ý | 0 | 0 | 1 / 0 | 12 |
| `1000107` | Kiểu nội dung JSON của API góp ý | 0 | 0 | 1 / 1 | 12 |
| `1000108` | Phần mở rộng tệp góp ý | 0 | 1 | 2 / 2 | 10 |
| `1000109` | Định dạng email góp ý | 4 | 0 | 2 / 1 | 4 |

Minh chứng gồm [log đánh giá holdout của nhóm A](rules_A_holdout_2026-12-14.jsonl), [26 ca kiểm tra riêng](custom_rules_check_A_2026-12-14.txt) và [cấu hình luật](../waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf).

- Bốn luật `1000104`–`1000107` có ca chặn trực tiếp trong bộ kiểm tra riêng. Các ca hợp lệ mới bổ sung lượt kiểm tra cho phép đối với cả bốn luật.
- Ca `.zip` trên holdout được gắn nhãn hợp lệ và bị đếm là một lượt chặn nhầm theo nhãn. Chính sách tệp hiện tại từ chối tệp nén. Cả 10 tệp thuộc loại được phép trong bộ mới đều đi qua.
- Các ca cụ thể cho tên đăng nhập và mã danh mục nằm trong bộ kiểm tra riêng. Bộ mới tập trung vào các nhóm request có ít mẫu trong holdout.

Phép đo trên 85 mẫu gốc vẫn dùng để so sánh các cấu hình. Kết quả `0/40` chặn nhầm mô tả riêng bộ request hợp lệ mở rộng. [Kết quả cấu hình A trên holdout](rules_A_holdout_2026-12-14.txt)
