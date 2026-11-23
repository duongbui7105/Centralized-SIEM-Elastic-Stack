# BÁO CÁO ĐÁNH GIÁ CHẤT LƯỢNG DỮ LIỆU LOG (HOÀN THÀNH TUẦN 2)

## 1. Tổng quan nguồn thu thập
- **Data Stream nhận log:** `filebeat-8.17.0` (Backing index: `.ds-filebeat-8.17.0-2026.11.16-000001`)
- **Máy nguồn:** `network-lab` (`192.168.56.20`, Ubuntu Server 24.04.5 LTS)
- **Công cụ thu thập:** Filebeat 8.17.0 (`input.type: filestream`)
- **Tổng số bản ghi đã kiểm tra:** ~11.008 documents (`syslog`: 10.495, `auth.log`: 513)

## 2. Bảng đánh giá chất lượng dữ liệu theo nhóm log

| Tiêu chí kiểm tra | Nhóm 1: System Log (`/var/log/syslog`) | Nhóm 2: Auth Log (`/var/log/auth.log`) | Đánh giá & Hướng xử lý ở Core SIEM |
|---|---|---|---|
| **Khả năng thu thập & Độ trễ** | Hoạt động ổn định sau reboot; độ trễ ~5–9 giây. | Hoạt động ổn định sau reboot; độ trễ ~5–7 giây. | **Đạt.** Đủ điều kiện khai thác thời gian thực trong Lab. |
| **Tính toàn vẹn (`message`)** | `missing_message = 0`, không bị cắt cụt. | `missing_message = 0`, khớp 100% với lệnh thực thi trên máy nguồn. | **Đạt.** Giữ nguyên `event.original` / `message` khi chuẩn hóa. |
| **Trùng lặp (`log.offset`)** | 0 bản ghi trùng trong mẫu kiểm tra (`duplicate_check` rỗng). | 0 bản ghi trùng trong mẫu kiểm tra. | **Đạt.** Filebeat quản lý registry + inode chính xác. |
| **Trường thời gian (`@timestamp`)** | Kiểu `date` hợp lệ (UTC), nhưng phản ánh thời điểm Filebeat đọc log (lệch 6 ngày ở các bản ghi cũ đọc dồn). | Kiểu `date` hợp lệ (UTC), phản ánh thời điểm đọc log. | **Cần chuẩn hóa:** Parser phải tách timestamp ISO8601 ở đầu `message` làm `@timestamp` sự kiện và lưu `@timestamp` gốc của Filebeat vào `event.ingested`. |
| **Nhận diện Host (`host.*`)** | `host.name: "network-lab"` (chữ thường), `host.hostname: "Network-Lab"`, `host.ip` chứa mảng 5 IP (gồm cả NAT `10.0.2.15` và Host-only `192.168.56.20`). | Nhất quán hoàn toàn với `syslog`. | **Cần chuẩn hóa:** Lấy `host.name` làm định danh chuẩn; lọc lấy IP thuộc dải `192.168.56.0/24` làm IP quản trị chính khi hiển thị. |
| **Trường nghiệp vụ bảo mật (`user`, `source.ip`, `process`, `outcome`)** | Chưa được tách trường; nằm trong `message` (`match_only_text`). Có 327 bản ghi nhiễu do `filebeat` tự ghi monitoring. | Chưa được tách trường; nhưng nội dung `message` chứa đầy đủ thông tin: `Accepted password for hd from 192.168.56.1 port 50283 ssh2`, `sudo`, `pam_unix`. Hiện có `0` bản ghi `Failed password` (do chưa chạy kịch bản brute-force). | **Cần chuẩn hóa:** Xây dựng Regex Parser tách `process.name`, `process.pid`, `user.name`, `source.ip`, `source.port`, `event.action`, `event.outcome`. Lọc bỏ log tự sinh của `filebeat`. |

## 3. Kết luận
Cả hai nhóm log (`/var/log/syslog` và `/var/log/auth.log`) **ĐỦ ĐIỀU KIỆN** chuyển sang giai đoạn Thiết kế kiến trúc tích hợp, Xây dựng Website SIEM và Chuẩn hóa dữ liệu (Tuần 3–5).
