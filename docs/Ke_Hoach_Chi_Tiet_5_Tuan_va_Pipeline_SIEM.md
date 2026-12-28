# KẾ HOẠCH NÂNG CẤP CHI TIẾT (5+1 TUẦN) & THIẾT KẾ PIPELINE HOÀN CHỈNH
**Đề tài Project 3: Centralized SIEM & Network Security Monitoring System**

> **Quỹ thời gian:** 5 tuần phát triển chuyên sâu + 1 tuần hoàn thiện báo cáo & bảo vệ (Định mức: **15 giờ/tuần** – Tổng cộng **90 giờ**).
> **Xuất phát điểm:** Đã hoàn thành hạ tầng 2 máy ảo, kiểm định chất lượng log Tuần 2, đưa dự án lên GitHub và vận hành thành công phiên bản Website SIEM v1.0.

---

## PHẦN 1. ĐIỂM XUẤT PHÁT HIỆN TẠI & MỤC TIÊU NÂNG TẦM SẢN PHẨM

### 1.1. Những hạng mục nền tảng đã hoàn thành (Baseline v1.0)
- **Hạ tầng Lab & Thu thập Log:** Hai máy ảo Ubuntu Server 24.04.5 LTS trên mạng Host-only (`siem-server 192.168.56.10` chạy Elasticsearch/Kibana 8.17.0; `network-lab 192.168.56.20` chạy Filebeat 8.17.0 thu thập `/var/log/syslog` và `/var/log/auth.log` với hơn `11.000+` bản ghi thực tế).
- **Kiểm định Chất lượng Dữ liệu Log (Hoàn thành Tuần 2):** Đã xác minh độ trễ ~5 giây, 0 bản ghi trùng lặp, phát hiện và xử lý lỗi lệch `@timestamp` so với giờ gốc trong `message`, kiểu dữ liệu `match_only_text` và 327 bản ghi nhiễu tự sinh của Filebeat.
- **Website SIEM v1.0 & Quản lý Mã nguồn GitHub:** Đã xây dựng FastAPI Backend (`:8000`) có Regex Parser cơ bản và React + Ant Design Frontend (`:5173`) với 6 phân hệ SOC Dashboard; toàn bộ source code và cấu hình hạ tầng (`infrastructure/`) đã được đẩy lên GitHub.

### 1.2. Bốn Mục tiêu Nâng cấp trong 5 Tuần Tiếp theo (Hướng tới phiên bản v2.0 Chuyên sâu)
1. **Mục tiêu 1 – Tách biệt hoàn toàn Tầng Lưu trữ Thô và Tầng Lưu trữ Chuẩn hóa (Multi-Tier SIEM Storage):** Chuyển từ cơ chế parse tạm thời trên RAM sang kiến trúc Pipeline nền (**Background Ingestion Worker**), ghi dữ liệu chuẩn hóa ECS và cảnh báo vào các Index độc lập trên Elasticsearch (`siem-events-*`, `siem-alerts`, `siem-rules`, `siem-state`).
2. **Mục tiêu 2 – Bổ sung Nguồn Giám sát Mạng Thực thụ (UFW Firewall & Suricata IDS):** Đúng với vế *"Network Security Monitoring"* của đề tài, tích hợp thêm nhật ký tường lửa (`/var/log/ufw.log`) và hệ thống phát hiện xâm nhập mạng **Suricata IDS** (`/var/log/suricata/eve.json`) ngay trên `network-lab` để phát hiện rà quét cổng (Nmap Port Scan), kết nối trái phép và tấn công dịch vụ mạng.
3. **Mục tiêu 3 – Xây dựng Correlation Engine (Tương quan Chuỗi Sự kiện theo Cửa sổ Thời gian):** Phát hiện các cuộc tấn công đa bước dựa trên cửa sổ trượt (sliding time window) và khóa gom nhóm (`source.ip`, `user.name`), vượt xa khả năng tìm kiếm từ khóa đơn lẻ.
4. **Mục tiêu 4 – Hoàn thiện Nghiệp vụ SOC trên Website:** Bổ sung biểu đồ trực quan theo thời gian, điều tra sự cố theo chuỗi thời gian (**Attack Timeline**), ghi chú của Analyst, tạo/sửa Rule trực tiếp trên giao diện, xác thực đăng nhập JWT và xuất báo cáo sự cố (Incident Report).

---

## PHẦN 2. THIẾT KẾ PIPELINE HOÀN CHỈNH CỦA TOÀN BỘ HỆ THỐNG SIEM & NSM

### 2.1. Sơ đồ Kiến trúc Luồng Dữ liệu Tổng thể (7-Stage End-to-End SIEM Pipeline)

```text
=========================================================================================================
                  LUỒNG 1: PIPELINE THU THẬP, CHUẨN HÓA, PHÁT HIỆN & TƯƠNG QUAN (NỀN)
=========================================================================================================

 [TẦNG 1: NGUỒN LOG TRÊN NETWORK-LAB (192.168.56.20)]
   ├── 1. Host System Log    : /var/log/syslog            (Systemd, Services, Kernel, Cron)
   ├── 2. Host Auth Log      : /var/log/auth.log          (SSH Login, Sudo, PAM, Passwd/Useradd)
   ├── 3. Firewall Log       : /var/log/ufw.log           (UFW BLOCK/ALLOW, SRC/DST IP, Port, Proto)
   └── 4. Network IDS Log    : /var/log/suricata/eve.json (Suricata Alerts, Port Scan, HTTP/DNS/Flow)
          │
          ▼ (Đọc liên tục theo Inode + Offset Registry)
 [TẦNG 2: THU THẬP & VẬN CHUYỂN (FILEBEAT 8.17.0 SHIPPER)]
   └── Gắn nhãn nguồn (log.file.path / event.dataset), kiểm soát Backpressure, gửi HTTP Batch
          │
          ▼ (Qua mạng Host-only 192.168.56.0/24 -> 192.168.56.10:9200)
 [TẦNG 3: LƯU TRỮ THÔ TẬP TRUNG (RAW STORAGE TIER - ELASTICSEARCH)]
   └── Data Stream: filebeat-8.17.0-* (Lưu nguyên vẹn 100% bằng chứng gốc Raw Document)
          │
          ▼ (Polling định kỳ mỗi 5 giây theo Checkpoint con trỏ thời gian/offset)
 [TẦNG 4: BỘ XỬ LÝ & CHUẨN HÓA (CORE SIEM PARSER & ECS NORMALIZER - PYTHON WORKER)]
   ├── Noise Filter   : Loại bỏ log tự sinh (filebeat monitoring) và bản ghi trùng lặp (SHA-256 hash)
   ├── Multi-Parser   : Syslog/Auth Regex Parser + UFW Key-Value Parser + Suricata EVE JSON Parser
   ├── ECS Normalizer : Chuẩn hóa @timestamp (giờ sự kiện gốc), event.ingested, host.*, user.*, source.*,
   │                    destination.*, network.*, process.*, event.category/action/outcome/severity
   └── Enrichment     : Phân loại IP nội bộ/ngoại vi (Internal Lab vs External), gắn nhãn dịch vụ đích
          │
          ├───────────────────────────────────────────────────────────┐
          ▼ (Bulk Index)                                              ▼ (Đẩy vào luồng phân tích)
 [TẦNG 5A: LƯU TRỮ CHUẨN HÓA]                               [TẦNG 6: DETECTION & CORRELATION ENGINE]
   Index: siem-events-YYYY.MM                                 ├── Single-Event Rules (Khớp mẫu tức thời)
   (Mapping chuẩn kiểu keyword, ip, date, integer)            ├── Threshold Rules (Đếm số lần >= N trong T giây)
                                                              └── Sequence Correlation (Chuỗi A -> B theo IP/User)
                                                                      │
                                                                      ▼ (Sinh cảnh báo + Deduplication)
                                                            [TẦNG 5B: QUẢN LÝ & LƯU TRỮ CẢNH BÁO]
                                                              Index: siem-alerts (Lưu Alert, Status, Timeline,
                                                                     Related Event IDs, Analyst Notes)
                                                              Index: siem-rules  (Lưu cấu hình Rules động)

=========================================================================================================
                  LUỒNG 2: PIPELINE KHAI THÁC, ĐIỀU TRA & PHẢN ỨNG (FASTAPI <-> REACT UI)
=========================================================================================================
 [TẦNG 7: PRESENTATION & SOC WORKFLOW TIER]
   React + Ant Design (:5173)  <──(REST API + JWT Auth)──>  FastAPI Backend (:8000)  <──>  siem-events-*
   (Overview, Events, Alerts, Network, Rules, Health)                                      siem-alerts
                                                                                           siem-rules
```

### 2.2. Thiết kế 4 Nhóm Index Chuyên biệt trên Elasticsearch (`192.168.56.10`)

| Tên Index / Data Stream | Vai trò trong Pipeline | Các trường khóa chính & Kiểu dữ liệu (Mapping) |
|---|---|---|
| **`1. filebeat-8.17.0-*`** | Tầng Raw Log gốc (Chỉ đọc đối với Core SIEM) | `@timestamp` (`date`), `message` (`match_only_text`), `log.file.path` (`keyword`), `log.offset` (`long`), `host.*` |
| **`2. siem-events-YYYY.MM`** | Tầng Sự kiện Đã Chuẩn hóa (Normalized Events) | `event_id` (`keyword`), `timestamp` (`date` - giờ sự kiện gốc), `ingested_at` (`date`), `log_source` (`keyword`: `auth`/`syslog`/`ufw`/`suricata`), `host_name` (`keyword`), `host_ip` (`ip`), `process_name` (`keyword`), `process_pid` (`integer`), `user_name` (`keyword`), `source_ip` (`ip`), `source_port` (`integer`), `dest_ip` (`ip`), `dest_port` (`integer`), `network_protocol` (`keyword`), `event_category` (`keyword`), `event_action` (`keyword`), `event_outcome` (`keyword`), `message_content` (`text`), `raw_message` (`text`) |
| **`3. siem-alerts`** | Tầng Lưu trữ Cảnh báo Bảo mật (Security Alerts) | `alert_id` (`keyword`), `created_at` (`date`), `updated_at` (`date`), `rule_id` (`keyword`), `rule_name` (`keyword`), `rule_type` (`keyword`: `single`/`threshold`/`sequence`), `severity` (`keyword`: `Critical`/`High`/`Medium`/`Low`), `status` (`keyword`: `New`/`Investigating`/`Resolved`/`False Positive`), `source_ip` (`ip`), `target_host` (`keyword`), `user_name` (`keyword`), `matched_count` (`integer`), `related_event_ids` (`keyword[]`), `summary` (`text`), `analyst_notes` (`nested`: `author`, `note`, `timestamp`) |
| **`4. siem-rules` & `siem-state`** | Tầng Cấu hình Luật & Trạng thái Worker | `siem-rules`: `rule_id`, `name`, `description`, `log_source`, `rule_type`, `conditions`, `threshold_count`, `window_seconds`, `group_by_field`, `severity`, `enabled` (`boolean`).<br>`siem-state`: lưu checkpoint `timestamp`/`id` cuối cùng mà Worker đã xử lý. |

---

## PHẦN 3. KẾ HOẠCH TRIỂN KHAI CHI TIẾT TỪNG TUẦN (5 TUẦN LÀM VIỆC + 1 TUẦN BÁO CÁO)

### TUẦN 1 / 5 (15 Giờ): Xây dựng Tầng Lưu trữ Chuẩn hóa (`siem-events-*`, `siem-alerts`, `siem-rules`) & Background SIEM Worker
- **Phiên 1.1 (5 giờ) – Thiết kế & Khởi tạo Index Templates / Explicit Mappings:** Định nghĩa mapping chuẩn cho 4 index (`siem-events-2026.11`, `siem-alerts`, `siem-rules`, `siem-state`); viết hàm khởi tạo tự động khi FastAPI bật.
- **Phiên 1.2 (6 giờ) – Xây dựng Background Ingestion & Normalization Worker:** Tiến trình `asyncio` chạy ngầm mỗi 5 giây trong FastAPI, đọc log mới từ `filebeat-*` theo checkpoint, chạy qua Parser & ECS Normalizer, lọc nhiễu `filebeat[` và ghi hàng loạt (`_bulk`) vào `siem-events-2026.11`.
- **Phiên 1.3 (4 giờ) – Lưu trữ Bền vững Alerts & Rules vào Elasticsearch:** Thay thế biến lưu tạm trên RAM bằng các truy vấn đọc/ghi trực tiếp trên index `siem-alerts` và `siem-rules`. Tắt Backend bật lại vẫn giữ nguyên 100% trạng thái.

### TUẦN 2 / 5 (15 Giờ): Xây dựng Correlation Engine (Ngưỡng & Chuỗi sự kiện) & Quản lý Luật Động trên Website
- **Phiên 2.1 (6 giờ) – Phát triển Detection & Correlation Engine 3 cấp độ:** Cấp 1 (`Single`), Cấp 2 (`Threshold`: đếm số sự kiện theo `group_by` trong `window_seconds`), Cấp 3 (`Sequence`: chuỗi thất bại nối tiếp bởi thành công), kèm cơ chế chống trùng lặp cảnh báo (Alert Deduplication).
- **Phiên 2.2 (5 giờ) – Thiết lập Bộ 8 Detection & Correlation Rules cho Host/Auth:**
  1. `RULE-001`: SSH Single Failed Login (`Low`)
  2. `RULE-002`: SSH Brute-Force Attack ($\ge 5$ lần sai trong 120s cùng IP – `High`)
  3. `RULE-003`: SSH Compromise After Brute-Force ($\ge 3$ lần sai $\rightarrow$ 1 lần đúng trong 300s – `Critical`)
  4. `RULE-004`: Sudo Root Command Execution (`Medium`)
  5. `RULE-005`: Sudo Authentication Failure / Unauthorized Attempt (`High`)
  6. `RULE-006`: Sensitive File Access (`/etc/shadow`, `/etc/sudoers` qua sudo – `Critical`)
  7. `RULE-007`: System Account / Password Modification (`useradd`, `usermod`, `passwd` – `Critical`)
  8. `RULE-008`: Critical Security Service Stopped (`ssh`, `ufw`, `filebeat` dừng – `High`)
- **Phiên 2.3 (4 giờ) – Nâng cấp Giao diện Quản lý Detection Rules trên React:** Thêm Modal tạo mới / chỉnh sửa ngưỡng Rule (`threshold_count`, `window_seconds`, `severity`) trực tiếp trên Website.

### TUẦN 3 / 5 (15 Giờ): Mở rộng Giám sát An ninh Mạng (UFW Firewall + Suricata IDS) & Nâng cấp Network Analytics
- **Phiên 3.1 (5 giờ) – Tích hợp UFW Firewall Log trên `network-lab` & Viết UFW Parser:** Bật UFW logging (`/var/log/ufw.log`), cấu hình Filebeat thu thập và viết hàm `parse_ufw_log()` tách `BLOCK`/`ALLOW`, `TCP`/`UDP`/`ICMP`, `SRC`/`DST IP`, `SPT`/`DPT`.
- **Phiên 3.2 (5 giờ) – Tích hợp Suricata IDS nhẹ trên `network-lab` & Viết EVE JSON Parser:** Cài Suricata lắng nghe card `192.168.56.20`, đọc `/var/log/suricata/eve.json` và bổ sung 2 luật mạng: `RULE-009` (*Firewall Port Scan Detected*: $\ge 10$ cổng bị UFW BLOCK từ 1 IP trong 60s – `High`) và `RULE-010` (*Suricata IDS Network Intrusion Alert* – `Critical`).
- **Phiên 3.3 (5 giờ) – Nâng cấp toàn diện Trang 4. Network Analytics:** Thống kê tỉ lệ `BLOCK` vs `ALLOW`, phân bố giao thức (`TCP`/`UDP`/`ICMP`), Top Cổng Đích bị rà quét (`Dest Port`), Top IP Nguồn bị chặn.

### TUẦN 4 / 5 (15 Giờ): Nâng cấp Giao diện SOC Chuyên nghiệp (Biểu đồ, Attack Timeline, Điều tra Sự cố & JWT Auth)
- **Phiên 4.1 (5 giờ) – Trực quan hóa Biểu đồ Thời gian thực & Bộ lọc Thời gian:** Biểu đồ xu hướng Events/Alerts theo giờ, bộ chọn khoảng thời gian (`15m`, `1h`, `24h`, `7d`) và nút Auto-refresh mỗi 10 giây.
- **Phiên 4.2 (5 giờ) – Xây dựng Luồng Điều tra Sự cố (Attack Timeline & Analyst Notes):** Hiển thị sơ đồ chuỗi thời gian tấn công khi mở 1 Alert Correlation, cho phép Analyst thêm ghi chú điều tra và xuất báo cáo sự cố ra JSON/CSV.
- **Phiên 4.3 (5 giờ) – Tích hợp Đăng nhập Quản trị (JWT Auth) & Giám sát Tài nguyên Hệ thống:** Màn hình Login SOC Analyst và hiển thị thông số CPU/RAM/Disk cùng trạng thái Background SIEM Worker trên trang System Monitoring.

### TUẦN 5 / 5 (15 Giờ): Kiểm thử 5 Kịch bản Tấn công Thực nghiệm, Đo đạc Hiệu năng & Đóng gói Tự động
- **Phiên 5.1 (6 giờ) – Thực thi & Ghi nhận Bằng chứng cho 5 Kịch bản Tấn công trong Lab:** (1) Nmap Port Scan; (2) SSH Brute-Force; (3) Xâm nhập thành công sau Brute-Force; (4) Leo thang đặc quyền đọc `/etc/shadow`; (5) Tạo tài khoản hậu môn / Dừng dịch vụ.
- **Phiên 5.2 (5 giờ) – Đo đạc Số liệu Hiệu năng, Độ trễ & Viết Unit Tests (`pytest`):** Đo Ingestion Latency, Detection Latency, CPU/RAM của 2 VM và chạy `pytest` cho Parser/API.
- **Phiên 5.3 (4 giờ) – Đóng gói Script Khởi chạy 1-Click (`start_siem.ps1`) & Kiểm thử Chịu lỗi.**

### TUẦN 6 / 6 – TUẦN CUỐI (15 Giờ): Hoàn thiện Quyển Báo cáo Đồ án 5 Chương, Slide & Bảo vệ
- **Phiên 6.1 (8 giờ):** Biên soạn quyển Báo cáo Đồ án tổng kết (5 Chương chuẩn học thuật).
- **Phiên 6.2 (4 giờ):** Thiết kế bộ Slide thuyết trình bảo vệ (15–18 slides).
- **Phiên 6.3 (3 giờ):** Tổng duyệt Demo trực tiếp End-to-End và bộ câu hỏi phản biện Hội đồng.
