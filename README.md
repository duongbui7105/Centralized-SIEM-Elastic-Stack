# Centralized SIEM & Network Security Monitoring System (v2.0)

Hệ thống **SIEM (Security Information and Event Management) tập trung và Giám sát An ninh Mạng đa nguồn** xây dựng trên nền tảng **Elastic Stack (Elasticsearch 8.17.0, Filebeat 8.17.0)**, **Suricata IDS 7.0.3**, **UFW Firewall**, **Python Core SIEM Engine**, **FastAPI Backend** và giao diện điều hành **React + Ant Design SOC Dashboard**.

---

## 1. Kiến trúc Tổng thể & Phòng thủ Đa lớp

```text
+--------------------------------------------------------------------------------------------+
|                              MẠNG HOST-ONLY (192.168.56.0/24)                              |
|                                                                                            |
|  +----------------------------+     Filebeat 8.17.0     +-------------------------------+  |
|  |        network-lab         | ----------------------> |          siem-server          |  |
|  | Ubuntu 24.04 (enp0s8)      |  1. /var/log/auth.log   | Ubuntu 24.04                  |  |
|  | IP: 192.168.56.20          |  2. /var/log/syslog     | IP: 192.168.56.10:9200        |  |
|  |                            |  3. /var/log/ufw.log    |                               |  |
|  | (1) Suricata IDS AF_PACKET |  4. /var/log/suricata/  | Raw Tier : filebeat-*         |  |
|  | (2) UFW Firewall Netfilter |     eve.json            | SIEM Tier: siem-events-YYYY.MM|  |
|  | (3) OS: sshd/sudo/systemd  |                         |            siem-alerts        |  |
|  +----------------------------+                         |            siem-rules         |  |
|                                                         |            siem-state         |  |
|                                                         +---------------+---------------+  |
|                                                                         |                  |
|                                                             HTTP Pool   | (Keep-Alive)     |
|                                                                         v                  |
|  +--------------------------------------------------------------------------------------+  |
|  |                            WINDOWS HOST (192.168.56.1)                               |  |
|  |                                                                                      |  |
|  |  +---------------------------------------+      +---------------------------------+  |  |
|  |  | FastAPI Backend + Core SIEM (:8000)   | <--- | React + Ant Design SOC (:5173)  |  |  |
|  |  | - Background Worker (5s, search_after)| ---> | - 6 Phân hệ + Time-Series Charts|  |  |
|  |  | - Multi-source Parser & ECS Normalizer| JSON | - Time Range + Auto-refresh 10s |  |  |
|  |  | - 3-tier Correlation + Deduplication  |      | - Analyst Notes + CSV/JSON Export|  |  |
|  |  | - Live Host & ES Node Resource Metrics|      | - Rule CRUD Modal & Timeline    |  |  |
|  |  +---------------------------------------+      +---------------------------------+  |  |
|  +--------------------------------------------------------------------------------------+  |
+--------------------------------------------------------------------------------------------+
```

* **Nguyên tắc bảo mật kiến trúc:** React Frontend tuyệt đối **không** gọi trực tiếp tới Elasticsearch `:9200`. Toàn bộ truy vấn, phân tích và thao tác cập nhật đều đi qua **FastAPI Backend (`:8000`)**.
* **100% dữ liệu thực tế:** Không hardcode số liệu giả lập; mọi sự kiện và cảnh báo đều liên kết ngược `raw_doc_id` về bản ghi gốc `filebeat-*`.

---

## 2. Sáu Phân hệ SOC Dashboard

1. **Overview Dashboard:** KPI tổng quan (Events sạch, Alerts, SSH Accepted, Sudo), biểu đồ xu hướng **Events Over Time** & **Alerts Over Time**, phân bố Severity và thanh tỷ lệ nguồn log.
2. **Security Events:** Tra cứu phân trang chuẩn ECS, lọc từ khóa / nguồn log / khung thời gian (`15m`, `1h`, `6h`, `24h`, `7d`, `all`), Drawer đối chiếu song song **Normalized ECS ↔ Raw JSON gốc (`_source`)**.
3. **Security Alerts:** Lọc theo `Severity`/`Status`/thời gian, đổi trạng thái điều tra lưu bền vững (`New → Investigating → Resolved / False Positive`), **Analyst Investigation Notes** (lưu mảng `nested`), xuất báo cáo **`CSV` (UTF-8 BOM) / `JSON`** (toàn danh sách hoặc từng sự cố), và sơ đồ **`<Timeline>`** chuỗi tấn công.
4. **Network Analytics (NSM đa nguồn):** Kết hợp **SSH + UFW Firewall + Suricata IDS** với 4 thẻ KPI mạng, biểu đồ lưu lượng theo thời gian, Top Cổng Đích (tự ánh xạ dịch vụ), Phân bố Giao thức, Top IP nguồn, Top Chữ ký Suricata IDS và Nhật ký kết nối đa nguồn.
5. **Detection Rules:** Quản lý đầy đủ **10 Built-in Rules** (`RULE-001` → `RULE-010`) + **Custom Rules động** qua `RuleModal` (Bật/Tắt, Tạo mới, Sửa ngưỡng không cần restart Backend, khóa chống xóa nhầm 10 luật mặc định).
6. **System Monitoring:** Đồng hồ trực quan **CPU / RAM / JVM Heap / Disk** thực tế của `siem-server` và `SOC Backend Host`, đối chiếu số lượng `Raw Docs` vs `Normalized Events` vs `Persisted Alerts`, sức khỏe Filebeat và chu kỳ `SIEMBackgroundWorker`.

---

## 3. Bộ 10 Detection & Correlation Rules Mặc định (`siem-rules`)

| Mã Rule | Tên Luật | Cấp độ | Điều kiện / Ngưỡng chính | Severity |
| :--- | :--- | :---: | :--- | :---: |
| `RULE-001` | SSH Single Failed Login Attempt | `single` | `sshd` + `ssh_login` + `failure` | `Low` |
| `RULE-002` | SSH Brute-Force Attack | `threshold` | `≥ 5` lần sai SSH cùng `source_ip` / `120s` | `High` |
| `RULE-003` | SSH Compromise Following Brute-Force | `sequence` | `≥ 3` sai → `1` đúng SSH cùng `source_ip` / `300s` | `Critical` |
| `RULE-004` | SSH Remote Login Accepted | `single` | `sshd` + `ssh_login` + `success` | `Low` |
| `RULE-005` | Root Privilege Escalation via Sudo | `single` | `sudo` + `sudo_command` | `Medium` |
| `RULE-006` | Sensitive Credential File Access via Sudo | `single` | `sudo` truy cập `/etc/shadow`, `/etc/sudoers`, `/etc/passwd` | `Critical` |
| `RULE-007` | Direct System Account / Password Modification | `single` | `event_category == 'account_management'` | `Critical` |
| `RULE-008` | Critical Security/System Service Stopped | `single` | Dừng `ssh`, `ufw`, `filebeat`, `suricata` | `High` |
| `RULE-009` | Firewall Port Scan / Multi-Port Probe | `threshold` | `≥ 10` lần `ufw_block` cùng `source_ip` / `60s` | `High` |
| `RULE-010` | Suricata IDS Network Intrusion / Recon Alert | `single` | `log_group == 'suricata'` + `suricata_alert` | `Critical` |

---

## 4. Số liệu Đo đạc Thực tế từ Hệ thống Lab

*(Trích từ [performance_report.md](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/test-cases/performance_report.md), đo lúc `2026-12-28T17:43:54Z`)*

| Chỉ số | Giá trị thực tế |
| :--- | :--- |
| **Raw Documents (`filebeat-*`) → Normalized (`siem-events-*`)** | `35,017` → `30,830` (chênh lệch lọc nhiễu: `4,187` docs / `11.96%`) |
| **Phân bố theo nguồn log (`log_group`)** | `syslog`: `27,405` · `suricata`: `2,232` · `auth`: `1,131` · `ufw`: `62` |
| **Tổng Security Alerts bền vững (`siem-alerts`)** | `152` (`single`: `147`, `threshold`: `4`, `sequence`: `1`) |
| **`ingestion_lag_ms` (luồng trực tuyến ≤ 60s, n=15,639)** | Trung bình `5,847.9 ms` · Trung vị P50 `5,744.8 ms` · P95 `13,309.8 ms` |
| **`detection_lag_ms` (luồng trực tuyến ≤ 120s, n=60)** | Trung bình `12,615.5 ms` · Trung vị P50 `13,335.5 ms` · P95 `18,310.4 ms` |
| **Tốc độ truy vấn ES (trung bình 5 lần)** | Overview `50.0 ms` · Network 8-Aggs `47.78 ms` · Events `18.13 ms` · Alerts `18.81 ms` |
| **Tài nguyên `siem-server` (`.56.10`)** | CPU `2%` · RAM `2.26/3.82 GB (59%)` · JVM Heap `211.7/1024 MB (20%)` · Disk `18.7%` |

---

## 5. Cấu trúc Thư mục Dự án

```text
SIEM-Project/
├── backend/
│   ├── app/
│   │   ├── api/routes.py               # REST API endpoints (/api/*)
│   │   ├── core/
│   │   │   ├── config.py               # Cấu hình biến môi trường (.env)
│   │   │   └── time_utils.py           # Bộ lọc khung thời gian toàn cục
│   │   ├── schemas/rule_schema.py      # Pydantic validation cho Rule CRUD
│   │   ├── services/
│   │   │   ├── es_service.py           # HTTP Keep-Alive Pool tự hồi phục + _bulk NDJSON
│   │   │   ├── index_init.py           # Khởi tạo lũy đẳng 4 Indices + 10 Rules
│   │   │   ├── event_service.py        # Truy vấn Events & nối Raw JSON gốc
│   │   │   ├── alert_service.py        # Alerts, Analyst Notes & Export CSV (UTF-8 BOM)
│   │   │   ├── rule_service.py         # CRUD Rules & khóa bảo vệ 10 Built-in Rules
│   │   │   └── metrics_service.py      # Thu thập CPU/RAM/JVM/Disk thực tế
│   │   ├── siem/
│   │   │   ├── mappings.py             # ECS Index Template & explicit mappings
│   │   │   ├── parser.py               # Parser đa nguồn (auth, syslog, ufw, suricata)
│   │   │   ├── normalizer.py           # Lọc nhiễu, kiểm định IP, tính ingestion_lag_ms
│   │   │   ├── default_rules.py        # 10 Built-in Rules (RULE-001 -> RULE-010)
│   │   │   ├── detection_engine.py     # Đánh giá Single-Event Rules (_bulk create)
│   │   │   ├── correlation_engine.py   # Threshold & Sequence A->B + Deduplication
│   │   │   └── worker.py               # Background SIEM Worker (5s, search_after)
│   │   └── main.py                     # FastAPI entrypoint & CORS
│   ├── scripts/
│   │   └── collect_performance_metrics.py  # Script đo Benchmark thật từ ES
│   ├── tests/
│   │   ├── test_parser_and_normalizer.py
│   │   ├── test_detection_and_correlation.py
│   │   └── test_week4_core.py
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── Charts.jsx              # TimeSeriesBarChart, HorizontalBarList, ResourceGauge
│       │   └── RuleModal.jsx           # Form CRUD Rule động theo 3 cấp độ
│       ├── services/api.js             # HTTP Client & Download CSV/JSON
│       ├── App.jsx                     # Giao diện 6 phân hệ SOC Dashboard
│       └── main.jsx
├── infrastructure/
│   ├── network-lab/
│   │   ├── filebeat.yml                # Đồng bộ cấu hình thu thập 4 nguồn log
│   │   └── suricata.rules              # 6 chữ ký NSM tùy chỉnh (SID 1000001-1000006)
│   └── siem-server/docker-compose.yml
├── scripts/
│   └── run_lab_network_test.ps1        # Script kiểm thử Ping + 11 cổng TCP an toàn
├── docs/
│   ├── data-quality/                   # Báo cáo kiểm định chất lượng dữ liệu gốc
│   ├── test-cases/
│   │   ├── attack_scenarios.md         # Hồ sơ 5 kịch bản tấn công + Fault Tolerance
│   │   ├── performance_report.md       # Báo cáo định lượng Benchmark thực tế
│   │   └── benchmark_metrics_latest.json
│   ├── Huong_Dan_Demo_Thay_Huong_Dan.md
│   └── Ke_Hoach_Chi_Tiet_5_Tuan_va_Pipeline_SIEM.md
├── start_siem.ps1                      # Khởi động 1 chạm (Backend + Frontend + Mở Web)
├── stop_siem.ps1                       # Dừng nhanh dịch vụ cổng 8000 / 5173
└── README.md
```

---

## 6. Hướng dẫn Khởi chạy 1 Chạm, Kiểm thử & Tài liệu

### A. Khởi chạy nhanh (sau khi bật 2 máy ảo `siem-server` & `network-lab`)
```powershell
cd "$HOME\SIEM-Project"
.\start_siem.ps1
```
* Truy cập SOC Dashboard: **`http://127.0.0.1:5173`** · Swagger API: **`http://127.0.0.1:8000/docs`**
* Dừng nhanh khi kết thúc: **`.\stop_siem.ps1`** (sau đó chạy `sudo shutdown -h now` trong 2 VM Ubuntu).

### B. Chạy Bộ Kiểm thử Tự động, Kiểm thử Mạng Lab & Benchmark
```powershell
# 1. Chạy toàn bộ Unit Tests (không cần bật máy ảo)
cd "$HOME\SIEM-Project\backend"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# 2. Chạy đo đạc Benchmark thực tế (yêu cầu siem-server đang bật)
.\.venv\Scripts\python.exe scripts\collect_performance_metrics.py

# 3. Chạy kiểm thử trinh sát & quét 11 cổng trong Lab nội bộ
cd "$HOME\SIEM-Project"
.\scripts\run_lab_network_test.ps1 -TargetIp 192.168.56.20
```

### C. Tài liệu quan trọng đi kèm
* [Huong_Dan_Demo_Thay_Huong_Dan.md](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/Huong_Dan_Demo_Thay_Huong_Dan.md) — Kịch bản demo 5 màn & 7 câu hỏi phản biện
* [attack_scenarios.md](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/test-cases/attack_scenarios.md) — Hồ sơ 5 kịch bản tấn công chuẩn hóa & chịu lỗi
* [performance_report.md](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/test-cases/performance_report.md) — Báo cáo định lượng hiệu năng thực tế
