# Centralized SIEM & Network Security Monitoring System

Hệ thống **SIEM (Security Information and Event Management) tập trung và Giám sát An ninh Mạng đa nguồn** xây dựng trên nền tảng **Elastic Stack (Elasticsearch 8.17.0, Filebeat 8.17.0)**, **Suricata IDS 7.0.3**, **UFW Firewall**, **Python Core SIEM Engine**, **FastAPI Backend** và giao diện điều hành **React + Ant Design SOC Dashboard**.

---

## 1. Kiến trúc Tổng thể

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

* **Bảo mật luồng truy vấn:** React Frontend không kết nối trực tiếp tới Elasticsearch `:9200`; toàn bộ yêu cầu đều đi qua **FastAPI Backend (`:8000`)**.
* **Kho lưu trữ 2 tầng:** Giữ nguyên dữ liệu gốc bất biến ở `filebeat-*` và tách sang 4 index chuẩn hóa ECS (`siem-events-YYYY.MM`, `siem-alerts`, `siem-rules`, `siem-state`). Mọi sự kiện đều giữ `raw_doc_id` trỏ ngược về bản ghi gốc để đối chiếu điều tra.

---

## 2. Tính năng Chính & Bộ 10 Luật Phát hiện Mặc định

### Sáu phân hệ SOC Dashboard (`http://127.0.0.1:5173`)
1. **Overview Dashboard:** KPI tổng quan, biểu đồ xu hướng **Events Over Time** / **Alerts Over Time**, phân bố Severity và tỷ lệ nguồn log.
2. **Security Events:** Tra cứu phân trang chuẩn ECS, lọc từ khóa / nguồn log / khung thời gian (`15m`, `1h`, `6h`, `24h`, `7d`, `all`), Drawer đối chiếu song song **Normalized ECS ↔ Raw JSON (`_source`)**.
3. **Security Alerts:** Lọc theo `Severity`/`Status`/thời gian, đổi trạng thái điều tra bền vững (`New → Investigating → Resolved / False Positive`), **Analyst Investigation Notes** (`nested`), xuất báo cáo **`CSV` (UTF-8 BOM) / `JSON`**, và sơ đồ **`<Timeline>`** chuỗi tấn công.
4. **Network Analytics (NSM):** Tổng hợp **SSH + UFW Firewall + Suricata IDS** với 4 KPI mạng, biểu đồ lưu lượng theo thời gian, Top Cổng Đích (tự ánh xạ dịch vụ), Phân bố Giao thức, Top IP nguồn, Top Chữ ký Suricata IDS và Nhật ký kết nối đa nguồn.
5. **Detection Rules:** Quản lý 10 Built-in Rules và Custom Rules động qua `RuleModal` (bật/tắt, tạo mới, sửa ngưỡng có hiệu lực ngay trong chu kỳ 5 giây tiếp theo mà không cần restart Backend; khóa chống xóa nhầm 10 luật mặc định).
6. **System Monitoring:** Đồng hồ **CPU / RAM / JVM Heap / Disk** thực tế của `siem-server` và `Windows Host`, đối chiếu số lượng `Raw Docs` / `Normalized Events` / `Persisted Alerts`, trạng thái Filebeat và `SIEMBackgroundWorker`.

### Bộ 10 Built-in Detection & Correlation Rules (`siem-rules`)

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

## 3. Cấu trúc Thư mục Dự án

```text
SIEM-Project/
├── backend/
│   ├── app/
│   │   ├── api/routes.py                 # REST API endpoints (/api/*)
│   │   ├── core/
│   │   │   ├── config.py                 # Cấu hình biến môi trường (.env)
│   │   │   └── time_utils.py             # Bộ lọc khung thời gian toàn cục
│   │   ├── schemas/rule_schema.py        # Pydantic validation cho Rule CRUD
│   │   ├── services/
│   │   │   ├── es_service.py             # HTTP Keep-Alive Pool tự hồi phục + _bulk NDJSON
│   │   │   ├── index_init.py             # Khởi tạo lũy đẳng 4 Indices + 10 Rules
│   │   │   ├── event_service.py          # Truy vấn Events & nối Raw JSON gốc
│   │   │   ├── alert_service.py          # Alerts, Analyst Notes & Export CSV (UTF-8 BOM)
│   │   │   ├── rule_service.py           # CRUD Rules & khóa bảo vệ 10 Built-in Rules
│   │   │   └── metrics_service.py        # Thu thập CPU/RAM/JVM/Disk thực tế
│   │   ├── siem/
│   │   │   ├── mappings.py               # ECS Index Template & explicit mappings
│   │   │   ├── parser.py                 # Parser đa nguồn (auth, syslog, ufw, suricata)
│   │   │   ├── normalizer.py             # Lọc nhiễu, kiểm định IP, tính ingestion_lag_ms
│   │   │   ├── default_rules.py          # 10 Built-in Rules (RULE-001 -> RULE-010)
│   │   │   ├── detection_engine.py       # Đánh giá Single-Event Rules (_bulk create)
│   │   │   ├── correlation_engine.py     # Threshold & Sequence A->B + Deduplication
│   │   │   └── worker.py                 # Background SIEM Worker (5s, search_after)
│   │   └── main.py                       # FastAPI entrypoint & CORS
│   ├── tests/
│   │   ├── test_parser_and_normalizer.py
│   │   ├── test_detection_and_correlation.py
│   │   └── test_api_and_services.py
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Charts.jsx                # TimeSeriesBarChart, HorizontalBarList, ResourceGauge
│   │   │   └── RuleModal.jsx             # Form CRUD Rule động theo 3 cấp độ
│   │   ├── services/api.js               # HTTP Client & Download CSV/JSON
│   │   ├── App.jsx                       # Giao diện 6 phân hệ SOC Dashboard
│   │   └── main.jsx
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── infrastructure/
│   ├── network-lab/
│   │   ├── filebeat.yml                  # Cấu hình thu thập 4 nguồn log
│   │   └── suricata.rules                # 6 chữ ký NSM tùy chỉnh (SID 1000001-1000006)
│   └── siem-server/
│       └── docker-compose.yml            # Docker Compose Elasticsearch (+ Kibana tùy chọn)
├── scripts/
│   ├── benchmark_es.py                   # Đo độ trễ & tốc độ truy vấn Elasticsearch thực tế
│   └── run_lab_network_test.ps1          # Kiểm thử Ping + 11 cổng TCP trong Lab nội bộ
├── start_siem.ps1                        # Khởi động 1 chạm Backend + Frontend + Mở Web
├── stop_siem.ps1                         # Dừng nhanh dịch vụ cổng 8000 / 5173
├── .gitignore
└── README.md
```

---

## 4. Hướng dẫn Cài đặt từ Đầu

### Yêu cầu môi trường
* **Máy ảo Lab (VirtualBox – Host-only `192.168.56.0/24`):** 2 VM Ubuntu Server 24.04 (`siem-server` `192.168.56.10` và `network-lab` `192.168.56.20` với card mạng Host-only `enp0s8`).
* **Máy Windows Host (`192.168.56.1`):** Python 3.12+, Node.js 20+ và npm.

### 4.1. Cài đặt Hạ tầng Máy ảo (`infrastructure/`)

**Trên `siem-server` (`192.168.56.10`):**
Sao chép `infrastructure/siem-server/docker-compose.yml` lên máy ảo và khởi chạy Elasticsearch (có thể bỏ qua Kibana để tiết kiệm RAM):
```bash
docker compose up -d elasticsearch
curl http://192.168.56.10:9200/_cluster/health?pretty
```

**Trên `network-lab` (`192.168.56.20`):**
1. Chống ghi trùng log UFW sang `/var/log/syslog` và kích hoạt tường lửa UFW:
   ```bash
   sudo cp /etc/rsyslog.d/20-ufw.conf /etc/rsyslog.d/20-ufw.conf.bak
   sudo sed -i 's/^#& stop$/\& stop/' /etc/rsyslog.d/20-ufw.conf
   sudo systemctl restart rsyslog

   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw allow log 22/tcp comment 'Allow and log new SSH connections'
   sudo ufw logging low
   sudo ufw --force enable
   ```
2. Cài đặt Suricata IDS lắng nghe trên card `enp0s8` và nạp bộ 6 luật `infrastructure/network-lab/suricata.rules` vào `/var/lib/suricata/rules/suricata.rules`:
   ```bash
   sudo apt update && sudo apt install -y suricata
   sudo cp suricata.rules /var/lib/suricata/rules/suricata.rules
   sudo suricata -T -c /etc/suricata/suricata.yaml
   sudo systemctl enable --now suricata
   ```
3. Đồng bộ `infrastructure/network-lab/filebeat.yml` vào `/etc/filebeat/filebeat.yml`:
   ```bash
   sudo cp /etc/filebeat/filebeat.yml /etc/filebeat/filebeat.yml.bak
   sudo cp filebeat.yml /etc/filebeat/filebeat.yml
   sudo filebeat test config
   sudo systemctl enable --now filebeat
   ```

### 4.2. Cài đặt Backend (`backend/`)
```powershell
cd "$HOME\SIEM-Project\backend"
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
Copy-Item .env.example .env
```
Mở `backend\.env` và chỉnh `ES_URL=http://192.168.56.10:9200` (cùng `ES_USER`/`ES_PASSWORD` nếu bật xác thực Elasticsearch).

### 4.3. Cài đặt Frontend (`frontend/`)
```powershell
cd "$HOME\SIEM-Project\frontend"
npm install
```

---

## 5. Hướng dẫn Vận hành & Kiểm thử

### Khởi chạy & Dừng nhanh 1 chạm
```powershell
# Khởi động (tự kiểm tra 2 VM, dọn cổng cũ 8000/5173, bật Backend + Frontend và mở trình duyệt)
cd "$HOME\SIEM-Project"
.\start_siem.ps1

# Dừng nhanh dịch vụ trên Windows Host
.\stop_siem.ps1
```
* **SOC Dashboard:** `http://127.0.0.1:5173`
* **FastAPI Swagger UI:** `http://127.0.0.1:8000/docs`
* **Health Check API:** `http://127.0.0.1:8000/api/system/health`
* Khi tắt Lab, chạy `sudo shutdown -h now` bên trong 2 máy ảo Ubuntu.

### Khởi chạy thủ công (tùy chọn)
```powershell
# Cửa sổ 1 - Backend
cd "$HOME\SIEM-Project\backend"
.\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Cửa sổ 2 - Frontend
cd "$HOME\SIEM-Project\frontend"
npm run dev
```

### Kiểm thử & Đo hiệu năng
```powershell
# 1. Chạy toàn bộ Unit Tests (không cần bật máy ảo)
cd "$HOME\SIEM-Project"
.\backend\.venv\Scripts\python.exe -m unittest discover -s backend\tests -v

# 2. Kiểm thử lưu lượng trinh sát & 11 cổng TCP trong Lab nội bộ (192.168.56.x)
.\scripts\run_lab_network_test.ps1 -TargetIp 192.168.56.20

# 3. Đo độ trễ & tốc độ truy vấn thực tế từ Elasticsearch (tùy chọn thêm --out metrics.json)
.\backend\.venv\Scripts\python.exe scripts\benchmark_es.py
```
