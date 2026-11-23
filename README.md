# 🛡️ Centralized SIEM & Network Security Monitoring System

Hệ thống **SIEM (Security Information and Event Management) tập trung và Giám sát An ninh Mạng** được thiết kế và xây dựng trên nền tảng **Elastic Stack (Elasticsearch 8.17.0, Filebeat)** kết hợp với **Python Core SIEM**, **FastAPI Backend** và giao diện điều hành an ninh **React + Ant Design (SOC Dashboard)**.

Dự án thu thập, chuẩn hóa và phân tích dữ liệu nhật ký (log) thực tế theo thời gian thực từ máy trạm/máy chủ Linux trong môi trường Lab, tự động bóc tách trường dữ liệu theo định hướng **Elastic Common Schema (ECS)**, phát hiện các hành vi đáng ngờ thông qua bộ luật (Detection Rules) và quản lý vòng đời cảnh báo bảo mật (Security Alerts).

---

## 1. Kiến trúc Hệ thống & Hạ tầng Triển khai

```
+-----------------------------------------------------------------------------------+
|                              MẠNG HOST-ONLY (192.168.56.0/24)                     |
|                                                                                   |
|  +-----------------------+      Filebeat 8.17.0       +------------------------+  |
|  |     network-lab       | -------------------------> |      siem-server       |  |
|  | Ubuntu Server 24.04.5 |   /var/log/auth.log        | Ubuntu Server 24.04.5  |  |
|  | IP: 192.168.56.20     |   /var/log/syslog          | IP: 192.168.56.10      |  |
|  +-----------------------+                            | Elasticsearch :9200    |  |
|                                                       | Kibana        :5601    |  |
|                                                       +-----------+------------+  |
|                                                                   |               |
|                                                        REST API   | (HTTP)        |
|                                                                   v               |
|  +-----------------------------------------------------------------------------+  |
|  |                         WINDOWS HOST (192.168.56.1)                         |  |
|  |                                                                             |  |
|  |  +-----------------------------------+      +----------------------------+  |  |
|  |  |   FastAPI Backend + Core SIEM     | <--- |  React + Ant Design UI     |  |  |
|  |  |   http://127.0.0.1:8000           | ---> |  http://127.0.0.1:5173     |  |  |
|  |  |   (Parser, Normalizer, Rules API) | JSON |  (6 Phân hệ SOC Dashboard) |  |  |
|  |  +-----------------------------------+      +----------------------------+  |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

* **Nguyên tắc bảo mật kiến trúc:** Giao diện React Frontend tuyệt đối không kết nối trực tiếp tới Elasticsearch. Mọi truy vấn tìm kiếm, thống kê và cập nhật trạng thái cảnh báo đều đi qua lớp trung gian **FastAPI Backend**, nơi quản lý cấu hình kết nối thông qua biến môi trường (`.env`).

---

## 2. Các Phân hệ Chức năng Chính trên Website SIEM

1. **Overview Dashboard (Tổng quan An ninh):**
   * Thống kê tổng số sự kiện (Events) theo thời gian thực (tự động lọc bỏ log nhiễu tự sinh của tiến trình `filebeat`).
   * Thống kê tổng số cảnh báo (Security Alerts), số phiên đăng nhập SSH thành công và các lệnh thực thi quyền quản trị (`sudo`).
   * Phân bố cảnh báo theo 4 mức độ nghiêm trọng (`Critical`, `High`, `Medium`, `Low`) và phân bố bản ghi theo nguồn thu thập (`/var/log/auth.log`, `/var/log/syslog`).
2. **Security Events (Khám phá & Tra cứu Nhật ký):**
   * Tìm kiếm toàn văn (Full-text search) theo từ khóa, lọc theo nguồn log và công tắc ẩn/hiện nhiễu Filebeat.
   * Bóc tách trực quan các trường quan trọng: Thời gian sự kiện gốc (`timestamp`), Thời điểm tiếp nhận (`ingested_at`), Host/IP, Tiến trình (`process.name`, `PID`), Tài khoản (`user.name`), IP nguồn (`source.ip`).
   * Khung xem chi tiết (Drawer) đối chiếu song song **Dữ liệu đã chuẩn hóa (Normalized / ECS)** và **Raw JSON (`_source`)** gốc từ Elasticsearch.
3. **Security Alerts (Quản lý Cảnh báo Bảo mật):**
   * Tự động đối sánh dữ liệu log thật với các Detection Rules đang kích hoạt để sinh cảnh báo.
   * Hỗ trợ lọc theo mức độ nghiêm trọng (`Severity`), trạng thái xử lý và cho phép Analyst cập nhật vòng đời cảnh báo: `New` $\rightarrow$ `Investigating` $\rightarrow$ `Resolved` / `False Positive`.
4. **Network Analytics (Phân tích Hoạt động Mạng):**
   * Trích xuất và thống kê Top IP nguồn kết nối SSH, Top tài khoản truy cập qua mạng và danh sách chi tiết các phiên kết nối (`Source IP:Port` $\rightarrow$ `Dest IP:22`).
5. **Detection Rules (Quản lý Luật Phát hiện):**
   * Hiển thị danh sách các luật phát hiện bảo mật (SSH Brute-Force / Failed Login, SSH Remote Login Accepted, Root Privilege Escalation via Sudo, Direct Password Change).
   * Thống kê số lượng bản ghi khớp thực tế của từng luật và hỗ trợ Bật/Tắt (`Enable/Disable`) luật tức thời.
6. **System Monitoring (Giám sát Trạng thái Hệ thống):**
   * Theo dõi sức khỏe trực tiếp của cụm Elasticsearch (`cluster_status`, số lượng shards, tổng số raw documents), trạng thái Filebeat Collector trên `network-lab` (thời điểm gửi bản ghi mới nhất) và dịch vụ FastAPI Backend.

---

## 3. Cấu trúc Thư mục Dự án

```text
SIEM-Project/
├── backend/                        # FastAPI Backend & Core SIEM Parser
│   ├── app/
│   │   ├── api/
│   │   │   └── routes.py           # Các REST API endpoints (/api/*)
│   │   ├── core/
│   │   │   └── config.py           # Đọc cấu hình từ file .env
│   │   ├── services/
│   │   │   └── es_service.py       # Kết nối bất đồng bộ tới Elasticsearch
│   │   ├── siem/
│   │   │   └── parser.py           # Regex Parser & ECS Normalizer cho Syslog/Auth.log
│   │   └── main.py                 # Khởi tạo ứng dụng FastAPI & CORS
│   ├── .env                        # Biến môi trường (Không đẩy lên Git)
│   └── requirements.txt            # Danh sách thư viện Python
├── frontend/                       # Giao diện Website SIEM (React + Vite + Ant Design)
│   ├── src/
│   │   ├── services/
│   │   │   └── api.js              # HTTP Client gọi tới FastAPI Backend
│   │   ├── App.jsx                 # Giao diện 6 phân hệ SOC Dashboard
│   │   └── main.jsx                # Điểm nhập ứng dụng React
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── docs/                           # Tài liệu thiết kế, truy vấn mẫu & báo cáo chất lượng dữ liệu
│   └── data-quality/
│       ├── data_quality_report.md
│       ├── raw_samples_01.json
│       └── queries/
└── README.md
```

---

## 4. Hướng dẫn Khởi chạy Hệ thống (Quick Start Guide)

### Bước 0: Đảm bảo 2 máy ảo trong Lab đang hoạt động
1. Khởi động máy ảo **`siem-server`** (`192.168.56.10`) và **`network-lab`** (`192.168.56.20`) trên VirtualBox.
2. Kiểm tra nhanh trên `siem-server` đảm bảo container Elasticsearch đang chạy:
   ```bash
   docker ps
   ```
3. Kiểm tra nhanh trên `network-lab` đảm bảo dịch vụ thu thập log Filebeat đang chạy:
   ```bash
   systemctl is-active filebeat
   ```

---

### Bước 1: Khởi chạy FastAPI Backend (Trên Windows Host)

Mở **Windows PowerShell (Cửa sổ 1)** và thực hiện:

```powershell
# 1. Di chuyển vào thư mục backend
cd "$HOME\SIEM-Project\backend"

# 2. Tạo môi trường ảo Python (Chỉ cần chạy ở lần đầu tiên)
python -m venv .venv

# 3. Cài đặt các thư viện cần thiết (Chỉ cần chạy ở lần đầu hoặc khi cập nhật requirements.txt)
.\.venv\Scripts\pip install -r requirements.txt

# 4. Khởi động máy chủ FastAPI tại cổng 8000
.\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

* **Kiểm tra nhanh:**
  * Trạng thái hệ thống: Mở trình duyệt vào `http://127.0.0.1:8000/api/system/health`
  * Tài liệu API tự động (Swagger UI): Mở `http://127.0.0.1:8000/docs`

---

### Bước 2: Khởi chạy React Frontend Website (Trên Windows Host)

Giữ nguyên cửa sổ PowerShell 1 đang chạy Backend, mở **Windows PowerShell (Cửa sổ 2)** và thực hiện:

```powershell
# 1. Di chuyển vào thư mục frontend
cd "$HOME\SIEM-Project\frontend"

# 2. Cài đặt thư viện Node.js (Chỉ cần chạy ở lần đầu tiên)
npm install

# 3. Khởi chạy máy chủ giao diện phát triển (Vite Dev Server) tại cổng 5173
npm run dev
```

* **Truy cập Website SIEM:** Mở trình duyệt và vào địa chỉ:
  👉 **`http://127.0.0.1:5173`**

---

### Bước 3: Cách dừng hệ thống an toàn
1. Tại 2 cửa sổ PowerShell trên Windows Host: Nhấn tổ hợp phím **`Ctrl + C`** để dừng React Frontend và FastAPI Backend.
2. Trên 2 máy ảo Ubuntu (`network-lab` và `siem-server`), tắt máy an toàn bằng lệnh:
   ```bash
   sudo shutdown -h now
   ```
   *(Lưu ý: Hạn chế tắt ngang bằng nút Power Off của VirtualBox để tránh lỗi shard Elasticsearch hoặc trùng lặp offset của Filebeat).*
