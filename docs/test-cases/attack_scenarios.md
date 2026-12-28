# HỒ SƠ 5 KỊCH BẢN TẤN CÔNG CÓ KIỂM SOÁT & KIỂM THỬ CHỊU LỖI (LAB TEST CASES)

> **Phạm vi kiểm thử:** Chỉ thực hiện trong mạng nội bộ Host-Only `192.168.56.0/24` (`192.168.56.1` → `192.168.56.20`). Tuyệt đối không tác động ra bên ngoài hoặc bật cơ chế tự động chặn IP gây khóa quyền quản trị.  
> **Đối chiếu số liệu thực tế:** Lấy từ lần đo `2026-12-28T17:43:54Z` tại [benchmark_metrics_latest.json](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/test-cases/benchmark_metrics_latest.json) và [performance_report.md](file:///C:/Users/Rog%20Strix/SIEM-Project/docs/test-cases/performance_report.md).

---

## Bảng Tổng hợp Kết quả Khớp Luật Thực tế (`siem-alerts`)

| Mã Rule | Cấp độ | Severity | Số Alerts đang lưu | Kịch bản kiểm thử tương ứng |
| :--- | :---: | :---: | ---: | :--- |
| **`RULE-001`** | `single` | `Low` | `6` | Kịch bản 2 – SSH Failed Login |
| **`RULE-002`** | `threshold` | `High` | `1` | Kịch bản 2 – SSH Brute-Force (`≥ 5 / 120s`) |
| **`RULE-003`** | `sequence` | `Critical` | `1` | Kịch bản 3 – SSH Compromise (`≥ 3 sai → 1 đúng / 300s`) |
| **`RULE-004`** | `single` | `Low` | `15` | Kịch bản 3 – SSH Login Accepted |
| **`RULE-005`** | `single` | `Medium` | `98` | Kịch bản 4 – Root Privilege Escalation via Sudo |
| **`RULE-006`** | `single` | `Critical` | `0` *(xem ghi chú)* | Kịch bản 4 – Sensitive File Access (`/etc/shadow`) |
| **`RULE-007`** | `single` | `Critical` | `9` | Kịch bản 5 – Account / Password Modification |
| **`RULE-008`** | `single` | `High` | `14` | Kịch bản 5 – Critical Security Service Stopped |
| **`RULE-009`** | `threshold` | `High` | `3` | Kịch bản 1 – UFW Port Scan (`≥ 10 BLOCK / 60s`) |
| **`RULE-010`** | `single` | `Critical` | `5` | Kịch bản 1 – Suricata IDS Intrusion Alert |

> *Ghi chú `RULE-006`:* Hiện `siem-alerts` chưa phát sinh sự kiện đọc `/etc/shadow` thật trên dữ liệu đã lưu (tình trạng `0` là số liệu thật 100%, không giả lập). Đã kiểm chứng logic bóc tách `sudo_sensitive_access` bằng Unit Test tự động (`test_parser_and_normalizer.py`) và có thể kích hoạt trực tiếp khi demo bằng lệnh `sudo head -n 1 /etc/shadow` trên `network-lab`.

---

## Kịch bản 1: Trinh sát Mạng & Rà quét Nhiều Cổng (Network Recon & Port Scan)

* **Mục tiêu:** Kiểm chứng cơ chế phòng thủ đa lớp **Suricata IDS (`AF_PACKET`) → UFW Firewall (`netfilter`) → SIEM** và cơ chế gộp cảnh báo chống bão của `RULE-009`.
* **Thao tác thực hiện (trên Windows Host `192.168.56.1`):**
  ```powershell
  .\scripts\run_lab_network_test.ps1 -TargetIp 192.168.56.20
  ```
  *(Script gửi 4 gói ICMP ping và thử kết nối TCP tới 11 cổng: `80, 81, 443, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 9200`).*
* **Kết quả mong đợi (sau 6–8 giây):**
  * Tab `4. Network Analytics`: Ghi nhận đồng thời `UFW BLOCK` trên 11 cổng đích và các chữ ký Suricata (`SID 1000001` ICMP Ping, `SID 1000002` Rapid TCP SYN Scan, `SID 1000004` Database Port Probe).
  * Tab `3. Security Alerts`: Sinh cảnh báo **`RULE-010` (`Critical`)** và **`RULE-009` (`High`)** có nhãn **`Gộp X events`** thay vì bắn rời rạc 11 Alert.
* **Bằng chứng thực tế hiện có:** `62` sự kiện `ufw`, `2,232` sự kiện `suricata`, `3` Alert `RULE-009` (`threshold`) và `5` Alert `RULE-010` (`single`).

---

## Kịch bản 2: Tấn công Dò mật khẩu SSH (SSH Brute-Force – Threshold)

* **Mục tiêu:** Kiểm chứng phát hiện vượt ngưỡng (`COUNT ≥ 5 BY source_ip WITHIN 120s`) và chống trùng lặp cảnh báo (**Alert Deduplication & Cooldown**).
* **Thao tác thực hiện (trên Windows Host):**
  1. Chạy `ssh hd@192.168.56.20` và cố tình nhập **sai mật khẩu 5–6 lần liên tiếp** trong vòng dưới 120 giây.
* **Kết quả mong đợi:**
  * `RULE-001` (`Low`) ghi nhận từng lần sai đơn lẻ.
  * **`RULE-002` (`High`)** chỉ sinh **1 Alert duy nhất** trong cửa sổ cooldown `120s` kèm nhãn **`Gộp 5 events` / `Gộp 6 events`** và sơ đồ `Timeline` liệt kê từng lần thử.
* **Bằng chứng thực tế hiện có:** `6` Alert `RULE-001` đã được gom gọn thành **`1` Alert `RULE-002`**.

---

## Kịch bản 3: Xâm nhập Thành công Sau Chuỗi Brute-Force (Sequence Correlation)

* **Mục tiêu:** Kiểm chứng năng lực tương quan chuỗi hành vi đa bước **`A → B` có kiểm soát thứ tự thời gian** và loại trừ báo động giả khi đảo ngược thứ tự.
* **Thao tác thực hiện (trên Windows Host):**
  1. Chạy `ssh hd@192.168.56.20`, nhập **sai mật khẩu 3 lần liên tiếp**.
  2. Kết nối lại `ssh hd@192.168.56.20`, nhập **đúng mật khẩu** trong vòng 300 giây.
* **Kết quả mong đợi:**
  * **`RULE-003` (`Critical`)** xuất hiện trên đầu tab `3. Security Alerts`.
  * Bấm nút **`Timeline`** hiển thị chính xác chuỗi **3 bước đỏ (`stage_1_failed`) → nối tiếp bởi 1 bước xanh (`stage_2_success`)**.
  * *Negative Test (kiểm chứng tự động trong `test_detection_and_correlation.py`):* Thứ tự đảo ngược `1 đúng → 3 sai` **không** sinh cảnh báo `RULE-003`.
* **Bằng chứng thực tế hiện có:** **`1` Alert `RULE-003` (`Critical`, `sequence`)**.

---

## Kịch bản 4: Leo thang Đặc quyền & Truy cập Tệp Mật khẩu Nhạy cảm (Sudo)

* **Mục tiêu:** Kiểm chứng phân loại lệnh quản trị `sudo` thông thường (`RULE-005`) và hành vi đọc tệp nhạy cảm `/etc/shadow`, `/etc/sudoers`, `/etc/passwd` (`RULE-006`).
* **Thao tác thực hiện (bên trong SSH `network-lab`):**
  ```bash
  sudo systemctl status filebeat --no-pager
  sudo head -n 1 /etc/shadow
  ```
* **Kết quả mong đợi:**
  * Lệnh 1 → `event_action = sudo_command` → **`RULE-005` (`Medium`)**.
  * Lệnh 2 → `event_action = sudo_sensitive_access` → **`RULE-006` (`Critical`)** ngay tức thời.
* **Bằng chứng thực tế hiện có:** `98` Alert `RULE-005`; `RULE-006` đã pass kiểm thử parser tự động và sẵn sàng kích hoạt live khi chạy lệnh thứ 2.

---

## Kịch bản 5: Chỉnh sửa Tài khoản Hệ thống & Dừng Dịch vụ Trọng yếu

* **Mục tiêu:** Kiểm chứng phát hiện thay đổi tài khoản/mật khẩu (`RULE-007`) và hành vi tắt công cụ bảo mật (`RULE-008`: `ssh.service`, `ufw.service`, `filebeat.service`, `suricata.service`).
* **Thao tác thực hiện (an toàn, trên `network-lab`):**
  ```bash
  # Tạo rồi xóa user kiểm thử (an toàn, không đụng tài khoản hd)
  sudo useradd -M test_siem_audit
  sudo userdel test_siem_audit

  # Khởi động lại dịch vụ giám sát (systemd sẽ sinh sự kiện Stopped -> Started)
  sudo systemctl restart suricata
  ```
* **Kết quả mong đợi:**
  * Tạo/xóa user → `event_category = account_management` → **`RULE-007` (`Critical`)**.
  * Sự kiện `Stopped suricata.service` → `event_action = critical_service_stop` → **`RULE-008` (`High`)**.
* **Bằng chứng thực tế hiện có:** `9` Alert `RULE-007` và `14` Alert `RULE-008`.

---

## Kịch bản 6: Kiểm thử Chịu lỗi, Tự hồi phục & Chống trùng lặp (Fault Tolerance)

| Tình huống sự cố | Cơ chế bảo vệ đã triển khai | Kết quả mong đợi / Đã kiểm chứng |
| :--- | :--- | :--- |
| **1. `siem-server` tạm mất kết nối hoặc laptop vừa ngủ dậy** | `es_service.py` dùng `trust_env=False`, `keepalive_expiry=12.0`, tự `close()` phá pool socket cũ và retry sau `0.5s` | Tự hồi phục ngay khi ES mở lại cổng `9200`, không cần restart `uvicorn` |
| **2. Tắt Backend trước khi Worker kịp lưu Checkpoint** | Worker đọc nối tiếp bằng `search_after [@timestamp, log.offset]`, ghi sự kiện với ID cố định `EVT-<raw_doc_id>` | Không mất log và **không nhân đôi** sự kiện khi khởi động lại |
| **3. Analyst đã đóng Alert (`Resolved`) nhưng Worker chạy lại** | `detection_engine.py` dùng `_bulk create` (bỏ qua nếu ID đã tồn tại); `correlation_engine.py` bỏ qua Alert đã `Resolved` khi không có sự kiện mới hơn | Bảo toàn 100% trạng thái xử lý và `analyst_notes` |
| **4. Khởi động `uvicorn` trước khi `siem-server` sẵn sàng** | `initialize_siem_indices()` chạy bất đồng bộ trong vòng lặp nền của `SIEMBackgroundWorker` | Cổng API `:8000` vẫn khởi động tức thời, không bị treo `ReadTimeout` |

---

## Chạy Kiểm thử Tự động (Unit Tests)

```powershell
cd "$HOME\SIEM-Project\backend"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
