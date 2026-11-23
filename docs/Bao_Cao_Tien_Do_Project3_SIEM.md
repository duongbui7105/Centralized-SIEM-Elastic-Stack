# BÁO CÁO TIẾN ĐỘ & KẾT QUẢ TRIỂN KHAI PROJECT 3
**Đề tài: Nghiên cứu, Thiết kế và Triển khai Hệ thống SIEM Tập trung & Giám sát An ninh Mạng (Centralized SIEM & Network Security Monitoring System)**

> Tài liệu này tổng hợp đầy đủ, chi tiết và tường minh toàn bộ các hạng mục kỹ thuật đã triển khai thực tế, kết quả kiểm tra chất lượng dữ liệu log, thiết kế kiến trúc chuẩn hóa – phát hiện, cũng như hệ thống Website SIEM (FastAPI Backend + React Frontend) phục vụ báo cáo tiến độ với Giảng viên hướng dẫn.

---

## PHẦN 1. TỔNG QUAN MỤC TIÊU VÀ KIẾN TRÚC HỆ THỐNG ĐÃ TRIỂN KHAI

### 1.1. Bài toán và Mục tiêu thực tế của Đồ án
Trong môi trường hệ thống mạng, các máy chủ và dịch vụ liên tục sinh ra nhật ký (log) phân tán như log hệ thống (`/var/log/syslog`) và log xác thực (`/var/log/auth.log`). Việc kiểm tra thủ công từng file trên từng máy chủ khiến quản trị viên khó phát hiện kịp thời các hành vi tấn công như dò mật khẩu SSH (Brute-Force), leo thang đặc quyền (`sudo`) hoặc thay đổi mật khẩu trái phép.

Hệ thống SIEM trong Project 3 được xây dựng nhằm giải quyết trọn vẹn chu trình giám sát an toàn thông tin:
- **Thu thập tập trung (Log Collection):** Tự động đọc và đẩy log theo thời gian thực từ máy trạm/máy chủ nguồn (`network-lab`) về máy chủ lưu trữ trung tâm (`siem-server`).
- **Kiểm định & Chuẩn hóa dữ liệu (Normalization):** Phân tích cấu trúc log thô, bóc tách các trường nghiệp vụ bảo mật theo định hướng chuẩn Elastic Common Schema (ECS) như thời gian sự kiện, tiến trình, tài khoản, địa chỉ IP nguồn.
- **Phát hiện & Cảnh báo (Detection & Alerting):** Áp dụng bộ luật phát hiện (Detection Rules) trên dữ liệu thật để sinh cảnh báo theo 4 mức độ nghiêm trọng (`Critical`, `High`, `Medium`, `Low`) và quản lý trạng thái xử lý của SOC Analyst.
- **Trực quan hóa trên Website SIEM riêng:** Xây dựng cổng thông tin điều hành an ninh bằng FastAPI và React + Ant Design, truy vấn dữ liệu thật từ Elasticsearch mà không phụ thuộc vào giao diện Kibana.

### 1.2. Kiến trúc Hạ tầng & Mô hình Mạng Thực nghiệm
Hệ thống được triển khai trên nền tảng ảo hóa VirtualBox kết nối qua mạng Host-only cô lập (dải mạng `192.168.56.0/24`), đảm bảo an toàn tuyệt đối khi thử nghiệm và không phơi bày dịch vụ ra Internet:

| Thành phần / Máy | Hệ điều hành & IP | Công nghệ triển khai | Vai trò trong hệ thống SIEM |
|---|---|---|---|
| **Máy 1: `siem-server`** | Ubuntu Server 24.04.5 LTS<br>IP: `192.168.56.10` | Docker & Docker Compose;<br>Elasticsearch 8.17.0 (`:9200`);<br>Kibana 8.17.0 (`:5601`) | Lưu trữ tập trung, lập chỉ mục (Indexing) và cung cấp REST API tìm kiếm tốc độ cao cho toàn bộ dữ liệu log. |
| **Máy 2: `network-lab`** | Ubuntu Server 24.04.5 LTS<br>IP: `192.168.56.20` | Filebeat 8.17.0 (Systemd service);<br>Nguồn log: `/var/log/syslog` và `/var/log/auth.log` | Đóng vai trò Endpoint được giám sát; liên tục theo dõi các file log hệ thống và xác thực để gửi về `siem-server`. |
| **Máy Host: Windows** | Windows Host<br>IP: `192.168.56.1` | Python 3.12, FastAPI (`:8000`),<br>Node.js 20, React + Ant Design (`:5173`) | Chạy Backend API, bộ phân tích Core SIEM (`Parser`/`Normalizer`/`Rules`) và giao diện Website SIEM chính. |

- **Nguyên tắc bảo mật kiến trúc:** Giao diện React Frontend (`:5173`) **KHÔNG** kết nối trực tiếp tới Elasticsearch (`:9200`). Mọi yêu cầu từ trình duyệt đều phải đi qua lớp trung gian FastAPI Backend (`:8000`). Thông tin cấu hình kết nối Elasticsearch được lưu trong tệp biến môi trường (`.env`) ở phía Backend và được loại trừ khỏi Git.

---

## PHẦN 2. KẾT QUẢ TRIỂN KHAI HẠ TẦNG VÀ THU THẬP LOG (TUẦN 1 – NỬA ĐẦU TUẦN 2)

### 2.1. Trạng thái Dịch vụ trên `siem-server` (`192.168.56.10`)
- **Container `siem-elasticsearch`:** Chạy Elasticsearch 8.17.0, chỉ mở cổng trên `192.168.56.10:9200`. Trạng thái Cluster đạt `yellow` với `30 active primary shards` và `0 unassigned primary shards` (trạng thái `yellow` là hoàn toàn bình thường đối với cụm 1 node do 1 replica shard không cần phân bổ sang node thứ hai).
- **Container `siem-kibana`:** Chạy Kibana 8.17.0 trên `192.168.56.10:5601`, dùng làm công cụ đối chiếu dữ liệu phụ trợ.
- **Đồng bộ thời gian (NTP):** Đã kiểm tra bằng lệnh `timedatectl`, xác nhận `System clock synchronized: yes` theo múi giờ chuẩn UTC trên cả hai máy ảo.

### 2.2. Cấu hình Thu thập Log trên `network-lab` (`192.168.56.20`)
Trên máy nguồn `network-lab`, dịch vụ Filebeat 8.17.0 được cấu hình ở chế độ systemd service (`active` và `enabled` để tự khởi động lại khi bật máy). Tệp cấu hình `/etc/filebeat/filebeat.yml` sử dụng đầu vào `filestream` để thu thập đồng thời 2 nhóm nhật ký quan trọng:

```yaml
filebeat.inputs:
  - type: filestream
    id: network-lab-system-logs
    enabled: true
    paths:
      - /var/log/syslog
      - /var/log/auth.log
output.elasticsearch:
  hosts: ["http://192.168.56.10:9200"]
```

- **Giải thích lý do chọn `filestream` thuần (Raw Log):** Thay vì bật sẵn module xử lý đóng gói của Filebeat, việc thu thập dòng log thô giúp đồ án tự chủ hoàn toàn trong việc xây dựng bộ **Parser** và **Normalizer** bằng ngôn ngữ Python ở phía Core SIEM, giúp chứng minh rõ ràng thuật toán bóc tách dữ liệu khi báo cáo.

---

## PHẦN 3. KIỂM ĐỊNH CHẤT LƯỢNG DỮ LIỆU LOG THỰC TẾ (HOÀN THÀNH TUẦN 2)

### 3.1. Thống kê Khối lượng và Nguồn Dữ liệu
Dữ liệu từ `network-lab` được ghi vào Data Stream `filebeat-8.17.0` (backing index thực tế: `.ds-filebeat-8.17.0-2026.11.16-000001`):

| Nhóm Log | Đường dẫn File trên máy nguồn | Số lượng bản ghi (Documents) | Đánh giá |
|---|---|---|---|
| **System Log** | `/var/log/syslog` | `10.495+` bản ghi | Thu thập liên tục các sự kiện hệ thống, `systemd`, dịch vụ nền. |
| **Authentication Log** | `/var/log/auth.log` | `513+` bản ghi | Thu thập đầy đủ các phiên đăng nhập SSH, lệnh `sudo`, `cron`, `passwd`. |
| **Tổng cộng** | 100% từ host: `network-lab` | `11.061+` bản ghi (~2.1 MB) | Số bản ghi thiếu trường `message` (`missing_message`) = **0**. |

### 3.2. Năm Phát hiện Kỹ thuật Quan trọng từ Mẫu Raw JSON & Cách giải quyết
1. **Phát hiện 1 – Độ trễ tiếp nhận và tính toàn vẹn sau khi tắt máy đột ngột:** Khi thực hiện lệnh `sudo grep` trên `network-lab` lúc `17:40:07.206 UTC`, bản ghi xuất hiện trên Elasticsearch lúc `17:40:12.191 UTC` (**độ trễ chỉ ~5 giây**). Kiểm tra `composite aggregation` trên cặp `(log.file.path, log.offset)` trả về **0 bản ghi trùng lặp** (`duplicate_check` rỗng), chứng tỏ Filebeat quản lý con trỏ đọc file (`registry` + `inode`) chính xác ngay cả sau khi tắt/bật lại máy ảo.
2. **Phát hiện 2 – Sự khác biệt giữa Thời gian sự kiện và Thời gian đọc log (`@timestamp`):** Trong các bản ghi cũ nhất đọc dồn lúc mới cài đặt, thời gian ghi trong nội dung log là ngày `10/11` nhưng trường `@timestamp` của Filebeat là ngày `16/11` (lệch 6 ngày). Nguyên nhân là `filestream` gán `@timestamp` bằng thời điểm Filebeat đọc dòng log. **Cách giải quyết:** Bộ Parser của Core SIEM trích xuất chuỗi thời gian chuẩn ISO8601 ở đầu dòng `message` làm thời gian sự kiện chính thức (`timestamp`), đồng thời giữ lại `@timestamp` của Filebeat làm thời điểm tiếp nhận (`ingested_at`).
3. **Phát hiện 3 – Kiểu dữ liệu `match_only_text` của trường `message`:** Trong mapping mặc định của Filebeat 8.17.0, trường `message` có kiểu `match_only_text` (tối ưu dung lượng lưu trữ nhưng không cho phép chạy aggregation thống kê trực tiếp). **Cách giải quyết:** Xây dựng bộ Regex Parser trong Python để bóc tách các thông tin quan trọng (`process_name`, `user_name`, `source_ip`, `event_action`) ra các trường độc lập.
4. **Phát hiện 4 – Chuẩn hóa định danh Host và địa chỉ IP:** Filebeat ghi `host.name` ở dạng chữ thường (`network-lab`) và `host.hostname` ở dạng có chữ hoa (`Network-Lab`), đồng thời mảng `host.ip` chứa tới 5 địa chỉ (gồm cả IP NAT `10.0.2.15`, IPv6 và IP Host-only `192.168.56.20`). **Cách giải quyết:** Chuẩn hóa lấy IP thuộc dải mạng quản trị `192.168.56.0/24` làm địa chỉ IP chính của Host khi hiển thị.
5. **Phát hiện 5 – Nhiễu dữ liệu do Filebeat tự ghi log (Self-logging noise):** Cứ mỗi 30 giây, tiến trình `filebeat[622]` lại ghi 1 dòng báo cáo monitoring vào `/var/log/syslog`, sau đó chính Filebeat lại đọc dòng này đẩy lên Elasticsearch (tạo ra **327 bản ghi nhiễu**). **Cách giải quyết:** Tích hợp bộ lọc `must_not` (loại trừ `message` chứa `"filebeat["`) ở cả API Dashboard và công tắc bật/tắt trên giao diện Security Events.

---

## PHẦN 4. THIẾT KẾ VÀ XÂY DỰNG CORE SIEM & WEBSITE (TUẦN 3 – TUẦN 5)

### 4.1. Bộ Phân tích & Chuẩn hóa Dữ liệu (Regex Parser & ECS Normalizer)
Tại tệp `backend/app/siem/parser.py`, hệ thống sử dụng biểu thức chính quy (Regular Expressions) được thiết kế riêng cho định dạng syslog chuẩn RFC5424/ISO8601 của Ubuntu Server 24.04:

```json
// Mẫu log thực tế trên network-lab:
// 2026-11-17T17:36:27.694176+00:00 Network-Lab sshd[797]: Accepted password for hd from 192.168.56.1 port 50283 ssh2

// Kết quả sau khi qua hàm parse_raw_document() của Core SIEM:
{
  "timestamp": "2026-11-17T17:36:27.694176+00:00",
  "ingested_at": "2026-11-17T17:36:34.682Z",
  "host_name": "network-lab",
  "host_ip": "192.168.56.20",
  "log_group": "auth",
  "process_name": "sshd",
  "process_pid": 797,
  "user_name": "hd",
  "source_ip": "192.168.56.1",
  "source_port": 50283,
  "event_category": "authentication",
  "event_action": "ssh_login",
  "event_outcome": "success"
}
```

### 4.2. Thiết kế Hệ thống API trên FastAPI Backend

| Phương thức & Endpoint | Chức năng kỹ thuật | Dữ liệu trả về thực tế |
|---|---|---|
| `GET /api/system/health` | Kiểm tra sức khỏe toàn hệ thống | Trạng thái Cluster ES (`yellow`/`green`), tổng số document (`11.061+`), thời điểm nhận log mới nhất từ Filebeat. |
| `GET /api/dashboard/overview` | Số liệu tổng quan cho trang chủ SOC | Tổng số events đã lọc nhiễu, số lượng cảnh báo theo 4 mức Severity, phân bố theo file log, danh sách sự kiện mới nhất. |
| `GET /api/events` | Tìm kiếm & Lọc Security Events | Phân trang (`page`, `page_size`), tìm kiếm từ khóa (`q`), lọc theo nguồn (`/var/log/auth.log`, `/var/log/syslog`) và ẩn nhiễu Filebeat. |
| `GET /api/events/{id}` | Truy vết chi tiết 1 sự kiện | Trả về đồng thời các trường đã chuẩn hóa (Normalized) và toàn bộ đối tượng Raw JSON (`_source`) để đối chiếu bằng chứng. |
| `GET /api/alerts` & `PATCH /api/alerts/{id}/status` | Quản lý Cảnh báo Bảo mật | Đối sánh các Detection Rules đang bật với dữ liệu log thật; cho phép cập nhật trạng thái xử lý (`New`, `Investigating`, `Resolved`, `False Positive`). |
| `GET /api/rules` & `PATCH /api/rules/{id}` | Quản lý Bộ luật Phát hiện | Liệt kê danh sách Detection Rules kèm số lượng bản ghi khớp thực tế trên ES; cho phép Bật/Tắt (`Enable/Disable`) từng luật. |
| `GET /api/analytics/network` | Phân tích Hoạt động Mạng | Thống kê Top Source IP, Top User và danh sách các phiên kết nối mạng SSH/TCP (`Source IP:Port -> Dest IP:22`). |

### 4.3. Bộ Luật Phát hiện (Detection Rules) Đang Vận hành

| Mã Luật | Tên Luật Phát hiện | Điều kiện khớp trên Log thực tế | Mức độ (Severity) |
|---|---|---|---|
| **RULE-001** | SSH Brute-Force / Multiple Failed Logins | Nguồn `/var/log/auth.log` có tiến trình `sshd` và thông điệp chứa `'Failed password'` | **High** |
| **RULE-002** | SSH Remote Login Accepted | Nguồn `/var/log/auth.log` có tiến trình `sshd` và thông điệp chứa `'Accepted password'` | **Low** |
| **RULE-003** | Root Privilege Escalation via Sudo | Nguồn `/var/log/auth.log` có tiến trình `sudo` thực thi lệnh quyền root (`'COMMAND='`) | **Medium** |
| **RULE-004** | Direct Password Change Detected | Nguồn `/var/log/auth.log` ghi nhận sự kiện thay đổi mật khẩu tài khoản (`'password for'`) | **Critical** |

---

## PHẦN 5. KỊCH BẢN TRÌNH BÀY & DEMO TRỰC TIẾP VỚI GIẢNG VIÊN HƯỚNG DẪN

1. **Bước 1 – Trình bày Kiến trúc & Kết quả Kiểm định Chất lượng Log (3 phút):** Mở sơ đồ kiến trúc và bảng kết quả Phần 3 trong báo cáo này. Nhấn mạnh rằng nhóm không chỉ cài đặt công cụ mà đã kiểm tra sâu cấu trúc Raw JSON, phát hiện và xử lý vấn đề lệch thời điểm đọc (`@timestamp` vs `event_time`), loại bỏ 327 bản ghi nhiễu tự sinh của Filebeat và kiểm chứng không trùng lặp dữ liệu.
2. **Bước 2 – Demo Trạng thái Hạ tầng trên Màn hình System Monitoring (2 phút):** Mở Website tại `http://127.0.0.1:5173`, chọn tab **`6. System Monitoring`** để thầy thấy kết nối thực tế tới Elasticsearch 8.17.0 (`192.168.56.10`) và Filebeat trên `network-lab` (`192.168.56.20`) kèm thời gian bản ghi mới nhất vừa gửi về.
3. **Bước 3 – Demo Khả năng Chuẩn hóa (Normalized vs Raw JSON) (3 phút):** Chuyển sang tab **`2. Security Events`**, lọc riêng `/var/log/auth.log`, bấm nút **`JSON`** ở một dòng sự kiện SSH hoặc Sudo. Chỉ cho thầy thấy 2 tab đối chiếu: một bên là dữ liệu đã được Python Parser bóc tách sạch sẽ (`User`, `Source IP`, `Process`, `PID`), một bên là bằng chứng Raw JSON gốc từ Elasticsearch.
4. **Bước 4 – Demo Phát hiện Cảnh báo & Quản lý Vòng đời Alert (3 phút):** Mở tab **`3. Security Alerts`** và **`5. Detection Rules`**. Thử thực hiện 1 lệnh `sudo` hoặc đăng nhập SSH sai mật khẩu trên máy `network-lab`, sau đó bấm nút **`Làm mới dữ liệu thật`** trên góc phải Website để cảnh báo mới xuất hiện ngay lập tức, rồi thao tác đổi trạng thái từ `New` sang `Investigating`.
