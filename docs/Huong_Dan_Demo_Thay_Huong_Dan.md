# HƯỚNG DẪN TRÌNH BÀY & KỊCH BẢN DEMO CHO THẦY HƯỚNG DẪN

> **Đề tài:** Project 3 – Centralized SIEM & Network Security Monitoring System  
> **Mốc tiến độ:** Hoàn thành hết Tuần 3/5 (~85% kỹ thuật cốt lõi)  
> **Thời lượng trình bày dự kiến:** 10–12 phút (5 Màn Demo Live + Hỏi đáp)

---

## Tổng quan Kiến trúc & Thông số Hạ tầng Nhanh

**Sơ đồ luồng dữ liệu 1 dòng (End-to-End):**

> `network-lab (192.168.56.20)`: `Suricata AF_PACKET (eve.json)` → `UFW Netfilter (ufw.log)` → `OS (auth.log / syslog)` → `Filebeat filestream`  
> → `siem-server (192.168.56.10:9200)`: `filebeat-*` (Raw) tách sang `siem-events-YYYY.MM`, `siem-alerts`, `siem-rules`, `siem-state` (ECS)  
> → `Windows Host (192.168.56.1)`: `Python Background Worker (5s)` + `Correlation 3 cấp độ` + `FastAPI (:8000)` → `React SOC UI (:5173)`

| Máy / Thành phần | Địa chỉ IP & Cổng | Vai trò & Dịch vụ đang chạy |
| :--- | :--- | :--- |
| **`network-lab`** (Ubuntu 24.04.5 LTS) | `192.168.56.20` (`enp0s8`) | Máy chủ mục tiêu cần bảo vệ: `sshd`, `ufw.service`, `suricata.service` (7.0.3), `filebeat.service` (8.17.0) thu thập 4 nguồn log |
| **`siem-server`** (Ubuntu 24.04.5 LTS) | `192.168.56.10:9200` | Máy chủ lưu trữ tập trung: Docker container `siem-elasticsearch` (8.17.0, HTTP không TLS, `siem-kibana` đã tắt để tối ưu RAM) |
| **`Windows Host`** (SOC & Kiểm thử) | `192.168.56.1` / `127.0.0.1` | Chạy FastAPI Backend + Core SIEM Worker (`127.0.0.1:8000`) và React + Ant Design SOC UI (`http://127.0.0.1:5173`) |

---

## PHẦN 1: CHECKLIST CHUẨN BỊ 5 PHÚT TRƯỚC GIỜ DEMO

Thực hiện theo đúng thứ tự bên dưới trước khi mời thầy xem để hệ thống chạy mượt 100%:

1. **Cắm sạc laptop** (tránh Windows tự giảm xung nhịp CPU hoặc đưa máy ảo vào trạng thái ngủ ngầm).
2. **Bật 2 máy ảo trong VirtualBox:**
   * Bật **`siem-server`** (`192.168.56.10`) trước và đợi khoảng **15 giây** để Ubuntu khởi động xong và Elasticsearch mở cổng `9200`.
   * Bật **`network-lab`** (`192.168.56.20`) — cả `ufw`, `suricata` và `filebeat` đều đã bật tự động cùng hệ thống.
3. **Khởi động Backend & Frontend trên Windows** (mở 2 cửa sổ PowerShell riêng):
   * **Cửa sổ 1 – FastAPI Backend + Background SIEM Worker (`:8000`):**
     ```powershell
     cd "$HOME\SIEM-Project\backend"
     .\.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
     ```
   * **Cửa sổ 2 – React SOC Frontend (`:5173`):**
     ```powershell
     cd "$HOME\SIEM-Project\frontend"
     npm run dev
     ```
   * *Lưu ý quan trọng:* Sau khi thấy cả 2 cửa sổ báo chạy ổn định, **thu nhỏ cả 2 cửa sổ xuống Taskbar** để tránh bấm chuột nhầm vào nền đen làm Windows QuickEdit tạm treo tiến trình.
4. **Kiểm tra thông mạch trong 10 giây** (mở **Cửa sổ 3 – PowerShell** dùng cho việc bắn lệnh kiểm thử):
   ```powershell
   ping.exe -n 2 192.168.56.10
   curl.exe "http://192.168.56.10:9200/_cluster/health?pretty"
   curl.exe "http://127.0.0.1:8000/api/system/health"
   ```
   * Đạt yêu cầu khi thấy `"cluster_name" : "docker-cluster"` và API Backend trả về `"status":"ok"` kèm `"reachable":true`.
5. **Bố trí màn hình trình chiếu:**
   * **Bên trái (hoặc màn hình chính):** Trình duyệt mở sẵn `http://127.0.0.1:5173`.
   * **Bên phải:** **Cửa sổ 3 (PowerShell trống)** đã sẵn sàng để gõ lệnh tấn công trực tiếp cho thầy quan sát log nổ theo thời gian thực.

---

## PHẦN 2: KỊCH BẢN TRÌNH BÀY & DEMO TỪNG BƯỚC (5 MÀN – 10 ĐẾN 12 PHÚT)

### Màn 1: Giới thiệu Kiến trúc Đa tầng & Sức khỏe Hệ thống

* **Mục tiêu & Thời lượng:** Chứng minh kiến trúc 3 máy, kho lưu trữ đa tầng tách Raw/ECS, lọc nhiễu và Worker chạy nền (**2 phút**).
* **Thao tác trên giao diện:**
  1. Mở sẵn tab **`6. System Monitoring`** (sau đó chuyển nhanh qua **`1. Overview Dashboard`**).
* **Điểm cần chỉ cho thầy xem:**
  * **Thẻ Elasticsearch:** Đối chiếu trực tiếp hai con số `Raw Documents (filebeat-*)` và `Normalized Events (siem-events-*)` (Raw luôn lớn hơn vì Worker đã tự động lọc bỏ log nhiễu tự sinh của Filebeat và `event_type: "stats"` của Suricata).
  * **Trạng thái Cluster:** `GREEN` dù chạy trên 1 node duy nhất (do cấu hình `number_of_replicas: 0` trong `SINGLE_NODE_SETTINGS`).
  * **Thẻ Background Worker & Collector:** Chỉ cho thầy chu kỳ quét **5 giây/lần**, con trỏ Checkpoint lưu bền vững trong `siem-state`, và thông tin Filebeat 8.17.0 trên `network-lab` (`192.168.56.20`).
  * **Tab `1. Overview Dashboard`:** Chỉ các thẻ KPI (*SSH thành công/thất bại*, *Sudo*, *Active Alerts* chia theo `Critical / High / Medium / Low`) và bảng *8 sự kiện mới nhất*.
* **Lời thoại mẫu ngắn gọn:**
  > *"Thưa thầy, hệ thống của em gồm 3 máy: máy nguồn `network-lab` (`.56.20`) chạy Filebeat đẩy 4 nguồn log thật sang Elasticsearch trên `siem-server` (`.56.10:9200`), còn máy Windows chạy lõi Python SIEM + FastAPI + React. Em không truy vấn thẳng `filebeat-*` vì log thô bị kiểu `match_only_text`, lệch giờ đọc file và lẫn nhiều log nhiễu. Thay vào đó, `SIEMBackgroundWorker` chạy nền 5 giây/lần dùng `search_after` theo cặp `[@timestamp, log.offset]` để lọc nhiễu, chuẩn hóa sang chuẩn ECS vào `siem-events-YYYY.MM` và lưu cảnh báo bền vững vào `siem-alerts`."*

---

### Màn 2: Demo Tấn công Mạng Live – Phòng thủ Đa lớp Suricata IDS + UFW Firewall

* **Mục tiêu & Thời lượng:** Cho thầy thấy log mạng thật nổ trực tiếp sau vài giây qua cả 2 lớp phòng thủ Suricata IDS và UFW Firewall (**3 phút**).
* **Thao tác / Lệnh copy-paste (chạy tại PowerShell Cửa sổ 3):**
  ```powershell
  ping.exe -n 4 192.168.56.20
  @(80,81,443,3306,3389,5432,6379,8000,8080,8443,9200) | ForEach-Object { curl.exe --connect-timeout 1 "http://192.168.56.20:$_" 2>$null }
  ```
  *(Đợi **6–8 giây** để Filebeat đẩy log và Background Worker hoàn tất 1 chu kỳ xử lý).*
* **Điểm cần chỉ trên giao diện:**
  1. Mở tab **`4. Network Analytics`** và bấm **Làm mới**:
     * Chỉ **4 thẻ KPI mạng** tăng lên (*Tổng sự kiện mạng*, *Lượt UFW BLOCK*, *Cảnh báo Suricata IDS*, *IP nguồn duy nhất*).
     * Chỉ bảng **Top Cổng Đích** tự ánh xạ tên dịch vụ (`80/HTTP`, `443/HTTPS`, `3306/MySQL`, `5432/PostgreSQL`, `6379/Redis`, `9200/Elasticsearch`...), **Phân bố Giao thức** (`TCP` / `ICMP`), và **Top Chữ ký Suricata IDS** (*ICMP Ping Reconnaissance*, *Database or Admin Port Probe*, *Rapid TCP SYN Port Scan*).
     * Thử bấm bộ lọc nguồn trên bảng **Nhật ký kết nối đa nguồn** (chuyển giữa `SSH` / `UFW Firewall` / `Suricata IDS`).
  2. Chuyển sang tab **`3. Security Alerts`** và bấm **Làm mới**:
     * Chỉ cho thầy thấy **`RULE-010`** (*Suricata IDS Network Intrusion / Recon Alert* – **`Critical`**) và **`RULE-009`** (*Firewall Port Scan / Multi-Port Probe* – **`High`**) kèm nhãn **`Gộp X events`**.
* **Lời thoại mẫu ngắn gọn:**
  > *"Em vừa mô phỏng hành vi ping trinh sát và rà quét 11 cổng dịch vụ vào `network-lab`. Trên Linux, Suricata dùng socket `AF_PACKET` sao chép gói tin ngay tại card `enp0s8` trước khi gói tin đi vào tầng `netfilter` của UFW. Vì vậy cùng một lượt dò cổng `3306`, Suricata báo ý đồ trinh sát Database, còn UFW xác nhận đã chặn thành công `[UFW BLOCK]`. Em cũng đã bật `& stop` trong `/etc/rsyslog.d/20-ufw.conf` để log UFW không ghi đúp sang `syslog`, và cơ chế Deduplication tự động gộp toàn bộ các lần chặn thành 1 Alert `RULE-009` duy nhất tránh bão cảnh báo."*

---

### Màn 3: Demo Tấn công Chuỗi SSH (`Sequence Correlation`) & Leo thang Đặc quyền

* **Mục tiêu & Thời lượng:** Trình diễn năng lực tương quan chuỗi đa bước có thứ tự thời gian `A → B` và quy trình xử lý sự cố SOC (**3 phút**).
* **Thao tác / Lệnh thực hiện (tại PowerShell Cửa sổ 3):**
  1. Gõ lệnh kết nối SSH và **cố tình nhập sai mật khẩu 3 lần liên tiếp** cho đến khi bị từ chối:
     ```powershell
     ssh hd@192.168.56.20
     ```
  2. Chạy lại `ssh hd@192.168.56.20` và **nhập ĐÚNG mật khẩu** để vào bên trong `network-lab`.
  3. Chạy 1 lệnh đọc tệp nhạy cảm an toàn rồi thoát ra:
     ```bash
     sudo head -n 1 /etc/shadow
     exit
     ```
  *(Đợi **6–8 giây** cho Worker chạy qua chu kỳ mới).*
* **Điểm cần chỉ trên giao diện:**
  1. Mở tab **`3. Security Alerts`** và bấm **Làm mới**:
     * Chỉ **`RULE-003`** (*SSH Compromise Following Brute-Force – `SEQUENCE`*, **`Critical`**) vừa xuất hiện trên đầu.
     * Bấm nút **`Timeline`** ở dòng `RULE-003` → chỉ rõ sơ đồ **`<Timeline>`** trong ngăn kéo: **3 bước đỏ (`stage_1_failed`) nối tiếp bởi 1 bước xanh (`stage_2_success`)** theo đúng thứ tự thời gian thực.
     * Chỉ **`RULE-006`** (*Sensitive Credential File Access via Sudo – `SINGLE`*, **`Critical`**) vừa bắt được lệnh đọc `/etc/shadow`.
  2. **Demo nghiệp vụ SOC Analyst:** Đổi trạng thái một Alert từ `New` sang `Investigating` hoặc `Resolved`, sau đó nhấn **`F5`** tải lại trình duyệt để chứng minh trạng thái lưu bền vững trong `siem-alerts` (và Worker dùng lệnh `_bulk create` nên không ghi đè mất trạng thái điều tra).
* **Lời thoại mẫu ngắn gọn:**
  > *"Đây là phần lõi Correlation Engine của đồ án. Khi có ≥ 3 lần đăng nhập SSH thất bại từ cùng một IP rồi mới nối tiếp bởi 1 lần thành công trong cửa sổ 300 giây, `RULE-003` kích hoạt bằng cơ chế Trigger-on-Stage-B và dựng lại toàn bộ chuỗi `Timeline`. Nếu thứ tự bị đảo ngược (đăng nhập đúng trước rồi mới gõ nhầm sau), thuật toán sẽ loại bỏ hoàn toàn để không báo động giả. Hành vi dùng `sudo` đọc `/etc/shadow` ngay sau đó cũng bị `RULE-006` bắt tức thời ở mức `Critical`."*

---

### Màn 4: Điều tra Pháp y số & Chứng minh Dữ liệu Thật 100%

* **Mục tiêu & Thời lượng:** Chứng minh mọi bản ghi đều có nguồn gốc thật từ máy ảo Linux và có thể truy xuất ngược bằng chứng gốc phục vụ Forensics (**1.5 phút**).
* **Thao tác trên giao diện:**
  1. Mở tab **`2. Security Events`**.
  2. Thử lọc theo đường dẫn log (`/var/log/ufw.log` hoặc `/var/log/suricata/eve.json`) hoặc tìm từ khóa (`shadow`, `3306`).
  3. Bấm nút **`Xem`** ở một sự kiện bất kỳ → mở tab **`Raw JSON từ Elasticsearch (_source)`** bên cạnh tab dữ liệu chuẩn hóa ECS.
* **Điểm cần chỉ cho thầy xem:**
  * Trong tab chuẩn hóa ECS: các trường `source_ip`, `dest_port`, `event_action`, `firewall_action`, `ids_signature`, `ingestion_lag_ms`.
  * Trong tab `Raw JSON (_source)`: trường `_index` (`.ds-filebeat-8.17.0-...`), `agent.id`, `log.file.inode`, `log.offset`, địa chỉ MAC/IP thật của `network-lab` và nguyên văn chuỗi `message` từ nhân Linux.
* **Lời thoại mẫu ngắn gọn:**
  > *"Khi chuẩn hóa sang `siem-events-*`, em luôn giữ khóa ngoại `raw_doc_id` và `raw_index` trỏ ngược về `filebeat-*`. Nhờ vậy, khi bấm `Xem`, chuyên viên SOC có thể đối chiếu đồng thời dữ liệu đã chuẩn hóa với nguyên bản Raw JSON gốc từ `network-lab` — vừa phục vụ điều tra pháp y số, vừa chứng minh 100% số liệu trên giao diện là dữ liệu thật."*

---

### Màn 5: Quản lý Bộ luật Phát hiện Động – Không cần Restart Server

* **Mục tiêu & Thời lượng:** Thể hiện khả năng tùy biến linh hoạt bộ luật ở cả 3 cấp độ ngay trên Web và cơ chế bảo vệ luật cốt lõi (**1.5 phút**).
* **Thao tác trên giao diện:**
  1. Mở tab **`5. Detection Rules`**.
  2. Chỉ đầy đủ **10 Built-in Rules (`RULE-001` → `RULE-010`)** thuộc 3 cấp độ `SINGLE`, `THRESHOLD`, `SEQUENCE`, cột `Số bản ghi khớp` thực tế và khóa bảo vệ chống xóa nhầm trên 10 luật này.
  3. Bấm nút **`Sửa`** trên `RULE-002` (thay đổi thử ngưỡng hoặc cửa sổ thời gian rồi bấm **Lưu thay đổi** — sau đó có thể trả lại ngưỡng mặc định `5` / `120s`).
  4. Bấm nút **`+ Tạo Rule mới`**, chuyển đổi qua lại giữa `Single-Event`, `Threshold` và `Sequence` để thầy thấy form trong `RuleModal` tự biến đổi cấu trúc tương ứng.
* **Lời thoại mẫu ngắn gọn:**
  > *"Trên tab `Detection Rules`, quản trị viên có thể bật/tắt, chỉnh ngưỡng hoặc tạo mới luật thuộc cả 3 cấp độ ngay trên Web qua `RuleModal`. Dữ liệu lưu trực tiếp vào `siem-rules` và Worker tự đọc lại ở chu kỳ 5 giây tiếp theo mà không cần khởi động lại Backend. Riêng 10 luật cốt lõi (`RULE-001` → `RULE-010`) được khóa ở Backend (`BUILTIN_RULE_IDS`) để tránh xóa nhầm, chỉ cho phép xóa các Custom Rules tự tạo."*

---

## PHẦN 3: CHỐT HẠ TIẾN ĐỘ & LỘ TRÌNH 3 TUẦN CUỐI (30 GIÂY)

Cuối buổi demo, bạn tóm tắt ngắn gọn bức tranh dự án trước khi mời thầy góp ý:

> *"Thưa thầy, đến hết Tuần 3 em đã hoàn thành khoảng **85% phần kỹ thuật cốt lõi** (thu thập 4 nguồn log thật, kho đa tầng chuẩn ECS, Correlation Engine 3 cấp độ, mở rộng NSM với UFW & Suricata và giao diện SOC 6 phân hệ). Trong 3 tuần còn lại em sẽ hoàn thiện nốt:*
> * ***Tuần 4/5:*** *Thêm biểu đồ xu hướng Time-Series, bộ lọc khung thời gian toàn cục, Auto-refresh; bổ sung Ghi chú điều tra (`Analyst Notes`) + Xuất báo cáo sự cố (`JSON/CSV`); và hoàn thiện đăng nhập bảo mật `JWT` cùng chỉ số CPU/RAM/Disk trên tab System Monitoring.*
> * ***Tuần 5/5:*** *Thực nghiệm chuẩn hóa 5 kịch bản tấn công, đo đạc bảng số liệu định lượng độ trễ (`ingestion_lag_ms`, `detection_lag_ms`) và tài nguyên 2 máy ảo, viết bộ kiểm thử tự động `pytest` và script bật nhanh `start_siem.ps1`.*
> * ***Tuần 6/6:*** *Đóng băng mã nguồn, hoàn thiện Báo cáo đồ án 5 Chương và Slide bảo vệ ạ."*

---

## PHẦN 4: BỘ 7 CÂU HỎI PHẢN BIỆN KINH ĐIỂN & ĐÁP ÁN CHUẨN 20 GIÂY

| # | Câu hỏi thầy hay đặt ra | Đáp án chuẩn (Nói gọn trong 15–20 giây) |
| :-: | :--- | :--- |
| **1** | **Sao không dùng luôn Kibana mà phải tự viết Python SIEM + FastAPI + React?** | Kibana bản cơ bản chỉ là **Log Viewer** tìm kiếm log thô (tính năng Correlation nâng cao thuộc gói thương mại đóng kín). Em tự xây lõi Python SIEM để làm chủ trọn vẹn thuật toán: **lọc nhiễu & chuẩn hóa ECS**, **tương quan 3 cấp độ có chống bão Alert**, **quản trị quy trình SOC + luật động**, và **che giấu Elasticsearch** khỏi trình duyệt (đồng thời tắt Kibana giúp nhẹ ~1 GB RAM). |
| **2** | **UFW đã `BLOCK` cổng `3306`, sao Suricata vẫn bắt được? Có bị ghi đúp sang `syslog` không?** | Suricata dùng **`AF_PACKET`** bắt bản sao gói tin ngay tại card `enp0s8` **trước khi** gói tin vào tầng `netfilter` của UFW — nên Suricata báo *ý đồ trinh sát DB*, còn UFW xác nhận *đã chặn thành công*. Để không đếm gấp đôi, em đã bật **`& stop`** trong `/etc/rsyslog.d/20-ufw.conf` để `rsyslog` dừng ngay sau khi ghi `ufw.log`, không đổ sang `syslog`. |
| **3** | **Sao không truy vấn thẳng `filebeat-*`? Và sao `timeline` lại dùng kiểu `nested`?** | `filebeat-*` nhét cả dòng log vào `message` kiểu **`match_only_text`** (không gom nhóm thống kê được), lẫn nhiều rác tự sinh và `@timestamp` là **giờ đọc file** chứ không phải giờ thật sự kiện. Tách sang `siem-events-*` chuẩn ECS giúp truy vấn/tương quan chính xác, vẫn giữ `filebeat-*` làm bằng chứng gốc (đối chiếu qua `raw_doc_id`). Còn **`nested`** ngăn ES làm phẳng mảng JSON, bảo toàn đúng từng bước trong chuỗi tấn công. *(Lab 1 node đặt `replicas: 0` nên các index `siem-*` luôn `GREEN`).* |
| **4** | **Sao dùng `search_after [@timestamp, log.offset]`? Tắt máy giữa chừng có bị trùng log không?** | `from/size` bị ES chặn cứng ở **10.000 bản ghi**; còn `search_after` đọc vô hạn và ghép **`log.offset`** làm khóa phụ để không bỏ sót khi nhiều log rơi vào cùng 1 mili-giây. Nếu tắt máy trước khi lưu Checkpoint, bật lại Worker sẽ đọc bù nhưng **không bao giờ trùng**, vì mỗi sự kiện gán ID cố định **`EVT-<raw_doc_id>`** ghi đè đúng vị trí cũ (*Idempotent*), còn Single Alert dùng lệnh `_bulk create` để không ghi đè trạng thái `Resolved`. |
| **5** | **Dò 100 mật khẩu có nổ 96 Alert không? Đảo thứ tự `Đúng → Sai 3 lần` có báo nhầm không?** | **Không bị bão Alert:** Nhờ cơ chế **Deduplication & Cooldown** theo `dedup_key = RULE-002:source_ip:<IP>`, cả 100 lần thử gom gọn vào **1 Alert duy nhất** (tự tăng `matched_count` & ghép `timeline`). **Không báo nhầm:** Thuật toán `Sequence` sắp xếp theo `timestamp` thật và chỉ công nhận `Stage B (thành công)` **khi trước nó đã đủ ≥ 3 lần `Stage A (thất bại)`**; ngoài ra chỉ kích hoạt khi thấy `Stage B` (*Trigger-on-Stage-B*) giúp giảm >90% truy vấn thừa. Sửa Rule trên Web lưu vào `siem-rules` có hiệu lực sau **5 giây** không cần restart. |
| **6** | **Sao React không gọi thẳng ES `:9200`? Chứng minh dữ liệu thật 100% thế nào?** | React buộc đi qua FastAPI để **(1)** không lộ URL/quyền xóa ES trên trình duyệt (`F12`), **(2)** tập trung kiểm định Pydantic, bảo vệ 10 Built-in Rules và đối chiếu Raw JSON gốc ở Server, **(3)** duy trì Worker chạy ngầm 24/7. Chứng minh dữ liệu thật bằng cách **bắn lệnh tấn công trực tiếp lúc demo** và bấm **`Xem` → tab `Raw JSON (_source)`** hiện đủ `.ds-filebeat-8.17.0-*`, `agent.id`, `inode`, `offset` và IP/MAC thật của `network-lab`. *(Pool HTTP trong `es_service.py` dùng `trust_env=False` & tự hủy socket chết khi laptop nghỉ để tự hồi phục).* |
| **7** | **Sao chưa tự động chặn IP (IPS)? Còn hạn chế nào sẽ làm tiếp?** | Em chủ động giữ mô hình **giám sát thụ động (Human-in-the-loop)** vì tự động chặn IP có nguy cơ **Self-DoS / tự khóa quyền SSH quản trị** khi gặp báo động giả hoặc giả mạo IP nguồn (đặc biệt trong Lab dùng chung IP `192.168.56.1`). **Lộ trình 3 tuần cuối:** **Tuần 4** thêm biểu đồ Time-Series + lọc thời gian + Auto-refresh, Ghi chú điều tra (`Analyst Notes`) + Xuất báo cáo (`JSON/CSV`) và đăng nhập `JWT` + chỉ số CPU/RAM/Disk; **Tuần 5** chạy 5 kịch bản tấn công, đo bảng độ trễ `ingestion/detection_lag_ms` & viết `pytest`; **Tuần 6** hoàn thiện Báo cáo & Slide bảo vệ. |

---

## PHẦN 5: CẨM NANG XỬ LÝ NHANH 3 SỰ CỐ KHI ĐANG DEMO

1. **Gặp cảnh báo `ConnectError` tại `/_cluster/health` hoặc `/siem-alerts/_count` lúc mới bật máy:**
   * *Nguyên nhân:* Máy ảo `siem-server` mới bật nên container `siem-elasticsearch` đang nạp JVM (~15–20 giây đầu) hoặc chưa chạy.
   * *Cách xử lý:* Đợi 15–20 giây rồi chạy lại `curl.exe "http://192.168.56.10:9200/_cluster/health?pretty"` và bấm **Làm mới** trên trình duyệt (không cần tắt `uvicorn`). Nếu `ping` thông mà vẫn `Connection refused`, SSH vào `siem-server` (`ssh hd@192.168.56.10`) và chạy:
     ```bash
     docker ps -a
     docker start siem-elasticsearch
     ```
2. **Bắn lệnh tấn công xong mà chưa thấy Alert hiện ngay trên Web:**
   * *Nguyên nhân:* Worker chạy theo chu kỳ **5 giây/lần** (cộng thêm ~1 giây độ trễ đọc file của Filebeat), hoặc cửa sổ PowerShell chạy `uvicorn` bị lỡ click chuột vào nền đen (chế độ QuickEdit của Windows tạm dừng log/tiến trình).
   * *Cách xử lý:* Đợi **6–8 giây** rồi bấm nút **Làm mới** trên Web. Nếu vẫn chưa thấy tiến triển, mở cửa sổ `uvicorn` lên và nhấn phím **`Enter`** một cái để thoát trạng thái QuickEdit nếu có.
3. **Bật `uvicorn` báo lỗi cổng `8000` đang bị chiếm (`Address already in use`) hoặc API trả về bản cũ:**
   * *Cách xử lý:* Dọn tiến trình cũ đang giữ cổng `8000` bằng PowerShell rồi khởi động lại:
     ```powershell
     Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force }
     ```
