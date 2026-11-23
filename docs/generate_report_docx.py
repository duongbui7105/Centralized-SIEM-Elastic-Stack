import zipfile
from xml.sax.saxutils import escape

OUTPUT_PATH = r"C:\Users\Rog Strix\SIEM-Project\docs\Bao_Cao_Tien_Do_Project3_SIEM.docx"


def w_p(text="", style=None, bold=False, italic=False, color=None, size=24, space_before=80, space_after=120):
    pPr = []
    if style:
        pPr.append(f'<w:pStyle w:val="{style}"/>')
    pPr.append(f'<w:spacing w:before="{space_before}" w:after="{space_after}" w:line="300" w:lineRule="auto"/>')
    pPr_xml = f"<w:pPr>{''.join(pPr)}</w:pPr>"

    rPr = ['<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>']
    if bold:
        rPr.append("<w:b/>")
    if italic:
        rPr.append("<w:i/>")
    if color:
        rPr.append(f'<w:color w:val="{color}"/>')
    if size:
        rPr.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
    rPr_xml = f"<w:rPr>{''.join(rPr)}</w:rPr>"

    return f"<w:p>{pPr_xml}<w:r>{rPr_xml}<w:t xml:space=\"preserve\">{escape(text)}</w:t></w:r></w:p>"


def h1(text):
    return w_p(text, bold=True, color="1F4E79", size=32, space_before=280, space_after=140)


def h2(text):
    return w_p(text, bold=True, color="2E75B6", size=28, space_before=200, space_after=100)


def h3(text):
    return w_p(text, bold=True, color="1F3864", size=25, space_before=140, space_after=80)


def p(text, bold=False, italic=False):
    return w_p(text, bold=bold, italic=italic, size=24, space_before=60, space_after=100)


def bullet(label, text):
    rPr_bold = '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:b/><w:sz w:val="24"/></w:rPr>'
    rPr_norm = '<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="24"/></w:rPr>'
    pPr = '<w:pPr><w:ind w:left="360" w:hanging="240"/><w:spacing w:before="40" w:after="80" w:line="280" w:lineRule="auto"/></w:pPr>'
    return (
        f"<w:p>{pPr}"
        f'<w:r>{rPr_bold}<w:t xml:space="preserve">• {escape(label)} </w:t></w:r>'
        f'<w:r>{rPr_norm}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'
        f"</w:p>"
    )


def code_block(lines):
    xml = []
    for line in lines:
        pPr = (
            '<w:pPr>'
            '<w:shd w:val="clear" w:color="auto" w:fill="F2F4F8"/>'
            '<w:ind w:left="240" w:right="240"/>'
            '<w:spacing w:before="20" w:after="20" w:line="240" w:lineRule="auto"/>'
            '</w:pPr>'
        )
        rPr = '<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="20"/><w:color w:val="1E293B"/></w:rPr>'
        xml.append(f'<w:p>{pPr}<w:r>{rPr}<w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>')
    return "".join(xml)


def table(headers, rows):
    tblPr = (
        '<w:tblPr>'
        '<w:tblW w:w="5000" w:type="pct"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="8EAADB"/>'
        '<w:left w:val="single" w:sz="6" w:space="0" w:color="8EAADB"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="8EAADB"/>'
        '<w:right w:val="single" w:sz="6" w:space="0" w:color="8EAADB"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="D9E2F3"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="D9E2F3"/>'
        '</w:tblBorders>'
        '</w:tblPr>'
    )
    xml = ["<w:tbl>", tblPr]
    # Header row
    xml.append("<w:tr>")
    for h in headers:
        tcPr = '<w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="1F4E79"/><w:tcMar><w:top w:w="100" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar></w:tcPr>'
        cell_p = w_p(h, bold=True, color="FFFFFF", size=22, space_before=40, space_after=40)
        xml.append(f"<w:tc>{tcPr}{cell_p}</w:tc>")
    xml.append("</w:tr>")
    # Data rows
    for idx, row in enumerate(rows):
        fill = "F9FBFD" if idx % 2 == 1 else "FFFFFF"
        xml.append("<w:tr>")
        for cell in row:
            tcPr = f'<w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="{fill}"/><w:tcMar><w:top w:w="80" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar></w:tcPr>'
            cell_p = w_p(cell, size=22, space_before=40, space_after=40)
            xml.append(f"<w:tc>{tcPr}{cell_p}</w:tc>")
        xml.append("</w:tr>")
    xml.append("</w:tbl>")
    xml.append(w_p("", size=12, space_before=20, space_after=40))
    return "".join(xml)


body_parts = []

# TIÊU ĐỀ BÁO CÁO
body_parts.append(w_p("BÁO CÁO TIẾN ĐỘ & KẾT QUẢ TRIỂN KHAI PROJECT 3", bold=True, color="1F4E79", size=36, space_before=120, space_after=80))
body_parts.append(w_p("Đề tài: Nghiên cứu, Thiết kế và Triển khai Hệ thống SIEM Tập trung & Giám sát An ninh Mạng (Centralized SIEM & Network Security Monitoring System)", bold=True, color="2E75B6", size=26, space_before=40, space_after=160))
body_parts.append(p("Tài liệu này tổng hợp đầy đủ, chi tiết và tường minh toàn bộ các hạng mục kỹ thuật đã triển khai thực tế, kết quả kiểm tra chất lượng dữ liệu log, thiết kế kiến trúc chuẩn hóa – phát hiện, cũng như hệ thống Website SIEM (FastAPI Backend + React Frontend) phục vụ báo cáo tiến độ với Giảng viên hướng dẫn.", italic=True))

# PHẦN 1
body_parts.append(h1("PHẦN 1. TỔNG QUAN MỤC TIÊU VÀ KIẾN TRÚC HỆ THỐNG ĐÃ TRIỂN KHAI"))
body_parts.append(h2("1.1. Bài toán và Mục tiêu thực tế của Đồ án"))
body_parts.append(p("Trong môi trường hệ thống mạng, các máy chủ và dịch vụ liên tục sinh ra nhật ký (log) phân tán như log hệ thống (/var/log/syslog) và log xác thực (/var/log/auth.log). Việc kiểm tra thủ công từng file trên từng máy chủ khiến quản trị viên khó phát hiện kịp thời các hành vi tấn công như dò mật khẩu SSH (Brute-Force), leo thang đặc quyền (sudo) hoặc thay đổi mật khẩu trái phép."))
body_parts.append(p("Hệ thống SIEM trong Project 3 được xây dựng nhằm giải quyết trọn vẹn chu trình giám sát an toàn thông tin:"))
body_parts.append(bullet("Thu thập tập trung (Log Collection):", "Tự động đọc và đẩy log theo thời gian thực từ máy trạm/máy chủ nguồn (network-lab) về máy chủ lưu trữ trung tâm (siem-server)."))
body_parts.append(bullet("Kiểm định & Chuẩn hóa dữ liệu (Normalization):", "Phân tích cấu trúc log thô, bóc tách các trường nghiệp vụ bảo mật theo định hướng chuẩn Elastic Common Schema (ECS) như thời gian sự kiện, tiến trình, tài khoản, địa chỉ IP nguồn."))
body_parts.append(bullet("Phát hiện & Cảnh báo (Detection & Alerting):", "Áp dụng bộ luật phát hiện (Detection Rules) trên dữ liệu thật để sinh cảnh báo theo 4 mức độ nghiêm trọng (Critical, High, Medium, Low) và quản lý trạng thái xử lý của SOC Analyst."))
body_parts.append(bullet("Trực quan hóa trên Website SIEM riêng:", "Xây dựng cổng thông tin điều hành an ninh bằng FastAPI và React + Ant Design, truy vấn dữ liệu thật từ Elasticsearch mà không phụ thuộc vào giao diện Kibana."))

body_parts.append(h2("1.2. Kiến trúc Hạ tầng & Mô hình Mạng Thực nghiệm"))
body_parts.append(p("Hệ thống được triển khai trên nền tảng ảo hóa VirtualBox kết nối qua mạng Host-only cô lập (dải mạng 192.168.56.0/24), đảm bảo an toàn tuyệt đối khi thử nghiệm và không phơi bày dịch vụ ra Internet:"))
body_parts.append(table(
    ["Thành phần / Máy", "Hệ điều hành & IP", "Công nghệ triển khai", "Vai trò trong hệ thống SIEM"],
    [
        ["Máy 1: siem-server", "Ubuntu Server 24.04.5 LTS\nIP: 192.168.56.10", "Docker & Docker Compose;\nElasticsearch 8.17.0 (:9200)\nKibana 8.17.0 (:5601)", "Lưu trữ tập trung, lập chỉ mục (Indexing) và cung cấp REST API tìm kiếm tốc độ cao cho toàn bộ dữ liệu log."],
        ["Máy 2: network-lab", "Ubuntu Server 24.04.5 LTS\nIP: 192.168.56.20", "Filebeat 8.17.0 (Systemd service);\nNguồn log: /var/log/syslog và /var/log/auth.log", "Đóng vai trò Endpoint được giám sát; liên tục theo dõi các file log hệ thống và xác thực để gửi về siem-server."],
        ["Máy Host: Windows", "Windows Host\nIP: 192.168.56.1", "Python 3.12, FastAPI (:8000),\nNode.js 20, React + Ant Design (:5173)", "Chạy Backend API, bộ phân tích Core SIEM (Parser/Normalizer/Rules) và giao diện Website SIEM chính."],
    ]
))
body_parts.append(bullet("Nguyên tắc bảo mật kiến trúc:", "Giao diện React Frontend (cổng 5173) KHÔNG kết nối trực tiếp tới Elasticsearch (cổng 9200). Mọi yêu cầu từ trình duyệt đều phải đi qua lớp trung gian FastAPI Backend (cổng 8000). Thông tin cấu hình kết nối Elasticsearch được lưu trong tệp biến môi trường (.env) ở phía Backend và được loại trừ khỏi Git."))

# PHẦN 2
body_parts.append(h1("PHẦN 2. KẾT QUẢ TRIỂN KHAI HẠ TẦNG VÀ THU THẬP LOG (TUẦN 1 – NỬA ĐẦU TUẦN 2)"))
body_parts.append(h2("2.1. Trạng thái Dịch vụ trên siem-server (192.168.56.10)"))
body_parts.append(p("Hai dịch vụ cốt lõi được đóng gói và vận hành bằng Docker Compose, chỉ lắng nghe trên giao diện mạng Host-only (192.168.56.10) để ngăn chặn truy cập trái phép từ bên ngoài:"))
body_parts.append(bullet("Container siem-elasticsearch:", "Chạy Elasticsearch 8.17.0, mở cổng 192.168.56.10:9200. Trạng thái Cluster đạt 'yellow' với 30 active primary shards và 0 unassigned primary shards (trạng thái yellow là hoàn toàn bình thường đối với cụm 1 node do 1 replica shard không cần phân bổ sang node thứ hai)."))
body_parts.append(bullet("Container siem-kibana:", "Chạy Kibana 8.17.0, mở cổng 192.168.56.10:5601, dùng làm công cụ đối chiếu dữ liệu phụ trợ."))
body_parts.append(bullet("Đồng bộ thời gian (NTP):", "Đã kiểm tra bằng lệnh timedatectl, xác nhận 'System clock synchronized: yes' theo múi giờ chuẩn UTC trên cả hai máy ảo."))

body_parts.append(h2("2.2. Cấu hình Thu thập Log trên network-lab (192.168.56.20)"))
body_parts.append(p("Trên máy nguồn network-lab, dịch vụ Filebeat 8.17.0 được cấu hình ở chế độ systemd service (active và enabled để tự khởi động lại khi bật máy). Tệp cấu hình /etc/filebeat/filebeat.yml sử dụng đầu vào filestream để thu thập đồng thời 2 nhóm nhật ký quan trọng:"))
body_parts.append(code_block([
    "filebeat.inputs:",
    "  - type: filestream",
    "    id: network-lab-system-logs",
    "    enabled: true",
    "    paths:",
    "      - /var/log/syslog",
    "      - /var/log/auth.log",
    "output.elasticsearch:",
    "  hosts: [\"http://192.168.56.10:9200\"]",
]))
body_parts.append(bullet("Giải thích lý do chọn filestream thuần (Raw Log):", "Thay vì bật sẵn module xử lý đóng gói của Filebeat, việc thu thập dòng log thô giúp đồ án tự chủ hoàn toàn trong việc xây dựng bộ Parser và Normalizer bằng ngôn ngữ Python ở phía Core SIEM, giúp chứng minh rõ ràng thuật toán bóc tách dữ liệu khi báo cáo."))

# PHẦN 3
body_parts.append(h1("PHẦN 3. KIỂM ĐỊNH CHẤT LƯỢNG DỮ LIỆU LOG THỰC TẾ (HOÀN THÀNH TUẦN 2)"))
body_parts.append(p("Trước khi thiết kế bộ chuẩn hóa và Website, nhóm đã thực hiện quy trình kiểm định chất lượng dữ liệu nghiêm ngặt bằng các truy vấn Elasticsearch DSL lưu tại thư mục docs/data-quality/."))

body_parts.append(h2("3.1. Thống kê Khối lượng và Nguồn Dữ liệu"))
body_parts.append(p("Dữ liệu từ network-lab được ghi vào Data Stream filebeat-8.17.0 (backing index thực tế: .ds-filebeat-8.17.0-2026.11.16-000001). Kết quả truy vấn thống kê thực tế:"))
body_parts.append(table(
    ["Nhóm Log", "Đường dẫn File trên máy nguồn", "Số lượng bản ghi (Documents)", "Đánh giá"],
    [
        ["System Log", "/var/log/syslog", "10.495+ bản ghi", "Thu thập liên tục các sự kiện hệ thống, systemd, dịch vụ nền."],
        ["Authentication Log", "/var/log/auth.log", "513+ bản ghi", "Thu thập đầy đủ các phiên đăng nhập SSH, lệnh sudo, cron, passwd."],
        ["Tổng cộng", "100% từ host: network-lab", "11.061+ bản ghi (khoảng 2.1 MB)", "Số bản ghi thiếu trường message (missing_message) = 0."],
    ]
))

body_parts.append(h2("3.2. Năm Phát hiện Kỹ thuật Quan trọng từ Mẫu Raw JSON & Cách giải quyết"))
body_parts.append(p("Qua việc trích xuất 4 mẫu Raw JSON đầu/cuối (lưu tại docs/data-quality/raw_samples_01.json) và đối chiếu trực tiếp với lệnh tail trên máy nguồn network-lab, 5 vấn đề kỹ thuật thực tế đã được phát hiện và xử lý:"))
body_parts.append(bullet("Phát hiện 1 – Độ trễ tiếp nhận và tính toàn vẹn sau khi tắt máy đột ngột:", "Khi thực hiện lệnh sudo grep trên network-lab lúc 17:40:07.206 UTC, bản ghi xuất hiện trên Elasticsearch lúc 17:40:12.191 UTC (độ trễ chỉ ~5 giây). Kiểm tra composite aggregation trên cặp (log.file.path, log.offset) trả về 0 bản ghi trùng lặp (duplicate_check rỗng), chứng tỏ Filebeat quản lý con trỏ đọc file (registry + inode) chính xác ngay cả sau khi tắt/bật lại máy ảo."))
body_parts.append(bullet("Phát hiện 2 – Sự khác biệt giữa Thời gian sự kiện và Thời gian đọc log (@timestamp):", "Trong các bản ghi cũ nhất đọc dồn lúc mới cài đặt, thời gian ghi trong nội dung log là ngày 10/11 nhưng trường @timestamp của Filebeat là ngày 16/11 (lệch 6 ngày). Nguyên nhân là filestream gán @timestamp bằng thời điểm Filebeat đọc dòng log. Cách giải quyết: Bộ Parser của Core SIEM đã được lập trình để trích xuất chuỗi thời gian chuẩn ISO8601 ở đầu dòng message làm thời gian sự kiện chính thức (timestamp), đồng thời giữ lại @timestamp của Filebeat làm thời điểm tiếp nhận (ingested_at)."))
body_parts.append(bullet("Phát hiện 3 – Kiểu dữ liệu match_only_text của trường message:", "Trong mapping mặc định của Filebeat 8.17.0, trường message có kiểu match_only_text (tối ưu dung lượng lưu trữ nhưng không cho phép chạy aggregation thống kê trực tiếp). Cách giải quyết: Xây dựng bộ Regex Parser trong Python để bóc tách các thông tin quan trọng (process_name, user_name, source_ip, event_action) ra các trường độc lập phục vụ thống kê và hiển thị bảng."))
body_parts.append(bullet("Phát hiện 4 – Chuẩn hóa định danh Host và địa chỉ IP:", "Filebeat ghi host.name ở dạng chữ thường ('network-lab') và host.hostname ở dạng có chữ hoa ('Network-Lab'), đồng thời mảng host.ip chứa tới 5 địa chỉ (gồm cả IP NAT 10.0.2.15, IPv6 và IP Host-only 192.168.56.20). Cách giải quyết: Chuẩn hóa lấy IP thuộc dải mạng quản trị 192.168.56.0/24 làm địa chỉ IP chính của Host khi hiển thị trên giao diện."))
body_parts.append(bullet("Phát hiện 5 – Nhiễu dữ liệu do Filebeat tự ghi log (Self-logging noise):", "Cứ mỗi 30 giây, tiến trình filebeat[622] lại ghi 1 dòng báo cáo monitoring vào /var/log/syslog, sau đó chính Filebeat lại đọc dòng này đẩy lên Elasticsearch (tạo ra 327 bản ghi nhiễu). Cách giải quyết: Tích hợp bộ lọc must_not (loại trừ message chứa 'filebeat[') ở cả API Dashboard và công tắc bật/tắt trên giao diện Security Events."))

# PHẦN 4
body_parts.append(h1("PHẦN 4. THIẾT KẾ VÀ XÂY DỰNG CORE SIEM & WEBSITE (TUẦN 3 – TUẦN 5)"))
body_parts.append(h2("4.1. Bộ Phân tích & Chuẩn hóa Dữ liệu (Regex Parser & ECS Normalizer)"))
body_parts.append(p("Tại tệp backend/app/siem/parser.py, hệ thống sử dụng biểu thức chính quy (Regular Expressions) được thiết kế riêng cho định dạng syslog chuẩn RFC5424/ISO8601 của Ubuntu Server 24.04:"))
body_parts.append(code_block([
    "# Mẫu log thực tế trên network-lab:",
    "2026-11-17T17:36:27.694176+00:00 Network-Lab sshd[797]: Accepted password for hd from 192.168.56.1 port 50283 ssh2",
    "",
    "# Kết quả sau khi qua hàm parse_raw_document() của Core SIEM:",
    "{",
    "  \"timestamp\": \"2026-11-17T17:36:27.694176+00:00\",   # Giờ gốc xảy ra sự kiện",
    "  \"ingested_at\": \"2026-11-17T17:36:34.682Z\",        # Giờ Elasticsearch tiếp nhận",
    "  \"host_name\": \"network-lab\",",
    "  \"host_ip\": \"192.168.56.20\",",
    "  \"log_group\": \"auth\",",
    "  \"process_name\": \"sshd\",",
    "  \"process_pid\": 797,",
    "  \"user_name\": \"hd\",",
    "  \"source_ip\": \"192.168.56.1\",",
    "  \"source_port\": 50283,",
    "  \"event_category\": \"authentication\",",
    "  \"event_action\": \"ssh_login\",",
    "  \"event_outcome\": \"success\"",
    "}"
]))
body_parts.append(p("Bên cạnh dịch vụ SSH (Accepted/Failed password), bộ Parser còn nhận diện tự động các lệnh thực thi quyền quản trị qua sudo (bóc tách USER, TTY, PWD, COMMAND), các phiên PAM (pam_unix session opened/closed cho cron, sudo, sshd) và trạng thái khởi동/dừng dịch vụ của systemd."))

body_parts.append(h2("4.2. Thiết kế Hệ thống API trên FastAPI Backend"))
body_parts.append(p("Backend được chia thành các module rõ ràng (core/config.py, services/es_service.py, siem/parser.py, api/routes.py) và cung cấp đầy đủ các RESTful API chuẩn JSON:"))
body_parts.append(table(
    ["Phương thức & Endpoint", "Chức năng kỹ thuật", "Dữ liệu trả về thực tế"],
    [
        ["GET /api/system/health", "Kiểm tra sức khỏe toàn hệ thống", "Trạng thái Cluster ES (yellow/green), tổng số document (11.061+), thời điểm nhận log mới nhất từ Filebeat."],
        ["GET /api/dashboard/overview", "Số liệu tổng quan cho trang chủ SOC", "Tổng số events đã lọc nhiễu, số lượng cảnh báo theo 4 mức Severity, phân bố theo file log, danh sách sự kiện mới nhất."],
        ["GET /api/events", "Tìm kiếm & Lọc Security Events", "Phân trang (page, page_size), tìm kiếm từ khóa (q), lọc theo nguồn (/var/log/auth.log, /var/log/syslog) và ẩn nhiễu Filebeat."],
        ["GET /api/events/{id}", "Truy vết chi tiết 1 sự kiện", "Trả về đồng thời các trường đã chuẩn hóa (Normalized) và toàn bộ đối tượng Raw JSON (_source) để đối chiếu bằng chứng."],
        ["GET /api/alerts &\nPATCH /api/alerts/{id}/status", "Quản lý Cảnh báo Bảo mật", "Đối sánh các Detection Rules đang bật với dữ liệu log thật; cho phép cập nhật trạng thái xử lý (New, Investigating, Resolved, False Positive)."],
        ["GET /api/rules &\nPATCH /api/rules/{id}", "Quản lý Bộ luật Phát hiện", "Liệt kê danh sách Detection Rules kèm số lượng bản ghi khớp thực tế trên ES; cho phép Bật/Tắt (Enable/Disable) từng luật."],
        ["GET /api/analytics/network", "Phân tích Hoạt động Mạng", "Thống kê Top Source IP, Top User và danh sách các phiên kết nối mạng SSH/TCP (Source IP:Port -> Dest IP:22)."],
    ]
))

body_parts.append(h2("4.3. Bộ Luật Phát hiện (Detection Rules) Đang Vận hành"))
body_parts.append(p("Tuân thủ nguyên tắc 'chỉ xây dựng luật trên những trường và nguồn log thực sự tồn tại', 4 luật phát hiện cốt lõi đã được tích hợp:"))
body_parts.append(table(
    ["Mã Luật", "Tên Luật Phát hiện", "Điều kiện khớp trên Log thực tế", "Mức độ (Severity)"],
    [
        ["RULE-001", "SSH Brute-Force / Multiple Failed Logins", "Nguồn /var/log/auth.log có tiến trình sshd và thông điệp chứa 'Failed password'", "High"],
        ["RULE-002", "SSH Remote Login Accepted", "Nguồn /var/log/auth.log có tiến trình sshd và thông điệp chứa 'Accepted password'", "Low"],
        ["RULE-003", "Root Privilege Escalation via Sudo", "Nguồn /var/log/auth.log có tiến trình sudo thực thi lệnh quyền root ('COMMAND=')", "Medium"],
        ["RULE-004", "Direct Password Change Detected", "Nguồn /var/log/auth.log ghi nhận sự kiện thay đổi mật khẩu tài khoản ('password for')", "Critical"],
    ]
))

body_parts.append(h2("4.4. Giao diện Website SIEM (React + Ant Design SOC Dashboard)"))
body_parts.append(p("Giao diện người dùng được phát triển bằng React 18, Vite và thư viện Ant Design 5 theo phong cách Dark Mode chuyên dụng cho Trung tâm Điều hành An ninh (SOC), gồm 6 phân hệ tương ứng trên thanh điều hướng bên trái:"))
body_parts.append(bullet("1. Overview Dashboard:", "Hiển thị 4 thẻ chỉ số lớn (Tổng Events đã lọc nhiễu, Tổng Security Alerts, Phiên SSH thành công, Lệnh Sudo), thống kê cảnh báo theo mức độ Critical/High/Medium/Low, thống kê theo file nguồn và bảng sự kiện thời gian thực."))
body_parts.append(bullet("2. Security Events:", "Bảng tra cứu nhật ký có thanh tìm kiếm từ khóa, bộ lọc nguồn log (Auth Log / System Log), công tắc ẩn nhiễu Filebeat và nút 'JSON' mở ngăn kéo (Drawer) xem song song dữ liệu Normalized và Raw JSON gốc."))
body_parts.append(bullet("3. Security Alerts:", "Danh sách cảnh báo kèm bộ lọc theo Severity và Status; tích hợp hộp chọn cho phép đổi trạng thái cảnh báo trực tiếp trên từng dòng và xem Event gốc gây ra cảnh báo."))
body_parts.append(bullet("4. Network Analytics:", "Bảng xếp hạng Top IP nguồn kết nối SSH (ví dụ 192.168.56.1), Top tài khoản truy cập và nhật ký chi tiết các kết nối mạng."))
body_parts.append(bullet("5. Detection Rules:", "Bảng quản lý 4 luật phát hiện, hiển thị số lượng sự kiện khớp thực tế của từng luật và nút gạt (Switch) Bật/Tắt luật tức thời."))
body_parts.append(bullet("6. System Monitoring:", "Hiển thị thông số sức khỏe trực tiếp của 3 thành phần: Elasticsearch Server (192.168.56.10), Filebeat Collector trên network-lab (192.168.56.20) và FastAPI Backend."))

# PHẦN 5
body_parts.append(h1("PHẦN 5. KỊCH BẢN TRÌNH BÀY & DEMO TRỰC TIẾP VỚI GIẢNG VIÊN HƯỚNG DẪN"))
body_parts.append(p("Để buổi báo cáo tiến độ diễn ra mạch lạc, thuyết phục và chứng minh được hệ thống hoạt động với dữ liệu thật 100%, bạn có thể trình bày theo 4 bước ngắn gọn sau:"))
body_parts.append(bullet("Bước 1 – Trình bày Kiến trúc & Kết quả Kiểm định Chất lượng Log (3 phút):", "Mở sơ đồ kiến trúc và bảng kết quả Phần 3 trong báo cáo này. Nhấn mạnh rằng nhóm không chỉ cài đặt công cụ mà đã kiểm tra sâu cấu trúc Raw JSON, phát hiện và xử lý vấn đề lệch múi giờ/thời điểm đọc (@timestamp vs event_time), loại bỏ 327 bản ghi nhiễu tự sinh của Filebeat và kiểm chứng không trùng lặp dữ liệu."))
body_parts.append(bullet("Bước 2 – Demo Trạng thái Hạ tầng trên Màn hình System Monitoring (2 phút):", "Mở Website tại http://127.0.0.1:5173, chọn tab '6. System Monitoring' để thầy thấy kết nối thực tế tới Elasticsearch 8.17.0 (192.168.56.10) và Filebeat trên network-lab (192.168.56.20) kèm thời gian bản ghi mới nhất vừa gửi về."))
body_parts.append(bullet("Bước 3 – Demo Khả năng Chuẩn hóa (Normalized vs Raw JSON) (3 phút):", "Chuyển sang tab '2. Security Events', lọc riêng '/var/log/auth.log', bấm nút 'JSON' ở một dòng sự kiện SSH hoặc Sudo. Chỉ cho thầy thấy 2 tab đối chiếu: một bên là dữ liệu đã được Python Parser bóc tách sạch sẽ (User, Source IP, Process, PID), một bên là bằng chứng Raw JSON gốc từ Elasticsearch."))
body_parts.append(bullet("Bước 4 – Demo Phát hiện Cảnh báo & Quản lý Vòng đời Alert (3 phút):", "Mở tab '3. Security Alerts' và '5. Detection Rules'. Thử thực hiện 1 lệnh sudo hoặc đăng nhập SSH sai mật khẩu trên máy network-lab, sau đó bấm nút 'Làm mới dữ liệu thật' trên góc phải Website để cảnh báo mới xuất hiện ngay lập tức, rồi thao tác đổi trạng thái từ 'New' sang 'Investigating'."))

# PHẦN 6
body_parts.append(h1("PHẦN 6. ĐỊNH HƯỚNG CÔNG VIỆC TIẾP THEO"))
body_parts.append(bullet("1. Mở rộng Kịch bản Kiểm thử Tấn công trong Lab:", "Thực hiện các kịch bản thử nghiệm có kiểm soát (như thử đăng nhập SSH sai mật khẩu nhiều lần liên tiếp) để thu thập đầy đủ mẫu cảnh báo mức High và đánh giá khả năng tương quan sự kiện (Event Correlation: đăng nhập thành công ngay sau chuỗi thất bại)."))
body_parts.append(bullet("2. Lưu trữ Bền vững Cảnh báo vào Index riêng:", "Đồng bộ trạng thái xử lý Alert và các bản ghi đã chuẩn hóa vào các index chuyên biệt trên Elasticsearch (siem-events-*, siem-alerts-*) thông qua tiến trình nền."))
body_parts.append(bullet("3. Đánh giá Hiệu năng & Hoàn thiện Báo cáo Tổng kết (Tuần 6):", "Đo đạc chi tiết độ trễ tiếp nhận/phát hiện, mức tiêu thụ CPU/RAM của các máy ảo và hoàn thiện bộ tài liệu nghiệm thu cuối kỳ."))

body_xml = "".join(body_parts)

document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    {body_xml}
    <w:sectPr>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1417" w:header="720" w:footer="720" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>
"""

content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>
"""

rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""

with zipfile.ZipFile(OUTPUT_PATH, "w", zipfile.ZIP_DEFLATED) as docx:
    docx.writestr("[Content_Types].xml", content_types_xml.strip())
    docx.writestr("_rels/.rels", rels_xml.strip())
    docx.writestr("word/document.xml", document_xml.strip())

print("Created:", OUTPUT_PATH)
