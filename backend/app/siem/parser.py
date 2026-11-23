import re
from typing import Any, Dict, Optional

# Regex chuẩn cho dòng log Ubuntu 24.04 RFC5424/ISO8601:
# Ví dụ: 2026-11-17T17:36:27.694176+00:00 Network-Lab sshd[797]: Accepted password for hd from 192.168.56.1 port 50283 ssh2
SYSLOG_LINE_RE = re.compile(
    r"^(?P<event_time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<content>.*)$",
    re.DOTALL,
)

SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
SUDO_COMMAND_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+?)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
PAM_SESSION_RE = re.compile(
    r"pam_unix\((?P<service>[^)]+)\):\s+session\s+(?P<state>opened|closed)\s+for\s+user\s+(?P<user>[^\s(]+)"
)


def parse_raw_document(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Chuyển đổi document thô từ filebeat-* thành cấu trúc chuẩn hóa phục vụ hiển thị và phân tích."""
    source = hit.get("_source", {})
    raw_message = source.get("message", "")
    ingest_time = source.get("@timestamp")
    file_path = source.get("log", {}).get("file", {}).get("path", "unknown")

    host_obj = source.get("host", {})
    host_ips = host_obj.get("ip", [])
    primary_ip = next(
        (ip for ip in host_ips if isinstance(ip, str) and ip.startswith("192.168.56.")),
        host_ips[0] if host_ips else None,
    )

    log_group = "auth" if "auth.log" in file_path else ("syslog" if "syslog" in file_path else "other")

    event_time = ingest_time
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    content = raw_message
    user_name: Optional[str] = None
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    event_category = "system" if log_group == "syslog" else "authentication"
    event_action: Optional[str] = None
    event_outcome: Optional[str] = None

    m = SYSLOG_LINE_RE.match(raw_message)
    if m:
        event_time = m.group("event_time")
        process_name = m.group("process")
        pid_str = m.group("pid")
        process_pid = int(pid_str) if pid_str and pid_str.isdigit() else None
        content = m.group("content")

        if process_name == "sshd":
            event_category = "authentication"
            m_acc = SSH_ACCEPTED_RE.search(content)
            m_fail = SSH_FAILED_RE.search(content)
            if m_acc:
                user_name = m_acc.group("user")
                source_ip = m_acc.group("src_ip")
                source_port = int(m_acc.group("src_port"))
                event_action = "ssh_login"
                event_outcome = "success"
            elif m_fail:
                user_name = m_fail.group("user")
                source_ip = m_fail.group("src_ip")
                source_port = int(m_fail.group("src_port"))
                event_action = "ssh_login"
                event_outcome = "failure"
            else:
                m_pam = PAM_SESSION_RE.search(content)
                if m_pam:
                    user_name = m_pam.group("user")
                    event_action = f"ssh_session_{m_pam.group('state')}"
                    event_outcome = "success"
        elif process_name == "sudo":
            event_category = "privilege"
            m_sudo = SUDO_COMMAND_RE.search(content)
            if m_sudo:
                user_name = m_sudo.group("user")
                event_action = "sudo_command"
                event_outcome = "success"
            else:
                m_pam = PAM_SESSION_RE.search(content)
                if m_pam:
                    user_name = m_pam.group("user")
                    event_action = f"sudo_session_{m_pam.group('state')}"
                    event_outcome = "success"
        elif process_name in ("systemd", "systemd-logind"):
            event_category = "system_service"
            if "Started " in content or "Finished " in content:
                event_action = "service_start"
                event_outcome = "success"
            elif "Stopped " in content or "Stopping " in content:
                event_action = "service_stop"
                event_outcome = "success"
        else:
            m_pam = PAM_SESSION_RE.search(content)
            if m_pam:
                user_name = m_pam.group("user")
                event_action = f"{m_pam.group('service')}_session_{m_pam.group('state')}"
                event_outcome = "success"

    return {
        "id": hit.get("_id"),
        "index": hit.get("_index"),
        "timestamp": event_time,
        "ingested_at": ingest_time,
        "host_name": host_obj.get("name", "unknown"),
        "host_hostname": host_obj.get("hostname", "unknown"),
        "host_ip": primary_ip,
        "log_file": file_path,
        "log_group": log_group,
        "log_offset": source.get("log", {}).get("offset"),
        "process_name": process_name,
        "process_pid": process_pid,
        "user_name": user_name,
        "source_ip": source_ip,
        "source_port": source_port,
        "event_category": event_category,
        "event_action": event_action,
        "event_outcome": event_outcome,
        "message_content": content,
        "raw_message": raw_message,
        "raw_document": source,
    }
