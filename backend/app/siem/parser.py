import json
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
SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)(?:\s+port\s+(?P<src_port>\d+))?"
)
SUDO_COMMAND_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+?)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
PAM_SESSION_RE = re.compile(
    r"pam_unix\((?P<service>[^)]+)\):\s+session\s+(?P<state>opened|closed)\s+for\s+user\s+(?P<user>[^\s(]+)"
)
ACCOUNT_USER_RE = re.compile(
    r"(?:password for ['\"]?(?P<pw_user>[^'\"\s]+)['\"]?|name=(?P<acct_name>[^,\s]+))"
)
UFW_HEADER_RE = re.compile(r"\[UFW\s+(?P<action>[A-Z\s]+)\]")
UFW_KV_RE = re.compile(r"\b([A-Z]+)=([^\s]*)")
PROTO_NUM_MAP = {"1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP", "58": "ICMPV6"}

SENSITIVE_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/passwd")
CRITICAL_SERVICES = ("ssh.service", "OpenBSD Secure Shell", "ufw.service", "filebeat.service", "suricata.service")


def _normalize_tz_offset(ts: str) -> str:
    s = ts.strip()
    if len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
        return s[:-2] + ":" + s[-2:]
    return s


def parse_raw_document(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Chuyển đổi document thô từ filebeat-* thành cấu trúc chuẩn hóa phục vụ lưu trữ ECS và hiển thị."""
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

    if "auth.log" in file_path:
        log_group = "auth"
    elif "ufw.log" in file_path:
        log_group = "ufw"
    elif "eve.json" in file_path:
        log_group = "suricata"
    elif "syslog" in file_path:
        log_group = "syslog"
    else:
        log_group = "other"

    event_time = ingest_time
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    content = raw_message
    user_name: Optional[str] = None
    target_user: Optional[str] = None
    sudo_command: Optional[str] = None
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    network_protocol: Optional[str] = None
    network_direction: Optional[str] = None
    firewall_action: Optional[str] = None
    ids_signature: Optional[str] = None
    ids_signature_id: Optional[int] = None
    ids_category: Optional[str] = None
    ids_severity: Optional[int] = None
    event_category = "authentication" if log_group == "auth" else "system"
    event_action: Optional[str] = None
    event_outcome: Optional[str] = None

    is_suricata = log_group == "suricata" or (
        raw_message.lstrip().startswith("{") and "eve.json" in file_path
    )

    if is_suricata:
        log_group = "suricata"
        process_name = "suricata"
        try:
            eve = json.loads(raw_message)
            if isinstance(eve, dict):
                if eve.get("timestamp"):
                    event_time = _normalize_tz_offset(str(eve["timestamp"]))
                etype = str(eve.get("event_type") or "flow").lower()
                source_ip = eve.get("src_ip") or None
                dest_ip = eve.get("dest_ip") or primary_ip
                proto_raw = str(eve.get("proto") or "").strip().upper()
                network_protocol = PROTO_NUM_MAP.get(proto_raw, proto_raw) if proto_raw else None

                sport = eve.get("src_port")
                source_port = (
                    int(sport)
                    if isinstance(sport, int) and sport > 0 and network_protocol != "ICMP"
                    else None
                )
                dport = eve.get("dest_port")
                dest_port = (
                    int(dport)
                    if isinstance(dport, int) and dport > 0 and network_protocol != "ICMP"
                    else None
                )

                dir_raw = eve.get("direction")
                if dir_raw == "to_server":
                    network_direction = "inbound"
                elif dir_raw == "to_client":
                    network_direction = "outbound"

                target_str = f"{dest_ip}:{dest_port}" if dest_port else (dest_ip or "")
                if etype == "alert":
                    alert_obj = eve.get("alert") or {}
                    event_category = "network_ids"
                    event_action = "suricata_alert"
                    event_outcome = "failure"
                    ids_signature = alert_obj.get("signature")
                    sid_val = alert_obj.get("signature_id")
                    ids_signature_id = int(sid_val) if isinstance(sid_val, int) else None
                    ids_category = alert_obj.get("category")
                    sev_val = alert_obj.get("severity")
                    ids_severity = int(sev_val) if isinstance(sev_val, int) else None
                    content = (
                        f"[IDS SID:{ids_signature_id or '?'}] {ids_signature or 'Suricata Alert'} "
                        f"({ids_category or 'NSM'}) | {network_protocol or ''} {source_ip or ''} -> {target_str}"
                    )
                else:
                    event_category = "network_traffic"
                    event_action = f"suricata_{etype}"
                    event_outcome = "success"
                    content = f"[Suricata {etype.upper()}] {network_protocol or ''} {source_ip or ''} -> {target_str}"
        except json.JSONDecodeError:
            pass
    else:
        m = SYSLOG_LINE_RE.match(raw_message)
        if m:
            event_time = m.group("event_time")
            process_name = m.group("process")
            pid_str = m.group("pid")
            process_pid = int(pid_str) if pid_str and pid_str.isdigit() else None
            content = m.group("content")

            if log_group == "ufw" or "[UFW " in content:
                log_group = "ufw"
                event_category = "firewall"
                m_ufw = UFW_HEADER_RE.search(content)
                raw_act = m_ufw.group("action").strip().upper() if m_ufw else ""
                if "BLOCK" in raw_act:
                    firewall_action = "BLOCK"
                    event_action = "ufw_block"
                    event_outcome = "failure"
                elif "ALLOW" in raw_act:
                    firewall_action = "ALLOW"
                    event_action = "ufw_allow"
                    event_outcome = "success"
                else:
                    firewall_action = "AUDIT"
                    event_action = "ufw_audit"
                    event_outcome = "unknown"

                kv = dict(UFW_KV_RE.findall(content))
                source_ip = kv.get("SRC") or None
                dest_ip = kv.get("DST") or primary_ip
                spt = kv.get("SPT", "")
                source_port = int(spt) if spt.isdigit() else None
                dpt = kv.get("DPT", "")
                dest_port = int(dpt) if dpt.isdigit() else None
                proto_raw = (kv.get("PROTO") or "").strip().upper()
                network_protocol = PROTO_NUM_MAP.get(proto_raw, proto_raw) if proto_raw else None

                in_if = kv.get("IN", "")
                out_if = kv.get("OUT", "")
                if in_if and not out_if:
                    network_direction = "inbound"
                elif out_if and not in_if:
                    network_direction = "outbound"

            elif process_name == "sshd":
                event_category = "authentication"
                m_acc = SSH_ACCEPTED_RE.search(content)
                m_fail = SSH_FAILED_RE.search(content)
                m_inv = SSH_INVALID_USER_RE.search(content)
                if m_acc:
                    user_name = m_acc.group("user")
                    source_ip = m_acc.group("src_ip")
                    source_port = int(m_acc.group("src_port"))
                    dest_ip = primary_ip
                    dest_port = 22
                    network_protocol = "SSH"
                    event_action = "ssh_login"
                    event_outcome = "success"
                elif m_fail:
                    user_name = m_fail.group("user")
                    source_ip = m_fail.group("src_ip")
                    source_port = int(m_fail.group("src_port"))
                    dest_ip = primary_ip
                    dest_port = 22
                    network_protocol = "SSH"
                    event_action = "ssh_login"
                    event_outcome = "failure"
                elif m_inv:
                    user_name = m_inv.group("user")
                    source_ip = m_inv.group("src_ip")
                    if m_inv.group("src_port"):
                        source_port = int(m_inv.group("src_port"))
                    dest_ip = primary_ip
                    dest_port = 22
                    network_protocol = "SSH"
                    event_action = "ssh_invalid_user"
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
                    target_user = m_sudo.group("target_user")
                    sudo_command = m_sudo.group("command").strip()
                    if any(sf in sudo_command for sf in SENSITIVE_FILES):
                        event_action = "sudo_sensitive_access"
                    else:
                        event_action = "sudo_command"
                    event_outcome = "success"
                elif "authentication failure" in content or "NOT in sudoers" in content or "incorrect password" in content:
                    event_action = "sudo_auth_failure"
                    event_outcome = "failure"
                else:
                    m_pam = PAM_SESSION_RE.search(content)
                    if m_pam:
                        user_name = m_pam.group("user")
                        event_action = f"sudo_session_{m_pam.group('state')}"
                        event_outcome = "success"

            elif process_name in ("passwd", "chpasswd", "useradd", "usermod", "userdel", "groupadd"):
                event_category = "account_management"
                m_acct = ACCOUNT_USER_RE.search(content)
                if m_acct:
                    user_name = m_acct.group("pw_user") or m_acct.group("acct_name")
                if process_name in ("passwd", "chpasswd") or "password for" in content:
                    event_action = "password_change"
                else:
                    event_action = f"account_{process_name}"
                event_outcome = "failure" if "failure" in content.lower() or "error" in content.lower() else "success"

            elif process_name in ("systemd", "systemd-logind"):
                event_category = "system_service"
                if "Started " in content or "Finished " in content:
                    event_action = "service_start"
                    event_outcome = "success"
                elif "Stopped " in content or "Stopping " in content:
                    if any(svc in content for svc in CRITICAL_SERVICES):
                        event_action = "critical_service_stop"
                    else:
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
        "target_user": target_user,
        "sudo_command": sudo_command,
        "source_ip": source_ip,
        "source_port": source_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "network_protocol": network_protocol,
        "network_direction": network_direction,
        "firewall_action": firewall_action,
        "ids_signature": ids_signature,
        "ids_signature_id": ids_signature_id,
        "ids_category": ids_category,
        "ids_severity": ids_severity,
        "event_category": event_category,
        "event_action": event_action,
        "event_outcome": event_outcome,
        "message_content": content,
        "raw_message": raw_message,
        "raw_document": source,
    }
