"""Bộ chuẩn hóa dữ liệu (ECS Normalizer & Enrichment) cho Tầng Lưu trữ siem-events-*."""

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple
from app.core.config import settings
from app.siem.parser import parse_raw_document


def is_noise_hit(hit: Dict[str, Any]) -> bool:
    """Kiểm tra bản ghi có phải log tự sinh gây nhiễu (filebeat monitoring hoặc suricata stats) hay không."""
    src = hit.get("_source", {})
    msg = src.get("message", "")
    if "filebeat[" in msg:
        return True
    file_path = src.get("log", {}).get("file", {}).get("path", "")
    if "eve.json" in file_path and ('"event_type":"stats"' in msg or '"event_type": "stats"' in msg):
        return True
    return False


def _parse_iso_dt(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        s = ts_str.strip()
        if len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
            s = s[:-2] + ":" + s[-2:]
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _valid_ip_or_none(ip_str: Optional[str]) -> Optional[str]:
    if not ip_str:
        return None
    try:
        ipaddress.ip_address(ip_str)
        return ip_str
    except ValueError:
        return None


def _check_internal_ip(ip_str: Optional[str]) -> Optional[bool]:
    if not ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback
    except ValueError:
        return None


def normalize_hit_for_storage(hit: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    """
    Chuẩn hóa 1 raw hit từ filebeat-* thành document chuẩn ECS để ghi vào siem-events-YYYY.MM.
    Trả về: (target_index, event_id, normalized_doc)
    """
    parsed = parse_raw_document(hit)
    raw_doc_id = parsed["id"]
    event_id = f"EVT-{raw_doc_id}"
    now_utc = datetime.now(timezone.utc)

    dt_event = _parse_iso_dt(parsed.get("timestamp"))
    dt_ingest = _parse_iso_dt(parsed.get("ingested_at"))

    ingestion_lag_ms: Optional[int] = None
    if dt_event and dt_ingest:
        lag = int((dt_ingest - dt_event).total_seconds() * 1000)
        ingestion_lag_ms = max(0, lag)

    target_month = (dt_event or now_utc).strftime("%Y.%m")
    target_index = f"{settings.ES_EVENTS_PREFIX}-{target_month}"

    source_ip = _valid_ip_or_none(parsed.get("source_ip"))
    dest_ip = _valid_ip_or_none(parsed.get("dest_ip"))
    host_ip = _valid_ip_or_none(parsed.get("host_ip"))
    is_internal = _check_internal_ip(source_ip)

    network_direction: Optional[str] = parsed.get("network_direction")
    if network_direction is None and source_ip:
        if source_ip in ("127.0.0.1", "::1"):
            network_direction = "local"
        elif is_internal:
            network_direction = "internal"
        else:
            network_direction = "inbound"

    normalized_doc: Dict[str, Any] = {
        "event_id": event_id,
        "raw_doc_id": raw_doc_id,
        "raw_index": parsed.get("index"),
        "timestamp": (dt_event or now_utc).isoformat(),
        "ingested_at": (dt_ingest or now_utc).isoformat(),
        "normalized_at": now_utc.isoformat(),
        "ingestion_lag_ms": ingestion_lag_ms,
        "log_group": parsed.get("log_group"),
        "log_file": parsed.get("log_file"),
        "log_offset": parsed.get("log_offset"),
        "host_name": parsed.get("host_name"),
        "host_hostname": parsed.get("host_hostname"),
        "host_ip": host_ip,
        "process_name": parsed.get("process_name"),
        "process_pid": parsed.get("process_pid"),
        "user_name": parsed.get("user_name"),
        "target_user": parsed.get("target_user"),
        "sudo_command": parsed.get("sudo_command"),
        "source_ip": source_ip,
        "source_port": parsed.get("source_port"),
        "dest_ip": dest_ip,
        "dest_port": parsed.get("dest_port"),
        "network_protocol": parsed.get("network_protocol"),
        "network_direction": network_direction,
        "firewall_action": parsed.get("firewall_action"),
        "ids_signature": parsed.get("ids_signature"),
        "ids_signature_id": parsed.get("ids_signature_id"),
        "ids_category": parsed.get("ids_category"),
        "ids_severity": parsed.get("ids_severity"),
        "event_category": parsed.get("event_category"),
        "event_action": parsed.get("event_action"),
        "event_outcome": parsed.get("event_outcome"),
        "is_internal_src": is_internal,
        "message_content": parsed.get("message_content"),
        "raw_message": parsed.get("raw_message"),
    }

    return target_index, event_id, normalized_doc
