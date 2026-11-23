from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from app.core.config import settings
from app.services.es_service import es_service
from app.siem.parser import parse_raw_document

router = APIRouter(prefix="/api")

# Bộ luật phát hiện ban đầu bám sát đúng log thật của network-lab (/var/log/auth.log & /var/log/syslog)
DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "id": "RULE-001",
        "name": "SSH Brute-Force / Multiple Failed Logins",
        "description": "Phát hiện đăng nhập SSH thất bại (Failed password) trên /var/log/auth.log.",
        "log_source": "/var/log/auth.log",
        "condition": "process.name == 'sshd' AND message CONTAINS 'Failed password'",
        "query_phrase": "Failed password",
        "severity": "High",
        "enabled": True,
    },
    {
        "id": "RULE-002",
        "name": "SSH Remote Login Accepted",
        "description": "Ghi nhận phiên đăng nhập SSH thành công từ máy trạm quản trị hoặc mạng ngoài.",
        "log_source": "/var/log/auth.log",
        "condition": "process.name == 'sshd' AND message CONTAINS 'Accepted password'",
        "query_phrase": "Accepted password",
        "severity": "Low",
        "enabled": True,
    },
    {
        "id": "RULE-003",
        "name": "Root Privilege Escalation via Sudo",
        "description": "Phát hiện thực thi lệnh với quyền root thông qua sudo.",
        "log_source": "/var/log/auth.log",
        "condition": "process.name == 'sudo' AND message CONTAINS 'COMMAND='",
        "query_phrase": "COMMAND=",
        "severity": "Medium",
        "enabled": True,
    },
    {
        "id": "RULE-004",
        "name": "Direct Password Change Detected",
        "description": "Phát hiện sự kiện thay đổi mật khẩu tài khoản hệ thống (passwd).",
        "log_source": "/var/log/auth.log",
        "condition": "process.name == 'passwd' AND message CONTAINS 'password for'",
        "query_phrase": "password for",
        "severity": "Critical",
        "enabled": True,
    },
]

# Lưu trạng thái xử lý Alert và bật/tắt Rule (sẽ đồng bộ vào index siem-alerts-* / siem-rules ở Tuần 4)
ALERT_STATUS_STORE: Dict[str, str] = {}
RULE_ENABLED_STORE: Dict[str, bool] = {r["id"]: r["enabled"] for r in DEFAULT_RULES}


class AlertStatusUpdate(BaseModel):
    status: str


class RuleToggleUpdate(BaseModel):
    enabled: bool


@router.get("/system/health")
async def get_system_health() -> Dict[str, Any]:
    """Kiểm tra trạng thái Elasticsearch, Collector (Filebeat) và tiến trình Backend."""
    try:
        cluster = await es_service.request("GET", "/_cluster/health")
        latest_res = await es_service.request(
            "POST",
            f"/{settings.ES_RAW_INDEX}/_search",
            json_body={
                "size": 1,
                "sort": [{"@timestamp": "desc"}],
                "track_total_hits": True,
            },
        )
        hits = latest_res.get("hits", {}).get("hits", [])
        total_docs = latest_res.get("hits", {}).get("total", {}).get("value", 0)
        latest_ts = hits[0]["_source"].get("@timestamp") if hits else None
        agent_info = hits[0]["_source"].get("agent", {}) if hits else {}
        host_info = hits[0]["_source"].get("host", {}) if hits else {}

        return {
            "status": "ok",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "elasticsearch": {
                "reachable": True,
                "url": settings.ES_URL,
                "cluster_name": cluster.get("cluster_name"),
                "cluster_status": cluster.get("status"),
                "active_shards": cluster.get("active_shards"),
                "unassigned_shards": cluster.get("unassigned_shards"),
                "total_raw_documents": total_docs,
            },
            "collector": {
                "type": agent_info.get("type", "filebeat"),
                "version": agent_info.get("version", "8.17.0"),
                "host": host_info.get("hostname", "Network-Lab"),
                "host_ips": host_info.get("ip", []),
                "os": host_info.get("os", {}).get("version", "Ubuntu 24.04.5 LTS"),
                "last_event_ingested_at": latest_ts,
            },
            "backend": {
                "service": "FastAPI SIEM Backend",
                "status": "running",
            },
        }
    except HTTPException as exc:
        return {
            "status": "degraded",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "elasticsearch": {
                "reachable": False,
                "url": settings.ES_URL,
                "error": exc.detail,
            },
            "backend": {"service": "FastAPI SIEM Backend", "status": "running"},
        }


@router.get("/dashboard/overview")
async def get_dashboard_overview(
    exclude_filebeat_noise: bool = Query(True, description="Ẩn log tự sinh của filebeat monitoring")
) -> Dict[str, Any]:
    """Lấy số liệu tổng quan từ dữ liệu thực tế trong Elasticsearch."""
    must_not: List[Dict[str, Any]] = []
    if exclude_filebeat_noise:
        must_not.append({"match_phrase": {"message": "filebeat["}})

    body: Dict[str, Any] = {
        "size": 8,
        "track_total_hits": True,
        "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"must_not": must_not}} if must_not else {"match_all": {}},
        "aggs": {
            "by_log_file": {"terms": {"field": "log.file.path", "size": 10}},
            "by_host": {"terms": {"field": "host.name", "size": 10}},
            "events_over_time": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": "1h",
                    "min_doc_count": 0,
                }
            },
            "ssh_accepted": {"filter": {"match_phrase": {"message": "Accepted password"}}},
            "ssh_failed": {"filter": {"match_phrase": {"message": "Failed password"}}},
            "sudo_events": {"filter": {"match_phrase": {"message": "COMMAND="}}},
            "passwd_events": {"filter": {"match_phrase": {"message": "password for"}}},
        },
    }

    res = await es_service.request("POST", f"/{settings.ES_RAW_INDEX}/_search", json_body=body)
    aggs = res.get("aggregations", {})
    total_events = res.get("hits", {}).get("total", {}).get("value", 0)
    recent_events = [parse_raw_document(h) for h in res.get("hits", {}).get("hits", [])]

    c_critical = aggs.get("passwd_events", {}).get("doc_count", 0)
    c_high = aggs.get("ssh_failed", {}).get("doc_count", 0)
    c_medium = aggs.get("sudo_events", {}).get("doc_count", 0)
    c_low = aggs.get("ssh_accepted", {}).get("doc_count", 0)

    return {
        "total_events": total_events,
        "exclude_filebeat_noise": exclude_filebeat_noise,
        "security_highlights": {
            "ssh_accepted_count": c_low,
            "ssh_failed_count": c_high,
            "sudo_usage_count": c_medium,
            "active_alerts_count": c_critical + c_high + c_medium + c_low,
        },
        "alerts_by_severity": {
            "Critical": c_critical,
            "High": c_high,
            "Medium": c_medium,
            "Low": c_low,
        },
        "by_log_file": aggs.get("by_log_file", {}).get("buckets", []),
        "by_host": aggs.get("by_host", {}).get("buckets", []),
        "timeline": [
            {"time": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in aggs.get("events_over_time", {}).get("buckets", [])[-24:]
        ],
        "recent_events": recent_events,
    }


@router.get("/events")
async def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    q: Optional[str] = Query(None, description="Từ khóa tìm kiếm trong message"),
    log_file: Optional[str] = Query(None, description="Lọc theo đường dẫn file log"),
    host: Optional[str] = Query(None, description="Lọc theo host.name"),
    exclude_filebeat_noise: bool = Query(True, description="Ẩn log tự sinh của filebeat"),
) -> Dict[str, Any]:
    """Truy vấn danh sách Security Events có phân trang, tìm kiếm và chuẩn hóa trường hiển thị."""
    must: List[Dict[str, Any]] = []
    filter_clauses: List[Dict[str, Any]] = []
    must_not: List[Dict[str, Any]] = []

    if q and q.strip():
        must.append({"match_phrase": {"message": q.strip()}})
    if log_file and log_file.strip():
        filter_clauses.append({"term": {"log.file.path": log_file.strip()}})
    if host and host.strip():
        filter_clauses.append({"term": {"host.name": host.strip()}})
    if exclude_filebeat_noise:
        must_not.append({"match_phrase": {"message": "filebeat["}})

    body: Dict[str, Any] = {
        "from": (page - 1) * page_size,
        "size": page_size,
        "track_total_hits": True,
        "sort": [{"@timestamp": "desc"}],
        "query": {
            "bool": {
                "must": must,
                "filter": filter_clauses,
                "must_not": must_not,
            }
        },
    }

    res = await es_service.request("POST", f"/{settings.ES_RAW_INDEX}/_search", json_body=body)
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    items = [parse_raw_document(h) for h in res.get("hits", {}).get("hits", [])]

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


@router.get("/events/{event_id}")
async def get_event_detail(event_id: str) -> Dict[str, Any]:
    """Lấy chi tiết 1 event theo ID."""
    res = await es_service.request(
        "POST",
        f"/{settings.ES_RAW_INDEX}/_search",
        json_body={"size": 1, "query": {"ids": {"values": [event_id]}}},
    )
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy event với ID: {event_id}")
    return parse_raw_document(hits[0])


@router.get("/alerts")
async def list_alerts(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
) -> Dict[str, Any]:
    """Đánh giá các Detection Rules đang bật trên dữ liệu log thật để trả về danh sách Security Alerts."""
    active_rules = [r for r in DEFAULT_RULES if RULE_ENABLED_STORE.get(r["id"], True)]
    if not active_rules:
        return {"total": 0, "items": []}

    should_clauses = [{"match_phrase": {"message": r["query_phrase"]}} for r in active_rules]
    body = {
        "size": 100,
        "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"should": should_clauses, "minimum_should_match": 1}},
    }
    res = await es_service.request("POST", f"/{settings.ES_RAW_INDEX}/_search", json_body=body)
    hits = res.get("hits", {}).get("hits", [])

    alerts: List[Dict[str, Any]] = []
    for h in hits:
        parsed = parse_raw_document(h)
        raw_msg = parsed["raw_message"]
        matched_rule = next((r for r in active_rules if r["query_phrase"] in raw_msg), None)
        if not matched_rule:
            continue

        alert_id = f"ALT-{parsed['id']}"
        cur_status = ALERT_STATUS_STORE.get(alert_id, "New")

        if severity and matched_rule["severity"] != severity:
            continue
        if status and cur_status != status:
            continue

        alerts.append(
            {
                "id": alert_id,
                "event_id": parsed["id"],
                "timestamp": parsed["timestamp"],
                "ingested_at": parsed["ingested_at"],
                "rule_id": matched_rule["id"],
                "rule_name": matched_rule["name"],
                "severity": matched_rule["severity"],
                "status": cur_status,
                "reason": matched_rule["description"],
                "host_name": parsed["host_name"],
                "user_name": parsed["user_name"],
                "source_ip": parsed["source_ip"],
                "process_name": parsed["process_name"],
                "message_content": parsed["message_content"],
                "related_event": parsed,
            }
        )

    return {"total": len(alerts), "items": alerts}


@router.patch("/alerts/{alert_id}/status")
async def update_alert_status(alert_id: str, payload: AlertStatusUpdate) -> Dict[str, Any]:
    """Cập nhật trạng thái của Alert (New, Investigating, Resolved, False Positive)."""
    allowed = {"New", "Investigating", "Resolved", "False Positive"}
    if payload.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Trạng thái không hợp lệ. Chỉ chấp nhận: {allowed}")
    ALERT_STATUS_STORE[alert_id] = payload.status
    return {"id": alert_id, "status": payload.status, "updated": True}


@router.get("/rules")
async def list_rules() -> Dict[str, Any]:
    """Liệt kê danh sách Detection Rules kèm số lượng bản ghi khớp thực tế trong Elasticsearch."""
    aggs_query = {
        r["id"]: {"filter": {"match_phrase": {"message": r["query_phrase"]}}}
        for r in DEFAULT_RULES
    }
    res = await es_service.request(
        "POST",
        f"/{settings.ES_RAW_INDEX}/_search",
        json_body={"size": 0, "aggs": aggs_query},
    )
    aggs = res.get("aggregations", {})

    items = []
    for r in DEFAULT_RULES:
        items.append(
            {
                **r,
                "enabled": RULE_ENABLED_STORE.get(r["id"], True),
                "matched_alerts_count": aggs.get(r["id"], {}).get("doc_count", 0),
            }
        )
    return {"total": len(items), "items": items}


@router.patch("/rules/{rule_id}")
async def toggle_rule(rule_id: str, payload: RuleToggleUpdate) -> Dict[str, Any]:
    """Bật/tắt một Detection Rule."""
    if rule_id not in RULE_ENABLED_STORE:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy Rule: {rule_id}")
    RULE_ENABLED_STORE[rule_id] = payload.enabled
    return {"id": rule_id, "enabled": payload.enabled}


@router.get("/analytics/network")
async def get_network_analytics() -> Dict[str, Any]:
    """Phân tích các kết nối mạng thực tế trích xuất từ log SSH/Auth và Host IP."""
    body = {
        "size": 200,
        "sort": [{"@timestamp": "desc"}],
        "query": {"match": {"message": "sshd"}},
    }
    res = await es_service.request("POST", f"/{settings.ES_RAW_INDEX}/_search", json_body=body)
    hits = res.get("hits", {}).get("hits", [])

    src_ip_counts: Dict[str, int] = {}
    user_counts: Dict[str, int] = {}
    action_counts: Dict[str, int] = {}
    connections: List[Dict[str, Any]] = []

    for h in hits:
        p = parse_raw_document(h)
        if p["source_ip"]:
            src_ip_counts[p["source_ip"]] = src_ip_counts.get(p["source_ip"], 0) + 1
            connections.append(
                {
                    "id": p["id"],
                    "timestamp": p["timestamp"],
                    "source_ip": p["source_ip"],
                    "source_port": p["source_port"],
                    "dest_host": p["host_name"],
                    "dest_ip": p["host_ip"],
                    "dest_port": 22,
                    "protocol": "SSH / TCP",
                    "user": p["user_name"],
                    "outcome": p["event_outcome"],
                }
            )
        if p["user_name"]:
            user_counts[p["user_name"]] = user_counts.get(p["user_name"], 0) + 1
        if p["event_action"]:
            action_counts[p["event_action"]] = action_counts.get(p["event_action"], 0) + 1

    return {
        "total_ssh_events": len(hits),
        "top_source_ips": [{"ip": k, "count": v} for k, v in sorted(src_ip_counts.items(), key=lambda x: -x[1])],
        "top_users": [{"user": k, "count": v} for k, v in sorted(user_counts.items(), key=lambda x: -x[1])],
        "event_actions": [{"action": k, "count": v} for k, v in sorted(action_counts.items(), key=lambda x: -x[1])],
        "recent_connections": connections[:50],
        "note": "Hiện tại nguồn log là /var/log/auth.log và /var/log/syslog nên thông tin IP nguồn/cổng được trích xuất từ các phiên kết nối SSH thật. Để mở rộng thêm giao thức mạng khác, có thể bật thêm UFW firewall log ở giai đoạn sau.",
    }
