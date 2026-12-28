"""Các REST API endpoints đọc/ghi trực tiếp từ Tầng Lưu trữ Chuẩn hóa (siem-events-*, siem-alerts, siem-rules)."""

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from app.core.config import settings
from app.core.security import (
    authenticate_user,
    create_access_token,
    get_current_user,
    require_admin,
)
from app.core.time_utils import build_time_filter, resolve_time_range
from app.services.es_service import es_service
from app.services.index_init import initialize_siem_indices
from app.services.metrics_service import get_es_node_metrics, get_local_host_metrics
from app.services.event_service import (
    format_stored_event,
    get_event_detail_with_raw,
    query_normalized_events,
)
from app.services.alert_service import (
    add_alert_note_in_es,
    build_alerts_csv,
    get_alert_by_id,
    list_alerts_from_es,
    update_alert_status_in_es,
)
from app.services.rule_service import (
    create_rule_in_es,
    delete_rule_in_es,
    get_all_rules_with_counts,
    set_rule_enabled,
    update_rule_in_es,
)
from app.schemas.rule_schema import RuleUpsertPayload
from app.siem.worker import siem_worker

router = APIRouter(prefix="/api")


class LoginPayload(BaseModel):
    username: str
    password: str


class AlertStatusUpdate(BaseModel):
    status: str


class AlertNoteCreate(BaseModel):
    note: str


class RuleToggleUpdate(BaseModel):
    enabled: bool


@router.post("/auth/login")
async def login(payload: LoginPayload) -> Dict[str, Any]:
    """Đăng nhập hệ thống SOC và cấp JWT HS256 Bearer Token."""
    user = authenticate_user(payload.username, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu không đúng.")
    token = create_access_token(
        username=user["username"],
        role=user["role"],
        full_name=user["full_name"],
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": settings.JWT_EXPIRE_MINUTES,
        "user": user,
    }


@router.get("/auth/me")
async def get_me(current_user: Dict[str, str] = Depends(get_current_user)) -> Dict[str, Any]:
    """Lấy thông tin tài khoản SOC hiện tại từ JWT Token."""
    return {"user": current_user}


@router.get("/system/health")
async def get_system_health() -> Dict[str, Any]:
    """Kiểm tra trạng thái Elasticsearch, Collector (Filebeat), Index chuẩn hóa, Worker và tài nguyên CPU/RAM/Disk."""
    try:
        cluster, latest_raw, norm_count_res, alerts_count_res, es_metrics = await asyncio.gather(
            es_service.request("GET", "/_cluster/health"),
            es_service.request(
                "POST",
                f"/{settings.ES_RAW_INDEX}/_search",
                json_body={
                    "size": 1,
                    "sort": [{"@timestamp": "desc"}],
                    "track_total_hits": True,
                },
                params={"ignore_unavailable": "true"},
            ),
            es_service.request(
                "GET",
                f"/{settings.ES_EVENTS_INDEX}/_count",
                params={"ignore_unavailable": "true"},
            ),
            es_service.request(
                "GET",
                f"/{settings.ES_ALERTS_INDEX_NAME}/_count",
                params={"ignore_unavailable": "true"},
            ),
            get_es_node_metrics(),
        )
        host_metrics = get_local_host_metrics()

        hits = latest_raw.get("hits", {}).get("hits", [])
        total_raw_docs = latest_raw.get("hits", {}).get("total", {}).get("value", 0)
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
                "total_raw_documents": total_raw_docs,
                "total_normalized_events": norm_count_res.get("count", 0),
                "total_persisted_alerts": alerts_count_res.get("count", 0),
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
                "service": "FastAPI SIEM Backend + Background Worker",
                "status": "running",
                "worker": siem_worker.get_status(),
            },
            "resources": {
                "siem_server": es_metrics,
                "backend_host": host_metrics,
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
            "backend": {"service": "FastAPI SIEM Backend + Background Worker", "status": "running"},
            "resources": {
                "siem_server": {"available": False},
                "backend_host": get_local_host_metrics(),
            },
        }


@router.get("/dashboard/overview")
async def get_dashboard_overview(
    exclude_filebeat_noise: bool = Query(True, description="Đã tự động lọc nhiễu ở tầng Worker"),
    time_range: str = Query("all", description="Khung thời gian: 15m, 1h, 6h, 24h, 7d, all"),
) -> Dict[str, Any]:
    """Lấy số liệu tổng quan & chuỗi thời gian trực tiếp từ siem-events-* và siem-alerts."""
    _, interval = resolve_time_range(time_range)
    ev_tf = build_time_filter("timestamp", time_range)
    al_tf = build_time_filter("last_event_at", time_range)

    events_body: Dict[str, Any] = {
        "size": 8,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [ev_tf]}} if ev_tf else {"match_all": {}},
        "aggs": {
            "by_log_file": {"terms": {"field": "log_file", "size": 10}},
            "by_log_group": {"terms": {"field": "log_group", "size": 10}},
            "by_event_category": {"terms": {"field": "event_category", "size": 10}},
            "by_host": {"terms": {"field": "host_name", "size": 10}},
            "events_over_time": {
                "date_histogram": {
                    "field": "timestamp",
                    "fixed_interval": interval,
                    "min_doc_count": 1,
                }
            },
            "ssh_accepted": {
                "filter": {
                    "bool": {
                        "filter": [
                            {"term": {"event_action": "ssh_login"}},
                            {"term": {"event_outcome": "success"}},
                        ]
                    }
                }
            },
            "ssh_failed": {
                "filter": {
                    "bool": {
                        "filter": [
                            {"term": {"process_name": "sshd"}},
                            {"term": {"event_outcome": "failure"}},
                        ]
                    }
                }
            },
            "sudo_events": {
                "filter": {
                    "terms": {
                        "event_action": ["sudo_command", "sudo_sensitive_access"],
                    }
                }
            },
        },
    }

    alerts_body: Dict[str, Any] = {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [al_tf]}} if al_tf else {"match_all": {}},
        "aggs": {
            "by_severity": {"terms": {"field": "severity", "size": 10}},
            "alerts_over_time": {
                "date_histogram": {
                    "field": "last_event_at",
                    "fixed_interval": interval,
                    "min_doc_count": 1,
                }
            },
        },
    }

    events_res, alerts_res = await asyncio.gather(
        es_service.request(
            "POST",
            f"/{settings.ES_EVENTS_INDEX}/_search",
            json_body=events_body,
            params={"ignore_unavailable": "true"},
        ),
        es_service.request(
            "POST",
            f"/{settings.ES_ALERTS_INDEX_NAME}/_search",
            json_body=alerts_body,
            params={"ignore_unavailable": "true"},
        ),
    )

    aggs = events_res.get("aggregations", {})
    total_events = events_res.get("hits", {}).get("total", {}).get("value", 0)
    recent_events = [format_stored_event(h) for h in events_res.get("hits", {}).get("hits", [])]

    total_alerts = alerts_res.get("hits", {}).get("total", {}).get("value", 0)
    al_aggs = alerts_res.get("aggregations", {})
    sev_buckets = {
        b["key"]: b["doc_count"]
        for b in al_aggs.get("by_severity", {}).get("buckets", [])
    }

    return {
        "time_range": time_range,
        "total_events": total_events,
        "exclude_filebeat_noise": exclude_filebeat_noise,
        "security_highlights": {
            "ssh_accepted_count": aggs.get("ssh_accepted", {}).get("doc_count", 0),
            "ssh_failed_count": aggs.get("ssh_failed", {}).get("doc_count", 0),
            "sudo_usage_count": aggs.get("sudo_events", {}).get("doc_count", 0),
            "active_alerts_count": total_alerts,
        },
        "alerts_by_severity": {
            "Critical": sev_buckets.get("Critical", 0),
            "High": sev_buckets.get("High", 0),
            "Medium": sev_buckets.get("Medium", 0),
            "Low": sev_buckets.get("Low", 0),
        },
        "by_log_file": aggs.get("by_log_file", {}).get("buckets", []),
        "by_log_group": aggs.get("by_log_group", {}).get("buckets", []),
        "by_event_category": aggs.get("by_event_category", {}).get("buckets", []),
        "by_host": aggs.get("by_host", {}).get("buckets", []),
        "timeline": [
            {"time": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in aggs.get("events_over_time", {}).get("buckets", [])[-30:]
        ],
        "alerts_timeline": [
            {"time": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in al_aggs.get("alerts_over_time", {}).get("buckets", [])[-30:]
        ],
        "recent_events": recent_events,
    }


@router.get("/events")
async def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    q: Optional[str] = Query(None, description="Từ khóa tìm kiếm trên sự kiện chuẩn hóa"),
    log_file: Optional[str] = Query(None, description="Lọc theo đường dẫn file log nguồn"),
    host: Optional[str] = Query(None, description="Lọc theo host_name"),
    time_range: Optional[str] = Query("all", description="Khung thời gian: 15m, 1h, 6h, 24h, 7d, all"),
    exclude_filebeat_noise: bool = Query(True, description="Nhiễu Filebeat đã được loại bỏ từ tầng Worker"),
) -> Dict[str, Any]:
    """Truy vấn phân trang & lọc trực tiếp trên index chuẩn hóa siem-events-*."""
    return await query_normalized_events(
        page=page,
        page_size=page_size,
        q=q,
        log_file=log_file,
        host=host,
        time_range=time_range,
    )


@router.get("/events/{event_id}")
async def get_event_detail(event_id: str) -> Dict[str, Any]:
    """Lấy chi tiết sự kiện từ siem-events-* kèm bản ghi Raw JSON gốc đối chiếu từ filebeat-*."""
    return await get_event_detail_with_raw(event_id)


@router.get("/alerts")
async def list_alerts(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    time_range: Optional[str] = Query("all"),
) -> Dict[str, Any]:
    """Truy vấn danh sách Security Alerts đã lưu bền vững trong siem-alerts."""
    return await list_alerts_from_es(severity=severity, status=status, time_range=time_range)


@router.get("/alerts/export")
async def export_alerts_report(
    format: str = Query("csv", pattern="^(csv|json)$"),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    time_range: Optional[str] = Query("all"),
    current_user: Dict[str, str] = Depends(get_current_user),
) -> Response:
    """Xuất báo cáo danh sách Security Alerts theo bộ lọc dưới dạng CSV hoặc JSON."""
    data = await list_alerts_from_es(severity=severity, status=status, time_range=time_range, size=1000)
    items = data.get("items", [])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if format == "json":
        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "exported_by": current_user["username"],
            "filters": {"severity": severity or "all", "status": status or "all", "time_range": time_range or "all"},
            "total": len(items),
            "items": items,
        }
        return Response(
            content=json.dumps(payload, ensure_ascii=False, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="siem_alerts_{stamp}.json"'},
        )

    csv_text = build_alerts_csv(items)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="siem_alerts_{stamp}.csv"'},
    )


@router.get("/alerts/{alert_id}/export")
async def export_single_alert(
    alert_id: str,
    format: str = Query("json", pattern="^(csv|json)$"),
    current_user: Dict[str, str] = Depends(get_current_user),
) -> Response:
    """Xuất hồ sơ điều tra chi tiết 1 sự cố (Incident Report) kèm Timeline & Analyst Notes."""
    alert = await get_alert_by_id(alert_id)
    safe_id = "".join(ch for ch in alert_id if ch.isalnum() or ch in ("-", "_")) or "incident"

    if format == "csv":
        csv_text = build_alerts_csv([alert])
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="incident_{safe_id}.csv"'},
        )

    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": current_user["username"],
        "incident": alert,
    }
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="incident_{safe_id}.json"'},
    )


@router.post("/alerts/{alert_id}/notes")
async def add_alert_note(
    alert_id: str,
    payload: AlertNoteCreate,
    current_user: Dict[str, str] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Lưu ghi chú điều tra của Analyst (tự gắn author từ JWT Token)."""
    return await add_alert_note_in_es(
        alert_id=alert_id,
        note=payload.note,
        author=current_user["username"],
    )


@router.patch("/alerts/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    current_user: Dict[str, str] = Depends(get_current_user),
) -> Dict[str, Any]:
    """Cập nhật bền vững trạng thái Alert (New, Investigating, Resolved, False Positive) vào siem-alerts."""
    result = await update_alert_status_in_es(alert_id=alert_id, new_status=payload.status)
    result["updated_by"] = current_user["username"]
    return result


@router.get("/rules")
async def list_rules() -> Dict[str, Any]:
    """Liệt kê danh sách Detection Rules từ siem-rules kèm số lượng Alerts đã sinh ra."""
    items = await get_all_rules_with_counts()
    return {"total": len(items), "items": items}


@router.post("/rules")
async def create_rule(
    payload: RuleUpsertPayload,
    current_user: Dict[str, str] = Depends(require_admin),
) -> Dict[str, Any]:
    """Tạo mới một Detection / Correlation Rule trực tiếp từ Website (chỉ admin)."""
    return await create_rule_in_es(payload.model_dump())


@router.put("/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    payload: RuleUpsertPayload,
    current_user: Dict[str, str] = Depends(require_admin),
) -> Dict[str, Any]:
    """Cập nhật ngưỡng, cửa sổ thời gian, mức độ hoặc điều kiện của Rule hiện có (chỉ admin)."""
    return await update_rule_in_es(rule_id=rule_id, payload=payload.model_dump())


@router.patch("/rules/{rule_id}")
async def toggle_rule(
    rule_id: str,
    payload: RuleToggleUpdate,
    current_user: Dict[str, str] = Depends(require_admin),
) -> Dict[str, Any]:
    """Bật/tắt bền vững một Detection Rule trong index siem-rules (chỉ admin)."""
    return await set_rule_enabled(rule_id=rule_id, enabled=payload.enabled)


@router.delete("/rules/{rule_id}")
async def delete_rule(
    rule_id: str,
    current_user: Dict[str, str] = Depends(require_admin),
) -> Dict[str, Any]:
    """Xóa một Custom Detection Rule khỏi hệ thống (chỉ admin)."""
    return await delete_rule_in_es(rule_id=rule_id)


COMMON_PORT_SERVICES: Dict[int, str] = {
    22: "SSH",
    80: "HTTP",
    81: "HTTP-Alt",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "Web-API",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "App-Port",
    9200: "Elasticsearch",
}


@router.get("/analytics/network")
async def get_network_analytics(
    time_range: str = Query("all", description="Khung thời gian: 15m, 1h, 6h, 24h, 7d, all"),
) -> Dict[str, Any]:
    """Thống kê hoạt động mạng đa nguồn (SSH, UFW Firewall, Suricata IDS) trên kiểu ip/keyword/integer của siem-events-*."""
    _, interval = resolve_time_range(time_range)
    tf = build_time_filter("timestamp", time_range)

    bool_query: Dict[str, Any] = {
        "should": [
            {"terms": {"log_group": ["ufw", "suricata"]}},
            {"exists": {"field": "source_ip"}},
        ],
        "minimum_should_match": 1,
    }
    if tf:
        bool_query["filter"] = [tf]

    body: Dict[str, Any] = {
        "size": 60,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": bool_query},
        "aggs": {
            "by_log_group": {"terms": {"field": "log_group", "size": 10}},
            "firewall_actions": {"terms": {"field": "firewall_action", "size": 10}},
            "protocols": {"terms": {"field": "network_protocol", "size": 10}},
            "top_source_ips": {"terms": {"field": "source_ip", "size": 12}},
            "top_dest_ports": {"terms": {"field": "dest_port", "size": 12}},
            "network_over_time": {
                "date_histogram": {
                    "field": "timestamp",
                    "fixed_interval": interval,
                    "min_doc_count": 1,
                }
            },
            "suricata_alerts": {
                "filter": {"term": {"event_action": "suricata_alert"}},
                "aggs": {"signatures": {"terms": {"field": "ids_signature", "size": 10}}},
            },
            "ssh_accepted": {
                "filter": {
                    "bool": {
                        "filter": [
                            {"term": {"event_action": "ssh_login"}},
                            {"term": {"event_outcome": "success"}},
                        ]
                    }
                }
            },
            "top_users": {"terms": {"field": "user_name", "size": 10}},
        },
    }
    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body=body,
        params={"ignore_unavailable": "true"},
    )
    aggs = res.get("aggregations", {})
    hits = res.get("hits", {}).get("hits", [])
    total = res.get("hits", {}).get("total", {}).get("value", 0)

    fw_buckets = {
        b["key"]: b["doc_count"]
        for b in aggs.get("firewall_actions", {}).get("buckets", [])
    }
    ufw_blocked_count = fw_buckets.get("BLOCK", 0)
    ufw_allowed_count = fw_buckets.get("ALLOW", 0) + aggs.get("ssh_accepted", {}).get("doc_count", 0)
    suricata_alerts_obj = aggs.get("suricata_alerts", {})
    suricata_alerts_count = suricata_alerts_obj.get("doc_count", 0)

    connections: List[Dict[str, Any]] = []
    for h in hits:
        p = format_stored_event(h)
        connections.append(
            {
                "id": p["id"],
                "timestamp": p.get("timestamp"),
                "log_group": p.get("log_group") or "other",
                "source_ip": p.get("source_ip"),
                "source_port": p.get("source_port"),
                "dest_host": p.get("host_name"),
                "dest_ip": p.get("dest_ip") or p.get("host_ip"),
                "dest_port": p.get("dest_port"),
                "protocol": p.get("network_protocol") or "-",
                "firewall_action": p.get("firewall_action"),
                "ids_signature": p.get("ids_signature"),
                "ids_signature_id": p.get("ids_signature_id"),
                "event_action": p.get("event_action"),
                "user": p.get("user_name"),
                "outcome": p.get("event_outcome"),
            }
        )

    return {
        "time_range": time_range,
        "total_network_events": total,
        "total_ssh_events": total,
        "ufw_blocked_count": ufw_blocked_count,
        "ufw_allowed_count": ufw_allowed_count,
        "suricata_alerts_count": suricata_alerts_count,
        "network_timeline": [
            {"time": b.get("key_as_string"), "count": b.get("doc_count", 0)}
            for b in aggs.get("network_over_time", {}).get("buckets", [])[-30:]
        ],
        "by_log_group": [
            {"group": b["key"], "count": b["doc_count"]}
            for b in aggs.get("by_log_group", {}).get("buckets", [])
        ],
        "protocols": [
            {"protocol": b["key"], "count": b["doc_count"]}
            for b in aggs.get("protocols", {}).get("buckets", [])
        ],
        "top_dest_ports": [
            {
                "port": int(b["key"]),
                "service": COMMON_PORT_SERVICES.get(int(b["key"]), "Other"),
                "count": b["doc_count"],
            }
            for b in aggs.get("top_dest_ports", {}).get("buckets", [])
        ],
        "top_source_ips": [
            {"ip": b["key"], "count": b["doc_count"]}
            for b in aggs.get("top_source_ips", {}).get("buckets", [])
        ],
        "suricata_signatures": [
            {"signature": b["key"], "count": b["doc_count"]}
            for b in suricata_alerts_obj.get("signatures", {}).get("buckets", [])
        ],
        "top_users": [
            {"user": b["key"], "count": b["doc_count"]}
            for b in aggs.get("top_users", {}).get("buckets", [])
        ],
        "recent_connections": connections,
        "note": "Thống kê trực tiếp từ 3 nguồn dữ liệu thực tế đã chuẩn hóa ECS trong siem-events-*: SSH Auth (/var/log/auth.log), UFW Firewall (/var/log/ufw.log) và Suricata Network IDS (/var/log/suricata/eve.json).",
    }


@router.post("/system/bootstrap")
async def bootstrap_siem_storage(
    current_user: Dict[str, str] = Depends(require_admin),
) -> Dict[str, Any]:
    """Kích hoạt kiểm tra & khởi tạo an toàn 4 nhóm Index chuyên biệt của SIEM (chỉ admin)."""
    return await initialize_siem_indices()


@router.get("/system/worker")
async def get_worker_status() -> Dict[str, Any]:
    """Kiểm tra trạng thái tiến trình nền Background SIEM Worker và tiến độ chuẩn hóa."""
    checkpoint_res = {}
    try:
        res = await es_service.request("GET", f"/{settings.ES_STATE_INDEX}/_doc/ingestion_worker")
        checkpoint_res = res.get("_source", {})
    except Exception:
        pass
    return {
        "worker": siem_worker.get_status(),
        "persisted_checkpoint": checkpoint_res,
    }