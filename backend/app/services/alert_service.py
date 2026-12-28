"""Quản lý đọc/ghi và cập nhật vòng đời Cảnh báo Bảo mật (Security Alerts) trên index siem-alerts."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException
from app.core.config import settings
from app.services.es_service import es_service

ALLOWED_ALERT_STATUSES = {"New", "Investigating", "Resolved", "False Positive"}


def format_stored_alert(hit: Dict[str, Any]) -> Dict[str, Any]:
    src = hit.get("_source", {})
    alert_id = src.get("alert_id") or hit.get("_id")
    related_ids = src.get("related_event_ids") or []
    primary_event_id = related_ids[0] if related_ids else None
    return {
        **src,
        "id": alert_id,
        "timestamp": src.get("last_event_at") or src.get("created_at"),
        "event_id": primary_event_id,
    }


async def list_alerts_from_es(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    size: int = 100,
) -> Dict[str, Any]:
    """Truy vấn danh sách Alerts từ index siem-alerts có lọc theo severity và status."""
    filter_clauses: List[Dict[str, Any]] = []
    if severity and severity.strip():
        filter_clauses.append({"term": {"severity": severity.strip()}})
    if status and status.strip():
        filter_clauses.append({"term": {"status": status.strip()}})

    body: Dict[str, Any] = {
        "size": size,
        "track_total_hits": True,
        "sort": [{"last_event_at": {"order": "desc"}}],
        "query": {"bool": {"filter": filter_clauses}} if filter_clauses else {"match_all": {}},
    }

    res = await es_service.request(
        "POST",
        f"/{settings.ES_ALERTS_INDEX_NAME}/_search",
        json_body=body,
    )
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    items = [format_stored_alert(h) for h in res.get("hits", {}).get("hits", [])]
    return {"total": total, "items": items}


async def update_alert_status_in_es(alert_id: str, new_status: str) -> Dict[str, Any]:
    """Cập nhật bền vững trạng thái xử lý Alert vào index siem-alerts."""
    if new_status not in ALLOWED_ALERT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Trạng thái không hợp lệ. Chỉ chấp nhận: {sorted(ALLOWED_ALERT_STATUSES)}",
        )

    doc_path = f"/{settings.ES_ALERTS_INDEX_NAME}/_doc/{alert_id}"
    if not await es_service.exists(doc_path):
        raise HTTPException(status_code=404, detail=f"Không tìm thấy Alert: {alert_id}")

    now_iso = datetime.now(timezone.utc).isoformat()
    await es_service.request(
        "POST",
        f"/{settings.ES_ALERTS_INDEX_NAME}/_update/{alert_id}",
        json_body={"doc": {"status": new_status, "updated_at": now_iso}},
        params={"refresh": "true"},
    )
    return {"id": alert_id, "status": new_status, "updated_at": now_iso, "updated": True}
