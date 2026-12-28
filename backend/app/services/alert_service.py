"""Quản lý đọc/ghi, ghi chú điều tra, xuất báo cáo và cập nhật vòng đời Security Alerts trên index siem-alerts."""

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException
from app.core.config import settings
from app.core.time_utils import build_time_filter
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
        "analyst_notes": src.get("analyst_notes") or [],
    }


async def list_alerts_from_es(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    time_range: Optional[str] = None,
    size: int = 100,
) -> Dict[str, Any]:
    """Truy vấn danh sách Alerts từ index siem-alerts có lọc theo severity, status và time_range."""
    filter_clauses: List[Dict[str, Any]] = []
    if severity and severity.strip():
        filter_clauses.append({"term": {"severity": severity.strip()}})
    if status and status.strip():
        filter_clauses.append({"term": {"status": status.strip()}})
    tf = build_time_filter("last_event_at", time_range)
    if tf:
        filter_clauses.append(tf)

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


async def get_alert_by_id(alert_id: str) -> Dict[str, Any]:
    """Lấy chi tiết 1 Security Alert từ index siem-alerts."""
    doc_path = f"/{settings.ES_ALERTS_INDEX_NAME}/_doc/{alert_id}"
    res = await es_service.request("GET", doc_path)
    return format_stored_alert(res)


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


async def add_alert_note_in_es(alert_id: str, note: str, author: str) -> Dict[str, Any]:
    """Thêm bền vững 1 ghi chú điều tra (Analyst Investigation Note) vào mảng nested analyst_notes."""
    clean_note = (note or "").strip()
    if not clean_note:
        raise HTTPException(status_code=400, detail="Nội dung ghi chú điều tra không được để trống.")
    if len(clean_note) > 2000:
        raise HTTPException(status_code=400, detail="Nội dung ghi chú tối đa 2000 ký tự.")

    current_alert = await get_alert_by_id(alert_id)
    existing_notes = list(current_alert.get("analyst_notes") or [])
    now_iso = datetime.now(timezone.utc).isoformat()
    new_note = {
        "note_id": f"NOTE-{uuid.uuid4().hex[:8].upper()}",
        "author": author,
        "note": clean_note,
        "created_at": now_iso,
    }
    updated_notes = existing_notes + [new_note]

    await es_service.request(
        "POST",
        f"/{settings.ES_ALERTS_INDEX_NAME}/_update/{alert_id}",
        json_body={"doc": {"analyst_notes": updated_notes, "updated_at": now_iso}},
        params={"refresh": "true"},
    )
    return {
        "id": alert_id,
        "added_note": new_note,
        "analyst_notes": updated_notes,
        "updated_at": now_iso,
    }


def build_alerts_csv(items: List[Dict[str, Any]]) -> str:
    """Xuất danh sách cảnh báo sang CSV có UTF-8 BOM để mở trực tiếp trên Excel không lỗi tiếng Việt."""
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(
        [
            "alert_id",
            "created_at",
            "last_event_at",
            "severity",
            "status",
            "rule_id",
            "rule_name",
            "rule_type",
            "host_name",
            "user_name",
            "source_ip",
            "dest_port",
            "matched_count",
            "detection_lag_ms",
            "analyst_notes_count",
            "message_content",
        ]
    )
    for item in items:
        notes = item.get("analyst_notes") or []
        writer.writerow(
            [
                item.get("alert_id") or item.get("id") or "",
                item.get("created_at") or "",
                item.get("last_event_at") or item.get("timestamp") or "",
                item.get("severity") or "",
                item.get("status") or "",
                item.get("rule_id") or "",
                item.get("rule_name") or "",
                item.get("rule_type") or "",
                item.get("host_name") or "",
                item.get("user_name") or "",
                item.get("source_ip") or "",
                item.get("dest_port") if item.get("dest_port") is not None else "",
                item.get("matched_count") if item.get("matched_count") is not None else 1,
                item.get("detection_lag_ms") if item.get("detection_lag_ms") is not None else "",
                len(notes),
                item.get("message_content") or "",
            ]
        )
    return buf.getvalue()
