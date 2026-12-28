"""Quản lý truy vấn chuẩn hóa Events từ siem-events-* và truy vết ngược về Raw JSON gốc."""

from typing import Any, Dict, List, Optional
from fastapi import HTTPException
from app.core.config import settings
from app.core.time_utils import build_time_filter
from app.services.es_service import es_service


def format_stored_event(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Chuẩn hóa cấu trúc trả về của 1 document từ siem-events-* cho Frontend."""
    src = hit.get("_source", {})
    event_id = src.get("event_id") or hit.get("_id")
    return {
        **src,
        "id": event_id,
        "index": hit.get("_index"),
    }


async def query_normalized_events(
    page: int = 1,
    page_size: int = 20,
    q: Optional[str] = None,
    log_file: Optional[str] = None,
    host: Optional[str] = None,
    time_range: Optional[str] = None,
) -> Dict[str, Any]:
    """Truy vấn phân trang & lọc trên index đã chuẩn hóa siem-events-*."""
    must: List[Dict[str, Any]] = []
    filter_clauses: List[Dict[str, Any]] = []

    tf = build_time_filter("timestamp", time_range)
    if tf:
        filter_clauses.append(tf)

    if q and q.strip():
        kw = q.strip()
        must.append(
            {
                "multi_match": {
                    "query": kw,
                    "fields": ["raw_message", "message_content", "process_name", "user_name", "event_action"],
                    "type": "phrase_prefix" if len(kw) < 4 else "best_fields",
                }
            }
        )
    if log_file and log_file.strip():
        filter_clauses.append({"term": {"log_file": log_file.strip()}})
    if host and host.strip():
        filter_clauses.append({"term": {"host_name": host.strip()}})

    body: Dict[str, Any] = {
        "from": (page - 1) * page_size,
        "size": page_size,
        "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": must,
                "filter": filter_clauses,
            }
        },
    }

    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body=body,
        params={"ignore_unavailable": "true"},
    )
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    items = [format_stored_event(h) for h in res.get("hits", {}).get("hits", [])]
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


async def get_event_detail_with_raw(event_id: str) -> Dict[str, Any]:
    """Lấy sự kiện chuẩn hóa từ siem-events-* và nối (join) với Raw JSON gốc trong filebeat-*."""
    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body={
            "size": 1,
            "query": {
                "bool": {
                    "should": [
                        {"ids": {"values": [event_id]}},
                        {"term": {"event_id": event_id}},
                        {"term": {"raw_doc_id": event_id}},
                    ],
                    "minimum_should_match": 1,
                }
            },
        },
        params={"ignore_unavailable": "true"},
    )
    hits = res.get("hits", {}).get("hits", [])
    if not hits:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy sự kiện chuẩn hóa: {event_id}")

    item = format_stored_event(hits[0])
    raw_doc_id = item.get("raw_doc_id")
    raw_index = item.get("raw_index") or settings.ES_RAW_INDEX

    raw_source: Dict[str, Any] = {}
    if raw_doc_id:
        try:
            raw_res = await es_service.request(
                "POST",
                f"/{raw_index}/_search",
                json_body={"size": 1, "query": {"ids": {"values": [raw_doc_id]}}},
                params={"ignore_unavailable": "true"},
            )
            raw_hits = raw_res.get("hits", {}).get("hits", [])
            if raw_hits:
                raw_source = raw_hits[0].get("_source", {})
        except Exception:
            raw_source = {"note": "Không truy xuất được bản ghi thô gốc", "raw_message": item.get("raw_message")}

    item["raw_document"] = raw_source
    return item
