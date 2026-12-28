"""Detection Engine: Đánh giá các luật phát hiện trên dữ liệu chuẩn hóa và ghi bền vững vào siem-alerts."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.core.config import settings
from app.services.es_service import es_service
from app.services.rule_service import get_enabled_rules

logger = logging.getLogger("siem.detection")


def match_event_conditions(event_doc: Dict[str, Any], conditions: Dict[str, Any]) -> bool:
    """Kiểm tra 1 bản ghi chuẩn hóa có thỏa mãn toàn bộ điều kiện trường trong conditions hay không."""
    if not conditions:
        return False
    for field, expected in conditions.items():
        actual = event_doc.get(field)
        if isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _calc_lag_ms(event_ts: Optional[str], created_dt: datetime) -> Optional[int]:
    if not event_ts:
        return None
    try:
        dt_ev = datetime.fromisoformat(event_ts.replace("Z", "+00:00"))
        if dt_ev.tzinfo is None:
            dt_ev = dt_ev.replace(tzinfo=timezone.utc)
        return max(0, int((created_dt - dt_ev).total_seconds() * 1000))
    except ValueError:
        return None


def build_single_event_alert(event_doc: Dict[str, Any], rule: Dict[str, Any], now_dt: datetime) -> Dict[str, Any]:
    """Tạo cấu trúc document Alert chuẩn từ 1 sự kiện khớp luật đơn (Single-Event Rule)."""
    event_id = event_doc["event_id"]
    rule_id = rule["id"]
    alert_id = f"ALT-{rule_id}-{event_id}"
    now_iso = now_dt.isoformat()
    ev_ts = event_doc.get("timestamp") or now_iso

    return {
        "alert_id": alert_id,
        "dedup_key": f"{rule_id}:{event_id}",
        "created_at": now_iso,
        "updated_at": now_iso,
        "first_event_at": ev_ts,
        "last_event_at": ev_ts,
        "detection_lag_ms": _calc_lag_ms(ev_ts, now_dt),
        "rule_id": rule_id,
        "rule_name": rule.get("name", rule_id),
        "rule_type": rule.get("rule_type", "single"),
        "severity": rule.get("severity", "Low"),
        "status": "New",
        "host_name": event_doc.get("host_name"),
        "host_ip": event_doc.get("host_ip"),
        "user_name": event_doc.get("user_name"),
        "source_ip": event_doc.get("source_ip"),
        "dest_ip": event_doc.get("dest_ip"),
        "dest_port": event_doc.get("dest_port"),
        "process_name": event_doc.get("process_name"),
        "matched_count": 1,
        "related_event_ids": [event_id],
        "reason": rule.get("description", ""),
        "message_content": event_doc.get("message_content") or event_doc.get("raw_message", ""),
        "timeline": [
            {
                "timestamp": ev_ts,
                "event_id": event_id,
                "stage": "single_match",
                "action": event_doc.get("event_action") or "matched",
                "outcome": event_doc.get("event_outcome") or "unknown",
                "summary": event_doc.get("message_content") or "",
            }
        ],
        "analyst_notes": [],
    }


async def evaluate_single_rules_batch(
    normalized_events: List[Dict[str, Any]],
    enabled_rules: Optional[List[Dict[str, Any]]] = None,
) -> int:
    """
    Đánh giá các Single-Event Rules đang bật trên danh sách normalized_events.
    Sử dụng thao tác 'create' trong _bulk để KHÔNG bao giờ ghi đè trạng thái xử lý của Alert đã tồn tại.
    """
    if not normalized_events:
        return 0

    if enabled_rules is None:
        enabled_rules = await get_enabled_rules()

    single_rules = [r for r in enabled_rules if r.get("rule_type", "single") == "single"]
    if not single_rules:
        return 0

    now_dt = datetime.now(timezone.utc)
    bulk_ops: List[Dict[str, Any]] = []

    for ev in normalized_events:
        for rule in single_rules:
            if match_event_conditions(ev, rule.get("conditions") or {}):
                alert_doc = build_single_event_alert(ev, rule, now_dt)
                bulk_ops.append(
                    {
                        "create": {
                            "_index": settings.ES_ALERTS_INDEX_NAME,
                            "_id": alert_doc["alert_id"],
                        }
                    }
                )
                bulk_ops.append(alert_doc)

    if not bulk_ops:
        return 0

    res = await es_service.bulk(bulk_ops, refresh=True)
    created_count = sum(
        1
        for item in res.get("items", [])
        if item.get("create", {}).get("status") == 201
    )
    if created_count > 0:
        logger.info("Detection Engine đã sinh mới %d Security Alerts vào siem-alerts.", created_count)
    return created_count


async def backfill_alerts_if_empty() -> int:
    """Quét kho sự kiện chuẩn hóa hiện có trong siem-events-* nếu siem-alerts đang trống."""
    count_res = await es_service.request("GET", f"/{settings.ES_ALERTS_INDEX_NAME}/_count")
    if count_res.get("count", 0) > 0:
        return 0

    enabled_rules = await get_enabled_rules()
    if not enabled_rules:
        return 0

    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body={
            "size": 2000,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {"exists": {"field": "event_action"}},
        },
        params={"ignore_unavailable": "true"},
    )
    events = [h.get("_source", {}) for h in res.get("hits", {}).get("hits", [])]
    created = await evaluate_single_rules_batch(events, enabled_rules=enabled_rules)
    logger.info("Backfill lịch sử hoàn tất: tạo %d Security Alerts từ %d sự kiện.", created, len(events))
    return created
