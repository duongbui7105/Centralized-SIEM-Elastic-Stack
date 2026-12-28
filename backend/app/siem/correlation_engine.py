"""
Correlation Engine (Tầng 6 - Tuần 2):
Đánh giá Luật Ngưỡng (Threshold Rules) và Luật Chuỗi Sự kiện (Sequence Correlation Rules)
theo cửa sổ trượt (Sliding Time Window) kèm cơ chế chống trùng lặp cảnh báo (Alert Deduplication).
"""

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from app.core.config import settings
from app.services.es_service import es_service
from app.services.rule_service import get_enabled_rules
from app.siem.detection_engine import match_event_conditions

logger = logging.getLogger("siem.correlation")


def _parse_dt(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _build_es_filters_from_conditions(conditions: Dict[str, Any]) -> List[Dict[str, Any]]:
    filters: List[Dict[str, Any]] = []
    for k, v in conditions.items():
        if k == "min_count":
            continue
        if isinstance(v, list):
            filters.append({"terms": {k: v}})
        else:
            filters.append({"term": {k: v}})
    return filters


async def _upsert_correlated_alert(
    rule: Dict[str, Any],
    group_by_field: str,
    group_val: str,
    matched_events: List[Dict[str, Any]],
    timeline_items: List[Dict[str, Any]],
    summary_msg: str,
    anchor_dt: datetime,
) -> bool:
    """
    Chống trùng lặp cảnh báo (Deduplication & Cooldown):
    - Kiểm tra trong khoảng cooldown_seconds đã có Alert của cùng (rule_id + group_by + group_val) hay chưa.
    - Nếu đang ở trạng thái New / Investigating: gộp thêm related_event_ids, cập nhật matched_count & timeline.
    - Nếu đã Resolved / False Positive mà không có sự kiện mới hơn last_event_at cũ: bỏ qua, không báo lại.
    - Nếu chưa có (hoặc có đợt tấn công mới sau khi đã đóng Alert cũ): tạo Alert mới tinh vào siem-alerts.
    """
    rule_id = rule["id"]
    cooldown_sec = int(rule.get("cooldown_seconds") or rule.get("window_seconds") or 120)
    dedup_key = f"{rule_id}:{group_by_field}:{group_val}"
    cutoff_iso = (anchor_dt - timedelta(seconds=cooldown_sec)).isoformat()
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    existing_res = await es_service.request(
        "POST",
        f"/{settings.ES_ALERTS_INDEX_NAME}/_search",
        json_body={
            "size": 1,
            "sort": [{"last_event_at": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"dedup_key": dedup_key}},
                        {"range": {"last_event_at": {"gte": cutoff_iso}}},
                    ]
                }
            },
        },
    )
    existing_hits = existing_res.get("hits", {}).get("hits", [])

    first_ev = matched_events[0]
    last_ev = matched_events[-1]
    first_ts = first_ev.get("timestamp") or now_iso
    last_ts = last_ev.get("timestamp") or now_iso
    related_ids = list(dict.fromkeys(e["event_id"] for e in matched_events if e.get("event_id")))

    dt_last = _parse_dt(last_ts)
    detection_lag_ms = max(0, int((now_dt - dt_last).total_seconds() * 1000)) if dt_last else None

    if existing_hits:
        existing_id = existing_hits[0]["_id"]
        prev_src = existing_hits[0].get("_source", {})
        prev_status = prev_src.get("status", "New")
        prev_last_ts = prev_src.get("last_event_at") or ""

        if prev_status in ("New", "Investigating"):
            merged_ids = list(dict.fromkeys((prev_src.get("related_event_ids") or []) + related_ids))
            seen_tl = {
                item.get("event_id"): item
                for item in (prev_src.get("timeline") or [])
                if item.get("event_id")
            }
            for item in timeline_items:
                seen_tl[item["event_id"]] = item
            merged_timeline = sorted(seen_tl.values(), key=lambda x: x.get("timestamp") or "")

            await es_service.request(
                "POST",
                f"/{settings.ES_ALERTS_INDEX_NAME}/_update/{existing_id}",
                json_body={
                    "doc": {
                        "updated_at": now_iso,
                        "last_event_at": last_ts,
                        "matched_count": len(merged_ids),
                        "related_event_ids": merged_ids,
                        "message_content": summary_msg,
                        "timeline": merged_timeline,
                    }
                },
                params={"refresh": "true"},
            )
            logger.info(
                "Correlation Engine cập nhật Alert [%s] (%s=%s): tổng cộng %d sự kiện.",
                existing_id,
                group_by_field,
                group_val,
                len(merged_ids),
            )
            return False

        # Nếu Alert cũ đã Resolved / False Positive và không phát sinh sự kiện mới hơn thì không cảnh báo lại
        if last_ts <= prev_last_ts:
            return False

    short_hash = hashlib.sha1(f"{dedup_key}:{last_ts}".encode("utf-8")).hexdigest()[:10]
    alert_id = f"ALT-{rule_id}-{short_hash}"

    alert_doc: Dict[str, Any] = {
        "alert_id": alert_id,
        "dedup_key": dedup_key,
        "created_at": now_iso,
        "updated_at": now_iso,
        "first_event_at": first_ts,
        "last_event_at": last_ts,
        "detection_lag_ms": detection_lag_ms,
        "rule_id": rule_id,
        "rule_name": rule.get("name", rule_id),
        "rule_type": rule.get("rule_type", "threshold"),
        "severity": rule.get("severity", "High"),
        "status": "New",
        "host_name": last_ev.get("host_name"),
        "host_ip": last_ev.get("host_ip"),
        "user_name": last_ev.get("user_name"),
        "source_ip": last_ev.get("source_ip"),
        "dest_ip": last_ev.get("dest_ip"),
        "dest_port": last_ev.get("dest_port"),
        "process_name": last_ev.get("process_name"),
        "matched_count": len(related_ids),
        "related_event_ids": related_ids,
        "reason": rule.get("description", ""),
        "message_content": summary_msg,
        "timeline": timeline_items,
        "analyst_notes": [],
    }

    await es_service.request(
        "PUT",
        f"/{settings.ES_ALERTS_INDEX_NAME}/_doc/{alert_id}",
        json_body=alert_doc,
        params={"refresh": "true"},
    )
    logger.info(
        "Correlation Engine tạo mới Alert [%s] (%s) cho %s=%s (%d sự kiện).",
        alert_id,
        rule.get("severity"),
        group_by_field,
        group_val,
        len(related_ids),
    )
    return True


async def _evaluate_threshold_rule(rule: Dict[str, Any], anchor_dt: datetime) -> int:
    """Đánh giá Luật Ngưỡng (Threshold Rule) trong cửa sổ trượt [anchor_dt - window_seconds, anchor_dt]."""
    conditions = rule.get("conditions") or {}
    group_by = rule.get("group_by_field") or "source_ip"
    threshold = max(2, int(rule.get("threshold_count") or 5))
    window_sec = max(10, int(rule.get("window_seconds") or 120))

    start_iso = (anchor_dt - timedelta(seconds=window_sec)).isoformat()
    end_iso = (anchor_dt + timedelta(seconds=5)).isoformat()

    filters = _build_es_filters_from_conditions(conditions)
    filters.append({"exists": {"field": group_by}})
    filters.append({"range": {"timestamp": {"gte": start_iso, "lte": end_iso}}})

    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body={
            "size": 500,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": filters}},
        },
        params={"ignore_unavailable": "true"},
    )
    events = [h.get("_source", {}) for h in res.get("hits", {}).get("hits", [])]
    if len(events) < threshold:
        return 0

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        g_val = str(ev.get(group_by) or "").strip()
        if g_val:
            grouped.setdefault(g_val, []).append(ev)

    created = 0
    for g_val, ev_list in grouped.items():
        if len(ev_list) >= threshold:
            timeline = [
                {
                    "timestamp": e.get("timestamp"),
                    "event_id": e.get("event_id"),
                    "stage": f"threshold_hit_{idx + 1}",
                    "action": e.get("event_action") or "event",
                    "outcome": e.get("event_outcome") or "unknown",
                    "summary": e.get("message_content") or "",
                }
                for idx, e in enumerate(ev_list)
            ]
            summary = (
                f"[Threshold Correlation] Phát hiện {len(ev_list)} sự kiện vượt ngưỡng (>={threshold}) "
                f"từ {group_by}={g_val} trong cửa sổ {window_sec}s."
            )
            if await _upsert_correlated_alert(
                rule=rule,
                group_by_field=group_by,
                group_val=g_val,
                matched_events=ev_list,
                timeline_items=timeline,
                summary_msg=summary,
                anchor_dt=anchor_dt,
            ):
                created += 1

    return created


async def _evaluate_sequence_rule(rule: Dict[str, Any], anchor_dt: datetime) -> int:
    """
    Đánh giá Luật Tương quan Chuỗi Sự kiện (Sequence Correlation Rule):
    Giai đoạn A (>= min_a sự kiện tiền đề) nối tiếp bởi Giai đoạn B (>= min_b sự kiện kết quả)
    trên cùng thực thể group_by_field trong cửa sổ window_seconds.
    """
    stage_a = dict(rule.get("sequence_stage_a") or {})
    stage_b = dict(rule.get("sequence_stage_b") or {})
    min_a = max(1, int(stage_a.pop("min_count", rule.get("threshold_count", 3))))
    min_b = max(1, int(stage_b.pop("min_count", 1)))
    group_by = rule.get("group_by_field") or "source_ip"
    window_sec = max(10, int(rule.get("window_seconds") or 300))

    if not stage_a or not stage_b:
        return 0

    start_iso = (anchor_dt - timedelta(seconds=window_sec)).isoformat()
    end_iso = (anchor_dt + timedelta(seconds=5)).isoformat()

    res = await es_service.request(
        "POST",
        f"/{settings.ES_EVENTS_INDEX}/_search",
        json_body={
            "size": 500,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"exists": {"field": group_by}},
                        {"range": {"timestamp": {"gte": start_iso, "lte": end_iso}}},
                    ],
                    "should": [
                        {"bool": {"filter": _build_es_filters_from_conditions(stage_a)}},
                        {"bool": {"filter": _build_es_filters_from_conditions(stage_b)}},
                    ],
                    "minimum_should_match": 1,
                }
            },
        },
        params={"ignore_unavailable": "true"},
    )
    events = [h.get("_source", {}) for h in res.get("hits", {}).get("hits", [])]
    if len(events) < (min_a + min_b):
        return 0

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        g_val = str(ev.get(group_by) or "").strip()
        if g_val:
            grouped.setdefault(g_val, []).append(ev)

    created = 0
    for g_val, ev_list in grouped.items():
        stage_a_hits: List[Dict[str, Any]] = []
        stage_b_hits: List[Dict[str, Any]] = []

        for ev in ev_list:
            if match_event_conditions(ev, stage_a):
                stage_a_hits.append(ev)
            elif match_event_conditions(ev, stage_b) and len(stage_a_hits) >= min_a:
                stage_b_hits.append(ev)

        if len(stage_a_hits) >= min_a and len(stage_b_hits) >= min_b:
            last_b_ts = stage_b_hits[-1].get("timestamp") or ""
            prior_a = [a for a in stage_a_hits if (a.get("timestamp") or "") <= last_b_ts]
            if len(prior_a) < min_a:
                continue

            combined = prior_a + stage_b_hits
            timeline: List[Dict[str, Any]] = []
            for idx, a in enumerate(prior_a):
                timeline.append(
                    {
                        "timestamp": a.get("timestamp"),
                        "event_id": a.get("event_id"),
                        "stage": f"stage_1_failed_{idx + 1}",
                        "action": a.get("event_action") or "stage_a",
                        "outcome": a.get("event_outcome") or "failure",
                        "summary": a.get("message_content") or "",
                    }
                )
            for idx, b in enumerate(stage_b_hits):
                timeline.append(
                    {
                        "timestamp": b.get("timestamp"),
                        "event_id": b.get("event_id"),
                        "stage": f"stage_2_success_{idx + 1}",
                        "action": b.get("event_action") or "stage_b",
                        "outcome": b.get("event_outcome") or "success",
                        "summary": b.get("message_content") or "",
                    }
                )

            target_user = stage_b_hits[-1].get("user_name") or prior_a[-1].get("user_name") or "unknown"
            summary = (
                f"[Sequence Correlation] Xâm nhập thành công sau chuỗi dò mật khẩu ({group_by}={g_val}, user={target_user}): "
                f"{len(prior_a)} lần thất bại nối tiếp bởi {len(stage_b_hits)} lần đăng nhập thành công trong {window_sec}s!"
            )
            if await _upsert_correlated_alert(
                rule=rule,
                group_by_field=group_by,
                group_val=g_val,
                matched_events=combined,
                timeline_items=timeline,
                summary_msg=summary,
                anchor_dt=anchor_dt,
            ):
                created += 1

    return created


async def evaluate_correlation_rules(
    normalized_batch: List[Dict[str, Any]],
    enabled_rules: Optional[List[Dict[str, Any]]] = None,
) -> int:
    """
    Chỉ kích hoạt truy vấn cửa sổ trượt khi trong lô sự kiện mới thực sự có bản ghi liên quan tới điều kiện của Rule,
    giúp tiết kiệm 100% tài nguyên CPU/ES khi chỉ có log hệ thống thông thường.
    """
    if not normalized_batch:
        return 0

    if enabled_rules is None:
        enabled_rules = await get_enabled_rules()

    corr_rules = [r for r in enabled_rules if r.get("rule_type") in ("threshold", "sequence")]
    if not corr_rules:
        return 0

    created_total = 0
    for rule in corr_rules:
        rtype = rule.get("rule_type")
        try:
            if rtype == "threshold":
                conds = {k: v for k, v in (rule.get("conditions") or {}).items() if k != "min_count"}
                matching_in_batch = [ev for ev in normalized_batch if match_event_conditions(ev, conds)]
                if not matching_in_batch:
                    continue
                valid_dts = [_parse_dt(ev.get("timestamp")) for ev in matching_in_batch]
                anchor_dt = max((d for d in valid_dts if d is not None), default=datetime.now(timezone.utc))
                created_total += await _evaluate_threshold_rule(rule, anchor_dt)

            elif rtype == "sequence":
                sb = {k: v for k, v in (rule.get("sequence_stage_b") or {}).items() if k != "min_count"}
                matching_stage_b = [ev for ev in normalized_batch if match_event_conditions(ev, sb)]
                if not matching_stage_b:
                    continue
                valid_dts = [_parse_dt(ev.get("timestamp")) for ev in matching_stage_b]
                anchor_dt = max((d for d in valid_dts if d is not None), default=datetime.now(timezone.utc))
                created_total += await _evaluate_sequence_rule(rule, anchor_dt)
        except Exception as exc:
            logger.warning("Lỗi khi đánh giá Correlation Rule %s: %s", rule.get("id"), exc)

    return created_total
