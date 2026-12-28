"""Quản lý đọc/ghi bền vững Detection & Correlation Rules trên index siem-rules."""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import HTTPException
from app.core.config import settings
from app.services.es_service import es_service

ALLOWED_RULE_TYPES = {"single", "threshold", "sequence"}
ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low"}
BUILTIN_RULE_IDS = {f"RULE-{i:03d}" for i in range(1, 11)}


def _clean_cond_dict(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    cleaned: Dict[str, Any] = {}
    for k, v in raw.items():
        if v is None:
            continue
        if isinstance(v, str):
            val = v.strip()
            if val:
                cleaned[k] = val
        else:
            cleaned[k] = v
    return cleaned


def build_condition_summary(rule_data: Dict[str, Any]) -> str:
    """Tự động sinh biểu thức mô tả điều kiện dễ đọc cho bảng Detection Rules."""
    rtype = rule_data.get("rule_type", "single")
    group_by = rule_data.get("group_by_field") or "source_ip"
    threshold = int(rule_data.get("threshold_count") or 1)
    window = int(rule_data.get("window_seconds") or 60)

    if rtype == "sequence":
        sa = dict(rule_data.get("sequence_stage_a") or {})
        sb = dict(rule_data.get("sequence_stage_b") or {})
        min_a = sa.pop("min_count", threshold)
        min_b = sb.pop("min_count", 1)
        sa_str = ", ".join(f"{k}={v}" for k, v in sa.items()) or "stage_a"
        sb_str = ", ".join(f"{k}={v}" for k, v in sb.items()) or "stage_b"
        return f"SEQ(>={min_a} [{sa_str}] -> >={min_b} [{sb_str}]) BY {group_by} WITHIN {window}s"

    conds = _clean_cond_dict(rule_data.get("conditions"))
    cond_str = " AND ".join(f"{k}=='{v}'" for k, v in conds.items()) or "match"
    if rtype == "threshold":
        return f"COUNT({cond_str}) >= {threshold} BY {group_by} WITHIN {window}s"
    return cond_str


async def get_all_rules_with_counts() -> List[Dict[str, Any]]:
    """Lấy toàn bộ Rules từ siem-rules kèm số lượng Alerts thực tế đã sinh ra trong siem-alerts."""
    rules_res = await es_service.request(
        "POST",
        f"/{settings.ES_RULES_INDEX}/_search",
        json_body={
            "size": 100,
            "sort": [{"id": {"order": "asc"}}],
            "query": {"match_all": {}},
        },
    )
    rule_hits = rules_res.get("hits", {}).get("hits", [])

    counts_map: Dict[str, int] = {}
    try:
        alerts_agg = await es_service.request(
            "POST",
            f"/{settings.ES_ALERTS_INDEX_NAME}/_search",
            json_body={
                "size": 0,
                "aggs": {"by_rule": {"terms": {"field": "rule_id", "size": 100}}},
            },
        )
        for bucket in alerts_agg.get("aggregations", {}).get("by_rule", {}).get("buckets", []):
            counts_map[bucket["key"]] = bucket["doc_count"]
    except Exception:
        pass

    items: List[Dict[str, Any]] = []
    for h in rule_hits:
        src = h.get("_source", {})
        rid = src.get("id", h.get("_id"))
        items.append(
            {
                **src,
                "id": rid,
                "is_builtin": rid in BUILTIN_RULE_IDS,
                "matched_alerts_count": counts_map.get(rid, 0),
            }
        )
    return items


async def get_enabled_rules() -> List[Dict[str, Any]]:
    """Lấy danh sách các Rules đang bật (enabled == True) từ siem-rules."""
    res = await es_service.request(
        "POST",
        f"/{settings.ES_RULES_INDEX}/_search",
        json_body={
            "size": 100,
            "query": {"term": {"enabled": True}},
        },
    )
    return [h.get("_source", {}) for h in res.get("hits", {}).get("hits", [])]


async def set_rule_enabled(rule_id: str, enabled: bool) -> Dict[str, Any]:
    """Cập nhật bền vững trạng thái Bật/Tắt của Rule vào Elasticsearch."""
    doc_path = f"/{settings.ES_RULES_INDEX}/_doc/{rule_id}"
    if not await es_service.exists(doc_path):
        raise HTTPException(status_code=404, detail=f"Không tìm thấy Rule: {rule_id}")

    now_iso = datetime.now(timezone.utc).isoformat()
    await es_service.request(
        "POST",
        f"/{settings.ES_RULES_INDEX}/_update/{rule_id}",
        json_body={"doc": {"enabled": enabled, "updated_at": now_iso}},
        params={"refresh": "true"},
    )
    return {"id": rule_id, "enabled": enabled, "updated_at": now_iso}


def _validate_and_prepare_rule_fields(payload: Dict[str, Any]) -> Dict[str, Any]:
    rtype = payload.get("rule_type", "single")
    severity = payload.get("severity", "Medium")
    if rtype not in ALLOWED_RULE_TYPES:
        raise HTTPException(status_code=400, detail=f"rule_type phải thuộc {sorted(ALLOWED_RULE_TYPES)}")
    if severity not in ALLOWED_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"severity phải thuộc {sorted(ALLOWED_SEVERITIES)}")

    conditions = _clean_cond_dict(payload.get("conditions"))
    stage_a = _clean_cond_dict(payload.get("sequence_stage_a"))
    stage_b = _clean_cond_dict(payload.get("sequence_stage_b"))

    threshold = int(payload.get("threshold_count") or 1)
    if rtype == "threshold" and threshold < 2:
        threshold = 2
    if rtype == "single":
        threshold = 1

    if rtype in ("single", "threshold") and not conditions:
        raise HTTPException(
            status_code=400,
            detail="Cần chỉ định ít nhất 1 điều kiện trường ECS (ví dụ process_name hoặc event_action).",
        )
    if rtype == "sequence":
        if not stage_a or not stage_b:
            raise HTTPException(
                status_code=400,
                detail="Rule kiểu sequence cần có đủ điều kiện cho Giai đoạn A và Giai đoạn B.",
            )
        stage_a["min_count"] = int(stage_a.get("min_count") or threshold or 2)
        stage_b["min_count"] = int(stage_b.get("min_count") or 1)

    prepared = {
        "name": payload["name"].strip(),
        "description": (payload.get("description") or "").strip(),
        "log_source": (payload.get("log_source") or "/var/log/auth.log").strip(),
        "rule_type": rtype,
        "severity": severity,
        "conditions": conditions,
        "sequence_stage_a": stage_a,
        "sequence_stage_b": stage_b,
        "group_by_field": (payload.get("group_by_field") or "source_ip").strip(),
        "threshold_count": threshold,
        "window_seconds": int(payload.get("window_seconds") or 60),
        "cooldown_seconds": int(payload.get("cooldown_seconds") or payload.get("window_seconds") or 60),
        "enabled": bool(payload.get("enabled", True)),
    }
    prepared["condition"] = build_condition_summary(prepared)
    return prepared


async def create_rule_in_es(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Tạo mới một Detection / Correlation Rule và lưu vào index siem-rules."""
    raw_id = (payload.get("id") or "").strip().upper()
    rule_id = raw_id if raw_id else f"RULE-CUSTOM-{uuid.uuid4().hex[:6].upper()}"

    doc_path = f"/{settings.ES_RULES_INDEX}/_doc/{rule_id}"
    if await es_service.exists(doc_path):
        raise HTTPException(status_code=400, detail=f"Mã Rule '{rule_id}' đã tồn tại.")

    now_iso = datetime.now(timezone.utc).isoformat()
    prepared = _validate_and_prepare_rule_fields(payload)
    rule_doc = {
        "id": rule_id,
        **prepared,
        "query_phrase": "",
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    await es_service.request("PUT", doc_path, json_body=rule_doc, params={"refresh": "true"})
    return rule_doc


async def update_rule_in_es(rule_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Chỉnh sửa cấu hình, ngưỡng (threshold/window) hoặc mức độ nghiêm trọng của một Rule hiện có."""
    doc_path = f"/{settings.ES_RULES_INDEX}/_doc/{rule_id}"
    if not await es_service.exists(doc_path):
        raise HTTPException(status_code=404, detail=f"Không tìm thấy Rule: {rule_id}")

    now_iso = datetime.now(timezone.utc).isoformat()
    prepared = _validate_and_prepare_rule_fields(payload)
    prepared["updated_at"] = now_iso

    await es_service.request(
        "POST",
        f"/{settings.ES_RULES_INDEX}/_update/{rule_id}",
        json_body={"doc": prepared},
        params={"refresh": "true"},
    )
    return {"id": rule_id, **prepared}


async def delete_rule_in_es(rule_id: str) -> Dict[str, Any]:
    """Xóa Rule tự tạo khỏi siem-rules (bảo vệ 8 Rule mặc định của hệ thống)."""
    if rule_id in BUILTIN_RULE_IDS:
        raise HTTPException(
            status_code=400,
            detail=f"{rule_id} là Rule cốt lõi của hệ thống. Vui lòng dùng nút Bật/Tắt thay vì xóa.",
        )
    doc_path = f"/{settings.ES_RULES_INDEX}/_doc/{rule_id}"
    if not await es_service.exists(doc_path):
        raise HTTPException(status_code=404, detail=f"Không tìm thấy Rule: {rule_id}")

    await es_service.request("DELETE", doc_path, params={"refresh": "true"})
    return {"id": rule_id, "deleted": True}
