"""Khởi tạo tự động (Idempotent Bootstrapper) cho các Index chuyên biệt của SIEM."""

import logging
from datetime import datetime, timezone
from typing import Any, Dict
from app.core.config import settings
from app.services.es_service import es_service
from app.siem.mappings import (
    SIEM_ALERTS_MAPPING,
    SIEM_EVENTS_TEMPLATE,
    SIEM_RULES_MAPPING,
    SIEM_STATE_MAPPING,
)
from app.siem.default_rules import get_default_rules

logger = logging.getLogger("siem.bootstrap")


def get_current_events_index() -> str:
    """Trả về tên index sự kiện chuẩn hóa theo tháng hiện tại, ví dụ: siem-events-2026.11."""
    now = datetime.now(timezone.utc)
    return f"{settings.ES_EVENTS_PREFIX}-{now.strftime('%Y.%m')}"


async def initialize_siem_indices(force_template: bool = False) -> Dict[str, Any]:
    """
    Kiểm tra và khởi tạo an toàn các Index Template, Index và Rules mặc định.
    - Tuyệt đối KHÔNG xóa hoặc ghi đè dữ liệu đã tồn tại.
    - Trả về báo cáo chi tiết các thành phần vừa tạo hoặc đã sẵn có.
    """
    summary: Dict[str, Any] = {
        "initialized": False,
        "template": "siem-events-template",
        "created_indices": [],
        "existing_indices": [],
        "seeded_rules": [],
        "existing_rules_count": 0,
        "worker_state_ready": False,
        "error": None,
    }

    try:
        # 1. Cài đặt Index Template cho siem-events-* (bỏ qua nếu đã tồn tại để tránh ghi cluster state không cần thiết)
        if force_template or not await es_service.exists("/_index_template/siem-events-template"):
            await es_service.request(
                "PUT",
                "/_index_template/siem-events-template",
                json_body=SIEM_EVENTS_TEMPLATE,
            )

        # 2. Đảm bảo 4 Index cốt lõi tồn tại (không động vào nếu đã có)
        current_events_idx = get_current_events_index()
        index_specs = [
            (current_events_idx, None),  # Sẽ tự động kế thừa mapping từ siem-events-template
            (settings.ES_ALERTS_INDEX_NAME, SIEM_ALERTS_MAPPING),
            (settings.ES_RULES_INDEX, SIEM_RULES_MAPPING),
            (settings.ES_STATE_INDEX, SIEM_STATE_MAPPING),
        ]

        for idx_name, mapping_body in index_specs:
            if await es_service.exists(f"/{idx_name}"):
                summary["existing_indices"].append(idx_name)
            else:
                await es_service.request("PUT", f"/{idx_name}", json_body=mapping_body or {})
                summary["created_indices"].append(idx_name)
                logger.info("Đã tạo mới Index SIEM: %s", idx_name)

        # 3. Nạp bộ Detection Rules mặc định vào siem-rules (chỉ thêm các rule chưa tồn tại)
        seeded_rules = []
        existing_rules = 0
        for rule in get_default_rules():
            rule_id = rule["id"]
            doc_path = f"/{settings.ES_RULES_INDEX}/_doc/{rule_id}"
            if await es_service.exists(doc_path):
                existing_rules += 1
            else:
                await es_service.request(
                    "PUT",
                    doc_path,
                    json_body=rule,
                    params={"refresh": "true"},
                )
                seeded_rules.append(rule_id)

        summary["seeded_rules"] = seeded_rules
        summary["existing_rules_count"] = existing_rules

        # 4. Khởi tạo document lưu trạng thái Checkpoint cho Background Worker trong siem-state
        state_doc_path = f"/{settings.ES_STATE_INDEX}/_doc/ingestion_worker"
        if not await es_service.exists(state_doc_path):
            await es_service.request(
                "PUT",
                state_doc_path,
                json_body={
                    "worker_name": "ingestion_worker",
                    "last_ingested_at": "1970-01-01T00:00:00.000Z",
                    "last_sort_values": [],
                    "last_raw_doc_id": "",
                    "total_processed_events": 0,
                    "total_generated_alerts": 0,
                    "last_run_at": datetime.now(timezone.utc).isoformat(),
                    "status": "initialized",
                },
                params={"refresh": "true"},
            )
        summary["worker_state_ready"] = True
        summary["initialized"] = True
        logger.info(
            "Hoàn tất kiểm tra/khởi tạo SIEM Indices: tạo mới=%s, sẵn có=%s, nạp rules=%s",
            summary["created_indices"],
            summary["existing_indices"],
            len(seeded_rules),
        )
        return summary

    except Exception as exc:
        logger.warning("Chưa thể khởi tạo SIEM Indices lúc này (kiểm tra máy ảo ES): %s", exc)
        summary["error"] = str(exc)
        return summary
