"""Tiến trình nền (Background SIEM Worker) đọc log từ filebeat-*, chuẩn hóa ECS, phát hiện Alert và lưu bền vững."""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.core.config import settings
from app.services.es_service import es_service
from app.siem.normalizer import is_noise_hit, normalize_hit_for_storage
from app.siem.detection_engine import backfill_alerts_if_empty, evaluate_single_rules_batch
from app.siem.correlation_engine import evaluate_correlation_rules
from app.services.index_init import initialize_siem_indices
from app.services.rule_service import get_enabled_rules

logger = logging.getLogger("siem.worker")


class SIEMBackgroundWorker:
    """Quản lý vòng lặp thu thập, chuẩn hóa dữ liệu và kích hoạt Detection theo Checkpoint."""

    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._running: bool = False
        self._stats: Dict[str, Any] = {
            "worker_running": False,
            "cycles_completed": 0,
            "last_batch_fetched": 0,
            "last_batch_indexed": 0,
            "last_batch_noise_skipped": 0,
            "last_batch_alerts_created": 0,
            "total_processed_events": 0,
            "total_generated_alerts": 0,
            "last_ingested_at": None,
            "last_run_at": None,
            "last_error": None,
        }

    def get_status(self) -> Dict[str, Any]:
        return dict(self._stats)

    async def _load_checkpoint(self) -> Dict[str, Any]:
        doc_path = f"/{settings.ES_STATE_INDEX}/_doc/ingestion_worker"
        try:
            res = await es_service.request("GET", doc_path)
            return res.get("_source", {})
        except Exception:
            return {
                "worker_name": "ingestion_worker",
                "last_ingested_at": "1970-01-01T00:00:00.000Z",
                "last_sort_values": [],
                "last_raw_doc_id": "",
                "total_processed_events": 0,
                "total_generated_alerts": 0,
            }

    async def _save_checkpoint(self, state_doc: Dict[str, Any]) -> None:
        doc_path = f"/{settings.ES_STATE_INDEX}/_doc/ingestion_worker"
        await es_service.request("PUT", doc_path, json_body=state_doc)

    async def run_batch(self) -> int:
        """Thực thi 1 lô đọc -> lọc nhiễu -> chuẩn hóa -> ghi _bulk -> đánh giá Detection Rules -> lưu checkpoint."""
        state = await self._load_checkpoint()
        sort_cursor: List[Any] = state.get("last_sort_values") or []
        total_processed = int(state.get("total_processed_events", 0))
        total_alerts = int(state.get("total_generated_alerts", 0))

        search_body: Dict[str, Any] = {
            "size": settings.WORKER_BATCH_SIZE,
            "sort": [
                {"@timestamp": {"order": "asc"}},
                {"log.offset": {"order": "asc", "missing": 0}},
            ],
            "query": {"match_all": {}},
        }
        if sort_cursor and len(sort_cursor) == 2:
            search_body["search_after"] = sort_cursor

        res = await es_service.request(
            "POST",
            f"/{settings.ES_RAW_INDEX}/_search",
            json_body=search_body,
            params={"ignore_unavailable": "true"},
        )
        hits = res.get("hits", {}).get("hits", [])
        now_iso = datetime.now(timezone.utc).isoformat()

        if not hits:
            self._stats.update(
                {
                    "last_batch_fetched": 0,
                    "last_batch_indexed": 0,
                    "last_batch_noise_skipped": 0,
                    "last_batch_alerts_created": 0,
                    "total_processed_events": total_processed,
                    "total_generated_alerts": total_alerts,
                    "last_ingested_at": state.get("last_ingested_at"),
                    "last_run_at": now_iso,
                    "last_error": None,
                }
            )
            return 0

        bulk_ops: List[Dict[str, Any]] = []
        normalized_docs: List[Dict[str, Any]] = []
        indexed_count = 0
        noise_skipped = 0

        for h in hits:
            if is_noise_hit(h):
                noise_skipped += 1
                continue
            target_idx, event_id, norm_doc = normalize_hit_for_storage(h)
            bulk_ops.append({"index": {"_index": target_idx, "_id": event_id}})
            bulk_ops.append(norm_doc)
            normalized_docs.append(norm_doc)
            indexed_count += 1

        if bulk_ops:
            bulk_res = await es_service.bulk(bulk_ops, refresh=True)
            if bulk_res.get("errors"):
                logger.warning("Một số bản ghi gặp lỗi khi ghi _bulk vào siem-events-*.")

        enabled_rules = await get_enabled_rules()
        single_alerts = await evaluate_single_rules_batch(normalized_docs, enabled_rules=enabled_rules)
        corr_alerts = await evaluate_correlation_rules(normalized_docs, enabled_rules=enabled_rules)
        created_alerts = single_alerts + corr_alerts

        last_hit = hits[-1]
        new_sort_values = last_hit.get("sort", [])
        last_ts = last_hit.get("_source", {}).get("@timestamp", state.get("last_ingested_at"))
        total_processed += indexed_count
        total_alerts += created_alerts

        new_state = {
            "worker_name": "ingestion_worker",
            "last_ingested_at": last_ts,
            "last_sort_values": new_sort_values,
            "last_raw_doc_id": last_hit.get("_id", ""),
            "total_processed_events": total_processed,
            "total_generated_alerts": total_alerts,
            "last_run_at": now_iso,
            "status": "running",
        }
        await self._save_checkpoint(new_state)

        self._stats.update(
            {
                "cycles_completed": self._stats["cycles_completed"] + 1,
                "last_batch_fetched": len(hits),
                "last_batch_indexed": indexed_count,
                "last_batch_noise_skipped": noise_skipped,
                "last_batch_alerts_created": created_alerts,
                "total_processed_events": total_processed,
                "total_generated_alerts": total_alerts,
                "last_ingested_at": last_ts,
                "last_run_at": now_iso,
                "last_error": None,
            }
        )
        logger.info(
            "Worker xử lý lô: đọc=%d, chuẩn hóa=%d, nhiễu=%d, tạo alert=%d (Tổng events=%d)",
            len(hits),
            indexed_count,
            noise_skipped,
            created_alerts,
            total_processed,
        )
        return len(hits)

    async def _repair_unparsed_network_docs(self) -> None:
        """
        Cập nhật chuẩn hóa lại các bản ghi UFW hoặc Suricata cũ nếu lỡ bị Worker đọc trước khi nâng cấp Parser,
        đồng thời xóa các bản ghi nhiễu 'stats' của Suricata nếu đã lọt vào siem-events-* trước đó.
        """
        res = await es_service.request(
            "POST",
            f"/{settings.ES_EVENTS_INDEX}/_search",
            json_body={
                "size": 500,
                "query": {
                    "bool": {
                        "should": [
                            {
                                "bool": {
                                    "filter": [{"term": {"log_group": "ufw"}}],
                                    "must_not": [{"exists": {"field": "firewall_action"}}],
                                }
                            },
                            {
                                "bool": {
                                    "filter": [{"term": {"log_group": "suricata"}}],
                                    "must_not": [{"exists": {"field": "process_name"}}],
                                }
                            },
                        ],
                        "minimum_should_match": 1,
                    }
                },
            },
            params={"ignore_unavailable": "true"},
        )
        hits = res.get("hits", {}).get("hits", [])
        if not hits:
            return

        old_index_map: Dict[str, str] = {}
        raw_ids: List[str] = []
        for h in hits:
            src = h.get("_source", {})
            rid = src.get("raw_doc_id")
            if rid:
                raw_ids.append(rid)
                old_index_map[rid] = h.get("_index", "")

        if not raw_ids:
            return

        raw_res = await es_service.request(
            "POST",
            f"/{settings.ES_RAW_INDEX}/_search",
            json_body={"size": len(raw_ids), "query": {"ids": {"values": raw_ids}}},
            params={"ignore_unavailable": "true"},
        )
        raw_hits = raw_res.get("hits", {}).get("hits", [])
        bulk_ops: List[Dict[str, Any]] = []
        repaired_docs: List[Dict[str, Any]] = []
        deleted_noise = 0

        for h in raw_hits:
            rid = h.get("_id", "")
            if is_noise_hit(h):
                old_idx = old_index_map.get(rid)
                if old_idx:
                    bulk_ops.append({"delete": {"_index": old_idx, "_id": f"EVT-{rid}"}})
                    deleted_noise += 1
                continue
            target_idx, event_id, norm_doc = normalize_hit_for_storage(h)
            bulk_ops.append({"index": {"_index": target_idx, "_id": event_id}})
            bulk_ops.append(norm_doc)
            repaired_docs.append(norm_doc)

        if bulk_ops:
            await es_service.bulk(bulk_ops, refresh=True)
            logger.info(
                "Đã chuẩn hóa bổ sung %d bản ghi mạng cũ và dọn %d dòng stats nhiễu.",
                len(repaired_docs),
                deleted_noise,
            )

        if repaired_docs:
            enabled_rules = await get_enabled_rules()
            await evaluate_single_rules_batch(repaired_docs, enabled_rules=enabled_rules)

    async def _loop(self) -> None:
        self._running = True
        self._stats["worker_running"] = True
        logger.info("Background SIEM Worker đã khởi động (chu kỳ %ds).", settings.WORKER_INTERVAL_SECONDS)
        try:
            try:
                await initialize_siem_indices()
            except Exception as exc:
                logger.warning("Kiểm tra khởi tạo SIEM Indices khởi đầu bỏ qua: %s", exc)

            try:
                await self._repair_unparsed_network_docs()
            except Exception as exc:
                logger.warning("Kiểm tra sửa bản ghi mạng cũ bỏ qua: %s", exc)

            # Nếu kho siem-events-* đã có dữ liệu nhưng siem-alerts đang trống, quét khởi tạo Alerts một lần
            try:
                backfilled = await backfill_alerts_if_empty()
                if backfilled > 0:
                    st = await self._load_checkpoint()
                    st["total_generated_alerts"] = int(st.get("total_generated_alerts", 0)) + backfilled
                    await self._save_checkpoint(st)
            except Exception as exc:
                logger.warning("Backfill alerts khởi đầu bỏ qua: %s", exc)

            while self._running:
                try:
                    fetched = await self.run_batch()
                    if fetched >= settings.WORKER_BATCH_SIZE:
                        await asyncio.sleep(0.2)
                    else:
                        await asyncio.sleep(settings.WORKER_INTERVAL_SECONDS)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._stats["last_error"] = str(exc)
                    logger.warning("Lỗi trong chu kỳ SIEM Worker: %s", exc)
                    await asyncio.sleep(settings.WORKER_INTERVAL_SECONDS)
        except asyncio.CancelledError:
            logger.info("Background SIEM Worker đang dừng an toàn...")
        finally:
            self._running = False
            self._stats["worker_running"] = False

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass


siem_worker = SIEMBackgroundWorker()
