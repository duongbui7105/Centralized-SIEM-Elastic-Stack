"""Script thu thập số liệu hiệu năng & độ trễ thực tế từ cụm Elasticsearch đang chạy (siem-server)."""

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.services.metrics_service import get_local_host_metrics  # noqa: E402


def _measure_query_ms(client: httpx.Client, url: str, body: Dict[str, Any], runs: int = 5) -> Dict[str, float]:
    times: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        resp = client.post(url, json=body, params={"ignore_unavailable": "true"})
        resp.raise_for_status()
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    return {
        "runs": runs,
        "min_ms": round(times[0], 2),
        "avg_ms": round(sum(times) / len(times), 2),
        "max_ms": round(times[-1], 2),
    }


def _collect_lag_stats(client: httpx.Client, es_url: str, index_pattern: str, field: str, steady_cap_ms: int) -> Dict[str, Any]:
    all_stats_resp = client.post(
        f"{es_url}/{index_pattern}/_search",
        json={
            "size": 0,
            "aggs": {"s": {"stats": {"field": field}}},
        },
        params={"ignore_unavailable": "true"},
    )
    all_stats_resp.raise_for_status()
    all_stats = all_stats_resp.json().get("aggregations", {}).get("s", {})

    steady_resp = client.post(
        f"{es_url}/{index_pattern}/_search",
        json={
            "size": 0,
            "query": {"range": {field: {"gte": 0, "lte": steady_cap_ms}}},
            "aggs": {
                "s": {"stats": {"field": field}},
                "p": {"percentiles": {"field": field, "percents": [50, 95]}},
            },
        },
        params={"ignore_unavailable": "true"},
    )
    steady_resp.raise_for_status()
    s_aggs = steady_resp.json().get("aggregations", {})
    s_stats = s_aggs.get("s", {})
    s_pcts = s_aggs.get("p", {}).get("values", {})

    def _r(val: Any) -> Any:
        return round(float(val), 1) if val is not None else None

    return {
        "all": {
            "count": int(all_stats.get("count") or 0),
            "min_ms": _r(all_stats.get("min")),
            "avg_ms": _r(all_stats.get("avg")),
            "max_ms": _r(all_stats.get("max")),
        },
        "steady_state_cap_ms": steady_cap_ms,
        "steady_state": {
            "count": int(s_stats.get("count") or 0),
            "min_ms": _r(s_stats.get("min")),
            "avg_ms": _r(s_stats.get("avg")),
            "p50_ms": _r(s_pcts.get("50.0")),
            "p95_ms": _r(s_pcts.get("95.0")),
            "max_ms": _r(s_stats.get("max")),
        },
    }


def main() -> None:
    es_url = settings.ES_URL.rstrip("/")
    measured_at = datetime.now(timezone.utc).isoformat()
    out_dir = PROJECT_ROOT / "docs" / "test-cases"
    out_dir.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=15.0, trust_env=False) as client:
        cluster = client.get(f"{es_url}/_cluster/health").json()
        cat_indices = client.get(f"{es_url}/_cat/indices/siem-*,*filebeat*?format=json").json()
        raw_count = client.get(f"{es_url}/{settings.ES_RAW_INDEX}/_count", params={"ignore_unavailable": "true"}).json().get("count", 0)
        norm_count = client.get(f"{es_url}/{settings.ES_EVENTS_INDEX}/_count", params={"ignore_unavailable": "true"}).json().get("count", 0)
        alerts_count = client.get(f"{es_url}/{settings.ES_ALERTS_INDEX_NAME}/_count", params={"ignore_unavailable": "true"}).json().get("count", 0)
        rules_count = client.get(f"{es_url}/{settings.ES_RULES_INDEX}/_count", params={"ignore_unavailable": "true"}).json().get("count", 0)

        ev_agg_resp = client.post(
            f"{es_url}/{settings.ES_EVENTS_INDEX}/_search",
            json={
                "size": 0,
                "aggs": {
                    "by_log_group": {"terms": {"field": "log_group", "size": 10}},
                    "by_category": {"terms": {"field": "event_category", "size": 10}},
                },
            },
            params={"ignore_unavailable": "true"},
        ).json()
        by_log_group = {b["key"]: b["doc_count"] for b in ev_agg_resp.get("aggregations", {}).get("by_log_group", {}).get("buckets", [])}
        by_category = {b["key"]: b["doc_count"] for b in ev_agg_resp.get("aggregations", {}).get("by_category", {}).get("buckets", [])}

        al_agg_resp = client.post(
            f"{es_url}/{settings.ES_ALERTS_INDEX_NAME}/_search",
            json={
                "size": 0,
                "aggs": {
                    "by_rule": {"terms": {"field": "rule_id", "size": 30}},
                    "by_type": {"terms": {"field": "rule_type", "size": 10}},
                    "by_severity": {"terms": {"field": "severity", "size": 10}},
                    "by_status": {"terms": {"field": "status", "size": 10}},
                },
            },
            params={"ignore_unavailable": "true"},
        ).json()
        al_aggs = al_agg_resp.get("aggregations", {})
        alerts_by_rule = {b["key"]: b["doc_count"] for b in al_aggs.get("by_rule", {}).get("buckets", [])}
        alerts_by_type = {b["key"]: b["doc_count"] for b in al_aggs.get("by_type", {}).get("buckets", [])}
        alerts_by_severity = {b["key"]: b["doc_count"] for b in al_aggs.get("by_severity", {}).get("buckets", [])}
        alerts_by_status = {b["key"]: b["doc_count"] for b in al_aggs.get("by_status", {}).get("buckets", [])}

        ingestion_lag = _collect_lag_stats(client, es_url, settings.ES_EVENTS_INDEX, "ingestion_lag_ms", 60000)
        detection_lag = _collect_lag_stats(client, es_url, settings.ES_ALERTS_INDEX_NAME, "detection_lag_ms", 120000)

        node_stats_raw = client.get(f"{es_url}/_nodes/stats/os,jvm,fs,process").json()
        node = next(iter((node_stats_raw.get("nodes") or {}).values()), {})
        os_info = node.get("os") or {}
        os_mem = os_info.get("mem") or {}
        jvm_mem = (node.get("jvm") or {}).get("mem") or {}
        fs_total = (node.get("fs") or {}).get("total") or {}
        ram_total = int(os_mem.get("total_in_bytes") or 0)
        ram_used = int(os_mem.get("used_in_bytes") or 0)
        fs_tot = int(fs_total.get("total_in_bytes") or 0)
        fs_avail = int(fs_total.get("available_in_bytes") or fs_total.get("free_in_bytes") or 0)
        fs_used = max(0, fs_tot - fs_avail)
        siem_server_resources = {
            "node_name": node.get("name"),
            "cpu_percent": (os_info.get("cpu") or {}).get("percent"),
            "ram_used_gb": round(ram_used / (1024 ** 3), 2) if ram_total else None,
            "ram_total_gb": round(ram_total / (1024 ** 3), 2) if ram_total else None,
            "ram_percent": os_mem.get("used_percent"),
            "jvm_heap_used_mb": round(int(jvm_mem.get("heap_used_in_bytes") or 0) / (1024 ** 2), 1),
            "jvm_heap_max_mb": round(int(jvm_mem.get("heap_max_in_bytes") or 0) / (1024 ** 2), 1),
            "jvm_heap_percent": jvm_mem.get("heap_used_percent"),
            "disk_used_gb": round(fs_used / (1024 ** 3), 2) if fs_tot else None,
            "disk_total_gb": round(fs_tot / (1024 ** 3), 2) if fs_tot else None,
            "disk_percent": round((fs_used / fs_tot) * 100.0, 1) if fs_tot else None,
        }

        host_resources = get_local_host_metrics()

        query_benchmarks = {
            "overview_aggs": _measure_query_ms(
                client,
                f"{es_url}/{settings.ES_EVENTS_INDEX}/_search",
                {
                    "size": 8,
                    "track_total_hits": True,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "query": {"match_all": {}},
                    "aggs": {
                        "by_log_file": {"terms": {"field": "log_file", "size": 10}},
                        "by_log_group": {"terms": {"field": "log_group", "size": 10}},
                        "events_over_time": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 1}},
                    },
                },
            ),
            "network_8_aggs": _measure_query_ms(
                client,
                f"{es_url}/{settings.ES_EVENTS_INDEX}/_search",
                {
                    "size": 60,
                    "track_total_hits": True,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "query": {"bool": {"should": [{"terms": {"log_group": ["ufw", "suricata"]}}, {"exists": {"field": "source_ip"}}], "minimum_should_match": 1}},
                    "aggs": {
                        "by_log_group": {"terms": {"field": "log_group", "size": 10}},
                        "firewall_actions": {"terms": {"field": "firewall_action", "size": 10}},
                        "protocols": {"terms": {"field": "network_protocol", "size": 10}},
                        "top_source_ips": {"terms": {"field": "source_ip", "size": 12}},
                        "top_dest_ports": {"terms": {"field": "dest_port", "size": 12}},
                        "network_over_time": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 1}},
                        "suricata_alerts": {"filter": {"term": {"event_action": "suricata_alert"}}, "aggs": {"signatures": {"terms": {"field": "ids_signature", "size": 10}}}},
                        "top_users": {"terms": {"field": "user_name", "size": 10}},
                    },
                },
            ),
            "events_paginated": _measure_query_ms(
                client,
                f"{es_url}/{settings.ES_EVENTS_INDEX}/_search",
                {"from": 0, "size": 20, "track_total_hits": True, "sort": [{"timestamp": {"order": "desc"}}], "query": {"match_all": {}}},
            ),
            "alerts_list": _measure_query_ms(
                client,
                f"{es_url}/{settings.ES_ALERTS_INDEX_NAME}/_search",
                {"size": 100, "track_total_hits": True, "sort": [{"last_event_at": {"order": "desc"}}], "query": {"match_all": {}}},
            ),
        }

    noise_filtered = max(0, raw_count - norm_count)
    noise_pct = round((noise_filtered / raw_count) * 100.0, 2) if raw_count > 0 else 0.0

    report_data = {
        "measured_at": measured_at,
        "elasticsearch_url": es_url,
        "cluster": {
            "name": cluster.get("cluster_name"),
            "status": cluster.get("status"),
            "active_shards": cluster.get("active_shards"),
            "unassigned_shards": cluster.get("unassigned_shards"),
        },
        "indices": cat_indices,
        "counts": {
            "raw_filebeat_docs": raw_count,
            "normalized_siem_events": norm_count,
            "noise_and_delta_docs": noise_filtered,
            "noise_and_delta_percent": noise_pct,
            "persisted_alerts": alerts_count,
            "rules_count": rules_count,
        },
        "events_by_log_group": by_log_group,
        "events_by_category": by_category,
        "alerts_by_rule": dict(sorted(alerts_by_rule.items())),
        "alerts_by_type": alerts_by_type,
        "alerts_by_severity": alerts_by_severity,
        "alerts_by_status": alerts_by_status,
        "ingestion_lag_ms": ingestion_lag,
        "detection_lag_ms": detection_lag,
        "query_benchmarks_ms": query_benchmarks,
        "resources": {
            "siem_server": siem_server_resources,
            "windows_host": host_resources,
        },
    }

    json_path = out_dir / "benchmark_metrics_latest.json"
    json_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2), encoding="utf-8")

    # Sinh bao cao Markdown tieng Viet tu 100% so lieu that
    ing_s = ingestion_lag["steady_state"]
    det_s = detection_lag["steady_state"]
    lines = [
        "# BÁO CÁO ĐO ĐẠC HIỆU NĂNG & ĐỘ TRỄ THỰC TẾ (WEEK 5 BENCHMARK)",
        "",
        f"> **Thời điểm đo (UTC):** `{measured_at}`  ",
        f"> **Cụm Elasticsearch:** `{es_url}` (`{cluster.get('cluster_name')}`, `{cluster.get('status')}`, active shards: `{cluster.get('active_shards')}`, unassigned: `{cluster.get('unassigned_shards')}`)  ",
        "> **Nguồn số liệu:** 100% dữ liệu thật truy vấn trực tiếp từ hệ thống Lab, lưu tại `docs/test-cases/benchmark_metrics_latest.json`.",
        "",
        "---",
        "",
        "## 1. Tổng quan Khối lượng Dữ liệu & Hiệu quả Lọc nhiễu",
        "",
        "| Chỉ số | Giá trị thực tế | Ghi chú kỹ thuật |",
        "| :--- | ---: | :--- |",
        f"| **Tổng Raw Documents (`filebeat-*`)** | `{raw_count:,}` | Toàn bộ dữ liệu gốc lưu bất biến |",
        f"| **Tổng Normalized Events (`siem-events-*`)** | `{norm_count:,}` | Dữ liệu sạch đã chuẩn hóa ECS |",
        f"| **Chênh lệch lọc nhiễu & tồn chờ xử lý** | `{noise_filtered:,}` (`{noise_pct}%`) | Tự lọc log `filebeat[` (30s) & Suricata `stats` (8s) |",
        f"| **Tổng Security Alerts (`siem-alerts`)** | `{alerts_count:,}` | Cảnh báo bền vững (đã qua deduplication) |",
        f"| **Tổng Detection/Correlation Rules (`siem-rules`)** | `{rules_count}` | 10 Built-in Rules (`RULE-001` → `RULE-010`) |",
        "",
        "### Phân bố Events theo Nguồn Log (`log_group`)",
        "",
        "| Nguồn log | Số bản ghi chuẩn hóa |",
        "| :--- | ---: |",
    ]
    for k, v in sorted(by_log_group.items(), key=lambda kv: -kv[1]):
        lines.append(f"| `{k}` | `{v:,}` |")

    lines.extend(
        [
            "",
            "### Tình trạng Các Indices trong Elasticsearch",
            "",
            "| Index | Health | Docs count | Dung lượng |",
            "| :--- | :---: | ---: | ---: |",
        ]
    )
    for idx in sorted(cat_indices, key=lambda x: x.get("index", "")):
        lines.append(
            f"| `{idx.get('index')}` | `{idx.get('health')}` | `{idx.get('docs.count')}` | `{idx.get('store.size')}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Thống kê Cảnh báo (`siem-alerts`)",
            "",
            "| Mã Rule | Số Alerts |",
            "| :--- | ---: |",
        ]
    )
    for k, v in sorted(alerts_by_rule.items()):
        lines.append(f"| `{k}` | `{v}` |")

    lines.extend(
        [
            "",
            f"- **Theo cấp độ (`rule_type`):** `{json.dumps(alerts_by_type, ensure_ascii=False)}`",
            f"- **Theo mức độ (`severity`):** `{json.dumps(alerts_by_severity, ensure_ascii=False)}`",
            f"- **Theo trạng thái (`status`):** `{json.dumps(alerts_by_status, ensure_ascii=False)}`",
            "",
            "---",
            "",
            "## 3. Đo lường Độ trễ Xử lý (`ingestion_lag_ms` & `detection_lag_ms`)",
            "",
            "> **Lưu ý học thuật:** Các lô đọc bù lịch sử khi mới khởi động Filebeat/Worker có độ trễ lớn theo tuổi log cũ. Do đó bảng dưới tách rõ **Luồng trực tuyến ổn định (Steady-state)** để đánh giá đúng hiệu năng thời gian thực.",
            "",
            "| Chỉ số độ trễ (Luồng trực tuyến) | Mẫu | Min (ms) | Avg (ms) | Median P50 (ms) | P95 (ms) | Max (ms) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            f"| **`ingestion_lag_ms`** (`≤ 60.000 ms`) | `{ing_s['count']:,}` | `{ing_s['min_ms']}` | `{ing_s['avg_ms']}` | `{ing_s['p50_ms']}` | `{ing_s['p95_ms']}` | `{ing_s['max_ms']}` |",
            f"| **`detection_lag_ms`** (`≤ 120.000 ms`) | `{det_s['count']:,}` | `{det_s['min_ms']}` | `{det_s['avg_ms']}` | `{det_s['p50_ms']}` | `{det_s['p95_ms']}` | `{det_s['max_ms']}` |",
            "",
            f"- *Ghi chú toàn bộ mẫu:* `ingestion_lag_ms` tất cả `{ingestion_lag['all']['count']:,}` mẫu (min `{ingestion_lag['all']['min_ms']}` ms, max `{ingestion_lag['all']['max_ms']}` ms); `detection_lag_ms` tất cả `{detection_lag['all']['count']:,}` mẫu (min `{detection_lag['all']['min_ms']}` ms, max `{detection_lag['all']['max_ms']}` ms).",
            "",
            "---",
            "",
            "## 4. Tốc độ Phản hồi Truy vấn Elasticsearch (Trung bình 5 lần chạy)",
            "",
            "| Truy vấn API lõi | Số lần chạy | Min (ms) | Avg (ms) | Max (ms) |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    labels = {
        "overview_aggs": "Overview Dashboard Aggs",
        "network_8_aggs": "Network Analytics (8 Aggs + 60 docs)",
        "events_paginated": "Security Events Paginated (20 docs)",
        "alerts_list": "Security Alerts List (100 docs)",
    }
    for key, stats in query_benchmarks.items():
        lines.append(
            f"| **{labels.get(key, key)}** | `{stats['runs']}` | `{stats['min_ms']}` | `{stats['avg_ms']}` | `{stats['max_ms']}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Tài nguyên Hệ thống tại Thời điểm Đo",
            "",
            "| Máy chủ | CPU (%) | RAM sử dụng | JVM Heap (ES) | Disk sử dụng |",
            "| :--- | ---: | ---: | ---: | ---: |",
            f"| **`siem-server` (`.56.10`)** | `{siem_server_resources['cpu_percent']}%` | `{siem_server_resources['ram_used_gb']} / {siem_server_resources['ram_total_gb']} GB ({siem_server_resources['ram_percent']}%)` | `{siem_server_resources['jvm_heap_used_mb']} / {siem_server_resources['jvm_heap_max_mb']} MB ({siem_server_resources['jvm_heap_percent']}%)` | `{siem_server_resources['disk_used_gb']} / {siem_server_resources['disk_total_gb']} GB ({siem_server_resources['disk_percent']}%)` |",
            f"| **`Windows Host` (`.56.1`)** | `{host_resources['cpu_percent']}%` (`{host_resources['cpu_cores']}` cores) | `{host_resources['ram_used_gb']} / {host_resources['ram_total_gb']} GB ({host_resources['ram_percent']}%)` | `N/A` | `{host_resources['disk_used_gb']} / {host_resources['disk_total_gb']} GB ({host_resources['disk_percent']}%)` |",
            "",
            "---",
            "",
            "## 6. Cách chạy lại phép đo",
            "",
            "```powershell",
            "cd \"$HOME\\SIEM-Project\\backend\"",
            ".\\.venv\\Scripts\\python.exe scripts\\collect_performance_metrics.py",
            "```",
            "",
        ]
    )

    md_path = out_dir / "performance_report.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Da luu JSON: {json_path}")
    print(f"[OK] Da sinh bao cao: {md_path}")
    print(f"[SUMMARY] raw={raw_count}, norm={norm_count}, noise_delta={noise_filtered} ({noise_pct}%), alerts={alerts_count}")


if __name__ == "__main__":
    main()
