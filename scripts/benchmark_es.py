"""Script đo đạc hiệu năng & độ trễ thực tế từ cụm Elasticsearch (siem-server)."""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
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
        json={"size": 0, "aggs": {"s": {"stats": {"field": field}}}},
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
    parser = argparse.ArgumentParser(description="Đo hiệu năng & độ trễ thực tế từ cụm Elasticsearch SIEM.")
    parser.add_argument("--out", type=str, default=None, help="Đường dẫn file JSON tùy chọn để lưu kết quả đo.")
    args = parser.parse_args()

    es_url = settings.ES_URL.rstrip("/")
    measured_at = datetime.now(timezone.utc).isoformat()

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

    ing_s = ingestion_lag["steady_state"]
    det_s = detection_lag["steady_state"]
    print(f"=== SIEM ELASTICSEARCH BENCHMARK ({measured_at}) ===")
    print(f"Cluster  : {cluster.get('cluster_name')} ({cluster.get('status')}, active_shards={cluster.get('active_shards')})")
    print(f"Counts   : raw={raw_count:,} | norm={norm_count:,} | noise_delta={noise_filtered:,} ({noise_pct}%) | alerts={alerts_count:,} | rules={rules_count}")
    print(f"Sources  : {by_log_group}")
    print(f"Alerts   : {dict(sorted(alerts_by_rule.items()))}")
    print(f"Ing Lag  : avg={ing_s['avg_ms']}ms | p50={ing_s['p50_ms']}ms | p95={ing_s['p95_ms']}ms (n={ing_s['count']:,})")
    print(f"Det Lag  : avg={det_s['avg_ms']}ms | p50={det_s['p50_ms']}ms | p95={det_s['p95_ms']}ms (n={det_s['count']:,})")
    print(f"Queries  : overview={query_benchmarks['overview_aggs']['avg_ms']}ms | network={query_benchmarks['network_8_aggs']['avg_ms']}ms | events={query_benchmarks['events_paginated']['avg_ms']}ms | alerts={query_benchmarks['alerts_list']['avg_ms']}ms")
    print(f"ES Node  : cpu={siem_server_resources['cpu_percent']}% | ram={siem_server_resources['ram_used_gb']}/{siem_server_resources['ram_total_gb']}GB ({siem_server_resources['ram_percent']}%) | jvm={siem_server_resources['jvm_heap_used_mb']}/{siem_server_resources['jvm_heap_max_mb']}MB ({siem_server_resources['jvm_heap_percent']}%) | disk={siem_server_resources['disk_percent']}%")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] Saved JSON metrics to: {out_path}")


if __name__ == "__main__":
    main()
