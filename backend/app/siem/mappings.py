"""Định nghĩa Index Template và Explicit Mappings chuẩn ECS cho hệ thống SIEM."""

from typing import Any, Dict

SINGLE_NODE_SETTINGS: Dict[str, Any] = {
    "number_of_shards": 1,
    "number_of_replicas": 0,  # Cluster lab 1 node: đặt replica = 0 để các index SIEM luôn đạt trạng thái GREEN
}

SIEM_EVENTS_TEMPLATE: Dict[str, Any] = {
    "index_patterns": ["siem-events-*"],
    "priority": 200,
    "template": {
        "settings": SINGLE_NODE_SETTINGS,
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "raw_doc_id": {"type": "keyword"},
                "raw_index": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "ingested_at": {"type": "date"},
                "normalized_at": {"type": "date"},
                "ingestion_lag_ms": {"type": "long"},
                "log_group": {"type": "keyword"},
                "log_file": {"type": "keyword"},
                "log_offset": {"type": "long"},
                "host_name": {"type": "keyword"},
                "host_hostname": {"type": "keyword"},
                "host_ip": {"type": "ip"},
                "process_name": {"type": "keyword"},
                "process_pid": {"type": "integer"},
                "user_name": {"type": "keyword"},
                "target_user": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "source_port": {"type": "integer"},
                "dest_ip": {"type": "ip"},
                "dest_port": {"type": "integer"},
                "network_protocol": {"type": "keyword"},
                "network_direction": {"type": "keyword"},
                "firewall_action": {"type": "keyword"},
                "ids_signature": {"type": "keyword"},
                "ids_signature_id": {"type": "long"},
                "ids_category": {"type": "keyword"},
                "ids_severity": {"type": "integer"},
                "sudo_command": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword", "ignore_above": 512}},
                },
                "event_category": {"type": "keyword"},
                "event_action": {"type": "keyword"},
                "event_outcome": {"type": "keyword"},
                "is_internal_src": {"type": "boolean"},
                "message_content": {"type": "text"},
                "raw_message": {"type": "text"},
            }
        },
    },
}

SIEM_ALERTS_MAPPING: Dict[str, Any] = {
    "settings": SINGLE_NODE_SETTINGS,
    "mappings": {
        "properties": {
            "alert_id": {"type": "keyword"},
            "dedup_key": {"type": "keyword"},
            "created_at": {"type": "date"},
            "updated_at": {"type": "date"},
            "first_event_at": {"type": "date"},
            "last_event_at": {"type": "date"},
            "detection_lag_ms": {"type": "long"},
            "rule_id": {"type": "keyword"},
            "rule_name": {"type": "keyword"},
            "rule_type": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "status": {"type": "keyword"},
            "host_name": {"type": "keyword"},
            "host_ip": {"type": "ip"},
            "user_name": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "dest_ip": {"type": "ip"},
            "dest_port": {"type": "integer"},
            "process_name": {"type": "keyword"},
            "matched_count": {"type": "integer"},
            "related_event_ids": {"type": "keyword"},
            "reason": {"type": "text"},
            "message_content": {"type": "text"},
            "timeline": {
                "type": "nested",
                "properties": {
                    "timestamp": {"type": "date"},
                    "event_id": {"type": "keyword"},
                    "stage": {"type": "keyword"},
                    "action": {"type": "keyword"},
                    "outcome": {"type": "keyword"},
                    "summary": {"type": "text"},
                },
            },
            "analyst_notes": {
                "type": "nested",
                "properties": {
                    "note_id": {"type": "keyword"},
                    "author": {"type": "keyword"},
                    "note": {"type": "text"},
                    "created_at": {"type": "date"},
                },
            },
        }
    },
}

SIEM_RULES_MAPPING: Dict[str, Any] = {
    "settings": SINGLE_NODE_SETTINGS,
    "mappings": {
        "properties": {
            "id": {"type": "keyword"},
            "name": {
                "type": "text",
                "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
            },
            "description": {"type": "text"},
            "log_source": {"type": "keyword"},
            "rule_type": {"type": "keyword"},
            "condition": {"type": "text"},
            "query_phrase": {"type": "keyword"},
            "conditions": {"type": "object", "enabled": True},
            "sequence_stage_a": {"type": "object", "enabled": True},
            "sequence_stage_b": {"type": "object", "enabled": True},
            "group_by_field": {"type": "keyword"},
            "threshold_count": {"type": "integer"},
            "window_seconds": {"type": "integer"},
            "cooldown_seconds": {"type": "integer"},
            "severity": {"type": "keyword"},
            "enabled": {"type": "boolean"},
            "created_at": {"type": "date"},
            "updated_at": {"type": "date"},
        }
    },
}

SIEM_STATE_MAPPING: Dict[str, Any] = {
    "settings": SINGLE_NODE_SETTINGS,
    "mappings": {
        "properties": {
            "worker_name": {"type": "keyword"},
            "last_ingested_at": {"type": "date"},
            "last_sort_values": {"type": "long"},
            "last_raw_doc_id": {"type": "keyword"},
            "total_processed_events": {"type": "long"},
            "total_generated_alerts": {"type": "long"},
            "last_run_at": {"type": "date"},
            "status": {"type": "keyword"},
        }
    },
}
