"""Unit tests kiểm tra các module cốt lõi Tuần 4/5 (time_utils, CSV export, host metrics, rule schema/helpers, API routes)."""

import sys
import unittest
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes import router  # noqa: E402
from app.core.time_utils import build_time_filter, resolve_time_range  # noqa: E402
from app.schemas.rule_schema import RuleUpsertPayload  # noqa: E402
from app.services.alert_service import build_alerts_csv  # noqa: E402
from app.services.metrics_service import get_local_host_metrics  # noqa: E402
from app.services.rule_service import BUILTIN_RULE_IDS, build_condition_summary  # noqa: E402


class TestWeek4AndRuleCore(unittest.TestCase):
    def test_time_range_utils(self) -> None:
        expected = {
            "15m": ("now-15m", "1m"),
            "1h": ("now-1h", "5m"),
            "6h": ("now-6h", "30m"),
            "24h": ("now-24h", "1h"),
            "7d": ("now-7d", "6h"),
            "all": (None, "1h"),
        }
        for key, pair in expected.items():
            self.assertEqual(resolve_time_range(key), pair, f"Mismatch for {key}")
        self.assertIsNone(build_time_filter("timestamp", "all"))
        self.assertEqual(
            build_time_filter("timestamp", "1h"),
            {"range": {"timestamp": {"gte": "now-1h"}}},
        )

    def test_csv_export_utf8_bom(self) -> None:
        sample = [
            {
                "alert_id": "ALT-TEST-1",
                "created_at": "2026-12-28T10:00:00+00:00",
                "last_event_at": "2026-12-28T10:01:00+00:00",
                "severity": "Critical",
                "status": "New",
                "rule_id": "RULE-003",
                "rule_name": "SSH Compromise Following Brute-Force",
                "rule_type": "sequence",
                "host_name": "network-lab",
                "user_name": "hd",
                "source_ip": "192.168.56.1",
                "dest_port": 22,
                "matched_count": 4,
                "detection_lag_ms": 1200,
                "analyst_notes": [{"note_id": "NOTE-1", "author": "SOC Analyst", "note": "Đang điều tra"}],
                "message_content": "Phát hiện đăng nhập bất thường từ 192.168.56.1",
            }
        ]
        csv_out = build_alerts_csv(sample)
        self.assertTrue(csv_out.startswith("\ufeffalert_id,created_at,"))
        self.assertIn("Phát hiện đăng nhập bất thường từ 192.168.56.1", csv_out)
        self.assertIn(",4,1200,1,", csv_out)

    def test_local_host_metrics(self) -> None:
        m = get_local_host_metrics()
        self.assertTrue(m["available"])
        self.assertIsInstance(m["cpu_cores"], int)
        self.assertGreaterEqual(m["cpu_cores"], 1)
        self.assertIsNotNone(m["disk_percent"])
        self.assertGreaterEqual(m["disk_percent"], 0.0)
        self.assertLessEqual(m["disk_percent"], 100.0)
        if m["ram_percent"] is not None:
            self.assertGreaterEqual(m["ram_percent"], 0.0)
            self.assertLessEqual(m["ram_percent"], 100.0)

    def test_rule_helpers_and_schema(self) -> None:
        self.assertEqual(BUILTIN_RULE_IDS, {f"RULE-{i:03d}" for i in range(1, 11)})
        single_expr = build_condition_summary(
            {"rule_type": "single", "conditions": {"process_name": "sudo", "event_action": "sudo_command"}}
        )
        self.assertIn("process_name=='sudo'", single_expr)

        thresh_expr = build_condition_summary(
            {
                "rule_type": "threshold",
                "conditions": {"event_action": "ufw_block"},
                "threshold_count": 10,
                "window_seconds": 60,
                "group_by_field": "source_ip",
            }
        )
        self.assertIn("COUNT(", thresh_expr)
        self.assertIn(">= 10 BY source_ip WITHIN 60s", thresh_expr)

        seq_expr = build_condition_summary(
            {
                "rule_type": "sequence",
                "sequence_stage_a": {"event_action": "ssh_login", "event_outcome": "failure", "min_count": 3},
                "sequence_stage_b": {"event_action": "ssh_login", "event_outcome": "success", "min_count": 1},
                "window_seconds": 300,
                "group_by_field": "source_ip",
            }
        )
        self.assertIn("SEQ(>=3", seq_expr)
        self.assertIn("WITHIN 300s", seq_expr)

        valid_payload = RuleUpsertPayload(name="SSH Fast Test", rule_type="threshold", threshold_count=4, window_seconds=60)
        self.assertEqual(valid_payload.threshold_count, 4)
        with self.assertRaises(ValidationError):
            RuleUpsertPayload(name="ab")  # min_length=3

    def test_routes_open_without_auth(self) -> None:
        test_app = FastAPI()
        test_app.include_router(router)
        client = TestClient(test_app)

        res_login = client.post("/api/auth/login", json={"username": "soc_admin", "password": "any"})
        self.assertEqual(res_login.status_code, 404)

        res_note = client.post("/api/alerts/test/notes", json={"note": "   ", "author": "Duong"})
        self.assertEqual(res_note.status_code, 400)


if __name__ == "__main__":
    unittest.main()
