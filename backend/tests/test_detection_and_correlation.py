"""Unit tests cho Default Rules, Detection Engine và Correlation Engine (Threshold, Sequence, Deduplication)."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.siem.correlation_engine import (  # noqa: E402
    _evaluate_sequence_rule,
    _evaluate_threshold_rule,
    _upsert_correlated_alert,
)
from app.siem.default_rules import get_default_rules  # noqa: E402
from app.siem.detection_engine import (  # noqa: E402
    build_single_event_alert,
    match_event_conditions,
)


def _ssh_event(event_id: str, ts: str, outcome: str, src_ip: str = "192.168.56.1", user: str = "hd"):
    return {
        "event_id": event_id,
        "timestamp": ts,
        "host_name": "network-lab",
        "host_ip": "192.168.56.20",
        "process_name": "sshd",
        "user_name": user,
        "source_ip": src_ip,
        "dest_ip": "192.168.56.20",
        "dest_port": 22,
        "event_action": "ssh_login",
        "event_outcome": outcome,
        "message_content": f"ssh_login {outcome} for {user} from {src_ip}",
    }


class TestDetectionRulesAndSingle(unittest.TestCase):
    def test_default_rules_coverage(self) -> None:
        rules = get_default_rules()
        ids = {r["id"] for r in rules}
        self.assertEqual(ids, {f"RULE-{i:03d}" for i in range(1, 11)})
        types = {r["rule_type"] for r in rules}
        self.assertEqual(types, {"single", "threshold", "sequence"})
        for r in rules:
            self.assertIn(r["severity"], {"Critical", "High", "Medium", "Low"})

    def test_match_event_conditions(self) -> None:
        ev = _ssh_event("E1", "2026-12-18T10:00:00+00:00", "failure")
        self.assertTrue(match_event_conditions(ev, {"process_name": "sshd", "event_outcome": "failure"}))
        self.assertTrue(match_event_conditions(ev, {"event_outcome": ["failure", "unknown"]}))
        self.assertFalse(match_event_conditions(ev, {"event_outcome": "success"}))
        self.assertFalse(match_event_conditions(ev, {}))

    def test_build_single_event_alert(self) -> None:
        ev = _ssh_event("EVT-123", "2026-12-18T10:00:00+00:00", "failure")
        rule = {
            "id": "RULE-001",
            "name": "SSH Single Failed Login Attempt",
            "rule_type": "single",
            "severity": "Low",
            "description": "Test",
        }
        now_dt = datetime(2026, 12, 18, 10, 0, 2, tzinfo=timezone.utc)
        alert = build_single_event_alert(ev, rule, now_dt)
        self.assertEqual(alert["alert_id"], "ALT-RULE-001-EVT-123")
        self.assertEqual(alert["detection_lag_ms"], 2000)
        self.assertEqual(alert["status"], "New")
        self.assertEqual(len(alert["timeline"]), 1)


class TestCorrelationEngine(unittest.IsolatedAsyncioTestCase):
    def _get_rule(self, rule_id: str):
        return next(r for r in get_default_rules() if r["id"] == rule_id)

    async def test_sequence_positive_failed_before_success(self) -> None:
        rule = self._get_rule("RULE-003")
        events = [
            _ssh_event("E1", "2026-12-18T10:00:10+00:00", "failure"),
            _ssh_event("E2", "2026-12-18T10:00:20+00:00", "failure"),
            _ssh_event("E3", "2026-12-18T10:00:30+00:00", "failure"),
            _ssh_event("E4", "2026-12-18T10:00:45+00:00", "success"),
        ]
        mock_req = AsyncMock(
            side_effect=[
                {"hits": {"hits": [{"_source": e} for e in events]}},  # _search events
                {"hits": {"hits": []}},  # dedup check: no existing alert
                {"result": "created"},  # PUT new alert
            ]
        )
        anchor = datetime(2026, 12, 18, 10, 0, 45, tzinfo=timezone.utc)
        with patch("app.siem.correlation_engine.es_service.request", mock_req):
            created = await _evaluate_sequence_rule(rule, anchor)
        self.assertEqual(created, 1)
        put_call = mock_req.call_args_list[2]
        alert_doc = put_call.kwargs["json_body"]
        self.assertEqual(alert_doc["severity"], "Critical")
        self.assertEqual(alert_doc["matched_count"], 4)
        self.assertEqual(len(alert_doc["timeline"]), 4)

    async def test_sequence_negative_success_before_failed(self) -> None:
        rule = self._get_rule("RULE-003")
        events = [
            _ssh_event("E1", "2026-12-18T10:00:05+00:00", "success"),
            _ssh_event("E2", "2026-12-18T10:00:10+00:00", "failure"),
            _ssh_event("E3", "2026-12-18T10:00:20+00:00", "failure"),
            _ssh_event("E4", "2026-12-18T10:00:30+00:00", "failure"),
        ]
        mock_req = AsyncMock(return_value={"hits": {"hits": [{"_source": e} for e in events]}})
        anchor = datetime(2026, 12, 18, 10, 0, 30, tzinfo=timezone.utc)
        with patch("app.siem.correlation_engine.es_service.request", mock_req):
            created = await _evaluate_sequence_rule(rule, anchor)
        self.assertEqual(created, 0)
        self.assertEqual(mock_req.call_count, 1)

    async def test_threshold_creates_alert_when_exceeded(self) -> None:
        rule = self._get_rule("RULE-002")
        events = [
            _ssh_event(f"E{i}", f"2026-12-18T10:00:0{i}+00:00", "failure")
            for i in range(1, 6)
        ]
        mock_req = AsyncMock(
            side_effect=[
                {"hits": {"hits": [{"_source": e} for e in events]}},
                {"hits": {"hits": []}},
                {"result": "created"},
            ]
        )
        anchor = datetime(2026, 12, 18, 10, 0, 5, tzinfo=timezone.utc)
        with patch("app.siem.correlation_engine.es_service.request", mock_req):
            created = await _evaluate_threshold_rule(rule, anchor)
        self.assertEqual(created, 1)

    async def test_dedup_merges_open_alert_and_skips_resolved(self) -> None:
        rule = self._get_rule("RULE-002")
        events = [_ssh_event("E1", "2026-12-18T10:00:10+00:00", "failure")]
        timeline = [
            {
                "timestamp": "2026-12-18T10:00:10+00:00",
                "event_id": "E1",
                "stage": "threshold_hit_1",
                "action": "ssh_login",
                "outcome": "failure",
                "summary": "s1",
            }
        ]
        anchor = datetime(2026, 12, 18, 10, 0, 10, tzinfo=timezone.utc)

        # Case 1: existing New alert -> merges via _update, returns False (not a newly created alert)
        mock_merge = AsyncMock(
            side_effect=[
                {
                    "hits": {
                        "hits": [
                            {
                                "_id": "ALT-RULE-002-abc",
                                "_source": {
                                    "status": "New",
                                    "last_event_at": "2026-12-18T10:00:05+00:00",
                                    "related_event_ids": ["E0"],
                                    "timeline": [],
                                },
                            }
                        ]
                    }
                },
                {"result": "updated"},
            ]
        )
        with patch("app.siem.correlation_engine.es_service.request", mock_merge):
            created = await _upsert_correlated_alert(
                rule=rule,
                group_by_field="source_ip",
                group_val="192.168.56.1",
                matched_events=events,
                timeline_items=timeline,
                summary_msg="merged",
                anchor_dt=anchor,
            )
        self.assertFalse(created)
        self.assertIn("/_update/ALT-RULE-002-abc", mock_merge.call_args_list[1].args[1])

        # Case 2: existing Resolved alert with same/newer timestamp -> skipped completely
        mock_skip = AsyncMock(
            return_value={
                "hits": {
                    "hits": [
                        {
                            "_id": "ALT-RULE-002-xyz",
                            "_source": {
                                "status": "Resolved",
                                "last_event_at": "2026-12-18T10:00:15+00:00",
                            },
                        }
                    ]
                }
            }
        )
        with patch("app.siem.correlation_engine.es_service.request", mock_skip):
            created_skip = await _upsert_correlated_alert(
                rule=rule,
                group_by_field="source_ip",
                group_val="192.168.56.1",
                matched_events=events,
                timeline_items=timeline,
                summary_msg="skip",
                anchor_dt=anchor,
            )
        self.assertFalse(created_skip)
        self.assertEqual(mock_skip.call_count, 1)


if __name__ == "__main__":
    unittest.main()
