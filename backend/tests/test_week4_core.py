"""Unit tests kiểm tra các module cốt lõi Tuần 4/5 (không phụ thuộc máy ảo Elasticsearch đang bật)."""

import sys
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes import router  # noqa: E402
from app.core.time_utils import build_time_filter, resolve_time_range  # noqa: E402
from app.services.alert_service import build_alerts_csv  # noqa: E402
from app.services.metrics_service import get_local_host_metrics  # noqa: E402


def test_time_range_utils() -> None:
    expected = {
        "15m": ("now-15m", "1m"),
        "1h": ("now-1h", "5m"),
        "6h": ("now-6h", "30m"),
        "24h": ("now-24h", "1h"),
        "7d": ("now-7d", "6h"),
        "all": (None, "1h"),
    }
    for key, pair in expected.items():
        assert resolve_time_range(key) == pair, f"Mismatch for {key}"
    assert build_time_filter("timestamp", "all") is None
    assert build_time_filter("timestamp", "1h") == {"range": {"timestamp": {"gte": "now-1h"}}}
    print("[PASS] test_time_range_utils")


def test_csv_export_utf8_bom() -> None:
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
    assert csv_out.startswith("\ufeffalert_id,created_at,")
    assert "Phát hiện đăng nhập bất thường từ 192.168.56.1" in csv_out
    assert ",4,1200,1," in csv_out
    print("[PASS] test_csv_export_utf8_bom")


def test_local_host_metrics() -> None:
    m = get_local_host_metrics()
    assert m["available"] is True
    assert isinstance(m["cpu_cores"], int) and m["cpu_cores"] >= 1
    assert m["disk_percent"] is not None and 0.0 <= m["disk_percent"] <= 100.0
    assert m["ram_percent"] is None or (0.0 <= m["ram_percent"] <= 100.0)
    print(f"[PASS] test_local_host_metrics (cores={m['cpu_cores']}, cpu={m['cpu_percent']}%, ram={m['ram_percent']}%, disk={m['disk_percent']}%)")


def test_routes_open_without_auth() -> None:
    test_app = FastAPI()
    test_app.include_router(router)
    client = TestClient(test_app)

    # Auth endpoints must be removed
    res_login = client.post("/api/auth/login", json={"username": "soc_admin", "password": "any"})
    assert res_login.status_code == 404, f"Expected 404, got {res_login.status_code}"

    # Analyst note endpoint should validate empty note (400) directly instead of blocking with 401
    res_note = client.post("/api/alerts/test/notes", json={"note": "   ", "author": "Duong"})
    assert res_note.status_code == 400, f"Expected 400, got {res_note.status_code}"

    print("[PASS] test_routes_open_without_auth")


if __name__ == "__main__":
    test_time_range_utils()
    test_csv_export_utf8_bom()
    test_local_host_metrics()
    test_routes_open_without_auth()
    print("\nALL WEEK 4 CORE TESTS PASSED!")
