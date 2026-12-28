"""Unit tests kiểm tra các module cốt lõi Tuần 4/5 (không phụ thuộc máy ảo Elasticsearch đang bật)."""

import sys
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes import router  # noqa: E402
from app.core.security import (  # noqa: E402
    authenticate_user,
    create_access_token,
    decode_access_token,
)
from app.core.time_utils import build_time_filter, resolve_time_range  # noqa: E402
from app.services.alert_service import build_alerts_csv  # noqa: E402
from app.services.metrics_service import get_local_host_metrics  # noqa: E402


def test_jwt_and_auth() -> None:
    admin = authenticate_user("soc_admin", "SiEm@2026!")
    assert admin is not None and admin["role"] == "admin"

    analyst = authenticate_user("analyst", "Analyst@2026!")
    assert analyst is not None and analyst["role"] == "analyst"

    assert authenticate_user("soc_admin", "wrong_pass") is None
    assert authenticate_user("unknown", "SiEm@2026!") is None

    token = create_access_token(admin["username"], admin["role"], admin["full_name"])
    payload = decode_access_token(token)
    assert payload["sub"] == "soc_admin"
    assert payload["role"] == "admin"

    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    try:
        decode_access_token(tampered)
        raise AssertionError("Token bị sửa đổi lẽ ra phải bị từ chối!")
    except ValueError:
        pass
    print("[PASS] test_jwt_and_auth")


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
            "analyst_notes": [{"note_id": "NOTE-1", "author": "analyst", "note": "Đang điều tra"}],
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


def test_api_auth_and_rbac() -> None:
    test_app = FastAPI()
    test_app.include_router(router)
    client = TestClient(test_app)

    # 1. Login admin
    res_admin = client.post("/api/auth/login", json={"username": "soc_admin", "password": "SiEm@2026!"})
    assert res_admin.status_code == 200, res_admin.text
    admin_token = res_admin.json()["access_token"]
    assert res_admin.json()["user"]["role"] == "admin"

    # 2. Login analyst
    res_analyst = client.post("/api/auth/login", json={"username": "analyst", "password": "Analyst@2026!"})
    assert res_analyst.status_code == 200, res_analyst.text
    analyst_token = res_analyst.json()["access_token"]
    assert res_analyst.json()["user"]["role"] == "analyst"

    # 3. Wrong password -> 401
    res_bad = client.post("/api/auth/login", json={"username": "soc_admin", "password": "wrong"})
    assert res_bad.status_code == 401

    # 4. /api/auth/me with valid token -> 200
    res_me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_me.status_code == 200 and res_me.json()["user"]["username"] == "analyst"

    # 5. PATCH status without token -> 401
    res_unauth = client.patch("/api/alerts/test/status", json={"status": "Resolved"})
    assert res_unauth.status_code == 401

    # 6. POST note without token -> 401
    res_note_unauth = client.post("/api/alerts/test/notes", json={"note": "Check IP"})
    assert res_note_unauth.status_code == 401

    # 7. Export without token -> 401
    res_export_unauth = client.get("/api/alerts/export?format=csv")
    assert res_export_unauth.status_code == 401

    # 8. POST /api/rules with analyst token -> 403
    rule_payload = {
        "name": "Test Rule RBAC",
        "description": "Test",
        "log_source": "/var/log/auth.log",
        "rule_type": "single",
        "severity": "Low",
        "conditions": {"event_action": "ssh_login"},
    }
    res_forbidden = client.post(
        "/api/rules",
        json=rule_payload,
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res_forbidden.status_code == 403, f"Expected 403, got {res_forbidden.status_code}"

    # 9. Admin token passes auth check on /api/auth/me
    res_me_admin = client.get("/api/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
    assert res_me_admin.status_code == 200 and res_me_admin.json()["user"]["role"] == "admin"

    print("[PASS] test_api_auth_and_rbac")


if __name__ == "__main__":
    test_jwt_and_auth()
    test_time_range_utils()
    test_csv_export_utf8_bom()
    test_local_host_metrics()
    test_api_auth_and_rbac()
    print("\nALL WEEK 4 CORE TESTS PASSED!")
