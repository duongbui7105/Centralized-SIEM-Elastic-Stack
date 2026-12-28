"""Unit tests cho Multi-source Parser (auth.log, syslog, ufw.log, suricata/eve.json) và ECS Normalizer."""

import json
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.siem.normalizer import is_noise_hit, normalize_hit_for_storage  # noqa: E402
from app.siem.parser import parse_raw_document  # noqa: E402


def _make_raw_hit(doc_id: str, path: str, message: str, ts: str = "2026-12-18T10:00:02.000Z", offset: int = 100):
    return {
        "_id": doc_id,
        "_index": ".ds-filebeat-8.17.0-2026.12.18-000002",
        "_source": {
            "@timestamp": ts,
            "message": message,
            "log": {"offset": offset, "file": {"path": path}},
            "host": {
                "name": "network-lab",
                "hostname": "Network-Lab",
                "ip": ["10.0.2.15", "192.168.56.20"],
            },
        },
    }


class TestParser(unittest.TestCase):
    def test_sshd_accepted_failed_invalid_and_session(self) -> None:
        acc_hit = _make_raw_hit(
            "r1",
            "/var/log/auth.log",
            "2026-12-18T10:00:01.100000+00:00 Network-Lab sshd[1234]: Accepted password for hd from 192.168.56.1 port 51234 ssh2",
        )
        p = parse_raw_document(acc_hit)
        self.assertEqual(p["log_group"], "auth")
        self.assertEqual(p["process_name"], "sshd")
        self.assertEqual(p["process_pid"], 1234)
        self.assertEqual(p["user_name"], "hd")
        self.assertEqual(p["source_ip"], "192.168.56.1")
        self.assertEqual(p["source_port"], 51234)
        self.assertEqual(p["dest_ip"], "192.168.56.20")
        self.assertEqual(p["dest_port"], 22)
        self.assertEqual(p["event_action"], "ssh_login")
        self.assertEqual(p["event_outcome"], "success")

        fail_hit = _make_raw_hit(
            "r2",
            "/var/log/auth.log",
            "2026-12-18T10:00:01.200000+00:00 Network-Lab sshd[1235]: Failed password for invalid user admin from 192.168.56.1 port 51235 ssh2",
        )
        pf = parse_raw_document(fail_hit)
        self.assertEqual(pf["user_name"], "admin")
        self.assertEqual(pf["event_action"], "ssh_login")
        self.assertEqual(pf["event_outcome"], "failure")

        inv_hit = _make_raw_hit(
            "r3",
            "/var/log/auth.log",
            "2026-12-18T10:00:01.300000+00:00 Network-Lab sshd[1236]: Invalid user guest from 192.168.56.1 port 51236",
        )
        pi = parse_raw_document(inv_hit)
        self.assertEqual(pi["user_name"], "guest")
        self.assertEqual(pi["event_action"], "ssh_invalid_user")
        self.assertEqual(pi["event_outcome"], "failure")

        pam_hit = _make_raw_hit(
            "r4",
            "/var/log/auth.log",
            "2026-12-18T10:00:01.400000+00:00 Network-Lab sshd[1237]: pam_unix(sshd:session): session opened for user hd(uid=1000) by hd(uid=0)",
        )
        pp = parse_raw_document(pam_hit)
        self.assertEqual(pp["user_name"], "hd")
        self.assertEqual(pp["event_action"], "ssh_session_opened")
        self.assertEqual(pp["event_outcome"], "success")

    def test_sudo_variants(self) -> None:
        cmd_hit = _make_raw_hit(
            "s1",
            "/var/log/auth.log",
            "2026-12-18T10:00:01+00:00 Network-Lab sudo: hd : TTY=pts/0 ; PWD=/home/hd ; USER=root ; COMMAND=/usr/bin/systemctl status filebeat",
        )
        p = parse_raw_document(cmd_hit)
        self.assertEqual(p["event_category"], "privilege")
        self.assertEqual(p["event_action"], "sudo_command")
        self.assertEqual(p["target_user"], "root")
        self.assertEqual(p["event_outcome"], "success")

        shadow_hit = _make_raw_hit(
            "s2",
            "/var/log/auth.log",
            "2026-12-18T10:00:01+00:00 Network-Lab sudo: hd : TTY=pts/0 ; PWD=/home/hd ; USER=root ; COMMAND=/usr/bin/head -n 1 /etc/shadow",
        )
        ps = parse_raw_document(shadow_hit)
        self.assertEqual(ps["event_action"], "sudo_sensitive_access")
        self.assertIn("/etc/shadow", ps["sudo_command"])

        fail_hit = _make_raw_hit(
            "s3",
            "/var/log/auth.log",
            "2026-12-18T10:00:01+00:00 Network-Lab sudo: pam_unix(sudo:auth): authentication failure; logname=hd",
        )
        pf = parse_raw_document(fail_hit)
        self.assertEqual(pf["event_action"], "sudo_auth_failure")
        self.assertEqual(pf["event_outcome"], "failure")

    def test_account_management_and_systemd_services(self) -> None:
        acct_hit = _make_raw_hit(
            "a1",
            "/var/log/auth.log",
            "2026-12-18T10:00:01+00:00 Network-Lab passwd[2222]: password for 'testuser' changed by 'root'",
        )
        pa = parse_raw_document(acct_hit)
        self.assertEqual(pa["event_category"], "account_management")
        self.assertEqual(pa["event_action"], "password_change")
        self.assertEqual(pa["user_name"], "testuser")

        crit_stop = _make_raw_hit(
            "sy1",
            "/var/log/syslog",
            "2026-12-18T10:00:01+00:00 Network-Lab systemd[1]: Stopped suricata.service - Suricata IDS/IPS.",
        )
        pc = parse_raw_document(crit_stop)
        self.assertEqual(pc["event_category"], "system_service")
        self.assertEqual(pc["event_action"], "critical_service_stop")

        norm_stop = _make_raw_hit(
            "sy2",
            "/var/log/syslog",
            "2026-12-18T10:00:01+00:00 Network-Lab systemd[1]: Stopped motd-news.service - Message of the Day.",
        )
        pn = parse_raw_document(norm_stop)
        self.assertEqual(pn["event_action"], "service_stop")

    def test_ufw_block_allow_and_numeric_proto(self) -> None:
        block_hit = _make_raw_hit(
            "u1",
            "/var/log/ufw.log",
            "2026-12-18T10:00:01.000000+00:00 Network-Lab kernel: [UFW BLOCK] IN=enp0s8 OUT= SRC=192.168.56.1 DST=192.168.56.20 PROTO=6 SPT=55001 DPT=3306 WINDOW=65535 SYN",
        )
        pb = parse_raw_document(block_hit)
        self.assertEqual(pb["log_group"], "ufw")
        self.assertEqual(pb["event_category"], "firewall")
        self.assertEqual(pb["firewall_action"], "BLOCK")
        self.assertEqual(pb["event_action"], "ufw_block")
        self.assertEqual(pb["event_outcome"], "failure")
        self.assertEqual(pb["network_protocol"], "TCP")
        self.assertEqual(pb["dest_port"], 3306)
        self.assertEqual(pb["network_direction"], "inbound")

        allow_hit = _make_raw_hit(
            "u2",
            "/var/log/ufw.log",
            "2026-12-18T10:00:01.000000+00:00 Network-Lab kernel: [UFW ALLOW] IN= OUT=enp0s8 SRC=192.168.56.20 DST=192.168.56.1 PROTO=17 SPT=5353 DPT=53",
        )
        pa = parse_raw_document(allow_hit)
        self.assertEqual(pa["firewall_action"], "ALLOW")
        self.assertEqual(pa["event_action"], "ufw_allow")
        self.assertEqual(pa["network_protocol"], "UDP")
        self.assertEqual(pa["network_direction"], "outbound")

    def test_suricata_eve_json_icmp_and_tcp(self) -> None:
        icmp_msg = json.dumps(
            {
                "timestamp": "2026-12-18T10:00:01.500000+0000",
                "event_type": "alert",
                "src_ip": "192.168.56.1",
                "src_port": 0,
                "dest_ip": "192.168.56.20",
                "dest_port": 0,
                "proto": "ICMP",
                "direction": "to_server",
                "alert": {
                    "signature": "SURICATA NSM - ICMP Ping Reconnaissance Detected",
                    "signature_id": 1000001,
                    "category": "Detection of a Network Scan",
                    "severity": 3,
                },
            }
        )
        pi = parse_raw_document(_make_raw_hit("id1", "/var/log/suricata/eve.json", icmp_msg))
        self.assertEqual(pi["log_group"], "suricata")
        self.assertTrue(pi["timestamp"].endswith("+00:00"))
        self.assertIsNone(pi["source_port"])
        self.assertIsNone(pi["dest_port"])
        self.assertEqual(pi["event_category"], "network_ids")
        self.assertEqual(pi["event_action"], "suricata_alert")
        self.assertEqual(pi["ids_signature_id"], 1000001)
        self.assertEqual(pi["network_direction"], "inbound")

        tcp_msg = json.dumps(
            {
                "timestamp": "2026-12-18T10:00:01.800000+0000",
                "event_type": "alert",
                "src_ip": "192.168.56.1",
                "src_port": 52123,
                "dest_ip": "192.168.56.20",
                "dest_port": 3306,
                "proto": "TCP",
                "direction": "to_server",
                "alert": {
                    "signature": "SURICATA NSM - Database or Admin Port Probe",
                    "signature_id": 1000004,
                    "category": "Attempted Information Leak",
                    "severity": 2,
                },
            }
        )
        pt = parse_raw_document(_make_raw_hit("id2", "/var/log/suricata/eve.json", tcp_msg))
        self.assertEqual(pt["dest_port"], 3306)
        self.assertEqual(pt["source_port"], 52123)
        self.assertEqual(pt["ids_severity"], 2)


class TestNormalizer(unittest.TestCase):
    def test_noise_filter(self) -> None:
        fb_noise = _make_raw_hit(
            "n1",
            "/var/log/syslog",
            "2026-12-18T10:00:00+00:00 Network-Lab filebeat[900]: Monitoring metrics...",
        )
        suri_stats = _make_raw_hit(
            "n2",
            "/var/log/suricata/eve.json",
            '{"timestamp":"2026-12-18T10:00:00+0000","event_type":"stats","stats":{}}',
        )
        real_alert = _make_raw_hit(
            "n3",
            "/var/log/suricata/eve.json",
            '{"timestamp":"2026-12-18T10:00:00+0000","event_type":"alert","alert":{"signature_id":1000001}}',
        )
        self.assertTrue(is_noise_hit(fb_noise))
        self.assertTrue(is_noise_hit(suri_stats))
        self.assertFalse(is_noise_hit(real_alert))

    def test_normalize_routing_lag_and_ip_validation(self) -> None:
        hit = _make_raw_hit(
            "abc123",
            "/var/log/auth.log",
            "2026-11-17T10:00:00.000000+00:00 Network-Lab sshd[700]: Accepted password for hd from 192.168.56.1 port 50000 ssh2",
            ts="2026-11-17T10:00:01.250Z",
        )
        target_idx, event_id, doc = normalize_hit_for_storage(hit)
        self.assertEqual(target_idx, "siem-events-2026.11")
        self.assertEqual(event_id, "EVT-abc123")
        self.assertEqual(doc["ingestion_lag_ms"], 1250)
        self.assertTrue(doc["is_internal_src"])
        self.assertEqual(doc["source_ip"], "192.168.56.1")

        bad_ip_hit = _make_raw_hit(
            "badip",
            "/var/log/ufw.log",
            "2026-12-18T10:00:00+00:00 Network-Lab kernel: [UFW BLOCK] IN=enp0s8 OUT= SRC=not_an_ip DST=192.168.56.20 PROTO=TCP DPT=80",
        )
        _, _, bad_doc = normalize_hit_for_storage(bad_ip_hit)
        self.assertIsNone(bad_doc["source_ip"])


if __name__ == "__main__":
    unittest.main()
