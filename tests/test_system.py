"""
Automated test suite for the Network Performance Monitoring and Anomaly Detection System.
Uses an isolated temporary SQLite database so production/demo data is untouched.
"""

import csv
import io
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

# Disable background monitoring thread during unit tests
os.environ["DISABLE_BACKGROUND_MONITOR"] = "1"

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import config
import database
from modules import detector, monitor


class NetworkMonitoringSystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp_dir = tempfile.TemporaryDirectory()
        config.SQLITE_DB_PATH = os.path.join(cls._tmp_dir.name, "test_monitor.db")
        database.ACTIVE_DB = "sqlite"
        import app as flask_app_module

        cls.flask_module = flask_app_module
        cls.app = flask_app_module.app
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls._tmp_dir.cleanup()

    def setUp(self):
        if os.path.exists(config.SQLITE_DB_PATH):
            os.remove(config.SQLITE_DB_PATH)
        database.ACTIVE_DB = "sqlite"
        monitor.MANUAL_INJECTIONS.clear()
        database.init_db()

    def test_sqlite_foreign_key_cascade_delete(self):
        dev_id = database.insert_and_get_id(
            "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
            ("Lab Switch", "10.10.10.1", "Switch", "Lab 1", "ONLINE"),
        )
        database.execute_query(
            "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
            (dev_id, 12.5, 0.0, "ONLINE"),
        )
        database.execute_query(
            "INSERT INTO alerts (device_id, alert_type, severity, message) VALUES (%s, %s, %s, %s)",
            (dev_id, "LATENCY_SPIKE", "WARNING", "Test alert"),
        )

        self.client.delete(f"/api/devices/{dev_id}")

        metrics = database.fetch_all("SELECT * FROM metrics WHERE device_id = %s", (dev_id,))
        alerts = database.fetch_all("SELECT * FROM alerts WHERE device_id = %s", (dev_id,))
        self.assertEqual(len(metrics), 0)
        self.assertEqual(len(alerts), 0)

    def test_ping_output_parsing_variants(self):
        config.SIMULATION_MODE = False

        # 1. Normal Windows ping output
        normal_out = (
            "Pinging 192.168.1.1 with 32 bytes of data:\n"
            "Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\n"
            "Minimum = 12ms, Maximum = 16ms, Average = 14ms\n"
        )
        with patch("modules.monitor.subprocess.run", return_value=SimpleNamespace(stdout=normal_out)):
            res = monitor.ping_device("192.168.1.1")
        self.assertEqual(res["status"], "ONLINE")
        self.assertEqual(res["latency_ms"], 14.0)
        self.assertEqual(res["packet_loss"], 0.0)

        # 2. Sub-millisecond loopback reply
        loopback_out = (
            "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\n"
            "Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\n"
        )
        with patch("modules.monitor.subprocess.run", return_value=SimpleNamespace(stdout=loopback_out)):
            res = monitor.ping_device("127.0.0.1")
        self.assertEqual(res["status"], "ONLINE")
        self.assertEqual(res["latency_ms"], 0.5)

        # 3. Partial packet loss -> DEGRADED
        degraded_out = (
            "Packets: Sent = 3, Received = 2, Lost = 1 (33% loss),\n"
            "Minimum = 20ms, Maximum = 24ms, Average = 22ms\n"
        )
        with patch("modules.monitor.subprocess.run", return_value=SimpleNamespace(stdout=degraded_out)):
            res = monitor.ping_device("8.8.8.8")
        self.assertEqual(res["status"], "DEGRADED")
        self.assertEqual(res["packet_loss"], 33.0)

        # 4. Complete packet loss -> OFFLINE
        offline_out = "Packets: Sent = 3, Received = 0, Lost = 3 (100% loss),\n"
        with patch("modules.monitor.subprocess.run", return_value=SimpleNamespace(stdout=offline_out)):
            res = monitor.ping_device("192.0.2.1")
        self.assertEqual(res["status"], "OFFLINE")
        self.assertIsNone(res["latency_ms"])
        self.assertEqual(res["packet_loss"], 100.0)

        # 5. General failure / Destination host unreachable must report real OFFLINE (never fake ONLINE)
        for err_out in [
            "General failure.\n",
            "Reply from 192.168.1.50: Destination host unreachable.\nPackets: Sent = 3, Received = 3, Lost = 0 (0% loss),\n",
        ]:
            with patch("modules.monitor.subprocess.run", return_value=SimpleNamespace(stdout=err_out)):
                res = monitor.ping_device("192.168.1.99")
            self.assertEqual(res["status"], "OFFLINE")
            self.assertIsNone(res["latency_ms"])
            self.assertEqual(res["packet_loss"], 100.0)

    def test_detector_zscore_static_rules_and_cooldown(self):
        dev_id = database.insert_and_get_id(
            "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
            ("Local Server", "127.0.0.1", "Server", "Lab", "ONLINE"),
        )
        dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (dev_id,))

        # Seed stable baseline around 10ms with stdev >= 1.0
        for val in [8.0, 9.0, 10.0, 11.0, 12.0, 10.0]:
            database.execute_query(
                "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
                (dev_id, val, 0.0, "ONLINE"),
            )

        # 50ms is below static LATENCY_WARNING_MS (80ms), so only Z-score should catch it
        triggered = detector.analyze_metric(dev_id, dev["name"], dev["ip_address"], 50.0, 0.0, "ONLINE")
        self.assertIn("STATISTICAL_ANOMALY", triggered)

        # Second identical spike within cooldown should be suppressed
        suppressed = detector.analyze_metric(dev_id, dev["name"], dev["ip_address"], 55.0, 0.0, "ONLINE")
        self.assertEqual(suppressed, [])

        # Critical static latency + packet loss check
        triggered_crit = detector.analyze_metric(dev_id, dev["name"], dev["ip_address"], 250.0, 60.0, "DEGRADED")
        self.assertIn("LATENCY_SPIKE", triggered_crit)
        self.assertIn("PACKET_LOSS", triggered_crit)

        # Host down check
        triggered_down = detector.analyze_metric(dev_id, dev["name"], dev["ip_address"], None, 100.0, "OFFLINE")
        self.assertEqual(triggered_down, ["HOST_DOWN"])

    def test_pages_render_and_db_badge_populated(self):
        for path in ["/", "/devices", "/alerts", "/alerts?severity=CRITICAL&status=active"]:
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            html = res.get_data(as_text=True)
            self.assertIn("SQLITE", html)
            self.assertNotIn("DETECTING...", html)

    def test_device_api_validation_and_crud(self):
        # Reject missing fields
        res = self.client.post("/api/devices", json={"name": "", "ip_address": ""})
        self.assertEqual(res.status_code, 400)

        # Reject invalid / unsafe host string
        res = self.client.post("/api/devices", json={"name": "Bad Host", "ip_address": "127.0.0.1 && dir"})
        self.assertEqual(res.status_code, 400)

        # Reject unreachable host when require_reachable=True
        with patch(
            "modules.monitor.ping_device",
            return_value={"ip": "10.0.0.99", "latency_ms": None, "packet_loss": 100.0, "status": "OFFLINE"},
        ):
            blocked = self.client.post(
                "/api/devices",
                json={"name": "Fake Host", "ip_address": "10.0.0.99", "require_reachable": True},
            )
        self.assertEqual(blocked.status_code, 422)

        # Accept valid reachable IPv4 and auto-learn MAC + reverse DNS
        with patch(
            "modules.monitor.ping_device",
            return_value={"ip": "10.0.0.55", "latency_ms": 3.4, "packet_loss": 0.0, "status": "ONLINE"},
        ), patch("modules.monitor.reverse_dns", return_value="printer-hallb.local"), patch(
            "modules.monitor.get_arp_mappings",
            return_value=({"10.0.0.55": "11:22:33:44:55:66"}, {"11:22:33:44:55:66": "10.0.0.55"}),
        ):
            res = self.client.post(
                "/api/devices",
                json={
                    "name": "Dept Printer",
                    "ip_address": "10.0.0.55",
                    "device_type": "Printer",
                    "location": "Hall B",
                    "require_reachable": True,
                },
            )
        self.assertEqual(res.status_code, 201)
        body = res.get_json()
        new_id = body["device_id"]
        self.assertEqual(body["probe_status"], "ONLINE")
        self.assertEqual(body["mac_address"], "11:22:33:44:55:66")
        self.assertEqual(body["hostname"], "printer-hallb.local")

        # Reject duplicate IP
        dup = self.client.post("/api/devices", json={"name": "Dup", "ip_address": "10.0.0.55"})
        self.assertEqual(dup.status_code, 409)

        # Clean delete
        deleted = self.client.delete(f"/api/devices/{new_id}")
        self.assertEqual(deleted.status_code, 200)

    def test_chart_alignment_simulation_and_csv_export(self):
        d1 = database.insert_and_get_id(
            "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
            ("Device One", "192.168.1.10", "Server", "Lab", "ONLINE"),
        )
        d2 = database.insert_and_get_id(
            "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
            ("Device Two", "192.168.1.11", "Router", "Rack", "ONLINE"),
        )
        # Seed 3 readings for device 1 and 1 reading for device 2 to verify alignment
        for val in [1.0, 2.0, 3.0]:
            database.execute_query(
                "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
                (d1, val, 0.0, "ONLINE"),
            )
        database.execute_query(
            "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
            (d2, 5.0, 0.0, "ONLINE"),
        )

        metrics_res = self.client.get("/api/metrics/recent")
        self.assertEqual(metrics_res.status_code, 200)
        chart_data = metrics_res.get_json()
        self.assertEqual(len(chart_data["labels"]), 3)
        self.assertEqual(chart_data["datasets"][0]["data"], [1.0, 2.0, 3.0])
        self.assertEqual(chart_data["datasets"][1]["data"], [None, None, 5.0])

        # Trigger live simulation with mocked ping
        with patch(
            "modules.monitor.ping_device",
            return_value={"ip": "192.168.1.11", "latency_ms": 3.0, "packet_loss": 0.0, "status": "ONLINE"},
        ):
            sim_res = self.client.post(f"/api/simulate/{d2}/spike")
        self.assertEqual(sim_res.status_code, 200)
        self.assertIn("LATENCY_SPIKE", sim_res.get_json()["probe_result"]["triggered_alerts"])

        # Active alerts API returns the newly triggered alert
        active_res = self.client.get("/api/alerts/active")
        self.assertEqual(active_res.status_code, 200)
        alerts = active_res.get_json()
        self.assertGreaterEqual(len(alerts), 1)
        alert_id = alerts[0]["id"]

        # Export CSV
        csv_res = self.client.get("/api/alerts/export?severity=CRITICAL&status=active")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.content_type)
        rows = list(csv.reader(io.StringIO(csv_res.get_data(as_text=True))))
        self.assertEqual(rows[0][0], "Alert ID")
        self.assertGreaterEqual(len(rows), 2)

        # Resolve alert
        resolve_res = self.client.post(f"/api/alerts/{alert_id}/resolve")
        self.assertEqual(resolve_res.status_code, 200)
        remaining = self.client.get("/api/alerts/active").get_json()
        self.assertEqual(len(remaining), 0)

    def test_mac_normalization_and_arp_parsing(self):
        self.assertEqual(monitor.normalize_mac("aa-bb-cc-11-22-33"), "AA:BB:CC:11:22:33")
        self.assertEqual(monitor.normalize_mac("aa:bb:cc:11:22:33"), "AA:BB:CC:11:22:33")
        self.assertIsNone(monitor.normalize_mac("not-a-mac"))

        arp_sample = (
            "Interface: 192.168.1.50 --- 0x5\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           a4-83-e7-12-34-56     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
        )
        ip_to_mac, mac_to_ip = monitor.parse_arp_table(arp_sample)
        self.assertEqual(ip_to_mac, {"192.168.1.1": "A4:83:E7:12:34:56"})
        self.assertEqual(mac_to_ip, {"A4:83:E7:12:34:56": "192.168.1.1"})

    def test_dynamic_ip_recovery_via_mac_and_hostname(self):
        # 1. Invalid MAC rejected by API
        bad_mac = self.client.post(
            "/api/devices",
            json={"name": "Bad Mac Phone", "ip_address": "172.16.0.20", "mac_address": "12345"},
        )
        self.assertEqual(bad_mac.status_code, 400)

        # 2. Register phone with MAC address (mock initial probe)
        with patch(
            "modules.monitor.ping_device",
            return_value={"ip": "172.16.0.20", "latency_ms": None, "packet_loss": 100.0, "status": "OFFLINE"},
        ), patch("modules.monitor.reverse_dns", return_value=None):
            ok_res = self.client.post(
                "/api/devices",
                json={
                    "name": "Lab Phone",
                    "ip_address": "172.16.0.20",
                    "mac_address": "aa-bb-cc-dd-ee-01",
                    "device_type": "Workstation",
                },
            )
        self.assertEqual(ok_res.status_code, 201)
        phone_id = ok_res.get_json()["device_id"]
        phone = database.fetch_one("SELECT * FROM devices WHERE id = %s", (phone_id,))

        # Simulate DHCP IP change: old IP 172.16.0.20 is OFFLINE, ARP shows MAC moved to 172.16.0.42
        def fake_ping(ip, **kwargs):
            if ip == "172.16.0.20":
                return {"ip": ip, "latency_ms": None, "packet_loss": 100.0, "status": "OFFLINE"}
            return {"ip": ip, "latency_ms": 4.2, "packet_loss": 0.0, "status": "ONLINE"}

        with patch("modules.monitor.ping_device", side_effect=fake_ping), patch(
            "modules.monitor.get_arp_mappings",
            return_value=({"172.16.0.42": "AA:BB:CC:DD:EE:01"}, {"AA:BB:CC:DD:EE:01": "172.16.0.42"}),
        ):
            res = monitor.probe_and_record(phone)

        self.assertEqual(res["status"], "ONLINE")
        self.assertEqual(res["ip"], "172.16.0.42")
        updated_phone = database.fetch_one("SELECT * FROM devices WHERE id = %s", (phone_id,))
        self.assertEqual(updated_phone["ip_address"], "172.16.0.42")

        ip_alert = database.fetch_one(
            "SELECT * FROM alerts WHERE device_id = %s AND alert_type = 'IP_CHANGED'",
            (phone_id,),
        )
        self.assertIsNotNone(ip_alert)
        self.assertEqual(ip_alert["severity"], "INFO")

        # 3. Hostname-based IP update
        with patch(
            "modules.monitor.ping_device",
            return_value={"ip": "192.168.1.80", "latency_ms": 2.0, "packet_loss": 0.0, "status": "ONLINE"},
        ), patch("modules.monitor.get_arp_mappings", return_value=({}, {})):
            host_res = self.client.post(
                "/api/devices",
                json={"name": "DHCP Laptop", "ip_address": "192.168.1.80", "hostname": "laptop.local"},
            )
        self.assertEqual(host_res.status_code, 201)
        laptop_id = host_res.get_json()["device_id"]
        laptop = database.fetch_one("SELECT * FROM devices WHERE id = %s", (laptop_id,))

        with patch("modules.monitor.resolve_hostname", return_value="192.168.1.95"), patch(
            "modules.monitor.ping_device",
            return_value={"ip": "192.168.1.95", "latency_ms": 3.1, "packet_loss": 0.0, "status": "ONLINE"},
        ), patch("modules.monitor.get_arp_mappings", return_value=({}, {})):
            laptop_probe = monitor.probe_and_record(laptop)

        self.assertEqual(laptop_probe["ip"], "192.168.1.95")
        updated_laptop = database.fetch_one("SELECT * FROM devices WHERE id = %s", (laptop_id,))
        self.assertEqual(updated_laptop["ip_address"], "192.168.1.95")

    def test_network_discovery_endpoint(self):
        fake_discovery = {
            "network": {
                "local_ip": "192.168.1.50",
                "gateway_ip": "192.168.1.1",
                "subnet_prefix": "192.168.1",
                "subnet_cidr": "192.168.1.0/24",
            },
            "hosts": [
                {
                    "ip_address": "192.168.1.1",
                    "hostname": "router.lan",
                    "mac_address": "AA:BB:CC:DD:EE:FF",
                    "latency_ms": 2.0,
                    "status": "ONLINE",
                    "is_gateway": True,
                    "is_local_host": False,
                    "suggested_name": "router.lan",
                    "suggested_type": "Router",
                    "already_registered": False,
                }
            ],
        }
        with patch("modules.monitor.discover_local_network", return_value=fake_discovery):
            res = self.client.post("/api/devices/discover")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(len(data["hosts"]), 1)
        self.assertEqual(data["hosts"][0]["ip_address"], "192.168.1.1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
