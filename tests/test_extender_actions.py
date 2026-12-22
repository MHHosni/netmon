"""R2: Restart extender and Open page trust only the confirmed address, never a discovered one."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
NODES = ("34-60-F9-5E-71-0A", "D8-07-B6-33-4C-6B", "34-60-F9-5E-C4-82")
EXT = NODES[0]
CONFIRMED = "192.168.0.160"


class DemoExtenderActionsTest(support.DemoStateMixin, unittest.TestCase):
    """Against the demo instance, whose scan and router list do find extender IPs."""

    def setUp(self):
        super().setUp()
        self.mon.scan_once()            # demo scan: C4:82 -> .120, RE200 -> .121

    def test_discovered_ips_exist(self):
        """Precondition: without confirmation, the scan still *finds* candidate IPs for two extenders."""
        for mac in NODES[1:]:
            self.assertTrue((self.mon.mesh_scan.get(mac) or {}).get("ip"), mac)

    def test_restart_refused_without_confirmed_ip(self):
        for mac in NODES:
            with self.subTest(mac=mac):
                status, res = support.post("/api/restart_extender", {"mac": mac})
                self.assertEqual(status, 200, res)
                self.assertFalse(res.get("ok"), res)
                self.assertIn("confirm", res.get("message", "").lower(), res)
        self.assertEqual(support.EXTENDER_CALLS, [])
        self.assertEqual(support.PORT_CHECKS, [])

    def test_open_admin_refused_without_confirmed_ip(self):
        for mac in NODES:
            with self.subTest(mac=mac):
                status, res = support.post("/api/open_admin", {"mac": mac})
                self.assertEqual(status, 200, res)
                self.assertFalse(res.get("ok"), res)
                self.assertNotIn("url", res)

    def test_open_admin_uses_confirmed_ip(self):
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": CONFIRMED})
        self.assertTrue(res.get("ok"), res)
        status, res = support.post("/api/open_admin", {"mac": EXT})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(res.get("url"), f"http://{CONFIRMED}")

    def test_restart_allowed_with_confirmed_ip(self):
        support.post("/api/mesh_ip", {"mac": EXT, "ip": CONFIRMED})
        status, res = support.post("/api/restart_extender", {"mac": EXT})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)

    def test_open_admin_router(self):
        status, res = support.post("/api/open_admin", {})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(res.get("url", "").rstrip("/"), self.mon.cfg["router_host"].rstrip("/"))

    def test_unknown_extender(self):
        status, res = support.post("/api/restart_extender", {"mac": "00-11-22-33-44-55"})
        self.assertFalse(res.get("ok"), res)
        status, res = support.post("/api/open_admin", {"mac": "00-11-22-33-44-55"})
        self.assertFalse(res.get("ok"), res)


class RealModeRestartTest(unittest.TestCase):
    """Non-demo code path on an isolated monitor: the password-carrying call must only ever go to the
    confirmed address. (port_open and restart_extender are stubs from support; nothing leaves the PC.)"""

    def setUp(self):
        self.mon = support.make_monitor()
        self.addCleanup(support.close_monitor, self.mon)
        self.mon.demo = False
        self.mon.mesh_scan = {EXT: {"ip": "192.168.0.120", "ts": netmon.now()}}
        self.mon.db.kv_set("mesh_state", {EXT: {"online": True, "ip": "192.168.0.112", "links": [], "last_seen": 1}})
        support.EXTENDER_CALLS.clear()
        support.PORT_CHECKS.clear()
        secrets = {"router": "test-router-pw", "extender": None, "pin": None}
        self.p = mock.patch.object(netstore, "get_secret", side_effect=lambda n: secrets.get(n))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_never_falls_back_to_discovered_ip(self):
        res = self.mon.action_restart_extender(EXT)
        self.assertFalse(res.get("ok"), res)
        self.assertIn("confirm", res.get("message", "").lower(), res)
        self.assertEqual(support.EXTENDER_CALLS, [], "password was sent to a discovered address")
        self.assertEqual(support.PORT_CHECKS, [])
        self.assertIsNone(self.mon.admin_url(EXT))

    def test_uses_only_confirmed_ip(self):
        node = next(n for n in self.mon.cfg["mesh_nodes"] if n["mac"] == EXT)
        node["ip"] = CONFIRMED
        res = self.mon.action_restart_extender(EXT)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(support.EXTENDER_CALLS, [CONFIRMED])
        self.assertTrue(all(ip == CONFIRMED for ip in support.PORT_CHECKS), support.PORT_CHECKS)
        self.assertEqual(self.mon.admin_url(EXT), f"http://{CONFIRMED}")

    def test_admin_url_router(self):
        self.assertEqual(self.mon.admin_url(None), self.mon.cfg["router_host"])


if __name__ == "__main__":
    unittest.main()
