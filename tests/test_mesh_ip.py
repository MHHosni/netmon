"""R1: confirming an extender's address with POST /api/mesh_ip (Monitor.set_mesh_ip) and confirmed_ip in /api/summary."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
EXT = "34-60-F9-5E-71-0A"      # RE450 (71:0A)
EXT2 = "34-60-F9-5E-C4-82"     # RE450 (C4:82)
GOOD_IP = "192.168.0.160"


class MeshIpAcceptTest(support.DemoStateMixin, unittest.TestCase):
    def test_monitor_has_set_mesh_ip(self):
        self.assertTrue(callable(getattr(self.mon, "set_mesh_ip", None)), "Monitor.set_mesh_ip is missing")

    def test_private_ip_is_saved_to_config(self):
        before = len(self.security_events())
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": GOOD_IP})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(self.node(EXT).get("ip"), GOOD_IP)
        self.assertFalse(self.node(EXT2).get("ip"), "other extenders must be untouched")
        self.assertGreater(len(self.security_events()), before, "confirming an address must record a security event")

    def test_mac_in_other_format_is_accepted(self):
        status, res = support.post("/api/mesh_ip", {"mac": "34:60:f9:5e:71:0a", "ip": GOOD_IP})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(self.node(EXT).get("ip"), GOOD_IP)

    def test_empty_ip_clears(self):
        support.post("/api/mesh_ip", {"mac": EXT, "ip": GOOD_IP})
        self.assertEqual(self.node(EXT).get("ip"), GOOD_IP)
        before = len(self.security_events())
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": ""})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertFalse(self.node(EXT).get("ip"))
        self.assertGreater(len(self.security_events()), before)

    def test_summary_carries_confirmed_ip(self):
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        for m in s["mesh"]:
            self.assertIn("confirmed_ip", m, m)
            self.assertFalse(m["confirmed_ip"], "no address is confirmed yet")
        support.post("/api/mesh_ip", {"mac": EXT, "ip": GOOD_IP})
        _, s = support.get("/api/summary")
        by_mac = {m["mac"]: m for m in s["mesh"]}
        self.assertEqual(by_mac[EXT]["confirmed_ip"], GOOD_IP)
        self.assertFalse(by_mac[EXT2]["confirmed_ip"])

    def test_scan_suggestion_is_not_a_confirmed_ip(self):
        self.mon.scan_once()            # demo scan "finds" 192.168.0.120 for C4:82
        _, s = support.get("/api/summary")
        by_mac = {m["mac"]: m for m in s["mesh"]}
        self.assertFalse(by_mac[EXT2].get("confirmed_ip"), by_mac[EXT2])


class MeshIpRefuseTest(support.DemoStateMixin, unittest.TestCase):
    def _refused(self, mac, ip, note):
        before = [dict(n) for n in self.mon.cfg["mesh_nodes"]]
        status, res = support.post("/api/mesh_ip", {"mac": mac, "ip": ip})
        self.assertRefused(status, res, f"{note}: {res}")
        self.assertTrue(res.get("message") or res.get("error"), f"{note}: the user must see why: {res}")
        self.assertEqual([dict(n) for n in self.mon.cfg["mesh_nodes"]], before, f"{note}: config changed")
        return status, res

    def test_unknown_mac(self):
        self._refused("00-11-22-33-44-55", GOOD_IP, "unknown extender")

    def test_invalid_mac_400(self):
        for mac in ("zz", "", None, "34-60-F9-5E-71", "34-60-F9-5E-71-0A-11"):
            status, _ = self._refused(mac, GOOD_IP, f"invalid mac {mac!r}")
            self.assertEqual(status, 400, mac)

    def test_public_ip(self):
        self._refused(EXT, "8.8.8.8", "public")
        self._refused(EXT, "52.1.2.3", "public")

    def test_loopback(self):
        self._refused(EXT, "127.0.0.1", "loopback")

    def test_link_local(self):
        self._refused(EXT, "169.254.10.20", "link-local")

    def test_broadcast(self):
        self._refused(EXT, "192.168.0.255", "broadcast")

    def test_hostnames_and_junk(self):
        for v in ("localhost", "extender.local", "re450", "http://192.168.0.160", "192.168.0", "192.168.0.300",
                  "0.0.0.0", 1234):
            self._refused(EXT, v, f"not an IPv4 literal: {v!r}")

    def test_router_ip(self):
        self._refused(EXT, netmon.router_ip(self.mon.cfg), "router's own address")

    def test_this_pc_ip(self):
        self._refused(EXT, support.DEMO_PC_IP, "this PC's address")

    def test_ip_already_confirmed_for_another_extender(self):
        status, res = support.post("/api/mesh_ip", {"mac": EXT2, "ip": GOOD_IP})
        self.assertTrue(res.get("ok"), res)
        self._refused(EXT, GOOD_IP, "duplicate")
        self.assertEqual(self.node(EXT2).get("ip"), GOOD_IP)

    def test_same_extender_can_reconfirm_its_own_ip(self):
        support.post("/api/mesh_ip", {"mac": EXT, "ip": GOOD_IP})
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": GOOD_IP})
        self.assertTrue(res.get("ok"), res)


if __name__ == "__main__":
    unittest.main()
