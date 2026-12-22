"""R3: lookalike devices stay visible; _handle_mesh hides only the extender's exact MAC, radios without an IP,
and the confirmed address. Extender online status still uses the loose match."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
dev = support.dev
EXT = "34-60-F9-5E-71-0A"
LOOK_DEMO = "32-70-F9-5E-71-0A"       # demo: lookalike with a real IP (192.168.0.112)
RADIO_DEMO = "32-60-F9-5E-71-0A"      # demo: radio without an IP (0.0.0.0)
LOOK_PRIV = "06-AA-BB-5E-71-0A"       # private MAC ending in the extender's last 3 bytes


def macs(devices):
    return {d["mac"] for d in devices}


class HandleMeshTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=[{"mac": EXT, "model": "RE450", "name": "RE450 (71:0A)"}])
        self.t = netmon.now()
        self.addCleanup(support.close_monitor, self.mon)

    def test_exact_mac_hidden_even_with_ip(self):
        out = self.mon._handle_mesh([dev(EXT, "192.168.0.170")], self.t)
        self.assertNotIn(EXT, macs(out))

    def test_radios_without_ip_hidden(self):
        out = self.mon._handle_mesh([dev(RADIO_DEMO, "0.0.0.0"), dev("32-50-F9-5E-71-0A", "")], self.t)
        self.assertEqual(macs(out), set())

    def test_lookalikes_with_ip_stay_visible(self):
        self.assertTrue(netmon.mesh_match(EXT, LOOK_DEMO) and netmon.mesh_match(EXT, LOOK_PRIV))
        devices = [dev(LOOK_DEMO, "192.168.0.112"), dev(LOOK_PRIV, "192.168.0.140"),
                   dev("7C-E9-13-3D-11-A1", "192.168.0.102")]
        out = self.mon._handle_mesh(devices, self.t)
        self.assertEqual(macs(out), {LOOK_DEMO, LOOK_PRIV, "7C-E9-13-3D-11-A1"})

    def test_confirmed_ip_hidden(self):
        self.mon.cfg["mesh_nodes"][0]["ip"] = "192.168.0.140"
        devices = [dev(LOOK_PRIV, "192.168.0.140"), dev(LOOK_DEMO, "192.168.0.112")]
        out = self.mon._handle_mesh(devices, self.t)
        self.assertNotIn(LOOK_PRIV, macs(out), "the device at the confirmed address is the extender itself")
        self.assertIn(LOOK_DEMO, macs(out))

    def test_online_status_uses_loose_match(self):
        self.mon._handle_mesh([dev(LOOK_DEMO, "192.168.0.112")], self.t)
        self.assertTrue(self.mon.db.kv_get("mesh_state")[EXT]["online"])
        self.mon._handle_mesh([dev(RADIO_DEMO, "0.0.0.0")], self.t + 5)
        self.assertTrue(self.mon.db.kv_get("mesh_state")[EXT]["online"])
        self.mon._handle_mesh([dev("7C-E9-13-3D-11-A1", "192.168.0.102")], self.t + 10)
        self.assertFalse(self.mon.db.kv_get("mesh_state")[EXT]["online"])

    def test_lookalike_recorded_as_new_device(self):
        self.mon.db.kv_set("baseline_done", True)
        self.mon._handle_devices([dev(LOOK_PRIV, "192.168.0.140", hostname="intruder")], None, None, self.t)
        rows = self.mon.db.q("SELECT mac, ip FROM devices")
        self.assertIn({"mac": LOOK_PRIV, "ip": "192.168.0.140"}, rows)
        ev = self.mon.db.q("SELECT * FROM events WHERE kind='new_device' AND mac=?", (LOOK_PRIV,))
        self.assertEqual(len(ev), 1, ev)

    def test_lookalike_not_deleted_on_next_poll(self):
        self.mon._handle_devices([dev(LOOK_PRIV, "192.168.0.140")], None, None, self.t)
        self.mon._handle_devices([dev(LOOK_PRIV, "192.168.0.140")], None, None, self.t + 5)
        self.assertTrue(self.mon.db.q("SELECT 1 FROM devices WHERE mac=? AND online=1", (LOOK_PRIV,)))


class DemoVisibilityTest(support.DemoStateMixin, unittest.TestCase):
    def test_demo_lookalike_visible_radio_hidden(self):
        support.wait_next_poll(self.mon)
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        devs = {d["mac"]: d for d in s["devices"]}
        self.assertIn(LOOK_DEMO, devs, "lookalike with a real IP must stay in the device list")
        self.assertEqual(devs[LOOK_DEMO]["ip"], "192.168.0.112")
        self.assertNotIn(RADIO_DEMO, devs)
        self.assertNotIn("32-60-F9-5E-C4-82", devs)
        # 3.9.1: same last four bytes as the extender = its radio (the user's real RE450 radio has this pattern):
        # still listed, recorded as a mesh event naming the extender instead of a new-device alert. Looser
        # lookalikes still raise new_device (test_device_list_fixes).
        ev = [e for e in s["events"] if e["kind"] == "mesh" and e["mac"] == LOOK_DEMO and "Radio of" in e["message"]]
        self.assertTrue(ev, "the extender radio must produce a mesh 'Radio of' event")
        self.assertFalse([e for e in s["events"] if e["kind"] == "new_device" and e["mac"] == LOOK_DEMO])
        mesh = {m["mac"]: m for m in s["mesh"]}
        self.assertTrue(mesh[EXT]["online"], "71:0A is still online via its lookalike radios")

    def test_demo_lookalike_hidden_once_confirmed(self):
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.112"})
        self.assertTrue(res.get("ok"), res)
        support.wait_next_poll(self.mon)
        _, s = support.get("/api/summary")
        self.assertNotIn(LOOK_DEMO, {d["mac"] for d in s["devices"] if d["online"]})


if __name__ == "__main__":
    unittest.main()
