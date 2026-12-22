"""NetMon 3.16.1 (spec 022): devices the router leaves out are found by NetMon's own ARP check. Written before the code.
No test sends an ARP request: netprobe.arp_probe is stubbed in support.py."""
import os
import time
import unittest
from unittest import mock

import support
import netmon
import netprobe
import presence

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RE200, RE450 = "D8-07-B6-AA-11-22", "34-60-F9-BB-33-44"
RADIO = "32-70-F9-BB-33-44"
WASHER, WASHER_STANDIN = "F4-14-BF-CC-55-66", "AA-11-22-CC-55-66"
PHONE, TV, NEW = "AA-BB-CC-00-00-01", "AC-BB-CC-00-00-03", "AC-BB-CC-00-00-09"
NODES = [{"mac": RE200, "model": "RE200", "name": "RE200", "ip": "192.168.0.109"},
         {"mac": RE450, "model": "RE450", "name": "RE450", "ip": "192.168.0.113"}]


class Base(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=NODES, demo=False, router_type="tplink",
                                        router_host="http://192.168.0.1")
        self.db = self.mon.db
        self.t = time.time()
        p = mock.patch.object(netprobe, "local_ip_towards", lambda *_: "192.168.0.50")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(support.close_monitor, self.mon)

    def poll(self, devices, t=None):
        self.mon._handle_devices(devices, None, 0, t or self.t)

    def scan(self, table, t=None):
        self.mon.presence = {"ts": t or self.t, "table": dict(table)}

    def online(self):
        return {r["mac"] for r in self.db.q("SELECT mac FROM devices WHERE online=1")}


class ScanAddsDevices(Base):
    def test_known_device_missing_from_the_router_is_online(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 4000)
        self.scan({"192.168.0.20": TV})
        self.poll([])
        self.assertIn(TV, self.online())

    def test_stand_in_becomes_the_real_device(self):
        self.poll([support.dev(WASHER, "192.168.0.110", "washer")], self.t - 40000)
        self.poll([], self.t - 30000)
        self.assertNotIn(WASHER, self.online())
        self.scan({"192.168.0.110": WASHER_STANDIN})
        self.poll([])
        self.assertEqual(self.online(), {WASHER})

    def test_radio_answering_for_a_device_uses_the_address(self):
        self.poll([support.dev(PHONE, "192.168.0.30", "old")], self.t - 2 * 86400)
        self.poll([support.dev(TV, "192.168.0.30", "tv")], self.t - 40000)
        self.poll([], self.t - 30000)
        self.scan({"192.168.0.30": RADIO})
        self.poll([])
        self.assertEqual(self.online(), {TV})

    def test_radio_for_an_unknown_or_old_address_is_ignored(self):
        self.poll([support.dev(TV, "192.168.0.30", "tv")], self.t - 5 * 86400)
        self.poll([], self.t - 4 * 86400)
        self.scan({"192.168.0.30": RADIO, "192.168.0.31": RADIO})
        self.poll([])
        self.assertEqual(self.online(), set())
        self.assertFalse(self.db.q("SELECT 1 FROM devices WHERE mac=?", (RADIO,)))

    def test_one_mac_answering_for_several_addresses_is_a_repeater(self):
        self.poll([support.dev(TV, "192.168.0.30", "tv")], self.t - 40000)
        self.poll([], self.t - 30000)
        self.scan({"192.168.0.30": NEW, "192.168.0.31": NEW})
        self.poll([])
        self.assertEqual(self.online(), {TV})

    def test_new_device_is_added_and_announced(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 60)
        self.scan({"192.168.0.77": NEW})
        self.poll([support.dev(TV, "192.168.0.20", "tv")])
        self.assertIn(NEW, self.online())
        self.assertTrue(self.db.q("SELECT 1 FROM events WHERE kind='new_device' AND mac=?", (NEW,)))


class ScanNeverOverrides(Base):
    def test_router_entry_wins_for_its_address(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 60)
        self.scan({"192.168.0.20": NEW})
        self.poll([support.dev(TV, "192.168.0.20", "tv")])
        self.assertEqual(self.online(), {TV})

    def test_device_listed_elsewhere_is_not_moved(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 60)
        self.scan({"192.168.0.20": TV})
        self.poll([support.dev(TV, "192.168.0.21", "tv")])
        self.assertEqual(self.db.q("SELECT ip FROM devices WHERE mac=?", (TV,))[0]["ip"], "192.168.0.21")

    def test_router_pc_and_extenders_are_not_added(self):
        self.scan({"192.168.0.1": NEW, "192.168.0.50": PHONE, "192.168.0.109": "A8-11-22-AA-11-22",
                   "192.168.0.113": RADIO})
        self.poll([])
        self.assertEqual(self.online(), set())
        self.assertFalse(self.db.kv_get("mesh_state")[RE200]["online"])

    def test_stale_result_is_ignored(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 4000)
        self.scan({"192.168.0.20": TV}, self.t - 300)
        self.poll([])
        self.assertNotIn(TV, self.online())

    def test_goes_offline_after_it_stops_answering(self):
        self.scan({"192.168.0.20": TV})
        self.poll([])
        self.assertIn(TV, self.online())
        self.scan({}, self.t + 30)
        self.poll([], self.t + 30)
        self.assertIn(TV, self.online())
        self.scan({}, self.t + 300)
        self.poll([], self.t + 300)
        self.assertNotIn(TV, self.online())


class PresenceScan(Base):
    def setUp(self):
        super().setUp()
        self.calls = []
        p = mock.patch.object(netprobe, "arp_probe", self.probe)
        p.start()
        self.addCleanup(p.stop)

    def probe(self, ips):
        self.calls.append(list(ips))
        return {ip: TV for ip in ips if ip == "192.168.0.20"}

    def test_known_first_then_the_whole_range_every_five_minutes(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")], self.t - 60)
        self.mon.presence_scan(self.t)
        self.assertEqual(self.calls[0], ["192.168.0.20"])
        self.assertEqual(self.mon.presence["table"], {"192.168.0.20": TV})
        self.assertGreater(len(self.calls[1]), 200)
        self.assertNotIn("192.168.0.50", self.calls[1])
        self.calls.clear()
        self.mon.presence_scan(self.t + 30)
        self.assertEqual(self.calls, [["192.168.0.20"]])
        self.mon.presence_scan(self.t + 330)
        self.assertEqual(len(self.calls), 3)

    def test_address_found_by_the_full_scan_is_kept_checked(self):
        self.mon.presence_scan(self.t)
        self.calls.clear()
        self.mon.presence_scan(self.t + 30)
        self.assertEqual(self.calls, [["192.168.0.20"]])

    def test_not_in_demo_away_or_on_another_network(self):
        self.mon.status["away"] = {"kind": "away"}
        self.mon.presence_scan(self.t)
        self.mon.status["away"] = None
        self.mon.demo = True
        self.mon.presence_scan(self.t)
        self.mon.demo = False
        for ip in ("10.0.0.5", "8.8.8.8", None):
            with mock.patch.object(netprobe, "local_ip_towards", lambda *_: ip):
                self.mon.presence_scan(self.t)
        self.assertEqual(self.calls, [])

    def test_timed_shortly_before_the_next_read(self):
        self.mon.cfg["poll_seconds"] = 30
        self.mon.last_poll_ts = self.t
        self.assertAlmostEqual(self.mon.presence_wait(self.t), 30 - presence.PRESENCE_LEAD, delta=0.1)
        self.assertGreaterEqual(self.mon.presence_wait(self.t + 29), 5)
        self.scan({}, self.t + 22)               # one check per router read, not two
        self.assertAlmostEqual(self.mon.presence_wait(self.t + 26), 26, delta=0.1)


class Docs(unittest.TestCase):
    def test_version_and_docs(self):
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 16, 1))
        for f in ("README.md", "SECURITY.md"):
            with open(os.path.join(KIT, f), encoding="utf-8") as h:
                self.assertIn("3.16.1", h.read())


if __name__ == "__main__":
    unittest.main()
