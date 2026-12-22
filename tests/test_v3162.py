"""NetMon 3.16.2 (spec 023): a longer wait before "offline", and every device rescued by the ARP check is logged.
Written before the code. No test sends an ARP request."""
import os
import time
import unittest
from unittest import mock

import support
import netmon
import netprobe

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TV, NODE = "AC-BB-CC-00-00-03", "D8-07-B6-AA-11-22"


class Base(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=[{"mac": NODE, "model": "RE200", "name": "RE200", "ip": "192.168.0.109"}],
                                        demo=False, router_type="tplink", router_host="http://192.168.0.1", poll_seconds=30)
        self.addCleanup(support.close_monitor, self.mon)
        self.t, self.lines = time.time(), []
        for p in (mock.patch.object(netprobe, "local_ip_towards", lambda *_: "192.168.0.50"),
                  mock.patch.object(netmon, "log", self.lines.append)):
            p.start()
            self.addCleanup(p.stop)

    def poll(self, devices, dt=0):
        self.mon._handle_devices(devices, None, 0, self.t + dt)

    def online(self):
        return bool(self.mon.db.q("SELECT online FROM devices WHERE mac=?", (TV,))[0]["online"])


class Wait(Base):
    def test_a_150_second_gap_is_not_offline(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")])
        for dt in range(30, 240, 30):
            self.poll([], dt)
            self.assertTrue(self.online(), dt)
        self.assertEqual(self.mon.db.q("SELECT 1 FROM events WHERE kind='offline'"), [])

    def test_offline_after_four_minutes_ends_at_last_sighting(self):
        self.poll([support.dev(TV, "192.168.0.20", "tv")])
        self.poll([], 240)
        self.assertFalse(self.online())
        self.assertAlmostEqual(self.mon.db.q("SELECT end FROM sessions WHERE mac=?", (TV,))[0]["end"], self.t, delta=1)

    def test_long_poll_interval_still_allows_two_reads(self):
        self.mon.cfg["poll_seconds"] = 600
        self.assertEqual(self.mon.offline_after(), 1205)


class RescueIsLogged(Base):
    def rescued(self):
        return [x for x in self.lines if "router doesn't list it" in x]

    def test_logged_once_when_the_router_lists_it_without_an_address(self):
        noip = support.dev(TV, "", "tv")
        for dt in (0, 30):
            self.mon.presence = {"ts": self.t + dt, "table": {"192.168.0.20": TV}}
            self.poll([noip], dt)
        self.assertTrue(self.online())
        self.assertEqual(len(self.rescued()), 1)

    def test_not_logged_when_the_router_lists_it(self):
        self.mon.presence = {"ts": self.t, "table": {"192.168.0.20": TV}}
        self.poll([support.dev(TV, "192.168.0.20", "tv")])
        self.assertEqual(self.rescued(), [])


class Refresh(Base):
    def setUp(self):
        super().setUp()
        self.mon.last_poll_ts = self.t
        self.scans = []
        p = mock.patch.object(self.mon, "presence_scan", lambda t: self.scans.append((t, self.mon.wake.is_set())))
        p.start()
        self.addCleanup(p.stop)

    def test_checks_the_network_then_wakes_the_poll(self):
        self.mon.presence_full = (self.t, {"192.168.0.20": TV})
        self.assertTrue(self.mon.refresh_devices(self.t)["ok"])
        self.assertTrue(self.mon.wake.wait(5))
        self.assertEqual([w for _, w in self.scans], [False], "the check comes before the read")
        self.assertEqual(self.mon.presence_full, (0, {"192.168.0.20": TV}), "the next check covers the whole range")

    def test_rate_limited(self):
        self.assertTrue(self.mon.refresh_devices(self.t)["ok"])
        r = self.mon.refresh_devices(self.t + 5)
        self.assertEqual((r["ok"], r["status"]), (False, "wait"))
        self.assertTrue(self.mon.refresh_devices(self.t + 11)["ok"])

    def test_away_from_home_does_nothing(self):
        self.mon.status["away"] = {"kind": "away"}
        r = self.mon.refresh_devices(self.t)
        self.assertEqual((r["ok"], r["status"]), (False, "away"))
        self.assertFalse(self.mon.wake.is_set())

    def test_no_network_check_without_a_recent_poll(self):       # e.g. right after sleep: maybe another network
        self.mon.last_poll_ts = self.t - 3600
        self.assertTrue(self.mon.refresh_devices(self.t)["ok"])
        self.assertTrue(self.mon.wake.wait(5))
        self.assertEqual(self.scans, [])

    def test_a_failed_check_still_reads_the_router(self):
        with mock.patch.object(self.mon, "presence_scan", side_effect=OSError("x")):
            self.mon.refresh_devices(self.t)
            self.assertTrue(self.mon.wake.wait(5))


class RefreshApiAndPage(unittest.TestCase):
    def test_api(self):
        mon = support.demo().monitor
        mon.refresh_last = 0
        self.assertEqual(support.request("POST", "/api/refresh_devices", {}, token=False)[0], 403)
        before = mon.status.get("last_poll") or 0
        st, body = support.post("/api/refresh_devices", {})[:2]
        self.assertEqual((st, body["ok"]), (200, True))
        support.wait_for(lambda: (mon.status.get("last_poll") or 0) > before, what="the extra read")
        self.assertEqual(support.post("/api/refresh_devices", {})[0], 429)

    def test_button_and_arabic(self):
        with open(os.path.join(KIT, "dashboard.html"), encoding="utf-8") as h:
            page = h.read()
        devices = page[page.index('id="t-devices"'):page.index('id="devs"')]
        self.assertIn('id="dev-refresh"', devices)
        for text in ("Refresh", "Refreshing…", "Device list updated."):
            self.assertIn(f'"{text}":"', page)


class Docs(unittest.TestCase):
    def test_version_and_docs(self):
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 16, 2))
        with open(os.path.join(KIT, "README.md"), encoding="utf-8") as h:
            self.assertIn("3.16.2", h.read())


if __name__ == "__main__":
    unittest.main()
