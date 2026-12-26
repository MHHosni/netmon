"""3.17.0 (specs/027-v3170 FR-12): checks every 10 seconds, without more false alerts, history or device checks."""
import re
import unittest
from pathlib import Path

import support
import netstore

T = 1_800_000_000.0
EXT = [{"mac": "34-60-F9-00-00-01", "model": "RE450", "name": "Ext", "ip": "192.168.0.50"}]


class Fast(unittest.TestCase):
    def make(self, poll, nodes=()):
        mon = support.make_monitor(mesh_nodes=list(nodes), demo=False, poll_seconds=poll)
        self.addCleanup(support.close_monitor, mon)
        self.told = []
        mon.notify = lambda title, msg: self.told.append(title)
        return mon

    def count(self, mon, table):
        return mon.db.q(f"SELECT COUNT(*) n FROM {table}")[0]["n"]

    def test_needed_checks_keep_the_same_time(self):
        self.assertEqual([self.make(p).needed(2) for p in (10, 20, 30, 60)], [4, 3, 2, 2])
        self.assertEqual([self.make(p).needed(3) for p in (10, 20, 30, 60)], [7, 4, 3, 3])

    def test_history_is_saved_every_30_seconds(self):
        fast, slow = self.make(10), self.make(30)
        self.assertEqual([fast.history_due(T + 10 * i) for i in range(7)], [True, False, False, True, False, False, True])
        self.assertEqual([slow.history_due(T + 30 * i) for i in range(3)], [True] * 3)

    def test_a_late_check_does_not_skip_history(self):
        mon = self.make(10)
        self.assertEqual([mon.history_due(T + s) for s in (0, 9.9, 19.8, 29.7)], [True, False, False, True])

    def test_usage_is_added_up_not_lost(self):
        mon = self.make(10)
        for i in range(4):
            mon.hist = mon.history_due(T + 10 * i)
            mon.add_usage("packets", "AA-BB-CC-00-00-01", 5)
            if i == 1:
                mon.add_usage("traffic", "AA-BB-CC-00-00-02", 100)      # silent afterwards: still saved
            mon.save_usage(T + 10 * i)
        self.assertEqual([r["packets"] for r in mon.db.q("SELECT packets FROM packets ORDER BY ts")], [5, 15])
        self.assertEqual([r["bytes"] for r in mon.db.q("SELECT bytes FROM traffic")], [100])

    def test_internet_down_needs_half_a_minute(self):
        mon = self.make(10)
        for _ in range(3):
            mon._handle_internet(False, None)
        self.assertEqual(self.told, [])
        mon._handle_internet(False, None)
        self.assertEqual(self.told, ["Internet is down"])
        self.assertAlmostEqual(netstore.now() - mon.internet_down_since, 30, delta=2)

    def test_check_rows_keep_every_change(self):
        mon = self.make(10)
        for i, ok in enumerate([1, 1, 0, 0, 1, 1]):
            mon.hist = i == 0
            mon.save_check(T + 10 * i, bool(ok), 5, True, 3)
        self.assertEqual([(r["ts"] - T, r["internet_ok"]) for r in mon.db.q("SELECT * FROM checks ORDER BY ts")],
                         [(0, 1), (20, 0), (40, 1)])

    def _extender(self, poll, n):
        mon = self.make(poll, EXT)
        mac, ans = "34-60-F9-00-00-01", {"ms": 3.0}
        mon.ext_probe = lambda ip, timeout=2.0: ans["ms"]
        support.run_health(mon, {mac: True}, t=T)
        ans["ms"] = None
        for i in range(1, n + 1):
            support.run_health(mon, {mac: True}, t=T + poll * i)
        return len(mon.ext_health[mac]["drops"]), self.told

    def test_extender_drop_needs_the_same_time(self):
        self.assertEqual(self._extender(10, 3), (0, []))
        self.assertEqual(self._extender(10, 4), (1, []))
        self.assertEqual(self._extender(10, 6), (1, []))
        self.assertEqual(self._extender(10, 7), (1, ["Mesh extender not answering"]))
        self.assertEqual(self._extender(30, 2), (1, []))

    def test_health_and_line_history(self):
        mon = self.make(10)
        mon.hist = False
        line = {"status": "Up", "down_kbps": 40000, "up_kbps": 9000, "down_snr_db": 9.0}
        mon._handle_health(type("R", (), {"health": {"cpu": 5, "mem": 50}})(), T)
        self.assertEqual((self.count(mon, "router_health"), mon.status["router_cpu"]), (0, 5))
        mon._handle_dsl(line, T)
        mon._handle_dsl(line, T + 10)
        self.assertEqual(self.count(mon, "dsl"), 1, "the first reading and every change are kept")

    def test_known_devices_are_asked_every_30_seconds(self):
        mon = self.make(10)
        mon.last_poll_ts, mon.presence = T, {"ts": T - 5, "table": {}}
        self.assertEqual(mon.presence_wait(T), 25)
        mon.cfg["poll_seconds"] = 30
        mon.presence = {"ts": T - 5, "table": {}}
        self.assertEqual(mon.presence_wait(T), 22)

    def test_a_30_second_old_device_check_still_counts(self):
        mon = self.make(10)
        mon.presence = {"ts": T - 40, "table": {"192.168.0.77": "AA-BB-CC-00-00-07"}}
        self.assertEqual([d["ip"] for d in mon._merge_scan_devices([], T)], ["192.168.0.77"])

    def test_page_offers_10_seconds(self):
        page = (Path(netstore.__file__).parent / "dashboard.html").read_text(encoding="utf-8")
        self.assertRegex(page, r'id="s-poll" type="number" min="10" max="600"')
        self.assertFalse(re.search(r"seconds, 20", page))


if __name__ == "__main__":
    unittest.main()
