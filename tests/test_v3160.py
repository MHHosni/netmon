"""NetMon 3.16.0 (spec 021): device usage while connected - visit history and live meter. Written before the code.
No test reaches the router: devices are fed straight into Monitor._handle_devices."""
import os
import time
import unittest

import support
import netmon
import netstore

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHONE, TV, LAPTOP = "AA-BB-CC-00-00-01", "AA-BB-CC-00-00-03", "AA-BB-CC-00-00-05"


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


def dev(mac, ip, packets=None):
    d = support.dev(mac, ip)
    if packets is not None:
        d["packets"] = packets
    return d


class Base(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(demo=False, router_type="tplink", router_host="http://192.168.0.1")
        self.db = self.mon.db

    def tearDown(self):
        support.close_monitor(self.mon)


# ------------------------------------------------------------------ A. visit history
class PacketsStored(Base):
    def test_table_and_prune(self):                                     # FR-A1
        self.db.x("INSERT INTO packets VALUES(?,?,?)", (time.time() - 400 * 86400, PHONE, 5))
        self.db.prune(30)
        self.assertEqual(self.db.q("SELECT COUNT(*) n FROM packets")[0]["n"], 0)

    def test_deltas_per_poll(self):                                     # FR-A1
        t = time.time()
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 1000), dev(TV, "192.168.0.30")], None, None, t - 60)
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 4000), dev(TV, "192.168.0.30")], None, None, t)
        rows = self.db.q("SELECT mac, packets FROM packets")
        self.assertEqual([(r["mac"], r["packets"]) for r in rows], [(PHONE, 3000)])

    def test_counter_down_stores_nothing(self):                         # FR-A1
        t = time.time()
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 9000)], None, None, t - 60)
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 20)], None, None, t)
        self.assertEqual(self.db.q("SELECT COUNT(*) n FROM packets")[0]["n"], 0)


class Visits(Base):
    def seed(self):
        t = time.time()
        self.t = t
        self.db.x("INSERT INTO devices(mac, ip, hostname, first_seen, last_seen, online) VALUES(?,?,?,?,?,1)",
                  (PHONE, "192.168.0.20", "Phone", t - 86400, t))
        # an old visit (2 h, ended offline) and the current one (started 30 min ago)
        self.db.x("INSERT INTO sessions VALUES(?,?,?,?)", (PHONE, t - 10000, t - 2800, "offline"))
        self.db.x("INSERT INTO sessions VALUES(?,?,NULL,NULL)", (PHONE, t - 1800))
        for ts, b in ((t - 9000, 1000), (t - 5000, 2000), (t - 2000, 99999), (t - 1500, 300), (t - 60, 700)):
            self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (ts, PHONE, b, None))
        self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t - 1000, TV, 5555, None))      # another device
        for ts, p in ((t - 9000, 40), (t - 1200, 7)):
            self.db.x("INSERT INTO packets VALUES(?,?,?)", (ts, PHONE, p))

    def test_newest_first_with_usage(self):                              # FR-A2
        self.seed()
        v = netmon.device_visits(self.db, self.mon, PHONE)
        self.assertEqual(len(v), 2)
        cur, old = v
        self.assertIsNone(cur["end"])
        self.assertAlmostEqual(cur["secs"], 1800, delta=5)
        self.assertEqual(cur["bytes"], 1000)                   # 300 + 700; the 99999 row was between visits
        self.assertEqual(cur["packets"], 7)
        self.assertEqual(cur["usage"], "bytes")
        self.assertEqual(old["end"], self.t - 2800)
        self.assertEqual(old["secs"], 7200)
        self.assertEqual(old["bytes"], 3000)
        self.assertEqual(old["packets"], 40)
        self.assertEqual(old["reason"], "offline")

    def test_usage_kinds(self):                                          # FR-A2
        t = time.time()
        self.db.x("INSERT INTO sessions VALUES(?,?,NULL,NULL)", (TV, t - 600))
        self.assertEqual(netmon.device_visits(self.db, self.mon, TV)[0]["usage"], "none")
        self.db.x("INSERT INTO packets VALUES(?,?,?)", (t - 100, TV, 12))
        v = netmon.device_visits(self.db, self.mon, TV)[0]
        self.assertEqual((v["usage"], v["packets"], v["bytes"]), ("packets", 12, None))

    def test_limit(self):                                                # FR-A2
        t = time.time()
        for i in range(30):
            self.db.x("INSERT INTO sessions VALUES(?,?,?,?)", (TV, t - 100000 + i * 1000, t - 100000 + i * 1000 + 500, "offline"))
        v = netmon.device_visits(self.db, self.mon, TV, limit=5)
        self.assertEqual(len(v), 5)
        self.assertGreater(v[0]["start"], v[-1]["start"])

    def test_in_device_detail(self):                                     # FR-A3
        self.seed()
        r = netmon.device_detail(self.db, self.mon, PHONE)
        self.assertEqual(len(r["visits"]), 2)

    def test_drawer(self):                                               # FR-A3
        html = read("dashboard.html")
        for s in ('id="d-visits"', "Recent connections", "connected now", "r.visits"):
            self.assertIn(s, html)


# ------------------------------------------------------------------ B. live meter
class LiveUsage(Base):
    def test_online_only_busiest_first(self):                            # FR-B1
        t = time.time()
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 1000), dev(TV, "192.168.0.30", 10)], None, None, t - 60)
        self.mon._handle_devices([dev(PHONE, "192.168.0.20", 13000), dev(TV, "192.168.0.30", 70)], None, None, t)
        self.db.x("INSERT INTO devices(mac, ip, first_seen, last_seen, online) VALUES(?,?,?,?,0)",
                  (LAPTOP, "192.168.0.40", t - 9000, t - 5000))
        rows = netmon.live_usage(self.db, self.mon)
        macs = [r["mac"] for r in rows]
        self.assertEqual(macs[:2], [PHONE, TV])
        self.assertNotIn(LAPTOP, macs)
        p = rows[0]
        self.assertAlmostEqual(p["pps"], 200.0)
        self.assertEqual(p["packets"], 12000)
        self.assertAlmostEqual(p["secs"], 60, delta=5)
        self.assertEqual(p["usage"], "packets")
        self.assertIn("name", p)
        self.assertIn("since", p)

    def test_bytes_and_rate(self):                                       # FR-B1
        t = time.time()
        self.mon._handle_devices([dev(PHONE, "192.168.0.20")], {PHONE: {"bytes": 1000}}, None, t - 60)
        self.mon._handle_devices([dev(PHONE, "192.168.0.20")], {PHONE: {"bytes": 61000}}, None, t)
        p = netmon.live_usage(self.db, self.mon)[0]
        self.assertEqual(p["bytes"], 60000)
        self.assertAlmostEqual(p["rate"], 1000.0)
        self.assertEqual(p["usage"], "bytes")

    def test_endpoint_regular_class(self):                               # FR-B2
        src = read("webapi.py")
        self.assertIn('"/api/live_usage"', src)
        sens = src[src.index("SENSITIVE = {"):src.index("}", src.index("SENSITIVE = {"))]
        self.assertNotIn("live_usage", sens)

    def test_dashboard_card(self):                                       # FR-B3
        html = read("dashboard.html")
        for s in ('id="liveuse"', "/api/live_usage", "Online now: this visit", "Used this visit", "Connected for"):
            self.assertIn(s, html)


class Release(unittest.TestCase):
    def test_version_and_docs(self):                                     # FR-C1
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 16, 0))
        self.assertIn("3.16.0", read("README.md"))
        sec = read("SECURITY.md")
        self.assertIn("3.16.0", sec)
        self.assertIn("/api/live_usage", sec)

    def test_arabic(self):                                               # FR-C1
        html = read("dashboard.html")
        ar = html[html.index("ar:{"):html.index("// i18n-core-end")] if "ar:{" in html else html
        for s in ("Recent connections", "connected now", "Online now: this visit", "Used this visit",
                  "Connected for", "Not reported by your router"):
            self.assertIn(f'"{s}"', ar, s)


if __name__ == "__main__":
    unittest.main()
