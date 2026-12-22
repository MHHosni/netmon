"""Router CPU and memory monitoring (3.6.0): value parsing, storage, alerts, history API, settings and UI."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
drivers = netmon.drivers


class Reader:
    """Stands in for a router driver after a successful read."""
    def __init__(self, cpu=None, mem=None, health=True):
        self.health = {"cpu": cpu, "mem": mem} if health else None


class ToPctTest(unittest.TestCase):
    def test_numbers_and_strings(self):
        self.assertEqual(drivers.to_pct(23), 23.0)
        self.assertEqual(drivers.to_pct("23%"), 23.0)
        self.assertEqual(drivers.to_pct(" 7.26 "), 7.3)
        self.assertEqual(drivers.to_pct(0), 0.0)
        self.assertEqual(drivers.to_pct(100), 100.0)

    def test_fraction(self):
        self.assertEqual(drivers.to_pct(0.42, fraction=True), 42.0)
        self.assertEqual(drivers.to_pct(1, fraction=True), 100.0)

    def test_rejects_bad_values(self):
        for v in (None, "", "n/a", -1, 100.5, 250, float("nan"), {}):
            self.assertIsNone(drivers.to_pct(v), v)
        self.assertIsNone(drivers.to_pct(1.5, fraction=True))


class AsusParsingTest(unittest.TestCase):
    def setUp(self):
        self.A = next(c for c in (getattr(drivers, n) for n in dir(drivers)) if getattr(c, "key", None) == "asus")

    def test_cpu_total_preferred(self):
        self.assertEqual(self.A._asus_cpu({"total": {"usage": 37}, 1: {"usage": 90}}), 37.0)

    def test_cpu_average_of_cores(self):
        self.assertEqual(self.A._asus_cpu({1: {"usage": 10}, 2: {"usage": 30}, 3: {"usage": None}}), 20.0)

    def test_cpu_missing(self):
        for d in (None, {}, {"total": {}}, "x"):
            self.assertIsNone(self.A._asus_cpu(d), d)

    def test_ram_variants(self):
        self.assertEqual(self.A._asus_ram({"usage": 61}), 61.0)
        self.assertEqual(self.A._asus_ram({"total": 1000, "used": 250}), 25.0)
        self.assertEqual(self.A._asus_ram({"total": 1000, "free": 400}), 60.0)

    def test_ram_missing_or_broken(self):
        for d in (None, {}, {"total": 0, "used": 0}, {"total": "x", "used": 1}, {"total": 1000}):
            self.assertIsNone(self.A._asus_ram(d), d)


class HandleHealthTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))

    def tearDown(self):
        support.close_monitor(self.mon)

    def rows(self):
        return self.mon.db.q("SELECT ts, cpu, mem FROM router_health ORDER BY ts")

    def load_events(self):
        return [e["message"] for e in self.mon.db.q("SELECT message FROM events WHERE kind='router_load' ORDER BY ts")]

    def test_no_reading_changes_nothing(self):
        self.mon._handle_health(None, 1000)
        self.assertIsNone(self.mon.status["health_supported"])
        self.assertEqual(self.rows(), [])

    def test_router_without_health(self):
        self.mon._handle_health(Reader(health=False), 1000)
        self.assertIs(self.mon.status["health_supported"], False)
        self.assertIsNone(self.mon.status["health_ts"])
        self.assertEqual(self.rows(), [])

    def test_reading_is_stored_and_shown(self):
        self.mon._handle_health(Reader(cpu=12.5, mem=None), 1000)
        self.assertIs(self.mon.status["health_supported"], True)
        self.assertEqual((self.mon.status["router_cpu"], self.mon.status["router_mem"]), (12.5, None))
        self.assertEqual(self.mon.status["health_ts"], 1000)
        self.assertEqual([(r["cpu"], r["mem"]) for r in self.rows()], [(12.5, None)])

    def test_alert_only_after_five_minutes(self):
        for t in (0, 120, 299):
            self.mon._handle_health(Reader(cpu=95, mem=40), 10_000 + t)
        self.assertEqual(self.notes, [])
        self.mon._handle_health(Reader(cpu=96, mem=40), 10_300)
        self.assertEqual(len(self.notes), 1)
        self.assertIn("CPU", self.notes[0][0])
        self.assertEqual(len(self.load_events()), 1)

    def test_alert_once_then_back_to_normal(self):
        for t in range(0, 1200, 60):
            self.mon._handle_health(Reader(cpu=97, mem=40), 20_000 + t)
        self.assertEqual(len(self.notes), 1, "only one notification while it stays high")
        self.mon._handle_health(Reader(cpu=20, mem=40), 21_300)
        self.assertEqual(len(self.notes), 1)
        self.assertTrue(any("back to normal" in m for m in self.load_events()), self.load_events())
        # a new high period alerts again
        for t in range(0, 400, 60):
            self.mon._handle_health(Reader(cpu=99, mem=40), 30_000 + t)
        self.assertEqual(len(self.notes), 2)

    def test_dip_below_limit_restarts_the_timer(self):
        self.mon._handle_health(Reader(cpu=95), 0)
        self.mon._handle_health(Reader(cpu=95), 200)
        self.mon._handle_health(Reader(cpu=50), 250)
        self.mon._handle_health(Reader(cpu=95), 260)
        self.mon._handle_health(Reader(cpu=95), 500)
        self.assertEqual(self.notes, [])

    def test_memory_alert_uses_its_own_limit(self):
        self.mon.cfg["alert_router_mem"] = 80
        for t in range(0, 360, 60):
            self.mon._handle_health(Reader(cpu=10, mem=85), 40_000 + t)
        self.assertEqual(len(self.notes), 1)
        self.assertIn("memory", self.notes[0][0])

    def test_limit_zero_turns_alert_off(self):
        self.mon.cfg["alert_router_cpu"] = 0
        for t in range(0, 900, 60):
            self.mon._handle_health(Reader(cpu=100, mem=10), 50_000 + t)
        self.assertEqual(self.notes, [])

    def test_missing_value_does_not_alert(self):
        for t in range(0, 900, 60):
            self.mon._handle_health(Reader(cpu=None, mem=None), 60_000 + t)
        self.assertEqual(self.notes, [])


class HistoryQueryTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()
        self.db = self.mon.db
        self.t = netmon.now()

    def tearDown(self):
        support.close_monitor(self.mon)

    def add(self, ago, cpu, mem):
        self.db.x("INSERT INTO router_health VALUES(?,?,?)", (self.t - ago, cpu, mem))

    def test_short_range_returns_raw_rows(self):
        self.add(600, 10, 50)
        self.add(300, 30, 70)
        self.add(2 * 3600, 99, 99)          # outside 1 h
        h = netmon.router_health(self.db, 1)
        self.assertIsNone(h["bucket"])
        self.assertEqual([r["cpu"] for r in h["rows"]], [10, 30])
        self.assertEqual((h["cpu_avg"], h["cpu_max"], h["mem_avg"], h["mem_max"]), (20, 30, 60, 70))

    def test_week_is_bucketed_with_peaks(self):
        base = 3 * 86400
        for i, cpu in enumerate((10, 50, 30)):
            self.add(base - i * 60, cpu, 40)   # same 15-minute bucket (most likely; checked below)
        h = netmon.router_health(self.db, 168)
        self.assertEqual(h["bucket"], 900)
        self.assertGreaterEqual(len(h["rows"]), 1)
        self.assertEqual(max(r["cpu_max"] for r in h["rows"]), 50)
        self.assertEqual(h["cpu_max"], 50)

    def test_month_uses_hourly_buckets(self):
        self.add(20 * 86400, 5, 5)
        self.assertEqual(netmon.router_health(self.db, 24 * 31)["bucket"], 3600)

    def test_no_data(self):
        h = netmon.router_health(self.db, 24)
        self.assertEqual(h["rows"], [])
        self.assertIsNone(h["cpu_avg"])

    def test_prune_removes_old_health_rows(self):
        self.add(40 * 86400, 1, 1)
        self.add(60, 2, 2)
        self.db.prune(30)
        self.assertEqual([r["cpu"] for r in self.db.q("SELECT cpu FROM router_health")], [2])


class HealthApiTest(support.DemoStateMixin, unittest.TestCase):
    def test_demo_reports_cpu_and_memory(self):
        support.wait_next_poll(self.mon)
        self.assertIs(self.mon.status["health_supported"], True)
        status, h = support.get("/api/router_health?hours=1")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(h["rows"]), 1)
        for r in h["rows"]:
            self.assertTrue(0 <= r["cpu"] <= 100 and 0 <= r["mem"] <= 100, r)

    def test_hours_is_clamped(self):
        for q, want in (("0", 1), ("-5", 1), ("99999", 24 * 31), ("abc", 24)):
            status, h = support.get("/api/router_health?hours=" + q)
            self.assertEqual(status, 200, q)
            self.assertEqual(h["hours"], want, q)

    def test_needs_token(self):
        status, _ = support.get("/api/router_health", token=False)
        self.assertEqual(status, 403)

    def test_blocked_while_locked(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/router_health")
        self.assertEqual(status, 423)

    def test_analytics_includes_health_summary(self):
        status, a = support.get("/api/analytics?days=1")
        self.assertEqual(status, 200)
        self.assertIn("health", a)
        self.assertEqual(set(a["health"]), {"cpu_avg", "cpu_max", "mem_avg", "mem_max"})


class HealthSettingsTest(support.DemoStateMixin, unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(netstore.DEFAULT_CONFIG["alert_router_cpu"], 90)
        self.assertEqual(netstore.DEFAULT_CONFIG["alert_router_mem"], 95)

    def test_limits_saved(self):
        cases = ((85, 85), (50, 50), (100, 100), (0, 0), ("70", 70))   # 3.7.1: 30 or 150 is refused (N01)
        for given, want in cases:
            status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1",
                                                         "alert_router_cpu": given, "alert_router_mem": given})
            self.assertTrue(res.get("ok"), res)
            self.assertEqual(self.mon.cfg["alert_router_cpu"], want, given)
            self.assertEqual(self.mon.cfg["alert_router_mem"], want, given)
        status, s = support.get("/api/settings")
        self.assertEqual((s["alert_router_cpu"], s["alert_router_mem"]), (70, 70))

    def test_settings_saved_without_limits_keep_them(self):
        self.mon.cfg["alert_router_cpu"] = 77
        support.post("/api/settings", {"router_host": "http://192.168.0.1", "poll_seconds": 30})
        self.assertEqual(self.mon.cfg["alert_router_cpu"], 77)


class HealthDashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            cls.html = f.read()

    def test_has_health_card_chart_and_settings(self):
        for i in ('id="healthc"', 'id="hrange"', 'id="s-acpu"', 'id="s-amem"', "/api/router_health"):
            self.assertIn(i, self.html)

    def test_missing_memory_is_not_shown_as_zero(self):
        """A router that reports only CPU (no memory) must not show 'memory avg 0%'."""
        self.assertIsNone(re.search(r"mem_(avg|max)\s*\|\|\s*0", self.html))


if __name__ == "__main__":
    unittest.main()
