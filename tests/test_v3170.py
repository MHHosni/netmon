"""3.17.0 (specs/027-v3170): data limit, weekly summary, new version, outage report, fake-device limit, local speeds."""
import csv
import os
import re
import time
import unittest
from datetime import datetime
from unittest import mock

import support
import netmon
import netstore
import netprobe
import insights

GB = 1024 ** 3


def ts(*a):
    return datetime(*a).timestamp()


class Iso(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=[], demo=False)
        self.addCleanup(support.close_monitor, self.mon)
        self.db, self.told = self.mon.db, []
        self.mon.notify = lambda title, msg: self.told.append((title, msg))

    def wan(self, t, gb):
        self.db.x("INSERT INTO wan VALUES(?,?,?,?)", (t, int(gb * GB), 0, 60))

    def check(self, t, ok=1, router=1):
        self.db.x("INSERT INTO checks VALUES(?,?,?,?,?)", (t, ok, 10, router, 5))


class DataLimit(Iso):                                                  # FR-1
    def test_period(self):
        self.assertEqual(insights.period(ts(2026, 12, 24, 9), 1), (ts(2026, 12, 1), ts(2027, 1, 1)))
        self.assertEqual(insights.period(ts(2026, 1, 3), 15), (ts(2025, 12, 15), ts(2026, 1, 15)))
        self.assertEqual(insights.period(ts(2026, 2, 28), 28), (ts(2026, 2, 28), ts(2026, 3, 28)))

    def test_figures(self):
        self.mon.cfg.update(data_limit_gb=100, data_month_day=1)
        self.wan(ts(2026, 11, 30, 23), 50)                             # last month doesn't count
        self.wan(ts(2026, 12, 5), 40)
        self.mon.pending = (GB, GB)
        v = insights.data_limit(self.db, self.mon, ts(2026, 12, 11))
        self.assertEqual((v["used"], v["percent"], v["day"], v["days"]), (42 * GB, 42.0, 11, 31))
        self.assertAlmostEqual(v["forecast"] / GB, 42 * 3.1, 3)
        self.assertIsNone(insights.data_limit(self.db, self.mon, ts(2026, 12, 1, 5))["forecast"])

    def test_one_notice_at_80_and_100(self):
        self.mon.cfg.update(data_limit_gb=100)
        t = ts(2026, 12, 20)
        self.wan(ts(2026, 12, 2), 79)
        self.mon._limit_tick(t)
        self.assertEqual(self.told, [])
        self.wan(ts(2026, 12, 3), 2)
        for _ in range(3):
            self.mon._limit_tick(t)
        self.assertEqual([x[0] for x in self.told], ["80% of your monthly data used"])
        self.wan(ts(2026, 12, 4), 30)
        for _ in range(3):
            self.mon._limit_tick(t)
        self.assertEqual(len(self.told), 2)
        self.assertEqual(self.told[1][0], "Monthly data limit reached")
        self.wan(ts(2027, 1, 2), 85)                                   # a new month warns again
        self.mon._limit_tick(ts(2027, 1, 3))
        self.assertEqual(len(self.told), 3)

    def test_straight_to_100_and_off(self):
        self.wan(ts(2026, 12, 2), 500)
        self.mon._limit_tick(ts(2026, 12, 3))
        self.assertEqual(self.told, [])
        self.mon.cfg.update(data_limit_gb=100, lang="ar")
        self.mon._limit_tick(ts(2026, 12, 3))
        self.assertEqual([x[0] for x in self.told], ["Monthly data limit reached"])
        self.assertRegex(self.told[0][1], "[؀-ۿ]")

    def test_validation(self):
        for bad in ({"limit_gb": -1, "month_day": 1}, {"limit_gb": "5", "month_day": 1}, {"limit_gb": True, "month_day": 1},
                    {"limit_gb": float("nan"), "month_day": 1}, {"limit_gb": float("inf"), "month_day": 1},
                    {"limit_gb": 5, "month_day": 0}, {"limit_gb": 5, "month_day": 29}, {"limit_gb": 5}, {}):
            self.assertFalse(insights.set_data_limit(self.mon, bad)["ok"], bad)
        self.assertEqual(self.mon.cfg["data_limit_gb"], 0)
        self.assertTrue(insights.set_data_limit(self.mon, {"limit_gb": 250.5, "month_day": 28})["ok"])


class Weekly(Iso):                                                     # FR-2
    def test_moment(self):
        self.assertEqual(insights.weekly_moment(ts(2026, 12, 24, 9), 6, "18:00"), ts(2026, 12, 20, 18))
        self.assertEqual(insights.weekly_moment(ts(2026, 12, 20, 18), 6, "18:00"), ts(2026, 12, 20, 18))
        self.assertEqual(insights.weekly_moment(ts(2026, 12, 20, 17, 59), 6, "18:00"), ts(2026, 12, 13, 18))

    def test_summary(self):
        end = ts(2026, 12, 20, 18)
        for i, ok in enumerate((1, 1, 0, 0, 1, 1, 1, 1, 1, 1)):
            self.check(end - 3600 + 60 * i, ok)
        self.wan(ts(2026, 12, 18, 12), 31)
        self.wan(ts(2026, 12, 19, 12), 5)
        self.wan(ts(2026, 12, 1), 99)
        self.db.x("INSERT INTO devices(mac,name,first_seen) VALUES('AA-BB-CC-00-00-01','TV',?)", (end - 999,))
        self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (end - 99, "AA-BB-CC-00-00-01", 7, None))
        s = insights.weekly_summary(self.db, self.mon, end)
        self.assertEqual((s["uptime"], s["outages"], s["downtime"], s["bytes"], s["new_devices"]), (0.8, 1, 120, 36 * GB, 1))
        self.assertEqual(s["busiest"], {"ts": ts(2026, 12, 18), "bytes": 31 * GB})
        self.assertIsNone(s["top"], "no ranking when only this PC is counted")
        self.mon.status["per_device_stats"] = True
        self.assertEqual(insights.weekly_summary(self.db, self.mon, end)["top"], {"name": "TV", "bytes": 7})

    def test_sent_once_and_late_but_not_first_run(self):
        self.check(ts(2026, 12, 19))
        self.check(ts(2026, 12, 27))
        self.mon._weekly_tick(ts(2026, 12, 20, 19))
        self.assertEqual(self.told, [], "nothing on the first run")
        self.mon._weekly_tick(ts(2026, 12, 27, 17))
        self.assertEqual(self.told, [])
        for h in (19, 20):
            self.mon._weekly_tick(ts(2026, 12, 28, h))                 # PC was off on Sunday evening
        self.assertEqual([x[0] for x in self.told], ["Your week with NetMon"])
        self.mon._weekly_tick(ts(2027, 1, 7))                          # more than two days late: skipped
        self.assertEqual(len(self.told), 1)

    def test_off(self):
        self.mon.cfg["notify_weekly"] = False
        self.db.kv_set("weekly_sent", 1)
        self.check(time.time())
        self.mon._weekly_tick(insights.weekly_moment(time.time(), 6, "18:00") + 5)
        self.assertEqual(self.told, [])


class Update(Iso):                                                     # FR-3
    def setUp(self):
        super().setUp()
        support.UPDATE_CALLS.clear()
        self.addCleanup(support.UPDATE_ANSWER.__setitem__, 0, {})

    def test_newer_told_once_and_asked_daily(self):
        support.UPDATE_ANSWER[0] = {"tag_name": "v3.18.0"}
        for _ in range(3):
            self.mon._update_tick("3.17.0")
        self.assertEqual((len(support.UPDATE_CALLS), len(self.told)), (1, 1))
        self.db.kv_set("update", dict(self.db.kv_get("update"), at=0))
        self.mon._update_tick("3.17.0")
        self.assertEqual((len(support.UPDATE_CALLS), len(self.told)), (2, 1))
        v = insights.update_view(self.db, self.mon, "3.17.0")
        self.assertEqual(v, {"version": "3.18.0", "url": "https://github.com/MHHosni/netmon/releases/tag/v3.18.0"})
        self.assertIsNone(insights.update_view(self.db, self.mon, "3.18.0"))

    def test_bad_answers_ignored(self):
        for tag in ("v9.9", "v9.9.9/../../x", "https://evil.example", "9.9.9\n", None, 5, "v٩.9.9", "v99999.1.1"):
            self.db.kv_set("update", {})
            support.UPDATE_ANSWER[0] = {"tag_name": tag}
            self.mon._update_tick("3.17.0")
            self.assertIsNone(insights.update_view(self.db, self.mon, "3.17.0"), tag)
        for extra in ({"draft": True}, {"prerelease": True}):
            self.db.kv_set("update", {})
            support.UPDATE_ANSWER[0] = {"tag_name": "v9.0.0", **extra}
            self.mon._update_tick("3.17.0")
        self.assertEqual(self.told, [])

    def test_off_and_demo_never_ask(self):
        self.mon.cfg["check_updates"] = False
        self.mon._update_tick("3.17.0")
        demo = support.make_monitor()
        self.addCleanup(support.close_monitor, demo)
        demo._update_tick("3.17.0")
        self.assertEqual(support.UPDATE_CALLS, [])

    def test_failure_waits_a_day(self):
        with mock.patch.object(insights, "UPDATE_READER", side_effect=OSError("offline")) as r:
            for _ in range(3):
                self.mon.slow_tick("3.17.0")
        self.assertEqual(r.call_count, 1)

    def test_fixed_https_address(self):
        self.assertTrue(insights.RELEASES_API.startswith("https://api.github.com/repos/MHHosni/netmon/"))


class Outages(Iso):                                                    # FR-4
    def fill(self):
        t = time.time() - 7200
        for i, (ok, router) in enumerate(((1, 1), (0, 1), (0, 1), (1, 1), (0, 0), (1, 1), (1, 1))):
            self.check(t + 60 * i, ok, router)
        self.db.x("INSERT INTO devices(mac,name,ip) VALUES('AA-BB-CC-00-00-01','Secret TV','192.168.0.77')")

    def test_report(self):
        self.fill()
        r = insights.outage_report(self.db, self.mon, 7)
        self.assertEqual([round(o["end"] - o["start"]) for o in r["outages"]], [120, 60])
        self.assertEqual([o["router"] for o in r["outages"]], [True, False])
        self.assertIs(r["router_ok"], False)
        self.assertEqual(round(r["downtime"]), 180)

    def test_gap_ends_an_outage(self):
        rows = [{"ts": 0, "internet_ok": 0, "router_ok": None}, {"ts": 60, "internet_ok": 0, "router_ok": None},
                {"ts": 9999, "internet_ok": 1, "router_ok": 1}]
        self.assertEqual(insights.find_outages(rows, 180), [{"start": 0, "end": 60, "router": None}])

    def test_files_without_personal_data(self):
        self.fill()
        folder = os.path.join(support.TMP_DIR, "outages")
        for fmt in ("csv", "pdf"):
            r = insights.export_outages(self.db, self.mon, folder, fmt, 30)
            self.assertTrue(r["ok"], r)
            with open(r["path"], "rb") as f:
                raw = f.read()
            for secret in (b"Secret TV", b"192.168.", b"AA-BB"):
                self.assertNotIn(secret, raw)
            if fmt == "csv":
                rows = list(csv.reader(raw.decode("utf-8-sig").splitlines()))
                self.assertEqual(rows[0], ["Started", "Back", "Lasted", "Router working"])
                self.assertEqual([x[2:] for x in rows[1:]], [["2 min", "Yes"], ["1 min", "No"]])
            else:
                self.assertTrue(raw.startswith(b"%PDF-1.4") and raw.endswith(b"%%EOF\n"))
                start = int(re.search(rb"startxref\n(\d+)", raw)[1])
                self.assertTrue(raw[start:].startswith(b"xref"))
                for i, off in enumerate(re.findall(rb"(\d{10}) 00000 n", raw), 1):
                    self.assertTrue(raw[int(off):].startswith(b"%d 0 obj" % i))

    def test_long_pdf_has_pages_and_escapes(self):
        raw = insights._pdf([(10, [(50, "a(b)\\ ع")])] * 200)
        self.assertGreater(int(re.search(rb"/Count (\d+)", raw)[1]), 2)
        self.assertIn(rb"(a\(b\)\\ ?)", raw)

    def test_validation(self):
        for fmt, days in (("exe", 7), ("csv", 0), ("csv", 91), ("pdf", True), ("pdf", "7"), (None, 7)):
            self.assertFalse(insights.export_outages(self.db, self.mon, support.TMP_DIR, fmt, days)["ok"])


def fake(i, scan=True):
    return dict(support.dev(f"02-00-00-00-{i // 256:02X}-{i % 256:02X}", f"192.168.0.{i % 250 + 2}"), scan=scan)


class Flood(Iso):                                                      # FR-5
    def setUp(self):
        super().setUp()
        self.db.kv_set("baseline_done", True)
        p = mock.patch.object(self.mon, "_merge_scan_devices", lambda d, t: d)
        p.start()
        self.addCleanup(p.stop)

    def round(self, devices, t):
        self.mon._handle_devices(devices, None, None, t)
        return self.db.q("SELECT COUNT(*) n FROM devices")[0]["n"]

    def test_five_an_hour_and_one_warning(self):
        t = time.time()
        many = [fake(i) for i in range(253)]
        self.assertEqual(self.round(many, t), 5)
        self.assertEqual(self.round(many, t + 60), 5)
        self.assertEqual(self.round(many, t + 3700), 10)
        self.assertEqual(sum(x[0] == "Unusually many new devices" for x in self.told), 1)
        self.assertEqual(self.mon.flood["count"], 243)
        self.assertEqual(len(self.db.q("SELECT * FROM sessions")), 10)

    def test_router_listed_and_known_are_never_limited(self):
        t = time.time()
        self.assertEqual(self.round([fake(i, scan=False) for i in range(40)], t), 40)
        self.round([fake(i) for i in range(40)], t + 60)
        self.assertEqual(self.db.q("SELECT COUNT(*) n FROM devices WHERE online=1")[0]["n"], 40)
        self.assertIsNone(self.mon.flood)

    def test_held_back_then_listed_by_router(self):
        t = time.time()
        self.round([fake(i) for i in range(6)], t)
        self.assertEqual(self.round([fake(5, scan=False)], t + 60), 6)

    def test_new_install_can_fill_its_list(self):
        self.db.x("DELETE FROM kv")
        t = time.time()
        self.assertEqual(self.round([fake(i) for i in range(3)], t), 3)
        self.assertEqual(self.round([fake(i) for i in range(30)], t + 60), 30)
        self.assertEqual(self.round([fake(i) for i in range(253)], t + 120), 64)

    def test_universal_scan_is_limited(self):
        self.mon.status["source"] = "universal"
        self.assertEqual(self.round([fake(i, scan=False) for i in range(20)], time.time()), 5)


class Link(Iso):                                                       # FR-7
    def setUp(self):
        super().setUp()
        self.addCleanup(support.LINK_ANSWER.__setitem__, 0, None)

    def link(self, mbps, wifi=False, name="Ethernet"):
        support.LINK_ANSWER[0] = {"name": name, "mbps": mbps, "wifi": wifi}
        self.mon._link_tick()

    def test_warns_once_per_drop(self):
        self.link(100)
        self.assertEqual(self.told, [], "always 100 Mbps: nothing dropped")
        self.link(1000)
        self.link(100)
        self.link(100)
        self.assertEqual(len(self.told), 1)
        self.link(1000)
        self.link(10)
        self.assertEqual(len(self.told), 2)

    def test_wifi_and_other_adapters_ignored(self):
        self.link(1000)
        self.link(50, wifi=True, name="Wi-Fi")
        self.link(100, name="USB dock")
        self.assertEqual(self.told, [])

    def test_unknown_values_stay_unknown(self):
        self.db.x("INSERT INTO devices(mac,name,ip,conn,online) VALUES('AA-BB-CC-00-00-01','TV','192.168.0.77','WIFI',1)")
        with mock.patch.object(self.mon, "measure_responses"):
            v = insights.local_speed(self.db, self.mon, netmon)
        self.assertEqual((v["link"], v["router"]["ms"], v["slow_cable"]), (None, None, False))
        d = v["devices"][0]
        self.assertEqual((d["link"], d["ms"]), (None, None))

    def test_responses_only_at_home(self):
        self.mon.status["away"] = {"kind": "away"}
        with mock.patch.object(netprobe, "ping_extender") as p:
            self.mon.measure_responses()
        p.assert_not_called()


class Api(support.DemoStateMixin, unittest.TestCase):
    GETS = ("/api/insights", "/api/outage_report?days=30", "/api/local_speed")
    PIN = (("/api/export_outages", {"format": "csv", "days": 7}),)
    REGULAR = (("/api/data_limit", {"limit_gb": 500, "month_day": 1}),)

    def test_token_lock_and_pin(self):
        for p in self.GETS:
            self.assertEqual(support.get(p, token=False)[0], 403, p)
            self.assertEqual(support.get(p)[0], 200, p)
        for p, body in self.PIN + self.REGULAR:
            self.assertEqual(support.post(p, body, token=False)[0], 403, p)
        self.set_pin()
        self.guard.elevated_until = 0
        for p, body in self.PIN:
            st, r = support.post(p, body)
            self.assertEqual((st, r.get("need_pin")), (403, True), p)
        for p, body in self.REGULAR:
            self.assertEqual(support.post(p, body)[0], 200, p)
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        for p in self.GETS:
            self.assertEqual(support.get(p)[0], 423, p)

    def test_settings_round_trip(self):
        s = support.get("/api/settings")[1]
        self.assertEqual((s["notify_weekly"], s["weekly_day"], s["weekly_time"], s["check_updates"]), (True, 6, "18:00", True))
        base = {"router_host": s["router_host"], "router_username": s["router_username"], "router_type": s["router_type"]}
        for bad in ({"weekly_day": 7}, {"weekly_time": "25:00"}, {"weekly_time": ""}, {"weekly_day": "x"}):
            self.assertEqual(support.post("/api/settings", {**base, **bad})[0], 400, bad)
        self.assertTrue(support.post("/api/settings", {**base, "weekly_day": "2", "weekly_time": "09:30", "notify_weekly": False,
                                                       "check_updates": False})[1]["ok"])
        s = support.get("/api/settings")[1]
        self.assertEqual((s["notify_weekly"], s["weekly_day"], s["weekly_time"], s["check_updates"]), (False, 2, "09:30", False))

    def test_update_open_and_later(self):
        self.addCleanup(self.mon.db.x, "DELETE FROM kv WHERE k LIKE 'update%'")
        self.assertEqual(support.post("/api/update", {"action": "open"})[0], 400)
        self.mon.db.kv_set("update", {"at": time.time(), "version": "99.0.0"})
        self.assertEqual(support.get("/api/insights")[1]["update"]["version"], "99.0.0")
        self.assertEqual(support.post("/api/update", {"action": "run"})[0], 400)
        self.assertEqual(support.post("/api/update", {"action": "open"})[0], 200)
        support.post("/api/update", {"action": "later"})
        self.assertIsNone(support.get("/api/insights")[1]["update"])

    def test_estimated_speed_per_device(self):
        """The VR600 reports only packets per Wi-Fi device: the estimate is the most those packets could carry."""
        self.assertIsNone(insights.estimate(None))
        self.assertEqual(insights.estimate(0), 0)
        self.assertEqual(insights.estimate(1000), 1_500_000)               # bytes a second: 12 Mbps
        mon = support.make_monitor(mesh_nodes=[], demo=False)
        self.addCleanup(support.close_monitor, mon)
        t = netstore.now()
        for mac, ip in (("AA-BB-CC-00-00-01", "192.168.0.51"), ("AA-BB-CC-00-00-02", "192.168.0.52"),
                        ("AA-BB-CC-00-00-03", "192.168.0.53")):
            mon.db.x("INSERT INTO devices(mac,ip,online,first_seen,last_seen) VALUES(?,?,1,?,?)", (mac, ip, t, t))
        mon.dev_pps["AA-BB-CC-00-00-01"] = (1000, t)
        mon.dev_rate["AA-BB-CC-00-00-02"] = (2_000_000, t)
        with mock.patch.object(insights, "LINK_READER", lambda ip: None), mock.patch.object(mon, "measure_responses"):
            v = {d["mac"][-2:]: (d["rate"], d["est"]) for d in insights.local_speed(mon.db, mon, netmon)["devices"]}
        self.assertEqual(v, {"01": (None, 1_500_000), "02": (2_000_000, None), "03": (None, None)})

    def test_estimate_is_shown_as_an_estimate(self):
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            html = f.read()
        self.assertIn("up to about ${", html)
        self.assertIn("<th>Speed now</th>", html)
        self.assertIn('"almost nothing":', html)
        for d in support.get("/api/summary")[1]["devices"]:
            self.assertIn("est", d)

    def test_nothing_opens_to_the_network(self):
        for p in ("/api/speedtest", "/api/speedtest_start"):
            self.assertEqual((support.get(p)[0], support.post(p, {})[0]), (404, 404), p)
        servers = []
        for f in os.listdir(support.CODE_DIR):
            if f.endswith((".py", ".pyw")):
                with open(os.path.join(support.CODE_DIR, f), encoding="utf-8") as h:
                    servers += [(f, line.strip()) for line in h if re.search(r"HTTPServer\(|LocalServer\(\(|\.listen\(|create_server\(", line)]
        self.assertEqual(len(servers), 1, servers)
        self.assertIn('"127.0.0.1"', servers[0][1])

    def test_refresh_is_at_the_top_of_devices(self):                   # FR-6
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            html = f.read()
        sec = html[html.index('id="t-devices"'):html.index('id="t-analytics"')]
        self.assertEqual(sec.count('id="dev-refresh"'), 1)
        self.assertLess(sec.index('id="dev-refresh"'), sec.index('id="liveuse-card"'))
        self.assertNotIn("Show the 80%", html)


class ScaledScreens(unittest.TestCase):
    def test_charts_keep_their_height_when_redrawn(self):
        """FR-18: on a 150% screen, redrawing a chart must not make it taller (the height attribute mirrors canvas.height)."""
        import pathlib, shutil, subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is not installed")
        s = (pathlib.Path(__file__).resolve().parent.parent / "dashboard.html").read_text(encoding="utf-8")
        fn = next(l for l in s.splitlines() if l.startswith("function setupCanvas"))
        js = """const window={devicePixelRatio:1.5},LANG="en",T=x=>x,document={documentElement:{}};
const ctx=new Proxy({},{get:()=>()=>{},set:()=>true});
const c={clientWidth:300,dataset:{},style:{},_h:170,get height(){return this._h},set height(v){this._h=Math.floor(v)},
 getAttribute(){return String(this._h)},getContext(){return ctx}};
""" + fn + """
let r;for(let i=0;i<30;i++)r=setupCanvas(c);console.log(r[2],c.height,c.style.height);"""
        out = subprocess.run([node, "-e", js], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.stdout.split(), ["170", "255", "170px"], out.stderr[-300:])


class OverviewOrder(unittest.TestCase):
    def test_monthly_row_is_below_the_small_cards(self):
        """FR-17: small cards, then Monthly data limit with Your week, then Live speed."""
        import pathlib
        s = (pathlib.Path(__file__).resolve().parent.parent / "dashboard.html").read_text(encoding="utf-8")
        s = s[s.index('id="t-overview"'):s.index('id="t-devices"')]
        at = [s.index(x) for x in ('id="c-net"', 'id="c-load"', 'id="dl-big"', 'id="wk"', 'id="livec"')]
        self.assertEqual(at, sorted(at))


if __name__ == "__main__":
    unittest.main()
