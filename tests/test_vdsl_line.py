"""3.12.0 VDSL line status in all monitoring (specs/011-vdsl-line, task T002).

FR-001 tp_dsl, FR-002 tp_dsl_stats / mr_dsl (GET only, FR-009), FR-003 RouterReader.line, FR-004 dsl table and prune,
FR-005 Monitor._handle_dsl (events, notifications, notify_dsl), FR-006 dsl_view and GET /api/dsl, FR-007 dashboard,
FR-008 FakeRouter line. Parsing runs on made-up data; MR/VR reads use a fake client (no router); Monitor tests use
isolated monitors; API tests use the shared demo instance."""
import os
import re
import sys
import time
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
drivers = support.drivers

LINE_KEYS = {"status", "down_kbps", "up_kbps", "down_max_kbps", "up_max_kbps", "down_snr_db", "up_snr_db",
             "down_atten_db", "up_atten_db", "modulation"}
STATS_KEYS = {"crc_down", "crc_up", "fec_down", "fec_up"}
DSL_COLUMNS = {"ts", "up", "down_kbps", "up_kbps", "down_snr", "up_snr", "down_atten", "up_atten", "crc_down",
               "crc_up"}

CFG = {"status": "Up", "modulationType": "VDSL2", "downstreamCurrRate": "52000", "upstreamCurrRate": "9800",
       "downstreamMaxRate": "61234", "upstreamMaxRate": "12001", "downstreamNoiseMargin": "93",
       "upstreamNoiseMargin": "71", "downstreamAttenuation": "152", "upstreamAttenuation": "0"}
STATS = {"CRCErrors": "17", "ATUCCRCErrors": "4", "FECErrors": "1203", "ATUCFECErrors": "88"}


def require_dsl_table(test, db):
    if not db.q("SELECT name FROM sqlite_master WHERE type='table' AND name='dsl'"):
        test.fail("DB table 'dsl' is missing (FR-004)")


def need(test, mod, name):
    if not hasattr(mod, name):
        test.fail(f"{getattr(mod, '__name__', mod)}.{name} is missing")
    return getattr(mod, name)


# ------------------------------------------------------------------ FR-001 tp_dsl
class TpDslTest(unittest.TestCase):
    def tp_dsl(self, obj):
        return need(self, drivers, "tp_dsl")(obj)

    def test_full_entry(self):
        line = self.tp_dsl(dict(CFG))
        self.assertIsInstance(line, dict)
        self.assertEqual(set(line), LINE_KEYS)
        self.assertEqual(line["status"], "Up")
        self.assertEqual((line["down_kbps"], line["up_kbps"]), (52000, 9800))
        self.assertEqual((line["down_max_kbps"], line["up_max_kbps"]), (61234, 12001))
        self.assertIsInstance(line["down_kbps"], int)
        self.assertEqual((line["down_snr_db"], line["up_snr_db"]), (9.3, 7.1))
        self.assertEqual((line["down_atten_db"], line["up_atten_db"]), (15.2, 0.0))
        self.assertEqual(line["modulation"], "VDSL2")

    def test_keys_case_insensitive(self):
        obj = {k.upper(): v for k, v in CFG.items()}
        line = self.tp_dsl(obj)
        self.assertEqual(line["down_kbps"], 52000)
        self.assertEqual(line["down_snr_db"], 9.3)
        line = self.tp_dsl({k.lower(): v for k, v in CFG.items()})
        self.assertEqual(line["up_atten_db"], 0.0)
        self.assertEqual(line["status"], "Up")

    def test_numeric_values_as_numbers(self):
        line = self.tp_dsl({"downstreamCurrRate": 40000, "downstreamNoiseMargin": 65})
        self.assertEqual(line["down_kbps"], 40000)
        self.assertEqual(line["down_snr_db"], 6.5)
        self.assertIsNone(line["up_kbps"])

    def test_snr_rounded_one_decimal(self):
        line = self.tp_dsl({"downstreamNoiseMargin": "123", "upstreamNoiseMargin": "-25"})
        self.assertEqual(line["down_snr_db"], 12.3)
        self.assertEqual(line["up_snr_db"], -2.5)

    def test_out_of_range_and_bad_values_none(self):
        line = self.tp_dsl({"status": "Up", "downstreamCurrRate": "-1", "upstreamCurrRate": "10000001",
                            "downstreamMaxRate": "abc", "upstreamMaxRate": "",
                            "downstreamNoiseMargin": "701", "upstreamNoiseMargin": "-101",
                            "downstreamAttenuation": "-5", "upstreamAttenuation": "1201"})
        for k in ("down_kbps", "up_kbps", "down_max_kbps", "up_max_kbps", "down_snr_db", "up_snr_db",
                  "down_atten_db", "up_atten_db"):
            self.assertIsNone(line[k], k)
        self.assertEqual(line["status"], "Up")

    def test_range_limits_kept(self):
        line = self.tp_dsl({"downstreamCurrRate": "10000000", "upstreamCurrRate": "0",
                            "downstreamNoiseMargin": "700", "upstreamNoiseMargin": "-100",
                            "downstreamAttenuation": "1200", "upstreamAttenuation": "0"})
        self.assertEqual((line["down_kbps"], line["up_kbps"]), (10_000_000, 0))
        self.assertEqual((line["down_snr_db"], line["up_snr_db"]), (70.0, -10.0))
        self.assertEqual((line["down_atten_db"], line["up_atten_db"]), (120.0, 0.0))

    def test_status_cleaned_and_capped(self):
        line = self.tp_dsl({"status": "Up" + chr(7) + chr(10) + "x" * 100, "modulationType": "V" * 50})
        self.assertNotRegex(line["status"], r"[\x00-\x1f]")
        self.assertLessEqual(len(line["status"]), 40)
        self.assertTrue(line["status"].startswith("Upx"), line["status"])
        self.assertLessEqual(len(line["modulation"]), 20)

    def test_nothing_reported_is_none(self):
        for obj in (None, "Up", [], 5, {}, {"status": "", "downstreamCurrRate": ""},
                    {"unrelated": "1"}, {"downstreamCurrRate": "abc"}):
            self.assertIsNone(self.tp_dsl(obj), obj)


# ------------------------------------------------------------------ FR-002 tp_dsl_stats
class TpDslStatsTest(unittest.TestCase):
    def stats(self, obj):
        return need(self, drivers, "tp_dsl_stats")(obj)

    def test_counters(self):
        s = self.stats(dict(STATS))
        self.assertEqual(s, {"crc_down": 17, "crc_up": 4, "fec_down": 1203, "fec_up": 88})

    def test_case_insensitive_and_bad(self):
        s = self.stats({"crcerrors": "3", "ATUCCRCERRORS": "-2", "FECErrors": "x"})
        self.assertEqual(set(s), STATS_KEYS)
        self.assertEqual(s["crc_down"], 3)
        self.assertIsNone(s["crc_up"], "negative counter")
        self.assertIsNone(s["fec_down"], "non-numeric counter")
        self.assertIsNone(s["fec_up"], "missing counter")

    def test_not_a_dict(self):
        for obj in (None, "x", [], 3):
            self.assertIsNone(self.stats(obj), obj)


# ------------------------------------------------------------------ FR-002 / FR-009 mr_dsl
class FakeActItem:
    GET, SET, ADD, DEL, GL, GS = 1, 2, 3, 4, 5, 6

    def __init__(self, type, oid, stack="0,0,0,0,0,0", pstack="0,0,0,0,0,0", attrs=None):
        self.type, self.oid, self.stack, self.pstack, self.attrs = type, oid, stack, pstack, attrs


class FakeDslClient:
    """A TP-Link MR/VR client answering WAN_DSL_INTF_CFG / WAN_DSL_INTF_STATS_TOTAL in the raw MR format.
    fail = set of oids whose read raises; empty = set of oids that return no entry."""
    ActItem = FakeActItem

    def __init__(self, cfg=None, stats=None, fail=(), empty=()):
        self.cfg = dict(CFG if cfg is None else cfg)
        self.stats = dict(STATS if stats is None else stats)
        self.fail, self.empty = set(fail), set(empty)
        self.acts = []

    def req_act(self, acts):
        acts = list(acts)
        self.acts.extend(acts)
        lines = []
        for i, a in enumerate(acts):
            if a.oid in self.fail:
                raise RuntimeError(f"fake read failure for {a.oid}")
            if a.oid in self.empty:
                continue
            if a.type == FakeActItem.GET and a.oid == "WAN_DSL_INTF_CFG":
                lines.append(f"[1,0,0,0,0,0]{i}")
                lines += [f"{k}={v}" for k, v in self.cfg.items()]
            elif a.type == FakeActItem.GET and a.oid == "WAN_DSL_INTF_STATS_TOTAL":
                lines.append(f"[1,0,0,0,0,0]{i}")
                lines += [f"{k}={v}" for k, v in self.stats.items()]
        lines.append("[error]0")
        raw = "\n".join(lines) + "\n"
        return raw, {}


class MrDslTest(unittest.TestCase):
    def mr_dsl(self, client):
        return need(self, drivers, "mr_dsl")(client)

    def test_merged_line(self):
        c = FakeDslClient()
        line = self.mr_dsl(c)
        self.assertIsInstance(line, dict)
        self.assertTrue(LINE_KEYS | STATS_KEYS <= set(line), set(line))
        self.assertEqual(line["down_kbps"], 52000)
        self.assertEqual(line["down_snr_db"], 9.3)
        self.assertEqual(line["modulation"], "VDSL2")
        self.assertEqual((line["crc_down"], line["crc_up"], line["fec_down"], line["fec_up"]), (17, 4, 1203, 88))

    def test_get_only(self):
        c = FakeDslClient()
        self.mr_dsl(c)
        self.assertTrue(c.acts, "no read made")
        self.assertEqual({a.type for a in c.acts}, {FakeActItem.GET}, "only GET (FR-009: never write to the router)")
        self.assertEqual({a.oid for a in c.acts}, {"WAN_DSL_INTF_CFG", "WAN_DSL_INTF_STATS_TOTAL"})

    def test_cfg_failure_is_none(self):
        self.assertIsNone(self.mr_dsl(FakeDslClient(fail={"WAN_DSL_INTF_CFG"})))
        self.assertIsNone(self.mr_dsl(FakeDslClient(empty={"WAN_DSL_INTF_CFG"})))
        self.assertIsNone(self.mr_dsl(FakeDslClient(cfg={"unrelated": "1"})))

    def test_stats_failure_keeps_line(self):
        for c in (FakeDslClient(fail={"WAN_DSL_INTF_STATS_TOTAL"}), FakeDslClient(empty={"WAN_DSL_INTF_STATS_TOTAL"})):
            line = self.mr_dsl(c)
            self.assertIsInstance(line, dict)
            self.assertEqual(line["down_kbps"], 52000)
            for k in STATS_KEYS:
                self.assertIsNone(line.get(k), k)
            self.assertEqual({a.type for a in c.acts}, {FakeActItem.GET})


# ------------------------------------------------------------------ FR-003 / FR-008 drivers
class DriverLineTest(unittest.TestCase):
    def test_router_reader_line_default_none(self):
        cls = support.REAL["RouterReader"]
        r = cls({"router_host": "http://192.168.0.1", "router_username": "admin"}, "made-up-pw")
        self.assertTrue(hasattr(r, "line"), "RouterReader.line missing")
        self.assertIsNone(r.line)

    def test_fake_router_reports_vdsl2(self):
        fr = netmon.FakeRouter()
        fr.read()
        line = getattr(fr, "line", None)
        self.assertIsInstance(line, dict, "FakeRouter.read() must set .line")
        self.assertEqual(line.get("status"), "Up")
        self.assertIn("VDSL2", str(line.get("modulation")))
        self.assertGreater(line["up_kbps"], 0)
        self.assertGreater(line["down_kbps"], line["up_kbps"])
        self.assertTrue(3 <= line["down_snr_db"] <= 20, line["down_snr_db"])


# ------------------------------------------------------------------ FR-004 table and prune
class DslTableTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()

    def tearDown(self):
        support.close_monitor(self.mon)

    def test_columns(self):
        cols = {r["name"] for r in self.mon.db.q("PRAGMA table_info(dsl)")}
        self.assertTrue(DSL_COLUMNS <= cols, f"dsl table columns: {sorted(cols)}")

    def test_prune(self):
        require_dsl_table(self, self.mon.db)
        t = time.time()
        self.mon.db.x("INSERT INTO dsl(ts, up, down_kbps) VALUES(?,?,?)", (t - 40 * 86400, 1, 50000))
        self.mon.db.x("INSERT INTO dsl(ts, up, down_kbps) VALUES(?,?,?)", (t - 3600, 1, 51000))
        self.mon.db.prune(30)
        self.assertEqual([r["down_kbps"] for r in self.mon.db.q("SELECT down_kbps FROM dsl")], [51000])


# ------------------------------------------------------------------ FR-005 / FR-008 dsl_is_up
class DslIsUpTest(unittest.TestCase):
    def is_up(self, line):
        return need(self, netmon, "dsl_is_up")(line)

    def test_up_states(self):
        for s in ("Up", "up", " UP ", "Showtime", "connected"):
            self.assertIs(self.is_up({"status": s, "down_kbps": None}), True, s)
        self.assertIs(self.is_up({"status": "", "down_kbps": 40000}), True)
        self.assertIs(self.is_up({"down_kbps": 40000}), True)

    def test_down_states(self):
        for s in ("Down", "NoSignal", "Initializing"):
            self.assertIs(self.is_up({"status": s, "down_kbps": 40000}), False, s)
        self.assertIs(self.is_up({"status": "", "down_kbps": 0}), False)
        self.assertIs(self.is_up(None), False)


# ------------------------------------------------------------------ FR-005 _handle_dsl
def line(up=True, down=50000, upk=10000, snr=9.0):
    return {"status": "Up" if up else "Down", "down_kbps": down if up else None, "up_kbps": upk if up else None,
            "down_max_kbps": 60000, "up_max_kbps": 12000, "down_snr_db": snr if up else None,
            "up_snr_db": 7.0 if up else None, "down_atten_db": 15.2, "up_atten_db": 0.0, "modulation": "VDSL2",
            "crc_down": 1, "crc_up": 2, "fec_down": 3, "fec_up": 4}


def noon_today():
    return datetime.now().replace(hour=12, minute=0, second=0, microsecond=0).timestamp()


class HandleDslTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))
        self.t = time.time() - 3 * 3600

    def tearDown(self):
        support.close_monitor(self.mon)

    def handle(self, ln, t):
        need(self, self.mon, "_handle_dsl")(ln, t)

    def events(self):
        return [e["message"] for e in self.mon.db.q("SELECT message FROM events WHERE kind='dsl' ORDER BY rowid")]

    def rows(self):
        return self.mon.db.q("SELECT * FROM dsl ORDER BY ts")

    def test_default_config(self):
        self.assertIs(netstore.DEFAULT_CONFIG.get("notify_dsl"), True)

    def test_none_writes_nothing(self):
        self.handle(None, self.t)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.events(), [])
        self.assertEqual(self.notes, [])

    def test_first_reading_row_and_state_no_event(self):
        self.handle(line(), self.t)
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["up"], rows[0]["down_kbps"], rows[0]["up_kbps"]), (1, 50000, 10000))
        self.assertEqual((rows[0]["down_snr"], rows[0]["down_atten"], rows[0]["crc_down"]), (9.0, 15.2, 1))
        self.assertIsNotNone(self.mon.db.kv_get("dsl_state"), "kv dsl_state not written")
        self.assertEqual(self.events(), [])
        self.assertEqual(self.notes, [])

    def test_first_reading_down_no_event(self):
        self.handle(line(up=False), self.t)
        self.assertEqual(self.events(), [])
        self.assertEqual(self.notes, [])
        self.assertEqual(self.rows()[0]["up"], 0)

    def test_drop_and_back(self):
        self.handle(line(), self.t)
        self.handle(line(up=False), self.t + 60)
        ev = self.events()
        self.assertEqual(len(ev), 1, ev)
        self.assertTrue(ev[0].startswith("DSL line dropped"), ev)
        self.assertEqual(len(self.notes), 1)
        self.handle(line(up=False), self.t + 120)
        self.assertEqual(len(self.events()), 1, "no repeat while still down")
        self.handle(line(), self.t + 60 + 600)
        ev = self.events()
        self.assertEqual(len(ev), 2, ev)
        self.assertTrue(ev[1].startswith("DSL line back up"), ev)
        self.assertRegex(ev[1], r"\b10\s*min", "minutes down")
        self.assertEqual(len(self.notes), 2)
        self.assertEqual(len(self.rows()), 4)

    def test_resync(self):
        self.handle(line(down=50000), self.t)
        self.handle(line(down=56000), self.t + 60)          # +12 %
        ev = self.events()
        self.assertEqual(len(ev), 1, ev)
        self.assertTrue(ev[0].startswith("DSL line resynced"), ev)
        self.assertEqual(self.notes, [], "a resync is recorded, not notified")
        self.handle(line(down=58000), self.t + 120)         # +3.6 % from 56000
        self.handle(line(down=53000), self.t + 180)         # -8.6 % from 58000
        self.assertEqual(len(self.events()), 1, self.events())
        self.handle(line(down=45000), self.t + 240)         # -15 % from 53000
        self.assertEqual(len(self.events()), 2, self.events())
        self.assertEqual(self.notes, [])

    def test_small_change_no_event(self):
        self.handle(line(down=50000), self.t)
        self.handle(line(down=54000), self.t + 60)          # +8 %
        self.assertEqual(self.events(), [])

    def test_low_snr_once_per_day(self):
        t = noon_today()
        self.handle(line(snr=9.0), t)
        self.handle(line(snr=5.2), t + 60)
        ev = [e for e in self.events() if "noise margin" in e.lower()]
        self.assertEqual(len(ev), 1, self.events())
        self.assertEqual(len(self.notes), 1)
        self.handle(line(snr=4.8), t + 600)
        self.handle(line(snr=5.0), t + 1200)
        self.assertEqual(len([e for e in self.events() if "noise margin" in e.lower()]), 1, "once per day")
        self.assertEqual(len(self.notes), 1)
        tomorrow = (datetime.fromtimestamp(t) + timedelta(days=1)).timestamp()
        self.handle(line(snr=5.0), tomorrow)
        self.assertEqual(len([e for e in self.events() if "noise margin" in e.lower()]), 2, "again the next day")

    def test_snr_at_limit_no_event(self):
        self.handle(line(snr=6.0), self.t)
        self.handle(line(snr=6.0), self.t + 60)
        self.assertEqual([e for e in self.events() if "noise margin" in e.lower()], [])

    def test_notify_off_still_records(self):
        self.mon.cfg["notify_dsl"] = False
        t = noon_today()
        self.handle(line(), t)
        self.handle(line(up=False), t + 60)
        self.handle(line(), t + 400)
        self.handle(line(snr=4.0), t + 460)
        ev = self.events()
        self.assertTrue(any(e.startswith("DSL line dropped") for e in ev), ev)
        self.assertTrue(any(e.startswith("DSL line back up") for e in ev), ev)
        self.assertTrue(any("noise margin" in e.lower() for e in ev), ev)
        self.assertEqual(self.notes, [])


# ------------------------------------------------------------------ FR-006 dsl_view
class DslViewTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()
        self.addCleanup(support.close_monitor, self.mon)
        require_dsl_table(self, self.mon.db)

    def view(self, hours):
        return need(self, netmon, "dsl_view")(self.mon.db, self.mon, hours)

    def add(self, ts, up, down=50000):
        self.mon.db.x("INSERT INTO dsl(ts, up, down_kbps, up_kbps, down_snr, up_snr, down_atten, up_atten, crc_down,"
                      " crc_up) VALUES(?,?,?,?,?,?,?,?,?,?)", (ts, up, down, 10000, 9.0, 7.0, 15.2, 0.0, 1, 2))

    def ev(self, ts, msg, kind="dsl"):
        self.mon.db.x("INSERT INTO events VALUES(?,?,?,?)", (ts, kind, None, msg))

    def test_empty(self):
        v = self.view(24)
        self.assertTrue({"current", "rows", "uptime_pct", "drops", "resyncs", "since"} <= set(v), v)
        self.assertEqual(v["rows"], [])
        self.assertIsNone(v["uptime_pct"])
        self.assertEqual((v["drops"], v["resyncs"]), (0, 0))

    def test_rows_uptime_and_counts(self):
        t = time.time()
        self.add(t - 30 * 3600, 0)                      # outside 24 h
        self.add(t - 600, 1, 52000)
        self.add(t - 3 * 3600, 1, 50000)
        self.add(t - 2 * 3600, 0, None)
        self.ev(t - 2 * 3600, "DSL line dropped (made-up)")
        self.ev(t - 1800, "DSL line dropped (made-up)")
        self.ev(t - 1700, "DSL line back up at 50.0/10.0 Mbps after 5 min")
        self.ev(t - 900, "DSL line resynced: 50.0 → 52.0 Mbps down")
        self.ev(t - 30 * 3600, "DSL line dropped (old)")
        self.ev(t - 100, "DSL line dropped (not a dsl event)", kind="mesh")
        v = self.view(24)
        self.assertEqual([r["down_kbps"] for r in v["rows"]], [50000, None, 52000], "window, oldest first")
        ts = [r["ts"] for r in v["rows"]]
        self.assertEqual(ts, sorted(ts))
        for r in v["rows"]:
            self.assertTrue({"ts", "up", "down_kbps", "up_kbps", "down_snr", "up_snr", "down_atten"} <= set(r), r)
        u = v["uptime_pct"]                     # a share of 2 rows up out of 3: 0..1 fraction or 0..100 percent
        self.assertTrue(0.66 <= u <= 0.67 or 66.0 <= u <= 67.0, u)
        self.assertEqual(v["drops"], 2)
        self.assertEqual(v["resyncs"], 1)

    def test_hours_clamped(self):
        t = time.time()
        self.add(t - 2 * 3600, 1)
        self.add(t - 700 * 3600, 1)
        self.add(t - 800 * 3600, 1)
        self.assertEqual(len(self.view(0)["rows"]), 0, "0 h -> 1 h")
        self.assertEqual(len(self.view(-5)["rows"]), 0)
        self.assertEqual(len(self.view(100000)["rows"]), 2, "100000 h -> 720 h")


# ------------------------------------------------------------------ FR-005 / FR-006 demo + API
class DslApiTest(support.DemoStateMixin, unittest.TestCase):
    def test_demo_poll_reports_line(self):
        support.wait_next_poll(self.mon)
        self.assertIsInstance(self.mon.status.get("dsl"), dict, "status['dsl'] in demo")

    def test_api_dsl(self):
        status, body = support.get("/api/dsl?hours=24")
        self.assertEqual(status, 200, body)
        self.assertIsInstance(body, dict, body)
        self.assertTrue({"current", "rows", "uptime_pct", "drops", "resyncs", "since"} <= set(body), body)

    def test_api_dsl_bad_hours(self):
        for q in ("abc", "-5", "0", "99999", ""):
            status, body = support.get(f"/api/dsl?hours={q}")
            self.assertEqual(status, 200, (q, body))
            self.assertIn("rows", body, q)

    def test_api_dsl_needs_token(self):
        status, _ = support.get("/api/dsl?hours=24", token=False)
        self.assertEqual(status, 403)
        status, _ = support.get("/api/dsl?hours=24", token="wrong-token")
        self.assertEqual(status, 403)

    def test_api_dsl_blocked_while_locked(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/dsl?hours=24")
        self.assertEqual(status, 423)

    def test_settings_notify_dsl(self):
        status, s = support.get("/api/settings")
        self.assertEqual(status, 200)
        self.assertIn("notify_dsl", s)
        self.assertIs(s["notify_dsl"], True)
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1", "notify_dsl": False})
        self.assertTrue(res.get("ok"), res)
        self.assertIs(self.mon.cfg.get("notify_dsl"), False)
        status, s = support.get("/api/settings")
        self.assertIs(s.get("notify_dsl"), False)


# ------------------------------------------------------------------ FR-007 dashboard
class DslDashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            cls.html = f.read()

    def test_api_and_elements(self):
        self.assertIn("/api/dsl", self.html)
        for i in ("ov-dsl", "dslc", "s-ndsl"):
            self.assertRegex(self.html, r"""['"]""" + re.escape(i) + r"""['"]""", i)
        self.assertIn("notify_dsl", self.html)

    def test_activity_icon_and_kind(self):
        icon = re.search(r"const EV_ICON\s*=\s*\{[^}]*\}", self.html)
        kind = re.search(r"const EV_KIND\s*=\s*\{[^}]*\}", self.html)
        self.assertIsNotNone(icon)
        self.assertIsNotNone(kind)
        self.assertRegex(icon.group(0), r"\bdsl\s*:")
        self.assertRegex(kind.group(0), r"\bdsl\s*:")

    def test_attenuation_shown(self):
        self.assertRegex(self.html, r"(?i)atten")
        self.assertRegex(self.html, r"down_atten_db|up_atten_db")

    def test_innerhtml_only_cleared(self):
        for m in re.finditer(r"innerHTML\s*(\+?=)\s*([^;,)]*)", self.html):
            self.assertEqual(m.group(1), "=", m.group(0))
            self.assertIn(m.group(2).strip(), ('""', "''"), m.group(0))


if __name__ == "__main__":
    unittest.main()
