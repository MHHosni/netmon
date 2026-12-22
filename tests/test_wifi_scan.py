"""3.8.0 Wi-Fi channel scanner: reading the scan, recognising the user's own access points, scoring channels,
the monitor and API around it, and the dashboard card. Nothing here runs netsh: the module-level runner is the
recording stub from tests/support.py, and tests that need output pass canned text."""
import os
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
import netprobe  # noqa: E402
import wifiscan  # noqa: E402

EN = """
Interface name : WiFi
There are 3 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 34:60:f9:5e:71:0b
         Signal             : 90%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6
         Bss Load:
             Connected Stations:        3
             Channel Utilization:        48 (18 %)
             Medium Available Capacity: 31250
         Basic rates (Mbps) : 1 2 5.5 11
    BSSID 2                 : 34:60:f9:5e:71:0c
         Signal             : 70%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 44
         Basic rates (Mbps) : 6 12 24

SSID 2 : Neighbour<script>alert(1)</script>-with-a-very-long-network-name
    Network type            : Infrastructure
    BSSID 1                 : aa:bb:cc:00:11:22
         Signal             : 60%
         Band               : 2.4 GHz
         Channel            : 1

SSID 3 :
    Network type            : Infrastructure
    BSSID 1                 : aa:bb:cc:00:11:33
         Signal             : 40%
         Radio type         : 802.11ax
         Channel            : 37
         Band               : 6 GHz
"""

FR = """
Nom de l'interface : Wi-Fi
SSID 1 : Voisin
    Type de réseau          : Infrastructure
    BSSID 1                 : 10:20:30:40:50:60
         Signal             : 55%
         Type de radio      : 802.11ac
         Bande              : 5 GHz
         Canal              : 149
         Charge BSS :
             Stations connectées :      7
             Utilisation du canal :     51 (20 %)
"""

NO_ADAPTER = "There is no wireless interface on the system.\r\n"
LOCATION = ("Network shell commands need location permission to access WLAN information. Turn on Location services "
            "on the Location page in Privacy & security settings.\r\n\r\nHere is the URI for the Location page in "
            "the Settings app:\r\nms-settings:privacy-location\r\n")
NONE_VISIBLE = "\r\nInterface name : WiFi\r\nThere are 0 networks currently visible.\r\n"


def ap(ch, signal, band=None, bssid="aa:bb:cc:00:00:01", ssid="n", util=None):
    band = band or ("2.4" if ch <= 14 else "5")
    return {"ssid": ssid, "bssid": netmon.norm_mac(bssid), "band": band, "channel": ch, "signal": signal, "util": util}


# three strong neighbours in every DFS block, so DFS channels are never "clearly better"
DFS_BUSY = [{"ssid": "d", "bssid": f"AA-00-00-03-{c:02X}-01", "band": "5", "channel": c, "signal": 90, "util": None}
            for c in (52, 56, 60, 100, 104, 108, 116, 120, 124, 132, 136, 140)]


def never_own(mac):
    return False


class Result:
    def __init__(self, out, code=0):
        self.returncode, self.stdout, self.stderr = code, out, b""


class Runner:
    def __init__(self, out=b"", code=0, exc=None):
        self.out, self.code, self.exc, self.calls = out, code, exc, []

    def __call__(self, args, **kw):
        self.calls.append((list(args), kw))
        if self.exc:
            raise self.exc
        return Result(self.out, self.code)


# ------------------------------------------------------------------ reading
class ParseTest(unittest.TestCase):
    def test_english_sample(self):
        status, aps = wifiscan.read_scan(0, EN)
        self.assertEqual(status, "ok")
        self.assertEqual(len(aps), 4)
        a = aps[0]
        self.assertEqual((a["ssid"], a["bssid"], a["band"], a["channel"], a["signal"], a["util"]),
                         ("HomeNet", "34-60-F9-5E-71-0B", "2.4", 6, 90, 18))
        self.assertEqual((aps[1]["band"], aps[1]["channel"], aps[1]["util"]), ("5", 44, None))
        self.assertEqual(aps[3]["band"], "6")
        self.assertEqual(aps[3]["ssid"], "")              # hidden network

    def test_deeper_numbers_are_not_the_channel(self):
        status, aps = wifiscan.read_scan(0, FR)
        self.assertEqual(status, "ok")
        self.assertEqual((aps[0]["channel"], aps[0]["signal"], aps[0]["band"], aps[0]["util"]), (149, 55, "5", 20))

    def test_translated_labels(self):
        self.assertEqual(wifiscan.read_scan(0, FR)[1][0]["ssid"], "Voisin")

    def test_names_are_plain_and_capped(self):
        name = wifiscan.read_scan(0, EN)[1][2]["ssid"]
        self.assertLessEqual(len(name), 32)
        self.assertTrue(name.startswith("Neighbour<script>"))   # kept as text; the page shows it via textContent
        bad = "SSID 1 : a\x07b\x1bc\n    BSSID 1 : 10:20:30:40:50:61\n         Signal : 50%\n         Channel : 3\n"
        self.assertEqual(wifiscan.read_scan(0, bad)[1][0]["ssid"], "abc")

    def test_band_from_channel_when_missing(self):
        text = "SSID 1 : x\n    BSSID 1 : 10:20:30:40:50:61\n         Signal : 50%\n         Channel : 11\n"
        self.assertEqual(wifiscan.read_scan(0, text)[1][0]["band"], "2.4")

    def test_invalid_values_dropped(self):
        text = ("SSID 1 : x\n    BSSID 1 : 10:20:30:40:50:61\n         Signal : 150%\n         Channel : 6\n"
                "    BSSID 2 : 10:20:30:40:50:62\n         Signal : 50%\n         Channel : 0\n"
                "    BSSID 3 : 10:20:30:40:50:63\n         Signal : 50%\n         Channel : 300\n"
                "    BSSID 4 : 10:20:30:40:50:64\n         Signal : 50%\n         Channel : 6\n")
        aps = wifiscan.read_scan(0, text)[1]
        self.assertEqual([a["bssid"] for a in aps], ["10-20-30-40-50-64"])

    def test_decode(self):
        self.assertEqual(wifiscan.decode("Café".encode("utf-8")), "Café")
        self.assertIsInstance(wifiscan.decode(b"\x82\xff abc"), str)


class FailureTest(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(wifiscan.read_scan(1, NO_ADAPTER)[0], "no_adapter")
        self.assertEqual(wifiscan.read_scan(1, LOCATION)[0], "location_denied")
        self.assertEqual(wifiscan.read_scan(0, NONE_VISIBLE)[0], "none_visible")
        self.assertEqual(wifiscan.read_scan(0, "SSID 1 : x\n    gibberish\n")[0], "unreadable")
        self.assertEqual(wifiscan.read_scan(0, "")[0], "unreadable")

    def test_every_kind_has_a_message(self):
        for k in ("no_adapter", "location_denied", "none_visible", "unreadable", "timeout", "error", "wait", "busy"):
            self.assertTrue(wifiscan.MESSAGES[k], k)
        self.assertIn("Location", wifiscan.MESSAGES["location_denied"])


class OwnMatchTest(unittest.TestCase):
    def test_related_addresses(self):
        ref = "34-60-F9-5E-71-0A"
        for mac in ("34-60-F9-5E-71-0A", "34-60-F9-5E-71-0B", "36-60-F9-5E-71-0A", "36-60-F9-5E-71-0F"):
            self.assertTrue(wifiscan.own_match(mac, ref), mac)
        for mac in ("34-60-F9-5E-72-0A", "AA-60-F9-5E-71-0A", "", "junk"):
            self.assertFalse(wifiscan.own_match(mac, ref), mac)


# ------------------------------------------------------------------ scoring
class ScoreTest(unittest.TestCase):
    def test_24_recommends_least_crowded_and_excludes_own(self):
        aps = [ap(6, 80, bssid=f"aa:00:00:00:00:{i:02x}") for i in range(5)]
        aps += [ap(11, 70, bssid=f"aa:00:00:00:01:{i:02x}") for i in range(3)]
        aps += [ap(1, 20, bssid="aa:00:00:00:02:01")]
        aps += [ap(6, 95, bssid="34:60:f9:5e:71:0b", ssid="HomeNet")]          # own; on 6
        aps += [ap(1, 99, bssid="34:60:f9:5e:71:0c", ssid="HomeNet")]          # own; must not count against 1
        r = wifiscan.recommend([aps], lambda a: a["ssid"] == "HomeNet")["2.4"]
        self.assertEqual(r["best"], 1)
        self.assertIn(r["current"], (6, 1))
        self.assertEqual(sorted(r["candidates"]), [1, 6, 11])
        self.assertAlmostEqual(r["scores"][1], 0.2, places=3)
        self.assertEqual(r["neighbours"][6], 5)

    def test_overlap_weight(self):
        r = wifiscan.recommend([[ap(3, 100)]], never_own)["2.4"]
        self.assertAlmostEqual(r["scores"][1], 0.6, places=3)     # 2 channels apart: 1 - 2/5
        self.assertAlmostEqual(r["scores"][6], 0.4, places=3)
        self.assertAlmostEqual(r["scores"][11], 0.0, places=3)

    def test_utilisation_adds_weight(self):
        r = wifiscan.recommend([[ap(6, 50, util=100)]], never_own)["2.4"]
        self.assertAlmostEqual(r["scores"][6], 1.0, places=3)

    def test_13_only_when_used_locally(self):
        self.assertNotIn(13, wifiscan.recommend([[ap(6, 50)]], never_own)["2.4"]["candidates"])
        self.assertIn(13, wifiscan.recommend([[ap(13, 50)]], never_own)["2.4"]["candidates"])

    def test_no_change_when_current_is_best(self):
        aps = [ap(6, 80, bssid="aa:00:00:00:00:01"), ap(1, 90, bssid="34:60:f9:5e:71:0b", ssid="HomeNet"),
               ap(11, 60, bssid="aa:00:00:00:00:02")]
        r = wifiscan.recommend([aps], lambda a: a["ssid"] == "HomeNet")["2.4"]
        self.assertEqual((r["best"], r["current"], r["no_change"]), (1, 1, True))

    def test_change_suggested_when_much_better(self):
        aps = [ap(6, 80, bssid=f"aa:00:00:00:00:{i:02x}") for i in range(4)] + [ap(6, 90, ssid="HomeNet")]
        r = wifiscan.recommend([aps], lambda a: a["ssid"] == "HomeNet")["2.4"]
        self.assertEqual(r["current"], 6)
        self.assertNotEqual(r["best"], 6)
        self.assertFalse(r["no_change"])

    def test_current_unknown(self):
        r = wifiscan.recommend([[ap(6, 80)]], never_own)["2.4"]
        self.assertIsNone(r["current"])
        self.assertIn(r["best"], (1, 11))

    def test_5ghz_prefers_non_dfs(self):
        r = wifiscan.recommend([[ap(36, 80), ap(40, 70)]], never_own)["5"]
        self.assertIn(r["best"], (44, 48, 149, 153, 157, 161, 165))
        self.assertFalse(r["best_dfs"])

    def test_5ghz_dfs_only_when_clearly_better(self):
        busy = [ap(c, 50, bssid=f"aa:00:00:00:{c:02x}:01") for c in (36, 40, 44, 48, 149, 153, 157, 161, 165)]
        r = wifiscan.recommend([busy], never_own)["5"]
        self.assertTrue(r["best_dfs"])
        self.assertTrue(52 <= r["best"] <= 144)

    def test_5ghz_scores_whole_80mhz_block(self):
        r = wifiscan.recommend([[ap(40, 80)]], never_own)["5"]
        self.assertAlmostEqual(r["scores"][36], 0.8, places=3)     # same block 36-48
        self.assertAlmostEqual(r["scores"][40], 1.2, places=3)     # block + half again on the same channel
        self.assertAlmostEqual(r["scores"][52], 0.0, places=3)
        self.assertAlmostEqual(r["scores"][149], 0.0, places=3)

    def test_5ghz_blocks(self):
        self.assertEqual(wifiscan.block_of(44), (36, 48))
        self.assertEqual(wifiscan.block_of(60), (52, 64))
        self.assertEqual(wifiscan.block_of(108), (100, 112))
        self.assertEqual(wifiscan.block_of(140), (132, 144))
        self.assertEqual(wifiscan.block_of(157), (149, 161))
        self.assertIsNone(wifiscan.block_of(165))

    def test_5ghz_leaves_crowded_block(self):
        # the user's real scan (2026-12-04): many neighbours on 36, own network on 40, nothing on 100-161
        aps = [ap(36, 46 + i, bssid=f"aa:00:00:00:00:{i:02x}") for i in range(20)]
        aps += [ap(40, 100, bssid="aa:00:00:00:03:01"), ap(48, 44, bssid="aa:00:00:00:03:02"),
                ap(52, 100, bssid="aa:00:00:00:03:03"), ap(56, 100, bssid="aa:00:00:00:03:04"),
                ap(60, 56, bssid="aa:00:00:00:03:05"), ap(64, 46, bssid="aa:00:00:00:03:06")]
        aps += [ap(40, 100, bssid="d8:07:b6:33:4c:69", ssid="mine"), ap(40, 44, bssid="34:60:f9:5e:c4:83", ssid="mine")]
        r = wifiscan.recommend([aps], lambda a: a["ssid"] == "mine")["5"]
        self.assertEqual(r["current"], 40)
        self.assertEqual(r["current_block"], [36, 48])
        self.assertEqual(r["best_block"], [149, 161])
        self.assertNotIn(r["best"], (36, 40, 44, 48))
        self.assertFalse(r["no_change"])
        self.assertEqual(r["near_current"], 22)               # the whole block counts
        self.assertEqual(r["near_best"], 0)
        self.assertEqual((r["second"], r["second_dfs"]), (100, True))

    def test_5ghz_same_block_is_not_an_improvement(self):
        aps = [ap(36, 80, bssid=f"aa:00:00:00:00:{i:02x}") for i in range(3)]
        aps += [ap(c, 60, bssid=f"aa:00:00:01:{c:02x}:01") for c in (149, 153, 157, 161)]
        aps += DFS_BUSY
        aps += [ap(40, 90, ssid="mine")]
        r = wifiscan.recommend([aps], lambda a: a["ssid"] == "mine")["5"]
        self.assertEqual(r["best_block"], [36, 48])
        self.assertIn(r["best"], (40, 44, 48))
        self.assertTrue(r["no_change"])                     # moving within 36-48 isn't worth it
        self.assertIsNone(r["second"])

    def test_5ghz_main_channel_still_matters(self):
        r = wifiscan.recommend([[ap(36, 80), ap(149, 80, bssid="aa:00:00:00:00:09")] + DFS_BUSY], never_own)["5"]
        self.assertIn(r["best"], (153, 157, 161, 40, 44, 48))
        self.assertNotIn(r["best"], (36, 149))

    def test_165_never_suggested(self):
        busy = [ap(c, 90, bssid=f"aa:00:00:00:{c:02x}:01") for c in (36, 52, 100, 116, 132, 149)]
        r = wifiscan.recommend([busy], never_own)["5"]
        self.assertNotIn(165, r["candidates"])
        self.assertNotEqual(r["best"], 165)

    def test_no_second_choice_outside_149_block(self):
        r = wifiscan.recommend([[ap(c, 80, bssid=f"aa:00:00:00:{c:02x}:01") for c in (149, 153, 157, 161)]],
                               never_own)["5"]
        self.assertEqual(r["best_block"], [36, 48])
        self.assertIsNone(r["second"])

    def test_6ghz_listed_only(self):
        r = wifiscan.recommend([[ap(37, 80, band="6")]], never_own)
        self.assertEqual(r["6"]["aps"], 1)
        self.assertNotIn("best", r["6"])

    def test_averages_scans(self):
        crowded1 = [ap(1, 100, bssid=f"aa:00:00:00:00:{i:02x}") for i in range(2)]
        steady6 = [ap(6, 80, bssid="aa:00:00:00:01:01")]
        busy11 = [ap(11, 100, bssid=f"aa:00:00:00:02:{i:02x}") for i in range(3)]
        latest = steady6 + busy11
        self.assertEqual(wifiscan.recommend([latest], never_own)["2.4"]["best"], 1)
        r = wifiscan.recommend([crowded1 + latest, latest], never_own)["2.4"]
        self.assertEqual(r["best"], 6)                    # 1 averages 1.0, 6 stays 0.8
        self.assertEqual(r["scans"], 2)


# ------------------------------------------------------------------ monitor
class MonitorScanTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor()
        self.mon.wifi_demo = False
        self._runner = netprobe.WIFI_RUNNER
        self._arp = netprobe.arp_table

    def tearDown(self):
        netprobe.WIFI_RUNNER = self._runner
        netprobe.arp_table = self._arp
        support.close_monitor(self.mon)

    def test_runs_fixed_command_without_shell_or_window(self):
        r = Runner(EN.encode("utf-8"))
        netprobe.WIFI_RUNNER = r
        res = self.mon.wifi_scan(manual=True)
        self.assertTrue(res["ok"], res)
        args, kw = r.calls[0]
        self.assertEqual(args, [netprobe.sys_exe("netsh"), "wlan", "show", "networks", "mode=bssid"])
        self.assertNotIn("shell", kw)
        self.assertLessEqual(kw.get("timeout", 99), 15)
        self.assertTrue(kw.get("creationflags"))
        self.assertEqual(self.mon.db.q("SELECT COUNT(*) n FROM wifi_aps")[0]["n"], 4)

    def test_rate_limit_and_failure_kept_separately(self):
        netprobe.WIFI_RUNNER = Runner(EN.encode())
        t = 1_000_000.0
        self.assertTrue(self.mon.wifi_scan(manual=True, t=t)["ok"])
        res = self.mon.wifi_scan(manual=True, t=t + 3)
        self.assertEqual((res["ok"], res["status"]), (False, "wait"))
        netprobe.WIFI_RUNNER = Runner(NO_ADAPTER.encode(), 1)
        res = self.mon.wifi_scan(manual=True, t=t + 11)
        self.assertEqual(res["status"], "no_adapter")
        v = netmon.wifi_view(self.mon.db, self.mon)
        self.assertEqual(v["last"]["status"], "no_adapter")
        self.assertEqual(len(v["aps"]), 4)                # previous results stay visible

    def test_one_scan_at_a_time(self):
        self.assertTrue(self.mon.wifi_lock.acquire(blocking=False))
        try:
            self.assertEqual(self.mon.wifi_scan(manual=False)["status"], "busy")
        finally:
            self.mon.wifi_lock.release()

    def test_timeout(self):
        netprobe.WIFI_RUNNER = Runner(exc=subprocess.TimeoutExpired("netsh", 15))
        self.assertEqual(self.mon.wifi_scan(manual=True)["status"], "timeout")
        netprobe.WIFI_RUNNER = Runner(exc=OSError("missing"))
        self.assertEqual(self.mon.wifi_scan(manual=True, t=time.time() + 60)["status"], "error")

    def test_own_from_extenders_router_and_names(self):
        netprobe.WIFI_RUNNER = Runner(EN.encode())
        netprobe.arp_table = lambda: {"192.168.0.1": "AA-BB-CC-00-11-20"}
        self.mon.wifi_scan(manual=True)
        own = {a["bssid"]: a["own"] for a in netmon.wifi_view(self.mon.db, self.mon)["aps"]}
        self.assertTrue(own["34-60-F9-5E-71-0B"])          # derived from extender 34-60-F9-5E-71-0A
        self.assertTrue(own["AA-BB-CC-00-11-22"])          # derived from the router's MAC
        self.mon.cfg["wifi_own_ssids"] = []
        netprobe.arp_table = lambda: {}
        self.assertTrue(self.mon.set_wifi_mine("", True)["ok"] is False)
        self.assertTrue(self.mon.set_wifi_mine("Voisin", True)["ok"])
        self.assertIn("Voisin", self.mon.cfg["wifi_own_ssids"])
        self.assertTrue(self.mon.set_wifi_mine("Voisin", False)["ok"])
        self.assertNotIn("Voisin", self.mon.cfg["wifi_own_ssids"])

    def test_auto_tick(self):
        r = Runner(EN.encode())
        netprobe.WIFI_RUNNER = r
        t = 2_000_000.0
        self.mon.cfg["wifi_auto_scan"] = False
        self.assertFalse(self.mon.wifi_tick(t))
        self.assertEqual(r.calls, [])
        self.mon.cfg["wifi_auto_scan"] = True
        self.assertTrue(self.mon.wifi_tick(t))
        self.assertFalse(self.mon.wifi_tick(t + 1700))
        self.assertTrue(self.mon.wifi_tick(t + 1801))
        self.assertEqual(len(r.calls), 2)

    def test_24h_window_and_prune(self):
        netprobe.WIFI_RUNNER = Runner(EN.encode())
        old = time.time() - 2 * 86400
        self.mon.db.x("INSERT INTO wifi_aps VALUES (?,?,?,?,?,?,?)", (old, "x", "AA-00-00-00-00-09", "2.4", 1, 99, None))
        self.mon.wifi_scan(manual=True)
        v = netmon.wifi_view(self.mon.db, self.mon)
        self.assertEqual(v["bands"]["2.4"]["scans"], 1)
        self.mon.db.prune(1)
        self.assertEqual(self.mon.db.q("SELECT COUNT(*) n FROM wifi_aps WHERE ts < ?", (old + 1,))[0]["n"], 0)

    def test_default_config(self):
        self.assertIs(netstore.DEFAULT_CONFIG["wifi_auto_scan"], False)
        self.assertEqual(netstore.DEFAULT_CONFIG["wifi_own_ssids"], [])


# ------------------------------------------------------------------ API (demo instance)
class WifiApiTest(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.mon.wifi_last_manual = 0
        support.WIFI_CALLS.clear()

    def test_needs_token(self):
        status, _ = support.get("/api/wifi", token=False)
        self.assertIn(status, (401, 403))
        status, _ = support.post("/api/wifi_scan", {}, token=False)
        self.assertIn(status, (401, 403))

    def test_regular_class(self):
        self.set_pin()
        status, res = support.post("/api/wifi_scan", {})
        self.assertEqual(status, 200, res)               # no PIN needed: it changes nothing
        self.assertTrue(res["ok"], res)

    def test_demo_scan_and_view(self):
        status, res = support.post("/api/wifi_scan", {})
        self.assertTrue(res["ok"], res)
        self.assertEqual(support.WIFI_CALLS, [])          # demo never runs netsh
        status, v = support.get("/api/wifi")
        self.assertEqual(status, 200)
        self.assertGreater(len(v["aps"]), 3)
        self.assertTrue(any(a["own"] for a in v["aps"]))
        self.assertIn(v["bands"]["2.4"]["best"], (1, 6, 11, 13))
        self.assertIn("best", v["bands"]["5"])
        self.assertIn("auto", v)

    def test_rate_limited(self):
        support.post("/api/wifi_scan", {})
        status, res = support.post("/api/wifi_scan", {})
        self.assertEqual(status, 429, res)

    def test_mine_validation(self):
        for bad in ({"ssid": "", "on": True}, {"ssid": "x" * 33, "on": True}, {"ssid": 5, "on": True},
                    {"ssid": "ok", "on": "yes"}, {"ssid": "a\x00b", "on": True}):
            status, res = support.post("/api/wifi_mine", bad)
            self.assertEqual(status, 400, bad)
        status, res = support.post("/api/wifi_mine", {"ssid": "My Net", "on": True})
        self.assertEqual(status, 200, res)
        self.assertIn("My Net", self.mon.cfg["wifi_own_ssids"])
        self.mon.cfg["wifi_own_ssids"] = [f"n{i}" for i in range(20)]
        status, res = support.post("/api/wifi_mine", {"ssid": "one more", "on": True})
        self.assertEqual(status, 400, res)

    def test_settings_flag(self):
        status, s = support.get("/api/settings")
        self.assertIn("wifi_auto_scan", s)
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1", "wifi_auto_scan": True})
        self.assertTrue(res.get("ok"), res)
        self.assertIs(self.mon.cfg["wifi_auto_scan"], True)
        support.post("/api/settings", {"router_host": "http://192.168.0.1", "wifi_auto_scan": "yes"})
        self.assertIs(self.mon.cfg["wifi_auto_scan"], False)    # only a real true turns it on


class WifiUiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            cls.html = f.read()

    def test_card_present(self):
        for needle in ("Wi-Fi channels", "/api/wifi", "/api/wifi_scan", "/api/wifi_mine", "Scan now", "s-wifiauto",
                       "wireless settings", "(hidden network)", "DFS"):
            self.assertIn(needle, self.html)
        self.assertNotRegex(self.html, r"innerHTML\s*=\s*(?!\"\")")

    def test_never_offers_to_change_router(self):
        self.assertNotIn("/api/wifi_set", self.html)
        self.assertNotIn("Apply channel", self.html)


class PackagingTest(unittest.TestCase):
    def test_manifest_and_spec(self):
        with open(os.path.join(support.CODE_DIR, "MANIFEST.sha256"), encoding="utf-8") as f:
            self.assertIn("wifiscan.py", f.read())
        with open(os.path.join(support.CODE_DIR, "NetMon.spec"), encoding="utf-8") as f:
            self.assertIn("wifiscan", f.read())

    def test_version(self):
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 15, 1))   # later versions keep it


if __name__ == "__main__":
    unittest.main()
