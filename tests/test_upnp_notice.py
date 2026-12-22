"""NetMon 3.14.2 (spec 015): notify once when the router's UPnP stays off, and recognise the ASUS TUF-AX3000 V2."""
import os
import re
import unittest

import support
import netmon
import netstore  # noqa: E402
import drivers

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TITLE = "Turn on UPnP in your router"


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


class UpnpHelp(unittest.TestCase):                                   # FR-003
    def test_brand_specific(self):
        texts = {t: netmon.upnp_help(t) for t in ("tplink", "asus", "mikrotik", "huawei_hg", "huawei", "zte",
                                                   "universal", "auto", None)}
        for t, s in texts.items():
            with self.subTest(t=t):
                self.assertIn("UPnP", s)
                self.assertIn("Private networks", s)
        self.assertIn("TP-Link", texts["tplink"])
        self.assertIn("ASUS", texts["asus"])
        self.assertIn("MikroTik", texts["mikrotik"])
        self.assertIn("Huawei", texts["huawei_hg"])
        self.assertEqual(len({texts["tplink"], texts["asus"], texts["mikrotik"], texts["universal"]}), 4)


class UpnpWatch(unittest.TestCase):                                  # FR-001, FR-002
    def setUp(self):
        self.mon = support.make_monitor(demo=False)
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))

    def tearDown(self):
        support.close_monitor(self.mon)

    def events(self):
        return [r for r in self.mon.db.q("SELECT kind, message FROM events") if "UPnP" in r["message"]]

    def test_waits_five_minutes(self):
        t0 = 1_000_000
        self.mon._upnp_watch(False, t0)
        self.mon._upnp_watch(False, t0 + netmon.UPNP_NOTICE_AFTER - 1)
        self.assertEqual(self.notes, [])
        self.mon._upnp_watch(False, t0 + netmon.UPNP_NOTICE_AFTER)
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(self.notes[0][0], TITLE)
        self.assertIn("UPnP", self.notes[0][1])
        self.assertEqual(len(self.events()), 1)

    def test_only_once(self):
        t0 = 1_000_000
        for dt in (0, 300, 600, 3600, 86400):
            self.mon._upnp_watch(False, t0 + dt)
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(len(self.events()), 1)

    def test_success_resets_timer(self):
        t0 = 1_000_000
        self.mon._upnp_watch(False, t0)
        self.mon._upnp_watch(True, t0 + 200)
        self.mon._upnp_watch(False, t0 + 250)
        self.mon._upnp_watch(False, t0 + 400)                  # only 150 s since it failed again
        self.assertEqual(self.notes, [])

    def test_again_after_seven_days(self):
        t0 = 1_000_000
        self.mon._upnp_watch(False, t0)
        self.mon._upnp_watch(False, t0 + 300)
        later = t0 + 300 + netmon.UPNP_RENOTIFY
        self.mon._upnp_watch(False, later)
        self.assertEqual(len(self.notes), 2)

    def test_remembered_across_restart(self):
        t0 = 1_000_000
        self.mon._upnp_watch(False, t0)
        self.mon._upnp_watch(False, t0 + 300)
        self.mon.upnp_bad_since = None                         # as after a restart
        self.mon._upnp_watch(False, t0 + 1000)
        self.mon._upnp_watch(False, t0 + 1400)
        self.assertEqual(len(self.notes), 1)

    def test_setting_off_logs_but_no_notification(self):     # FR-005
        self.mon.cfg["notify_upnp"] = False
        self.mon._upnp_watch(False, 1_000_000)
        self.mon._upnp_watch(False, 1_000_300)
        self.assertEqual(self.notes, [])
        self.assertEqual(len(self.events()), 1)

    def test_help_follows_router_type(self):
        self.mon.cfg["router_type"] = "asus"
        self.mon._upnp_watch(False, 1_000_000)
        self.mon._upnp_watch(False, 1_000_300)
        self.assertIn("ASUS", self.notes[0][1])

    def test_status_has_help(self):                          # FR-004
        self.mon.cfg["router_type"] = "mikrotik"
        self.assertIn("MikroTik", self.mon.upnp_help_text())


class SettingsAndUi(unittest.TestCase):                               # FR-004, FR-005, FR-006
    @classmethod
    def setUpClass(cls):
        cls.html = read("dashboard.html")
        cls.pyw = read("NetMon.pyw")

    def test_default_on(self):
        self.assertIs(netstore.DEFAULT_CONFIG.get("notify_upnp"), True)

    def test_settings_checkbox(self):
        self.assertIn('id="s-nupnp"', self.html)
        self.assertIn("notify_upnp:$(\"s-nupnp\").checked", self.html)
        self.assertIn('$("s-nupnp").checked=s.notify_upnp!==false', self.html)

    def test_saved_with_settings(self):
        src = read("netmon.py") + read("webapi.py")   # 3.14.3 split
        m = re.search(r'for k in \(("notify_new_device".*?)\):', src, re.S)
        self.assertIn('"notify_upnp"', m.group(1))
        self.assertIn('"notify_upnp": c.get("notify_upnp", True) is not False', src)

    def test_notice_uses_server_help(self):
        line = next(l for l in self.html.splitlines() if "st.wan_ok===false && st.last_poll" in l)
        self.assertIn("st.upnp_help", line)
        self.assertNotIn("Advanced → NAT Forwarding → UPnP) and", line)

    def test_arabic(self):
        self.assertIn(TITLE, netmon.NOTIFY_AR)
        for t in ("tplink", "asus", "mikrotik", "huawei_hg", "huawei", "zte", "universal"):
            with self.subTest(t=t):
                self.assertIn(netmon.upnp_help(t), netmon.NOTIFY_AR)
                self.assertIn(netmon.upnp_help(t).replace('"', '\\"'), self.html)   # I18N.ar has it too
        self.assertIn("Notify me when the router's UPnP is off", self.html.split("const I18N")[1])

    def test_tray_translates_message(self):
        self.assertRegex(self.pyw, r"tray\.notify\(netmon\.t\(.*msg\), netmon\.t\(")


class AsusTuf(unittest.TestCase):                                    # FR-007
    def test_classify_tuf_models(self):
        for info in ({"upnp": "TUF-AX3000_V2"}, {"title": "TUF-AX3000 V2"}, {"upnp": "RT-AX58U"},
                     {"title": "GT-AX6000"}, {"upnp": "ZenWiFi AX XT8"}):
            with self.subTest(info=info):
                r = drivers.classify(info)
                self.assertEqual(r["type"], "asus")
                self.assertEqual(r["vendor"], "ASUS")

    def test_detect_captures_tuf_model(self):
        self.assertRegex(read("netmon.py"), r"\(\?:ZXHN\|HG\|Archer\|RT-\|GT-\|TUF-")

    def test_readme_lists_tuf(self):
        row = next(l for l in read("README.md").splitlines() if l.startswith("| **ASUS**"))
        self.assertIn("TUF-AX3000 V2", row)
        self.assertIn("(experimental)", row)


if __name__ == "__main__":
    unittest.main()
