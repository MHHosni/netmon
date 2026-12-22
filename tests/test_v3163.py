"""NetMon 3.16.3 (spec 024): the "Smart camera" category."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TP = "TP-Link Systems Inc."
MAC = "5C-96-66-2E-B7-19"


def page():
    with open(os.path.join(KIT, "dashboard.html"), encoding="utf-8") as f:
        return f.read()


class SmartCamera(unittest.TestCase):
    def test_cameras_are_recognised(self):                    # FR-2
        for host, vendor in (("C200", TP), ("Tapo_C200_1A2B", ""), ("C320WS", TP), ("TC70", TP), ("Tapo-D230", TP),
                             ("Front-Camera", ""), ("CCTV-1", ""), ("Video-Doorbell", ""), ("Garden-Cam", ""),
                             ("ipcam", ""), ("", "Hangzhou Hikvision Digital Technology Co.,Ltd."),
                             ("", "Reolink Innovation Limited")):
            with self.subTest(host=host, vendor=vendor):
                self.assertEqual(netmon.guess_category(MAC, host, vendor), "smart_camera")
        self.assertEqual(netmon.guess_category(MAC, "ANONYMOUS", TP, name="Garage C320WS"), "smart_camera")

    def test_others_are_not_cameras(self):                    # FR-2
        for host, vendor, want in (("Archer_C200", TP, "other"), ("Archer C1200", TP, "other"), ("C200", "", "other"),
                                   ("Tapo_P100", TP, "other"), ("LG-TV", "", "tv"), ("Campus-PC", "", "pc"),
                                   ("Cameron-iPhone", "", "iphone"), ("Kitchen-Speaker", "", "smart_device")):
            with self.subTest(host=host):
                self.assertEqual(netmon.guess_category(MAC, host, vendor), want)

    def test_users_choice_stays(self):                        # FR-3
        mon = support.make_monitor()
        self.addCleanup(support.close_monitor, mon)
        d = {"mac": MAC, "hostname": "C200", "ip": "192.168.0.50", "category": "smart_device"}
        self.assertEqual(netmon.device_category(d, mon, TP), ("smart_device", False))
        self.assertEqual(netmon.device_category({**d, "category": ""}, mon, TP), ("smart_camera", True))

    def test_dashboard_matches_the_app(self):                 # FR-1
        s = page()
        cat = s[s.index("const CAT = {"):s.index("let dCat")]
        self.assertRegex(cat, r'smart_camera:\["[^"]+","Smart camera"\]')
        self.assertIn('["Cameras",["smart_camera"]]', cat)
        groups = re.findall(r'\["([A-Z][^"]*)",\[([^\]]+)\]\]', cat[cat.index("CAT_GROUPS"):])
        self.assertEqual([(g, re.findall(r'"(\w+)"', k)) for g, k in groups], list(netmon.CATEGORY_GROUPS.items()))
        for word in ("Smart camera", "Cameras"):
            self.assertRegex(s, rf'"{word}":"[\u0600-\u06ff ]+"')

    def test_no_devices_in_a_new_install(self):               # FR-4
        c = netmon.netstore.DEFAULT_CONFIG
        for key in ("mesh_nodes", "family", "wifi_own_ssids"):
            self.assertFalse(c.get(key), f"{key} must be empty in a new install")

    def test_demo_devices_have_made_up_names(self):           # FR-4
        names = {d[2] for d in netmon.FakeRouter.DEVICES}
        self.assertLessEqual(names, {"Anker", "Kids-iPad", "Unknown", "Washing-Machine", "Living-Room", "Study-PC",
                                     "Front-Camera"}, "only made-up names belong here")
        self.assertIn("smart_camera", {netmon.guess_category(m, n, "") for m, _, n in netmon.FakeRouter.DEVICES})

    def test_version(self):
        self.assertEqual(netmon.VERSION, "3.16.3")


if __name__ == "__main__":
    unittest.main()
