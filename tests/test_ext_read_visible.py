"""3.10.3: the extender reading option and the extender password are visible in Settings (not inside the
collapsed "Notifications & more" section), and the Mesh tab offers a shortcut when reading is off."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon


class VisibleOptionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def details_blocks(self):
        return re.findall(r"<details>.*?</details>", self.html, re.S)

    def test_option_and_password_not_in_collapsed_section(self):
        for ident in ('id="s-extread"', 'id="s-epass"'):
            self.assertIn(ident, self.html)
            for block in self.details_blocks():
                self.assertNotIn(ident, block, f"{ident} is hidden in a collapsed section")

    def test_mesh_extenders_group_in_settings(self):
        start = self.html.index('id="s-login"')
        end = self.html.index("<details>", start)
        part = self.html[start:end]
        self.assertIn("Mesh extenders", part)
        self.assertIn('id="s-extread"', part)
        self.assertIn('id="s-epass"', part)

    def test_mesh_tab_shortcut_when_off(self):
        self.assertRegex(self.html, r"(?m)^function readOffLine\(")
        body = self.html[self.html.index("function readOffLine("):]
        body = body[:body.index("\nfunction ", 1)]
        self.assertIn("S.ext_read", body)
        self.assertIn("openSettings", body)
        self.assertIn("confirmed_ip", body, "no hint when reading is on but the address isn't confirmed")
        self.assertIn("readOffLine(", self.html[self.html.index("function renderMesh("):])


class SummaryFlagTest(unittest.TestCase):
    def test_summary_reports_ext_read(self):
        for value in (False, True):
            mon = support.make_monitor()
            try:
                mon.cfg["ext_read"] = value
                s = netmon.summary(mon.db, mon)
                self.assertIs(s["ext_read"], value)
            finally:
                getattr(mon, "close", lambda: None)()


if __name__ == "__main__":
    unittest.main()
