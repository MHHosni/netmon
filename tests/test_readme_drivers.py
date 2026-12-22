"""README must say which router drivers are untested on real hardware (3.14.1)."""
import os
import re
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ReadmeDriverStatus(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(KIT, "README.md"), encoding="utf-8") as f:
            self.text = f.read()

    def test_untested_drivers_marked_experimental(self):
        for name in ("ASUS", "MikroTik", "Huawei 4G/5G routers", "ZTE 4G/5G routers", "Huawei DSL routers"):
            row = re.search(r"^\| \*\*" + re.escape(name) + r"\*\*[^\n]*$", self.text, re.M)
            self.assertIsNotNone(row, name)
            self.assertIn("(experimental)", row.group(0), name)

    def test_tested_hardware_named(self):
        self.assertIn("Tested on real hardware:", self.text)
        self.assertIn("Archer VR600", self.text)

    def test_tplink_not_marked_experimental(self):
        row = re.search(r"^\| \*\*TP-Link / Mercusys\*\*[^\n]*$", self.text, re.M)
        self.assertNotIn("(experimental)", row.group(0))


if __name__ == "__main__":
    unittest.main()
