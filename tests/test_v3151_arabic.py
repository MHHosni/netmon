"""NetMon 3.15.1: every new visible text is translated to Arabic by the dashboard's T() under Node.js."""
import json
import unittest

import support  # noqa: F401
from test_v3142_arabic import ARABIC, NODE, read, run_core

NEW = ["Busiest now", "This PC's Wi-Fi", "Connected by cable", "The Wi-Fi adapter isn't connected to a network.",
       "channel", "link", "Good signal", "Fair signal", "Weak signal", "Busy", "Active", "Quiet", "pkt/s",
       "Weak Wi-Fi signal: move this PC closer to the router or an extender, or use a cable. Speeds will be lower "
       "and the connection may drop.",
       "Fair Wi-Fi signal: fine for browsing; video calls and large downloads may slow down.",
       "Estimated from the router's packet counts (it doesn't report data per device). The real speed can be much lower.",
       "Meanwhile the Speed column shows how busy each Wi-Fi device is, from the router's packet counts."]


@unittest.skipUnless(NODE, "Node.js is not installed")
class Arabic3151(unittest.TestCase):
    def test_new_text(self):
        html = read("dashboard.html")
        calls = ["T(%s)" % json.dumps(s) for s in NEW]
        ar, en = run_core(html, "ar", calls), run_core(html, "en", calls)
        self.assertEqual([s for s, a in zip(NEW, ar) if not ARABIC.search(str(a))], [])
        self.assertEqual(en, NEW)

    def test_server_hints_match(self):
        import netmon
        for h in netmon.PC_WIFI_HINTS.values():
            if h:
                self.assertIn(h, NEW)


if __name__ == "__main__":
    unittest.main()
