"""NetMon 3.15.0 (spec 019, FR-A1/A2): Activity messages, the Mesh tab's run-time lines and the new 3.15.0 text in
Arabic. One sample of every message NetMon writes is run through the dashboard's T() under Node.js and must come
back with Arabic in it. English stays unchanged."""
import json
import re
import unittest

import support  # noqa: F401  (stubs: no hardware is reached)
from test_v3142_arabic import ARABIC, NODE, read, run_core

EVENTS = [
    # system
    "Demo: router restart requested",
    "Router restart requested from NetMon. Internet and Wi-Fi will be back in about 2 minutes; the extenders reconnect by themselves.",
    "NetMon resumed after a 12-minute pause (PC asleep or busy). Nothing was recorded during that time.",
    "The router's UPnP isn't answering, so internet speed and usage can't be shown. TP-Link: open the router's page, go to Advanced → NAT Forwarding → UPnP and turn it on. If Windows asked, allow NetMon on Private networks.",
    "Away from your home network (gateway 10.0.0.1). Router, extender and device checks are paused until you're back.",
    "Back on your home network. Router checks have resumed.",
    "Router readable again",
    "Router not readable",
    # internet
    "Internet connection is down",
    "Internet is back. It was down from 14:05 for 3 min 20 s.",
    # devices
    "Galaxy-S23 came online",
    "Galaxy-S23 went offline",
    "New device joined: Galaxy-S23 (IP 192.168.0.20, MAC AA-BB-CC-00-00-01)",
    "Galaxy-S23 has been offline for more than 30 minutes",
    "Blocked Galaxy-S23 (AA-BB-CC-00-00-01) from NetMon",
    "Unblocked Galaxy-S23 (AA-BB-CC-00-00-01) from NetMon",
    # mesh
    "Demo: restart requested for RE450",
    "Restart requested for RE450 from NetMon. It should reconnect in about 1–2 minutes.",
    "Extender RE450 keeps dropping: 4 drops in the last hour.",
    "Extender RE450 is listed by the router but isn't answering at 192.168.0.120.",
    "Extender RE450 answers at 192.168.0.120 but the router no longer lists it.",
    "Radio of RE450 seen (IP 192.168.0.112, MAC 32-70-F9-5E-71-0A)",
    "Extender RE450 disconnected from the router",
    "Extender RE450 reconnected",
    # DSL and router load
    "DSL line dropped (it was up at 52.3/9.9 Mbps). Router reports: no sync.",
    "DSL line back up at 52.3/9.9 Mbps after 4 min down.",
    "DSL line resynced: 52.3 → 44.2 Mbps down, 9.9 → 9.9 Mbps up.",
    "DSL noise margin low (5.8 dB down, below 6 dB): the line may drop or slow down. Check the phone cable and filters, or ask your provider to check the line.",
    "Router CPU has been at 95% (limit 90%) for 6 minutes.",
    "Router memory back to normal (61%).",
    # security (3.15.0 and before)
    "A different device answers at the router's address 192.168.0.1 (MAC 11-22-33-44-55-66, Example Inc). NetMon didn't log in, so your router password wasn't sent to it. If you have a new router, enter its password in Settings.",
    "New port opened to the internet: TCP 3389 → Study-PC (192.168.0.113:3389), \"Remote Desktop\". Risky: Remote Desktop.",
    "New port opened to the internet: UDP 3074 → Xbox (192.168.0.108:3074), \"Xbox Live\".",
    "Activity log exported (120 entries)",
    "Extender history exported (300 checks)",
    "Settings changed",
    "Settings changed (new router password)",
    "Settings changed (new router password, password for RE450)",
    "Settings changed (password removed for RE450)",
    "Address for RE450 cleared.",
    "Address for RE450 confirmed as 192.168.0.120.",
    "Wrong PIN entered (3 in a row)",
    "Wrong PIN.",
    "Wrong PIN. Too many attempts - PIN entry is blocked for 5 minutes.",
    "NetMon unlocked with the PIN",
    "Start with Windows turned on",
    "Start with Windows turned off",
    "Device AA-BB-CC-00-00-01 and its history were deleted",
    "PIN set up",
    "PIN changed",
    "PIN removed",
    "App lock on, auto-lock after 15 min",
    "App lock off, auto-lock after 15 min",
]

MESH_LINES = [
    "Wi-Fi link: 5 GHz", "RE450 · Wi-Fi link: 2.4 GHz + 5 GHz", "Not confirmed", "scan suggests", "seen at",
    "IP: not confirmed (use Set address)", "Router reports", "Notifications snoozed until 22:30",
    "99.2% answering · 3 drops (1.5/day) · 4.1 ms avg, 12 max", "100% answering · 0 drops (0/day)",
    "Checked at 192.168.0.120", "2 disconnects · connected 6 h 10 min", "1 disconnect · connected 45 min",
    "Share of the time NetMon was running (7 days in this period) that each extender was connected.",
]

NEW_315 = [
    "Your router isn't reporting how much data each device uses, so only this PC is counted. On TP-Link routers turn on Traffic Statistics (Advanced → System Tools → Statistics). NetMon picks the numbers up by itself once the router reports them.",
    "Away from your home network: router, extender and device checks are paused until you're back.",
    "A different device answers at the router's address 192.168.0.1. NetMon didn't log in. If you have a new router, enter its password in Settings.",
    "No internet connections right now.", "Not checked yet.", "No ports are open through UPnP.", "risky",
    "Busiest hours by data: 20:00, 21:00, 9:00", "Last 7 days", "this month", "3 connections", "1 connection",
    "Data used that day", "Checked 5 min ago", "Opens the router itself to the internet (its admin page or another service)",
    "Remote Desktop", "Windows file sharing", "The router's UPnP connection service didn't answer.",
    "Checked a moment ago; try again in a few seconds.",
]


@unittest.skipUnless(NODE, "Node.js is not installed")
class ArabicMessages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read("dashboard.html")

    def check(self, samples):
        calls = ["T(%s)" % json.dumps(s) for s in samples]
        ar = run_core(self.html, "ar", calls)
        en = run_core(self.html, "en", calls)
        missing = [s for s, a in zip(samples, ar) if not ARABIC.search(str(a))]
        self.assertEqual(missing, [], "not translated to Arabic")
        self.assertEqual(en, samples, "English must stay unchanged")
        for s, a in zip(samples, ar):           # names, addresses and numbers survive translation
            for tok in re.findall(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-F]{2}(?:-[0-9A-F]{2}){5}|RE450|Galaxy-S23)\b", s):
                self.assertIn(tok, a, f"{tok!r} lost in {a!r}")

    def test_events(self):                     # FR-A1
        self.check(EVENTS)

    def test_mesh_lines(self):                 # FR-A2
        self.check(MESH_LINES)

    def test_new_315_text(self):               # FR-H1
        self.check(NEW_315)


class EventTemplatesCovered(unittest.TestCase):
    """Every literal event message prefix in the code has a sample above, so a new message can't slip through."""
    def test_samples_cover_code(self):
        src = read("netmon.py") + read("webapi.py")
        starts = set()
        for m in re.finditer(r'\.event\(\s*"[a-z_]+"\s*,\s*f?"([^"{]{6,})', src):
            starts.add(m.group(1)[:18])
        for m in re.finditer(r'msg = \(?f?"([A-Z][^"{]{6,})', src):
            starts.add(m.group(1)[:18])
        text = "\n".join(EVENTS)
        missing = sorted(s for s in starts if s not in text and not s.startswith("M-SEARCH"))
        self.assertEqual(missing, [], "event messages without an Arabic sample")


if __name__ == "__main__":
    unittest.main()
