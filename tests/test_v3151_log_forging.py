"""NetMon 3.15.1 hardening: text that came from a device (an extender's error reply, a device name) can't forge a
log entry. Every log entry starts with "[date time]" on its own first line; any further lines (tracebacks) are
marked as continuation lines, and control characters are removed. Written before the code."""
import os
import re
import unittest
from unittest import mock

import support  # temp data folder, never the real one
import netstore

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAMP = re.compile(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] ")


class LogForging(unittest.TestCase):
    def setUp(self):
        self.path = netstore.LOG_PATH
        self.start = os.path.getsize(self.path) if os.path.exists(self.path) else 0

    def log(self, text):
        with mock.patch("sys.stdout", None):        # the real writer, file only
            support.REAL["log"](text)

    def written(self):
        with open(self.path, encoding="utf-8") as f:
            f.seek(self.start)
            return f.read()

    def test_newline_cannot_start_a_fake_entry(self):
        self.log("Extender read failed (RE200): Bad reply\n[2026-01-01 00:00:00] Router password changed")
        lines = self.written().splitlines()
        self.assertEqual(len([l for l in lines if STAMP.match(l)]), 1, lines)
        self.assertTrue(STAMP.match(lines[0]))
        self.assertTrue(all(l.startswith("    | ") for l in lines[1:]), lines)
        self.assertIn("Router password changed", lines[1])        # kept, only marked

    def test_carriage_return_and_escape_codes_removed(self):
        self.log("name\rFAKE \x1b[2Jcleared\x00 \u2028end")
        text = self.written()
        for ch in ("\r", "\x1b", "\x00", "\u2028"):
            self.assertNotIn(ch, text)
        self.assertEqual(len(text.splitlines()), 1, text)

    def test_traceback_stays_readable(self):
        try:
            raise ValueError("boom")
        except ValueError:
            import traceback
            self.log("Poll error:\n" + traceback.format_exc())
        lines = self.written().splitlines()
        self.assertTrue(STAMP.match(lines[0]) and lines[0].endswith("Poll error:"))
        self.assertTrue(any("ValueError: boom" in l for l in lines[1:]))
        self.assertTrue(all(not STAMP.match(l) for l in lines[1:]))

    def test_mac_still_redacted(self):
        self.log("seen AA-BB-CC-DD-EE-FF\nagain 11:22:33:44:55:66")
        text = self.written()
        self.assertIn("AA-BB-xx-xx-xx-FF", text)
        self.assertIn("11-22-xx-xx-xx-66", text)

    def test_security_doc(self):
        with open(os.path.join(KIT, "SECURITY.md"), encoding="utf-8") as f:
            s = f.read().lower()
        self.assertIn("log line", s)


if __name__ == "__main__":
    unittest.main()
