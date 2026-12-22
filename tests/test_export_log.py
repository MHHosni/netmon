"""3.10.0 US1 (T002): export the Activity log as CSV or JSON into EXPORT_DIR (specs/008-block-extenders-log).

Covers FR-001, FR-002, US1-1..5, the "no events" edge case and SC-001 (no formula executes). EXPORT_DIR always
points at a temp folder (tests/support.py), never the user's Downloads folder."""
import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
HEADER = ["Time", "Kind", "Device", "MAC", "Message"]
NAME_RE = r"^NetMon-activity-\d{8}-\d{6}\.%s$"
TV = "AA-BB-CC-DD-EE-01"
PHONE = "AA-BB-CC-DD-EE-02"


def local(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def same_dir(a, b):
    return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


class _ExportBase(unittest.TestCase):
    """An isolated monitor/database and a fresh, not-yet-created export folder per test."""

    def setUp(self):
        self.assertTrue(hasattr(netmon, "export_log"), "netmon.export_log is not implemented yet")
        self.mon = support.make_monitor()
        self.db = self.mon.db
        self.db.x("DELETE FROM events")
        self.root = tempfile.mkdtemp(prefix="export-", dir=support.TMP_DIR)
        self.out = os.path.join(self.root, "Downloads")           # does not exist yet: export must create it
        p = mock.patch.object(netmon, "EXPORT_DIR", self.out, create=True)
        p.start()
        self.addCleanup(p.stop)
        self.t = time.time()

    def tearDown(self):
        support.close_monitor(self.mon)
        shutil.rmtree(self.root, ignore_errors=True)

    def add_event(self, age, kind, message, mac=None):
        ts = self.t - age
        self.db.x("INSERT INTO events VALUES(?,?,?,?)", (ts, kind, mac, message))
        return ts

    def add_device(self, mac, name="", hostname=""):
        self.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) VALUES(?,?,?,?,?,?,?,0)",
                  (mac, name, hostname, "192.168.0.50", "WIFI", self.t, self.t))

    def export(self, fmt="csv", days=7):
        return netmon.export_log(self.db, self.mon, fmt, days)

    def files(self):
        return sorted(os.listdir(self.out)) if os.path.isdir(self.out) else []

    def read_csv(self, path):
        with open(path, "rb") as f:
            raw = f.read()
        return raw, list(csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline="")))


class CsvSafeTest(unittest.TestCase):
    """FR-001 / US1-4: csv_safe defuses spreadsheet formulas."""

    def setUp(self):
        self.assertTrue(hasattr(netmon, "csv_safe"), "netmon.csv_safe is not implemented yet")

    def test_formula_prefixes_are_defused(self):
        for v in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx", '=HYPERLINK("http://x","y")', "-5"):
            with self.subTest(v=v):
                self.assertEqual(netmon.csv_safe(v), "'" + v)

    def test_plain_values_unchanged(self):
        for v, want in (("Phone came online", "Phone came online"), ("a=b", "a=b"), ("192.168.0.2", "192.168.0.2"),
                        (5, "5"), ("", ""), (None, "")):
            with self.subTest(v=v):
                self.assertEqual(netmon.csv_safe(v), want)


class ExportCsvTest(_ExportBase):
    def test_csv_file_columns_bom_and_newest_first(self):
        """US1-1: file name, location, BOM, header, local time, device label, newest first."""
        self.add_device(TV, name="Living room TV")
        old = self.add_event(3 * 3600, "online", "Living room TV came online", TV)
        new = self.add_event(60, "new_device", "New device joined: phone", PHONE)
        mid = self.add_event(1800, "internet_down", "Internet connection is down")
        res = self.export("csv", 7)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("rows"), 3, res)
        self.assertTrue(res.get("message"), res)
        path = res["path"]
        self.assertTrue(same_dir(os.path.dirname(path), self.out), path)
        self.assertRegex(os.path.basename(path), NAME_RE % "csv")
        self.assertEqual(self.files(), [os.path.basename(path)])
        raw, rows = self.read_csv(path)
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "CSV must be UTF-8 with BOM")
        self.assertEqual(rows[0], HEADER)
        self.assertEqual(rows[1:], [
            [local(new), "new_device", "", PHONE, "New device joined: phone"],
            [local(mid), "internet_down", "", "", "Internet connection is down"],
            [local(old), "online", "Living room TV", TV, "Living room TV came online"],
        ])

    def test_device_column_uses_label(self):
        """Device = label_of(devices row): name, else hostname, else the MAC."""
        self.add_device(TV, hostname="lg-tv")
        self.add_event(10, "online", "x", TV)
        _, rows = self.read_csv(self.export()["path"])
        self.assertEqual(rows[1][2], "lg-tv")

    def test_formula_cells_are_defused(self):
        """US1-4 / SC-001: every cell goes through csv_safe, including device names (attacker-controlled)."""
        self.add_device(TV, name="@evil")
        self.add_event(10, "new_device", '=HYPERLINK("http://evil","click")', TV)
        self.add_event(20, "security", "+cmd|' /C calc'!A0")
        self.add_event(30, "security", "-2+3")
        self.add_event(40, "security", "\tTabbed")
        self.add_event(50, "security", "\rReturn")
        _, rows = self.read_csv(self.export()["path"])
        msgs = [r[4] for r in rows[1:]]
        self.assertEqual(msgs, ["'=HYPERLINK(\"http://evil\",\"click\")", "'+cmd|' /C calc'!A0", "'-2+3",
                                "'\tTabbed", "'\rReturn"])
        self.assertEqual(rows[1][2], "'@evil")
        for r in rows[1:]:
            for cell in r:
                self.assertFalse(cell[:1] in ("=", "+", "-", "@", "\t", "\r"), r)

    def test_empty_log_gives_header_only(self):
        res = self.export("csv", 7)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("rows"), 0)
        _, rows = self.read_csv(res["path"])
        self.assertEqual(rows, [HEADER])


class ExportRangeTest(_ExportBase):
    """US1-1 / US1-3: days filters by age; 0 means all."""

    def setUp(self):
        super().setUp()
        self.add_event(86400, "online", "one day")
        self.add_event(8 * 86400, "online", "eight days")
        self.add_event(40 * 86400, "online", "forty days")
        self.add_event(400 * 86400, "online", "four hundred days")

    def msgs(self, days):
        res = self.export("csv", days)
        self.assertIs(res.get("ok"), True, res)
        _, rows = self.read_csv(res["path"])
        self.assertEqual(res["rows"], len(rows) - 1)
        return [r[4] for r in rows[1:]]

    def test_days_filter(self):
        self.assertEqual(self.msgs(7), ["one day"])
        self.assertEqual(self.msgs(30), ["one day", "eight days"])
        self.assertEqual(self.msgs(365), ["one day", "eight days", "forty days"])

    def test_all(self):
        self.assertEqual(self.msgs(0), ["one day", "eight days", "forty days", "four hundred days"])


class ExportJsonTest(_ExportBase):
    def test_json_shape(self):
        """US1-2: exported_at, version, days, events[time, ts, kind, device, mac, message], newest first."""
        self.add_device(TV, name="Living room TV")
        a = self.add_event(100, "online", "Living room TV came online", TV)
        b = self.add_event(10, "security", "Settings changed")
        res = self.export("json", 30)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("rows"), 2)
        self.assertRegex(os.path.basename(res["path"]), NAME_RE % "json")
        self.assertTrue(same_dir(os.path.dirname(res["path"]), self.out))
        with open(res["path"], encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(set(doc), {"exported_at", "version", "days", "events", "extenders"})   # extenders: 3.15.0
        self.assertEqual(doc["version"], netmon.VERSION)
        self.assertEqual(doc["days"], 30)
        self.assertIsInstance(doc["exported_at"], str)
        self.assertEqual(len(doc["events"]), 2)
        for e in doc["events"]:
            self.assertEqual(set(e), {"time", "ts", "kind", "device", "mac", "message"})
        e0, e1 = doc["events"]
        self.assertEqual((e0["kind"], e0["message"], e0["time"]), ("security", "Settings changed", local(b)))
        self.assertAlmostEqual(e0["ts"], b, places=3)
        self.assertEqual((e1["device"], e1["mac"], e1["time"]), ("Living room TV", TV, local(a)))

    def test_json_empty(self):
        res = self.export("json", 0)
        self.assertIs(res.get("ok"), True, res)
        with open(res["path"], encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["events"], [])
        self.assertEqual(doc["days"], 0)


class ExportValidationTest(_ExportBase):
    """FR-001: fmt must be csv/json and days an int 0..365; a refusal writes no file."""

    def test_bad_format(self):
        for fmt in ("xml", "CSV ", "", None, "../csv", "csv/../x"):
            with self.subTest(fmt=fmt):
                res = self.export(fmt, 7)
                self.assertIs(res.get("ok"), False, res)
                self.assertTrue(res.get("message"), res)
        self.assertEqual(self.files(), [])

    def test_bad_days(self):
        for days in (-1, 366, 10 ** 6, "7", 7.5, None):
            with self.subTest(days=days):
                res = self.export("csv", days)
                self.assertIs(res.get("ok"), False, res)
                self.assertTrue(res.get("message"), res)
        self.assertEqual(self.files(), [])

    def test_boundaries_accepted(self):
        for days in (0, 1, 365):
            with self.subTest(days=days):
                self.assertIs(self.export("csv", days).get("ok"), True)


class ExportApiTest(support.DemoStateMixin, unittest.TestCase):
    """FR-002 / US1-5: POST /api/export_log is SENSITIVE, validates, records a security event, writes only to
    EXPORT_DIR."""

    def setUp(self):
        super().setUp()
        self.out = os.path.join(tempfile.mkdtemp(prefix="export-api-", dir=support.TMP_DIR), "Downloads")
        netmon.EXPORT_DIR = self.out              # restored by DemoStateMixin.tearDown

    def files(self):
        return sorted(os.listdir(self.out)) if os.path.isdir(self.out) else []

    def test_export_ok_and_security_event(self):
        before = len(self.security_events())
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7})
        self.assertEqual(status, 200, res)
        self.assertIs(res.get("ok"), True, res)
        self.assertTrue(same_dir(os.path.dirname(res["path"]), self.out), res)
        self.assertEqual(self.files(), [os.path.basename(res["path"])])
        self.assertTrue(os.path.isfile(res["path"]))
        evs = self.security_events()
        self.assertEqual(len(evs), before + 1, evs[-3:])
        self.assertEqual(evs[-1]["message"], f"Activity log exported ({res['rows']} entries)")

    def test_export_json_ok(self):
        status, res = support.post("/api/export_log", {"format": "json", "days": 0})
        self.assertEqual(status, 200, res)
        self.assertIs(res.get("ok"), True, res)
        self.assertTrue(res["path"].endswith(".json"), res)

    def test_bad_input_400(self):
        for body in ({"format": "xml", "days": 7}, {"format": "csv", "days": 366}, {"format": "csv", "days": -1},
                     {"format": "csv", "days": "7"}, {"days": 7}):
            with self.subTest(body=body):
                status, res = support.post("/api/export_log", body)
                self.assertEqual(status, 400, res)
                self.assertIsNot(res.get("ok"), True, res)
        self.assertEqual(self.files(), [])

    def test_needs_pin_when_set(self):
        self.set_pin()
        self.guard.elevated_until = 0
        before = len(self.security_events())
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7})
        self.assertEqual(status, 403, res)
        self.assertIs(res.get("need_pin"), True, res)
        self.assertEqual(self.files(), [])
        self.assertEqual(len(self.security_events()), before)

    def test_allowed_after_recent_pin(self):
        self.set_pin()
        self.guard.elevated_until = time.time() + 60
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7})
        self.assertEqual(status, 200, res)
        self.assertIs(res.get("ok"), True, res)

    def test_needs_token(self):
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7}, token=False)
        self.assertEqual(status, 403, res)
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7}, token="wrong")
        self.assertEqual(status, 403, res)
        self.assertEqual(self.files(), [])

    def test_locked_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        status, res = support.post("/api/export_log", {"format": "csv", "days": 7})
        self.assertEqual(status, 423, res)
        self.assertEqual(self.files(), [])

    def test_default_export_dir_is_downloads(self):
        """The shipped default is the user's Downloads folder (contracts.md); tests never write there."""
        import importlib.util
        spec = importlib.util.find_spec("netmon")
        src = open(spec.origin, encoding="utf-8").read()
        self.assertRegex(src, r'(?m)^EXPORT_DIR\s*=.*home\(\).*Downloads')


if __name__ == "__main__":
    unittest.main()
