"""3.14.0 device categories (specs/013-v3140-release, FR-006).

CategoryListTest    FR-006: CATEGORIES keys and order, CATEGORY_GROUPS exactly as the spec.
GuessCategoryTest   FR-006: guess_category keyword / maker rules (a table of realistic cases), flags, determinism.
MigrationTest       FR-006: a 3.13.0 database (devices without category/owner) gets the columns when opened.
SummaryCategoryTest FR-006: summary() gives router/extender to the router's address and configured extenders.
DeviceCategoryApiTest FR-006: /api/device accepts a key or "" and refuses anything else (400); /api/summary
                    devices carry category (effective) and category_auto.
"""
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

EXPECTED_KEYS = ["pc", "console", "tv", "extender", "router", "iphone", "android_phone", "tablet", "apple_watch",
                 "android_watch", "washer", "air_purifier", "fridge", "smart_camera", "smart_device", "other"]
EXPECTED_GROUPS = [("Computers", ["pc"]), ("Gaming", ["console"]), ("TV", ["tv"]), ("Network", ["extender", "router"]),
                   ("Phones", ["iphone", "android_phone"]), ("Tablets", ["tablet"]),
                   ("Watches", ["apple_watch", "android_watch"]),
                   ("Cameras", ["smart_camera"]),
                   ("Smart home", ["washer", "air_purifier", "fridge", "smart_device"]), ("Other", ["other"])]

APPLE = "Apple, Inc."
SAMSUNG = "Samsung Electronics Co.,Ltd"
SONY = "Sony Corporation"
LG = "LG Electronics"
GOOGLE = "Google, Inc."
XIAOMI = "Beijing Xiaomi Mobile Software Co., Ltd"

# (hostname, vendor, expected) - name "" and no flags unless said otherwise
CASES = [
    ("iPhone-of-Sara", APPLE, "iphone"),
    ("Saras-iPhone", APPLE, "iphone"),
    ("iPhone", "", "iphone"),
    ("iPad", APPLE, "tablet"),
    ("Kids-iPad", APPLE, "tablet"),
    ("Galaxy-Tab-S8", SAMSUNG, "tablet"),
    ("Apple-Watch", APPLE, "apple_watch"),
    ("Saras-Watch", APPLE, "apple_watch"),
    ("Galaxy-Watch5", SAMSUNG, "android_watch"),
    ("PS5-123", "Sony Interactive Entertainment Inc.", "console"),
    ("PS4", "Sony Interactive Entertainment Inc.", "console"),
    ("XboxOne", "Microsoft Corporation", "console"),
    ("Nintendo-Switch", "Nintendo Co.,Ltd", "console"),
    ("PlayStation-5", "", "console"),
    ("LGwebOSTV", LG, "tv"),
    ("BRAVIA-4K", SONY, "tv"),
    ("Chromecast", GOOGLE, "tv"),
    ("Roku-Ultra", "Roku, Inc.", "tv"),
    ("FireTV-Stick", "Amazon Technologies Inc.", "tv"),
    ("SHIELD", "NVIDIA Corporation", "tv"),
    ("Samsung-QLED-TV", SAMSUNG, "tv"),
    ("LG-Washer", LG, "washer"),
    ("Bosch-Washing-Machine", "BSH Hausgeraete GmbH", "washer"),
    ("Xiaomi-Air-Purifier-4", XIAOMI, "air_purifier"),
    ("Samsung-Refrigerator", SAMSUNG, "fridge"),
    ("Smart-Fridge", "", "fridge"),
    ("Galaxy-S23", SAMSUNG, "android_phone"),
    ("Pixel-7", GOOGLE, "android_phone"),
    ("Redmi-Note-12", XIAOMI, "android_phone"),
    ("android-3f2a9c1b77d04e21", "", "android_phone"),
    ("MacBook-Pro", APPLE, "pc"),
    ("iMac", APPLE, "pc"),
    ("DESKTOP-AB12CD", "Intel Corporate", "pc"),
    ("LAPTOP-9XK2QZ", "", "pc"),
    ("", "Dell Inc.", "pc"),
    ("", "Micro-Star INTL CO., LTD.", "pc"),
    ("", "LENOVO", "pc"),
    ("ESP_3A1B2C", "Espressif Inc.", "smart_device"),
    ("", "Tuya Smart Inc.", "smart_device"),
    ("", "Shenzhen Broadlink Technology Co.,Ltd", "smart_device"),
    ("", "", "other"),
    ("Unknown", "", "other"),
    ("", "Private address (no maker info)", "other"),
    ("XR-1180", "", "other"),
]
MAC = "5C-96-66-2E-B7-19"


class CategoryListTest(unittest.TestCase):
    def test_categories_order(self):                          # FR-006
        self.assertTrue(hasattr(netmon, "CATEGORIES"), "netmon.CATEGORIES is missing (FR-006)")
        self.assertEqual(list(netmon.CATEGORIES), EXPECTED_KEYS)

    def test_category_groups(self):                           # FR-006
        self.assertTrue(hasattr(netmon, "CATEGORY_GROUPS"), "netmon.CATEGORY_GROUPS is missing (FR-006)")
        g = netmon.CATEGORY_GROUPS
        pairs = list(g.items()) if isinstance(g, dict) else [tuple(x) for x in g]
        self.assertEqual([(name, list(keys)) for name, keys in pairs], EXPECTED_GROUPS)

    def test_groups_cover_every_key_once(self):
        self.assertTrue(hasattr(netmon, "CATEGORY_GROUPS"), "netmon.CATEGORY_GROUPS is missing (FR-006)")
        g = netmon.CATEGORY_GROUPS
        pairs = list(g.items()) if isinstance(g, dict) else [tuple(x) for x in g]
        keys = [k for _, ks in pairs for k in ks]
        self.assertEqual(sorted(keys), sorted(EXPECTED_KEYS))


class GuessCategoryTest(unittest.TestCase):
    def guess(self, *a, **k):
        self.assertTrue(hasattr(netmon, "guess_category"), "netmon.guess_category is missing (FR-006)")
        return netmon.guess_category(*a, **k)

    def test_table(self):                                     # FR-006: keyword and maker rules
        self.assertGreaterEqual(len(CASES), 30)
        wrong = []
        for host, vendor, want in CASES:
            got = self.guess(MAC, host, vendor)
            if got != want:
                wrong.append(f"{host!r} / {vendor!r}: got {got!r}, expected {want!r}")
        self.assertEqual(wrong, [], "\n" + "\n".join(wrong))

    def test_user_name_counts(self):                          # name is part of the text the rules read
        self.assertEqual(self.guess(MAC, "", "", name="Living Room TV"), "tv")
        self.assertEqual(self.guess(MAC, "Unknown", "", name="Sara's iPhone"), "iphone")

    def test_router_flag(self):
        self.assertEqual(self.guess(MAC, "Archer", "TP-LINK TECHNOLOGIES CO.,LTD.", is_router=True), "router")
        self.assertEqual(self.guess(MAC, "iPhone", APPLE, is_router=True), "router", "the flag wins over keywords")

    def test_extender_flag(self):
        self.assertEqual(self.guess(MAC, "RE450", "TP-LINK TECHNOLOGIES CO.,LTD.", is_extender=True), "extender")
        self.assertEqual(self.guess(MAC, "Galaxy-S23", SAMSUNG, is_extender=True), "extender")

    def test_case_insensitive(self):
        self.assertEqual(self.guess(MAC, "IPHONE-OF-SARA", ""), "iphone")
        self.assertEqual(self.guess(MAC, "chromecast", ""), "tv")

    def test_missing_values(self):                            # hostnames can be NULL in the database
        self.assertEqual(self.guess(MAC, None, None), "other")
        self.assertEqual(self.guess("", "", ""), "other")

    def test_always_a_known_key(self):
        for host in ("", "x", "Living-Room", "My_Smart_Laundry_open", "Anker", "<script>alert(1)</script>",
                     "a" * 300, "هاتف"):
            with self.subTest(host=host):
                self.assertIn(self.guess(MAC, host, ""), EXPECTED_KEYS)

    def test_deterministic(self):
        first = [self.guess(MAC, h, v) for h, v, _ in CASES]
        for _ in range(3):
            self.assertEqual([self.guess(MAC, h, v) for h, v, _ in CASES], first)


OLD_DEVICES = """CREATE TABLE devices (
  mac TEXT PRIMARY KEY, name TEXT, hostname TEXT, ip TEXT, conn TEXT,
  first_seen REAL, last_seen REAL, online INTEGER DEFAULT 0,
  trusted INTEGER DEFAULT 0, watch INTEGER DEFAULT 0, offline_alerted INTEGER DEFAULT 0
)"""


class MigrationTest(unittest.TestCase):                       # FR-006: DB adds missing columns
    def test_old_database_gets_category_and_owner(self):
        path = os.path.join(support.TMP_DIR, "v313-schema.db")
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(path + ext):
                os.remove(path + ext)
        c = sqlite3.connect(path)
        c.execute(OLD_DEVICES)
        c.execute("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                  "VALUES('AA-BB-CC-00-11-22','Mine','host','192.168.0.50','WIFI',1,2,0)")
        c.commit()
        c.close()
        db = netmon.DB(path)
        try:
            cols = {r["name"] for r in db.q("PRAGMA table_info(devices)")}
            self.assertIn("category", cols, "devices.category was not added to an existing database")
            self.assertIn("owner", cols, "devices.owner was not added to an existing database")
            row = db.q("SELECT * FROM devices WHERE mac='AA-BB-CC-00-11-22'")
            self.assertEqual(len(row), 1, "existing rows must survive the upgrade")
            self.assertEqual(row[0]["name"], "Mine")
            self.assertIn(row[0]["category"], ("", None), "an upgraded row is 'automatic'")
            self.assertIn(row[0]["owner"], ("", None), "an upgraded row has no owner")
        finally:
            db.conn.close()
        db2 = netmon.DB(path)                                 # opening again must not fail (columns exist)
        db2.conn.close()


class SummaryCategoryTest(unittest.TestCase):                 # FR-006: router address / extenders always
    def test_router_and_extender_rows(self):
        mon = support.make_monitor()
        self.addCleanup(support.close_monitor, mon)
        t = netmon.now()
        ext = support.DEFAULT_MESH_NODES[1]["mac"]            # RE200
        for mac, host, ip in (("00-31-92-AA-BB-01", "iPhone", "192.168.0.1"), (ext, "Galaxy-S23", "192.168.0.109"),
                              ("7C-2A-CA-6A-0F-44", "Kids-iPad", "192.168.0.106")):
            mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                     "VALUES(?,?,?,?,?,?,?,1)", (mac, "", host, ip, "WIFI", t, t))
        devs = {d["mac"]: d for d in netmon.summary(mon.db, mon)["devices"]}
        for d in devs.values():
            self.assertIn("category", d, "summary devices carry category (FR-006)")
        self.assertEqual(devs["00-31-92-AA-BB-01"]["category"], "router", "the router's address is the router")
        self.assertEqual(devs[ext]["category"], "extender", "a configured extender is an extender")
        self.assertEqual(devs["7C-2A-CA-6A-0F-44"]["category"], "tablet")
        for d in devs.values():
            self.assertIs(d["category_auto"], True)
        mon.db.x("UPDATE devices SET category='pc' WHERE mac=?", ("00-31-92-AA-BB-01",))
        d = {d["mac"]: d for d in netmon.summary(mon.db, mon)["devices"]}["00-31-92-AA-BB-01"]
        self.assertEqual(d["category"], "pc", "the user's choice wins")
        self.assertIs(d["category_auto"], False)


ANKER = "7C-E9-13-3D-11-A1"          # always listed by FakeRouter


class DeviceCategoryApiTest(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        support.wait_for(lambda: self.mon.db.q("SELECT 1 FROM devices WHERE mac=?", (ANKER,)), 30, "demo devices")
        self.addCleanup(self._reset)

    def _reset(self):
        try:
            self.mon.db.x("UPDATE devices SET category='' WHERE mac=?", (ANKER,))
        except Exception:
            pass

    def summary_dev(self, mac):
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        d = next(d for d in s["devices"] if d["mac"] == mac)
        self.assertIn("category", d, "summary devices carry category (FR-006)")
        return d

    def test_summary_devices_carry_category(self):            # FR-006
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        self.assertTrue(s["devices"])
        for d in s["devices"]:
            with self.subTest(mac=d["mac"]):
                self.assertIn("category", d)
                self.assertIn(d["category"], EXPECTED_KEYS)
                self.assertIsInstance(d.get("category_auto"), bool)

    def test_set_category_then_automatic(self):              # FR-006: key, then "" = automatic
        status, res = support.post("/api/device", {"mac": ANKER, "category": "tv"})
        self.assertEqual(status, 200, res)
        d = self.summary_dev(ANKER)
        self.assertEqual(d["category"], "tv")
        self.assertIs(d["category_auto"], False)
        status, res = support.post("/api/device", {"mac": ANKER, "category": ""})
        self.assertEqual(status, 200, res)
        d = self.summary_dev(ANKER)
        self.assertIs(d["category_auto"], True)
        self.assertEqual(d["category"], netmon.guess_category(ANKER, d.get("hostname") or "", d.get("vendor") or "",
                                                              name=d.get("name") or ""))

    def test_every_key_accepted(self):
        for key in EXPECTED_KEYS:
            with self.subTest(key=key):
                status, res = support.post("/api/device", {"mac": ANKER, "category": key})
                self.assertEqual(status, 200, res)

    def test_unknown_category_refused(self):                  # FR-006: anything else -> 400
        support.post("/api/device", {"mac": ANKER, "category": "pc"})
        for bad in ("toaster", "PC", " pc", "pc ", 5, None, ["tv"], {"k": "tv"}, "x" * 500):
            with self.subTest(bad=bad):
                status, res = support.post("/api/device", {"mac": ANKER, "category": bad})
                self.assertEqual(status, 400, res)
        self.assertEqual(self.summary_dev(ANKER)["category"], "pc", "a refused value must not change anything")

    def test_category_needs_token(self):
        status, _ = support.post("/api/device", {"mac": ANKER, "category": "tv"}, token=False)
        self.assertEqual(status, 403)
        self.assertNotEqual(self.summary_dev(ANKER)["category"], "tv")


if __name__ == "__main__":
    unittest.main()
