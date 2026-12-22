"""3.14.0 family view (specs/013-v3140-release, FR-007; FR-010 input validation and classification).

FamilyFlowTest      FR-007: add / rename / remove / assign, GET /api/family shape, remove clears owners,
                    online / online_count / unassigned from the demo devices.
FamilyRefusalTest   FR-007, FR-010: empty and duplicate names, a 13th member, unknown ids, bad MACs, bad actions,
                    over-long names (trimmed or refused, never a crash), never a 5xx or a traceback.
FamilyAccessTest    FR-007 "regular class": token needed (403), works with a PIN set but not entered, 423 locked.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

ANKER = "7C-E9-13-3D-11-A1"          # always online in demo
GONE = "02-AB-CD-EF-01-02"           # inserted by the tests: an offline device


class _FamilyBase(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        support.wait_for(lambda: self.mon.db.q("SELECT 1 FROM devices WHERE mac=? AND online=1", (ANKER,)), 30,
                         "demo devices")
        self.mon.cfg["family"] = []
        self.addCleanup(self._reset)

    def _reset(self):
        for sql in ("UPDATE devices SET owner=''", "DELETE FROM devices WHERE mac='%s'" % GONE):
            try:
                self.mon.db.x(sql)
            except Exception:
                pass

    def fam(self, body):
        return support.post("/api/family", body)

    def add(self, name):
        status, res = self.fam({"action": "add", "name": name})
        self.assertEqual(status, 200, res)
        self.assertIsInstance(res, dict)
        self.assertIsNot(res.get("ok"), False, res)
        mid = res.get("id") or next((m["id"] for m in self.members() if m["name"] == name), None)
        self.assertTrue(mid, f"no id for the new member: {res}")
        return mid

    def view(self):
        status, res = support.get("/api/family")
        self.assertEqual(status, 200, res)
        return res

    def members(self):
        return self.view()["members"]

    def member(self, mid):
        return next(m for m in self.members() if m["id"] == mid)

    def owner_of(self, mac):
        r = self.mon.db.q("SELECT owner FROM devices WHERE mac=?", (mac,))
        return r[0]["owner"] if r else None

    def assertRefusedMsg(self, status, res, what):
        self.assertEqual(status, 400, f"{what}: {res}")
        self.assertIsInstance(res, dict, what)
        self.assertIsNot(res.get("ok"), True, what)
        self.assertTrue(res.get("message") or res.get("error"), f"{what}: a message for the user is expected: {res}")


class FamilyFlowTest(_FamilyBase):
    def test_empty_view_shape(self):                          # FR-007 GET shape
        v = self.view()
        self.assertEqual(v["members"], [])
        self.assertIsInstance(v["unassigned"], int)
        self.assertGreater(v["unassigned"], 0, "demo devices are all unassigned")

    def test_add_gives_id_and_member(self):                   # FR-007 add
        mid = self.add("Sara")
        self.assertRegex(mid, r"^f\d+$")
        m = self.member(mid)
        for k in ("id", "name", "devices", "online", "online_count", "today_bytes", "last_seen"):
            self.assertIn(k, m)
        self.assertEqual(m["name"], "Sara")
        self.assertEqual(m["devices"], [])
        self.assertIs(m["online"], False)
        self.assertEqual(m["online_count"], 0)
        self.assertEqual(self.mon.cfg["family"], [{"id": mid, "name": "Sara"}])

    def test_ids_unique(self):
        ids = [self.add(n) for n in ("A", "B", "C")]
        self.assertEqual(len(set(ids)), 3)
        status, _ = self.fam({"action": "remove", "id": ids[1]})
        self.assertEqual(status, 200)
        new = self.add("D")
        self.assertNotIn(new, (ids[0], ids[2]), "a new member must not reuse a live id")

    def test_rename(self):                                    # FR-007 rename
        mid = self.add("Sara")
        status, res = self.fam({"action": "rename", "id": mid, "name": "Sara M"})
        self.assertEqual(status, 200, res)
        self.assertEqual(self.member(mid)["name"], "Sara M")

    def test_assign_and_online_counts(self):                  # FR-007 assign, online, online_count, unassigned
        t = netmon.now()
        self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                      "VALUES(?,?,?,?,?,?,?,0)", (GONE, "Old phone", "", "192.168.0.199", "HOST_2G", t - 7200, t - 3600))
        before = self.view()["unassigned"]
        mid = self.add("Omar")
        status, res = self.fam({"action": "assign", "id": mid, "mac": ANKER})
        self.assertEqual(status, 200, res)
        self.assertEqual(self.view()["unassigned"], before - 1, "assigning an online device leaves one fewer")
        status, res = self.fam({"action": "assign", "id": mid, "mac": GONE})
        self.assertEqual(status, 200, res)
        self.assertEqual(self.owner_of(ANKER), mid)
        v = self.view()
        m = next(x for x in v["members"] if x["id"] == mid)
        self.assertEqual(sorted(d["mac"] for d in m["devices"]), sorted([ANKER, GONE]))
        for d in m["devices"]:
            for k in ("mac", "label", "category", "online"):
                self.assertIn(k, d)
        self.assertEqual({d["mac"]: d["online"] for d in m["devices"]}, {ANKER: True, GONE: False})
        self.assertIs(m["online"], True)
        self.assertEqual(m["online_count"], 1)
        self.assertEqual(next(d for d in m["devices"] if d["mac"] == GONE)["label"], "Old phone")
        self.assertIn(v["unassigned"], (before - 1, before - 2))   # spec doesn't say whether offline ones count
        self.assertTrue(m["today_bytes"] is None or isinstance(m["today_bytes"], int))

    def test_offline_only_member(self):
        t = netmon.now()
        self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                      "VALUES(?,?,?,?,?,?,?,0)", (GONE, "", "Tablet", "192.168.0.199", "HOST_2G", t - 7200, t - 3600))
        mid = self.add("Grandma")
        self.fam({"action": "assign", "id": mid, "mac": GONE})
        m = self.member(mid)
        self.assertIs(m["online"], False)
        self.assertEqual(m["online_count"], 0)
        self.assertAlmostEqual(m["last_seen"], t - 3600, delta=1)

    def test_unassign_with_empty_id(self):                    # FR-007 assign {id: "", mac}
        mid = self.add("Sara")
        self.fam({"action": "assign", "id": mid, "mac": ANKER})
        status, res = self.fam({"action": "assign", "id": "", "mac": ANKER})
        self.assertEqual(status, 200, res)
        self.assertIn(self.owner_of(ANKER), ("", None))
        self.assertEqual(self.member(mid)["devices"], [])

    def test_reassign_moves_device(self):
        a, b = self.add("A"), self.add("B")
        self.fam({"action": "assign", "id": a, "mac": ANKER})
        self.fam({"action": "assign", "id": b, "mac": ANKER})
        self.assertEqual(self.member(a)["devices"], [])
        self.assertEqual([d["mac"] for d in self.member(b)["devices"]], [ANKER])

    def test_remove_clears_owner(self):                       # FR-007 remove
        mid = self.add("Sara")
        self.fam({"action": "assign", "id": mid, "mac": ANKER})
        self.assertEqual(self.owner_of(ANKER), mid)
        status, res = self.fam({"action": "remove", "id": mid})
        self.assertEqual(status, 200, res)
        self.assertIn(self.owner_of(ANKER), ("", None), "removing a member must clear it from every device")
        self.assertEqual(self.members(), [])
        self.assertEqual(self.mon.cfg["family"], [])

    def test_twelve_members_allowed(self):
        for i in range(12):
            self.add(f"Member {i}")
        self.assertEqual(len(self.members()), 12)


class FamilyRefusalTest(_FamilyBase):
    def test_empty_name(self):                                # FR-007
        for name in ("", "   ", None, 5, ["x"]):
            with self.subTest(name=name):
                status, res = self.fam({"action": "add", "name": name})
                self.assertRefusedMsg(status, res, f"add {name!r}")
        self.assertEqual(self.members(), [])

    def test_duplicate_name(self):                            # FR-007
        mid = self.add("Sara")
        for name in ("Sara", " Sara ", "sara"):
            with self.subTest(name=name):
                status, res = self.fam({"action": "add", "name": name})
                if name == "sara" and status == 200:          # case-sensitive duplicates: accepted either way
                    self.fam({"action": "remove", "id": res.get("id") or self.members()[-1]["id"]})
                    continue
                self.assertRefusedMsg(status, res, f"add duplicate {name!r}")
        other = self.add("Omar")
        status, res = self.fam({"action": "rename", "id": other, "name": "Sara"})
        self.assertRefusedMsg(status, res, "rename to a taken name")
        self.assertEqual(self.member(other)["name"], "Omar")
        self.assertEqual(self.member(mid)["name"], "Sara")

    def test_rename_empty(self):
        mid = self.add("Sara")
        status, res = self.fam({"action": "rename", "id": mid, "name": ""})
        self.assertRefusedMsg(status, res, "rename to empty")
        self.assertEqual(self.member(mid)["name"], "Sara")

    def test_thirteenth_member(self):                         # FR-007: up to 12
        for i in range(12):
            self.add(f"Member {i}")
        status, res = self.fam({"action": "add", "name": "Thirteen"})
        self.assertRefusedMsg(status, res, "13th member")
        self.assertEqual(len(self.members()), 12)
        self.assertEqual(len(self.mon.cfg["family"]), 12)

    def test_unknown_id(self):                                # FR-007
        self.add("Sara")
        for body in ({"action": "rename", "id": "f999", "name": "X"}, {"action": "remove", "id": "f999"},
                     {"action": "assign", "id": "f999", "mac": ANKER}, {"action": "rename", "id": None, "name": "X"},
                     {"action": "remove", "id": ["f1"]}, {"action": "assign", "id": 1, "mac": ANKER}):
            with self.subTest(body=body):
                status, res = self.fam(body)
                self.assertRefusedMsg(status, res, str(body))
        self.assertIn(self.owner_of(ANKER), ("", None))

    def test_bad_mac(self):                                   # FR-007, FR-010
        mid = self.add("Sara")
        for mac in ("", "nope", "7C-E9-13-3D-11", "7C-E9-13-3D-11-ZZ", None, 12, "7C-E9-13-3D-11-A1; DROP TABLE"):
            with self.subTest(mac=mac):
                status, res = self.fam({"action": "assign", "id": mid, "mac": mac})
                self.assertRefusedMsg(status, res, f"assign mac {mac!r}")
        self.assertEqual(self.member(mid)["devices"], [])

    def test_bad_action(self):
        for body in ({}, {"action": "drop"}, {"action": None}, {"action": ["add"], "name": "x"}):
            with self.subTest(body=body):
                status, res = self.fam(body)
                self.assertRefusedMsg(status, res, str(body))

    def test_long_name_trimmed_or_refused(self):              # FR-007: name <= 40 chars
        status, res = self.fam({"action": "add", "name": "N" * 41})
        self.assertIn(status, (200, 400), res)
        if status == 200:
            self.assertTrue(all(len(m["name"]) <= 40 for m in self.members()))
        else:
            self.assertEqual(self.members(), [])
        status, res = self.fam({"action": "add", "name": "L" * 5000})
        self.assertIn(status, (200, 400), res)
        self.assertTrue(all(len(m["name"]) <= 40 for m in self.members()))

    def test_name_is_text(self):                              # control characters never stored
        status, res = self.fam({"action": "add", "name": "Ali\x00\x07<b>"})
        self.assertIn(status, (200, 400), res)                # cleaned or refused, never stored raw
        for m in self.members():
            self.assertNotIn("\x00", m["name"])
            self.assertNotIn("\x07", m["name"])

    def test_never_a_traceback(self):                         # FR-010
        for body in ({"action": "add", "name": {"a": 1}}, {"action": "assign", "id": {}, "mac": {}},
                     {"action": "rename"}, {"action": "remove"}, {"action": "assign"}):
            with self.subTest(body=body):
                status, res = self.fam(body)
                self.assertLess(status, 500, res)
                self.assertNotIn("Traceback", str(res))


class FamilyAccessTest(_FamilyBase):                          # FR-007 / FR-010: regular class
    def test_needs_token(self):
        status, _ = support.get("/api/family", token=False)
        self.assertEqual(status, 403)
        status, _ = support.post("/api/family", {"action": "add", "name": "Sneaky"}, token=False)
        self.assertEqual(status, 403)
        self.assertEqual(self.mon.cfg.get("family"), [])

    def test_no_pin_needed(self):
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.get("/api/family")
        self.assertEqual(status, 200, res)
        status, res = support.post("/api/family", {"action": "add", "name": "Sara"})
        self.assertEqual(status, 200, res)
        self.assertFalse(isinstance(res, dict) and res.get("need_pin"), res)

    def test_locked_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/family")
        self.assertEqual(status, 423)
        status, _ = support.post("/api/family", {"action": "add", "name": "Sara"})
        self.assertEqual(status, 423)
        self.assertEqual(self.mon.cfg.get("family"), [])


if __name__ == "__main__":
    unittest.main()
