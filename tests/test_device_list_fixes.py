"""3.9.1 Correct device list with extenders (specs/007-device-list-fixes).

T002 (US1, FR-001/FR-002, SC-001): RE200 stand-in MACs are folded into the real device.
T003 (US2, FR-003): extender radios with their own IP are not announced as new devices.
T004 (US3, FR-004, SC-002): a device missing from a reading goes offline only after max(90 s, 2 x poll + 5 s).

Every test drives Monitor._handle_devices directly with explicit timestamps: no polling loop, no network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
dev = support.dev

RE200 = "D8-07-B6-33-4C-6B"
RE450 = "34-60-F9-5E-C4-82"
NODES = [{"mac": RE200, "model": "RE200", "name": "RE200", "ip": "192.168.0.109"},
         {"mac": RE450, "model": "RE450", "name": "RE450 (C4:82)", "ip": "192.168.0.113"}]

REAL = "94-89-78-5B-27-C8"          # "Study-PC" behind the RE200
STANDIN = "32-4C-6B-5B-27-C8"       # what the RE200 makes up for it
OTHER = "00-11-22-5B-27-C8"         # another real device with the same last three bytes
STEADY = "7C-E9-13-3D-11-A1"        # always listed; keeps every reading non-empty
RADIO = "32-60-F9-5E-C4-82"         # a radio of the RE450


def steady():
    return dev(STEADY, "192.168.0.102", hostname="laptop", conn="LAN")


def re450_self():
    """The RE450's own entry at its confirmed address: keeps the extender online in every reading, so its
    online/offline state never changes (and never notifies) during the tests."""
    return dev(RE450, "192.168.0.113", conn="LAN")


class _Base(unittest.TestCase):
    NODES = NODES

    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=self.NODES)
        self.addCleanup(support.close_monitor, self.mon)
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))
        self.t0 = netmon.now()

    # helpers
    def poll(self, devices, t):
        self.mon._handle_devices(devices, None, None, t)

    def baseline(self, *devices):
        """First poll on an empty database (first_run): records everyone, no notifications. Later polls behave
        normally; events and notifications are counted from here."""
        self.poll(list(devices), self.t0)
        self.notes.clear()
        r = self.mon.db.q("SELECT COALESCE(MAX(rowid), 0) AS n FROM events")
        self.ev_mark = r[0]["n"]

    def events_after(self, kind=None, mac=None):
        sql, args = "SELECT ts, kind, mac, message FROM events WHERE rowid > ?", [self.ev_mark]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if mac:
            sql += " AND mac=?"
            args.append(mac)
        return self.mon.db.q(sql, tuple(args))

    def row(self, mac):
        r = self.mon.db.q("SELECT * FROM devices WHERE mac=?", (mac,))
        return r[0] if r else None

    def rows_ending(self, tail):
        return self.mon.db.q("SELECT * FROM devices WHERE mac LIKE ?", ("%-" + tail,))


# --------------------------------------------------------------------- T002: FR-001 truth table
class StandinRuleTest(unittest.TestCase):
    def fn(self):
        self.assertTrue(hasattr(netmon, "ext_standin_of"), "netmon.ext_standin_of is missing (FR-001)")
        return netmon.ext_standin_of

    def test_standin_of_re200(self):
        self.assertIs(self.fn()(RE200, STANDIN), True)

    def test_dash_or_colon_case_insensitive(self):
        self.assertIs(self.fn()("d8:07:b6:33:4c:6b", "32:4c:6b:5b:27:c8"), True)

    def test_real_mac_is_not_a_standin(self):
        self.assertIs(self.fn()(RE200, REAL), False)

    def test_other_extenders_radio_is_not_a_standin(self):
        self.assertIs(self.fn()(RE200, RADIO), False)

    def test_standin_of_another_extender(self):
        self.assertIs(self.fn()(RE450, STANDIN), False)

    def test_not_locally_administered(self):
        self.assertIs(self.fn()(RE200, "30-4C-6B-5B-27-C8"), False)

    def test_malformed_input(self):
        f = self.fn()
        for node, mac in ((RE200, ""), (RE200, None), (RE200, "32-4C-6B"), (RE200, "zz-4C-6B-5B-27-C8"),
                          ("", STANDIN), (None, STANDIN), ("garbage", STANDIN)):
            with self.subTest(node=node, mac=mac):
                self.assertIs(f(node, mac), False)


# --------------------------------------------------------------------- T002: FR-002 folding (US1)
class FoldStandinTest(_Base):
    def test_standin_folded_into_known_device(self):            # US1-1, US1-5
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        self.poll([steady(), re450_self(), dev(STANDIN, "192.168.0.106", "Study-PC", "GUEST_2G")],
                  self.t0 + 30)
        real = self.row(REAL)
        self.assertIsNotNone(real)
        self.assertEqual(real["online"], 1, "the real device must be online via its stand-in MAC")
        self.assertEqual(real["conn"], "HOST_2G", "the stand-in's guest label must not replace the known type")
        self.assertIsNone(self.row(STANDIN), "no device row may be added for the stand-in MAC")
        self.assertEqual(self.events_after("new_device"), [])
        self.assertEqual(self.events_after("offline", REAL), [], "the real device must not go offline")
        self.assertEqual(self.notes, [])

    def test_alternating_for_ten_polls(self):                     # US1-2, SC-001
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        for i in range(1, 11):
            mac, conn = (STANDIN, "GUEST_2G") if i % 2 else (REAL, "HOST_2G")
            self.poll([steady(), re450_self(), dev(mac, "192.168.0.106", "Study-PC", conn)], self.t0 + 30 * i)
        rows = self.rows_ending("5B-27-C8")
        self.assertEqual([r["mac"] for r in rows], [REAL], "exactly one device row for this host")
        self.assertEqual(rows[0]["online"], 1)
        flips = [e for e in self.events_after() if e["kind"] in ("online", "offline")
                 and e["mac"] in (REAL, STANDIN)]
        self.assertEqual(flips, [], "no online/offline events while the router alternates MACs")
        self.assertEqual(self.events_after("new_device"), [])

    def test_both_macs_in_one_reading(self):                      # US1-3
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        self.poll([steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                   dev(STANDIN, "192.168.0.106", "Study-PC", "GUEST_2G")], self.t0 + 30)
        online = [r["mac"] for r in self.rows_ending("5B-27-C8") if r["online"]]
        self.assertEqual(online, [REAL], "one online device for both MACs")
        self.assertEqual(self.events_after("new_device"), [])

    def test_both_macs_in_first_reading(self):                    # US1-3, same-reading match
        self.poll([steady(), dev(STANDIN, "192.168.0.106", "Study-PC", "GUEST_2G"),
                   dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G")], self.t0)
        self.assertEqual([r["mac"] for r in self.rows_ending("5B-27-C8")], [REAL])

    def test_unknown_standin_kept_with_hostname(self):           # US1-4
        self.baseline(steady(), re450_self())
        mac = "32-4C-6B-AA-BB-CC"
        self.poll([steady(), re450_self(), dev(mac, "192.168.0.130", "Phone", "GUEST_2G")], self.t0 + 30)
        r = self.row(mac)
        self.assertIsNotNone(r, "a stand-in with nothing to fold into stays a device of its own")
        self.assertEqual(r["hostname"], "Phone")
        self.assertEqual(r["online"], 1)

    def insert_stale_standin(self):
        """A stand-in row left from before 3.9.1 (offline)."""
        self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                      "VALUES(?,?,?,?,?,?,?,0)",
                      (STANDIN, "", "Study-PC", "192.168.0.106", "GUEST_2G", self.t0 - 3600, self.t0 - 600))

    def test_stale_standin_row_deleted_when_folded(self):         # FR-002 addition
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        self.insert_stale_standin()
        self.poll([steady(), re450_self(), dev(STANDIN, "192.168.0.106", "Study-PC", "GUEST_2G")],
                  self.t0 + 30)
        self.assertIsNone(self.row(STANDIN), "the stale stand-in row must be removed once it is folded")
        real = self.row(REAL)
        self.assertEqual(real["online"], 1)
        self.assertEqual(real["conn"], "HOST_2G")
        flips = [e for e in self.events_after() if e["mac"] in (REAL, STANDIN)
                 and e["kind"] in ("online", "offline", "new_device")]
        self.assertEqual(flips, [])

    def test_stale_standin_row_kept_when_not_in_reading(self):    # FR-002 addition: only folded rows go
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        self.insert_stale_standin()
        before = self.row(STANDIN)
        self.poll([steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G")], self.t0 + 30)
        self.assertEqual(self.row(STANDIN), before, "a stand-in row not in this reading must stay untouched")
        self.assertEqual(self.row(REAL)["online"], 1)

    def test_two_candidates_same_ip_wins(self):                   # edge case
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                      dev(OTHER, "192.168.0.120", "Other", "HOST_5G"))
        self.poll([steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                   dev(STANDIN, "192.168.0.120", "Other", "GUEST_2G")], self.t0 + 30)
        self.assertIsNone(self.row(STANDIN), "the stand-in must fold into the device with the same IP")
        other = self.row(OTHER)
        self.assertEqual(other["online"], 1)
        self.assertEqual(other["conn"], "HOST_5G")
        self.assertEqual(self.events_after("offline", OTHER), [])
        self.assertEqual(self.row(REAL)["ip"], "192.168.0.106", "the other candidate must be untouched")

    def test_two_candidates_no_ip_match_not_folded(self):         # edge case
        self.baseline(steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                      dev(OTHER, "192.168.0.120", "Other", "HOST_5G"))
        self.poll([steady(), re450_self(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                   dev(OTHER, "192.168.0.120", "Other", "HOST_5G"),
                   dev(STANDIN, "192.168.0.130", "Mystery", "GUEST_2G")], self.t0 + 30)
        r = self.row(STANDIN)
        self.assertIsNotNone(r, "an ambiguous stand-in must not be folded")
        self.assertEqual(r["ip"], "192.168.0.130")
        self.assertEqual(self.row(REAL)["ip"], "192.168.0.106")
        self.assertEqual(self.row(OTHER)["ip"], "192.168.0.120")


class NoExtendersNoFoldTest(_Base):                               # edge case: no extenders configured
    NODES = []

    def test_no_folding_without_extenders(self):
        self.baseline(steady(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"))
        self.poll([steady(), dev(REAL, "192.168.0.106", "Study-PC", "HOST_2G"),
                   dev(STANDIN, "192.168.0.107", "Guest", "GUEST_2G")], self.t0 + 30)
        self.assertIsNotNone(self.row(STANDIN), "without extenders a stand-in-looking MAC is its own device")
        self.assertEqual(self.row(STANDIN)["conn"], "GUEST_2G")
        self.assertEqual(len(self.events_after("new_device", STANDIN)), 1)


# --------------------------------------------------------------------- T003: FR-003 radios (US2)
class ExtenderRadioTest(_Base):
    def setUp(self):
        super().setUp()
        self.baseline(steady(), re450_self())

    def test_radio_without_hostname(self):                        # US2-1
        self.assertTrue(netmon.mesh_match(RE450, RADIO))
        self.poll([steady(), re450_self(), dev(RADIO, "192.168.0.111", "", "WIFI")], self.t0 + 30)
        r = self.row(RADIO)
        self.assertIsNotNone(r, "a radio with an IP other than the confirmed one stays visible (security rule)")
        self.assertEqual(r["hostname"], "RE450 (C4:82) radio")
        self.assertEqual(self.notes, [], "no notification for an extender radio")
        self.assertEqual(self.events_after("new_device", RADIO), [], "not a 'new device'")
        mesh = [e for e in self.events_after("mesh") if "RE450 (C4:82)" in (e["message"] or "")]
        self.assertTrue(mesh, f"a mesh event naming the extender is expected; got {self.events_after()}")

    def test_radio_hostname_kept(self):                           # US2-2
        self.poll([steady(), re450_self(), dev(RADIO, "192.168.0.111", "Foo", "WIFI")], self.t0 + 30)
        r = self.row(RADIO)
        self.assertIsNotNone(r)
        self.assertEqual(r["hostname"], "Foo")
        self.assertEqual(self.notes, [], "no notification for an extender radio")
        self.assertEqual(self.events_after("new_device", RADIO), [])

    def test_real_new_device_still_notifies(self):                # guard: FR-003 applies to radios only
        self.poll([steady(), re450_self(), dev("A4-5E-60-11-22-33", "192.168.0.150", "Stranger")], self.t0 + 30)
        self.assertEqual(len(self.notes), 1, self.notes)
        self.assertEqual(len(self.events_after("new_device", "A4-5E-60-11-22-33")), 1)


# --------------------------------------------------------------------- T004: FR-004 offline grace (US3)
TV = "A8-23-FE-01-02-03"


class OfflineGraceTest(_Base):
    def tv(self):
        return dev(TV, "192.168.0.104", "LG TV", "HOST_5G")

    def assertOnline(self, at):
        self.assertEqual(self.row(TV)["online"], 1, f"TV must still be online at t0+{at}")
        self.assertEqual(self.events_after(mac=TV), [], f"no events at t0+{at}")

    def test_missing_two_readings_no_events(self):                # US3-1, SC-002
        self.mon.cfg["poll_seconds"] = 30
        self.baseline(steady(), re450_self(), self.tv())
        self.poll([steady(), re450_self()], self.t0 + 30)
        self.assertOnline(30)
        self.poll([steady(), re450_self()], self.t0 + 60)
        self.assertOnline(60)
        self.poll([steady(), re450_self(), self.tv()], self.t0 + 90)
        self.assertOnline(90)
        self.assertEqual(len(self.mon.db.q("SELECT * FROM sessions WHERE mac=?", (TV,))), 1,
                         "one unbroken session")

    def test_offline_after_4min_session_ends_last_seen(self):      # US3-2
        self.mon.cfg["poll_seconds"] = 30
        self.baseline(steady(), re450_self(), self.tv())
        self.poll([steady(), re450_self(), self.tv()], self.t0 + 30)          # last seen t0+30
        for k in (60, 90, 180, 240):
            self.poll([steady(), re450_self()], self.t0 + k)
            self.assertOnline(k)
        self.poll([steady(), re450_self()], self.t0 + 270)                    # 240 s since last seen
        self.assertEqual(self.row(TV)["online"], 0, "offline once unseen for 4 minutes")
        self.assertEqual(len(self.events_after("offline", TV)), 1)
        s = self.mon.db.q("SELECT start, end, reason FROM sessions WHERE mac=?", (TV,))
        self.assertEqual(len(s), 1, s)
        self.assertEqual(s[0]["end"], self.t0 + 30, "the session ends when the device was last seen")

    def test_offline_at_exactly_4min(self):                        # US3-2 boundary (seen t0, gone at t0+240)
        self.mon.cfg["poll_seconds"] = 30
        self.baseline(steady(), re450_self(), self.tv())
        self.poll([steady(), re450_self()], self.t0 + 30)
        self.poll([steady(), re450_self()], self.t0 + 60)
        self.assertOnline(60)
        self.poll([steady(), re450_self()], self.t0 + 240)
        self.assertEqual(self.row(TV)["online"], 0)
        self.assertEqual(len(self.events_after("offline", TV)), 1)
        end = self.mon.db.q("SELECT end FROM sessions WHERE mac=?", (TV,))[0]["end"]
        self.assertEqual(end, self.t0)

    def test_longer_poll_interval(self):                          # US3-3: max(90, 2 x 120 + 5) = 245 s
        self.mon.cfg["poll_seconds"] = 120
        self.baseline(steady(), re450_self(), self.tv())
        self.poll([steady(), re450_self()], self.t0 + 120)
        self.assertOnline(120)
        self.poll([steady(), re450_self()], self.t0 + 240)
        self.assertOnline(240)
        self.poll([steady(), re450_self()], self.t0 + 245)
        self.assertEqual(self.row(TV)["online"], 0, "offline once unseen for 245 s at a 120 s poll")
        self.assertEqual(len(self.events_after("offline", TV)), 1)
        end = self.mon.db.q("SELECT end FROM sessions WHERE mac=?", (TV,))[0]["end"]
        self.assertEqual(end, self.t0)


if __name__ == "__main__":
    unittest.main()
