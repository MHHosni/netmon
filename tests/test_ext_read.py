"""3.10.0 US2 (T003): read connected devices from the extenders (specs/008-block-extenders-log).

Covers FR-003, FR-004, FR-005, FR-009, US2-1..6, SC-002 and the edge case "an extender's list includes an
extender's MAC". EXT_READER is support's recording stub: no test can sign in to a real extender. The monitors are
isolated (support.make_monitor) and use the production code path (demo=False) unless the test is about demo."""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
import netprobe  # noqa: E402
dev = support.dev

A, B, C = "34-60-F9-5E-71-0A", "D8-07-B6-33-4C-6B", "34-60-F9-5E-C4-82"
IP_A, IP_B = "192.168.0.201", "192.168.0.202"
X, Y, Z = "08-11-22-33-44-01", "08-11-22-33-44-02", "08-11-22-33-44-03"   # ordinary (not local-admin) MACs
EXT_PW, ROUTER_PW = "ext-secret-pw", "router-secret-pw"
EVERY = 120


def nodes(a_ip=IP_A, b_ip=IP_B, c_ip=None):
    out = [{"mac": A, "model": "RE450", "name": "Living room RE450"},
           {"mac": B, "model": "RE200", "name": ""},                   # no name: shown by model
           {"mac": C, "model": "RE450", "name": "Garage RE450"}]
    for n, ip in zip(out, (a_ip, b_ip, c_ip)):
        if ip is not None:
            n["ip"] = ip
    return out


class _Base(unittest.TestCase):
    def setUp(self):
        support.EXT_READ_CALLS.clear()
        support.EXT_READ_RESULTS.clear()
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        self.mons = []

    def tearDown(self):
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        for m in self.mons:
            support.close_monitor(m)
        support.EXT_READ_CALLS.clear()
        support.EXT_READ_RESULTS.clear()

    def monitor(self, node_list=None, ext_read=True, **cfg):
        cfg.setdefault("router_type", "tplink")
        mon = support.make_monitor(node_list if node_list is not None else nodes(), demo=False, ext_read=ext_read,
                                   **cfg)
        self.mons.append(mon)
        return mon

    def need(self, obj, *names):
        for n in names:
            self.assertTrue(hasattr(obj, n), f"{n} is not implemented yet")

    def read(self, mon, t):
        self.need(mon, "_read_extenders", "ext_clients")
        mon._read_extenders(t)
        return mon.ext_clients

    def passwords(self, ext=True, router=True):
        if ext:
            netstore.set_secret("extender", EXT_PW)
        if router:
            netstore.set_secret("router", ROUTER_PW)

    def mesh_events(self, mon):
        return mon.db.q("SELECT * FROM events WHERE kind='mesh' ORDER BY ts")


class ConfigTest(unittest.TestCase):
    def test_default_off(self):
        """US2-6 / FR-003: the setting exists and is off by default."""
        self.assertIn("ext_read", netstore.DEFAULT_CONFIG)
        self.assertIs(netstore.DEFAULT_CONFIG["ext_read"], False)

    def test_read_interval(self):
        self.assertEqual(getattr(netmon, "EXT_READ_EVERY", None), EVERY)

    def test_hook_is_stubbed(self):
        """Safety: the module hook is support's stub and the real reader refuses in tests."""
        self.assertIs(netmon.EXT_READER, support._fake_ext_reader)
        with self.assertRaises(support.UnexpectedExtenderRead):
            netmon.read_extender_clients("192.168.0.201", "x")


class ReadGatingTest(_Base):
    def test_off_contacts_nobody(self):
        """US2-6: with the setting off (or any non-True value) no extender is contacted."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [], IP_B: []})
        for value in (False, None, 1, "true"):
            with self.subTest(ext_read=value):
                mon = self.monitor(ext_read=value)
                self.read(mon, time.time())
        self.assertEqual(support.EXT_READ_CALLS, [])

    def test_default_monitor_contacts_nobody(self):
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [], IP_B: []})
        mon = support.make_monitor(nodes(), demo=False, router_type="tplink")     # DEFAULT_CONFIG: ext_read off
        self.mons.append(mon)
        self.read(mon, time.time())
        self.assertEqual(support.EXT_READ_CALLS, [])

    def test_no_extender_password(self):
        """US2-3: no extender password -> nobody contacted, the router password is NOT used, every extender says
        the extender password is needed."""
        self.passwords(ext=False, router=True)
        support.EXT_READ_RESULTS.update({IP_A: [], IP_B: []})
        mon = self.monitor()
        clients = self.read(mon, time.time())
        self.assertEqual(support.EXT_READ_CALLS, [])
        for mac in (A, B, C):
            with self.subTest(mac=mac):
                e = clients.get(mac) or {}
                self.assertEqual(e.get("kind"), "nopass", e)
                self.assertIn("extender password", (e.get("error") or "").lower(), e)

    def test_only_confirmed_lan_ips(self):
        """US2-5: only a confirmed home-network address is contacted (no IP / public / garbage -> skipped)."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [], "8.8.8.8": [], "192.168.0.205": []})
        mon = self.monitor(nodes(a_ip=IP_A, b_ip="8.8.8.8", c_ip="not-an-ip"))
        self.read(mon, time.time())
        self.assertEqual([ip for ip, _ in support.EXT_READ_CALLS], [IP_A])

    def test_scan_and_router_addresses_never_used(self):
        """US2-5: addresses found by scanning or in the router list are suggestions only."""
        self.passwords()
        mon = self.monitor(nodes(a_ip=None, b_ip=None))
        mon.mesh_scan = {A: {"ip": "192.168.0.120", "ts": time.time()}}
        mon.db.kv_set("mesh_state", {A: {"online": True, "ip": "192.168.0.121", "router_ip": "192.168.0.122"}})
        self.read(mon, time.time())
        self.assertEqual(support.EXT_READ_CALLS, [])

    def test_only_extender_password_is_sent(self):
        """US2-3 / Clarification: the extender password, never the router password."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [], IP_B: []})
        mon = self.monitor()
        self.read(mon, time.time())
        self.assertEqual(sorted(support.EXT_READ_CALLS), [(IP_A, EXT_PW), (IP_B, EXT_PW)])
        self.assertNotIn(ROUTER_PW, [pw for _, pw in support.EXT_READ_CALLS])

    def test_throttle_120s(self):
        """US2-1 / FR-003: at most every 120 s per extender."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150")]})
        mon = self.monitor(nodes(b_ip=None))
        t = 1_000_000.0
        self.read(mon, t)
        self.read(mon, t + 60)
        self.read(mon, t + EVERY - 1)
        self.assertEqual(len(support.EXT_READ_CALLS), 1)
        self.read(mon, t + EVERY + 1)
        self.assertEqual(len(support.EXT_READ_CALLS), 2)

    def test_reads_finish_before_return(self):
        """Reads may run in threads but must be finished when _read_extenders returns."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150")], IP_B: [dev(Y, "192.168.0.151")]})
        real = support._fake_ext_reader

        def slow(ip, pw):
            time.sleep(0.3)
            return real(ip, pw)
        mon = self.monitor()
        with mock.patch.object(netmon, "EXT_READER", slow):
            clients = self.read(mon, 1_000_000.0)
        self.assertEqual([d["mac"] for d in clients[A]["devices"]], [X])
        self.assertEqual([d["mac"] for d in clients[B]["devices"]], [Y])


class ReadResultTest(_Base):
    def test_success_entry(self):
        """Contract: success -> at=t, devices, error None, kind None, retry_at = t + 120."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150", "tablet")]})
        mon = self.monitor(nodes(b_ip=None))
        t = 1_000_000.0
        e = self.read(mon, t)[A]
        self.assertEqual(e["at"], t)
        self.assertEqual([d["mac"] for d in e["devices"]], [X])
        self.assertIsNone(e["error"])
        self.assertIsNone(e["kind"])
        self.assertEqual(e["retry_at"], t + EVERY)

    def test_other_error_keeps_last_devices(self):
        """Contract: a non-auth failure records the message, retries after 120 s and keeps the last list."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150")]})
        mon = self.monitor(nodes(b_ip=None))
        t = 1_000_000.0
        self.read(mon, t)
        support.EXT_READ_RESULTS[IP_A] = OSError("Connection timed out")
        e = self.read(mon, t + EVERY + 1)[A]
        self.assertEqual(e["kind"], "other")
        self.assertTrue(e["error"])
        self.assertEqual(e["at"], t)
        self.assertEqual([d["mac"] for d in e["devices"]], [X])
        self.assertEqual(e["retry_at"], t + EVERY + 1 + EVERY)
        self.read(mon, t + EVERY + 60)
        self.assertEqual(len(support.EXT_READ_CALLS), 2)
        self.assertEqual(self.mesh_events(mon), [])          # only an auth stop is an Activity entry

    def test_error_text_never_contains_password(self):
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: RuntimeError(f"boom {EXT_PW}")})
        mon = self.monitor(nodes(b_ip=None))
        e = self.read(mon, 1_000_000.0)[A]
        self.assertNotIn(EXT_PW, str(e))
        self.assertNotIn(EXT_PW, str(mon.db.q("SELECT * FROM events")))

    def test_auth_error_stops_until_settings_saved(self):
        """US2-4 / FR-005: a rejected password stops reading that extender (one mesh event) until Settings are
        saved; the other extender keeps being read."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: Exception("Login failed: invalid password"),
                                         IP_B: [dev(Y, "192.168.0.151")]})
        mon = self.monitor()
        t = 1_000_000.0
        e = self.read(mon, t)[A]
        self.assertEqual(e["kind"], "auth")
        evs = self.mesh_events(mon)
        self.assertEqual(len(evs), 1, evs)
        self.assertIn("Living room RE450", evs[0]["message"])
        self.assertIn("password", evs[0]["message"].lower())
        for k in range(1, 6):
            self.read(mon, t + k * 1000)
        calls_a = [c for c in support.EXT_READ_CALLS if c[0] == IP_A]
        self.assertEqual(len(calls_a), 1, support.EXT_READ_CALLS)
        self.assertGreater(len([c for c in support.EXT_READ_CALLS if c[0] == IP_B]), 1)
        self.assertEqual(len(self.mesh_events(mon)), 1)
        # Saving Settings lifts the stop
        with mock.patch.object(netstore, "save_config", lambda cfg: None):
            res = netmon.save_settings(mon, {"ext_read": True}, threading.Lock())
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(mon.ext_clients, {})
        support.EXT_READ_RESULTS[IP_A] = [dev(X, "192.168.0.150")]
        e = self.read(mon, t + 10_000)[A]
        self.assertIsNone(e["kind"])
        self.assertEqual(len([c for c in support.EXT_READ_CALLS if c[0] == IP_A]), 2)


class SettingsTest(_Base):
    def test_save_settings_accepts_bool(self):
        mon = self.monitor(ext_read=False)
        with mock.patch.object(netstore, "save_config", lambda cfg: None):
            self.assertTrue(netmon.save_settings(mon, {"ext_read": True}, threading.Lock()).get("ok"))
            self.assertIs(mon.cfg.get("ext_read"), True)
            netmon.save_settings(mon, {"ext_read": "yes"}, threading.Lock())
            self.assertIs(mon.cfg.get("ext_read"), False)
            netmon.save_settings(mon, {"ext_read": True}, threading.Lock())
            netmon.save_settings(mon, {"ext_read": False}, threading.Lock())
            self.assertIs(mon.cfg.get("ext_read"), False)


class SettingsApiTest(support.DemoStateMixin, unittest.TestCase):
    def test_get_settings_returns_ext_read(self):
        status, res = support.get("/api/settings")
        self.assertEqual(status, 200, res)
        self.assertIn("ext_read", res)
        self.assertIs(res["ext_read"], bool(self.mon.cfg.get("ext_read") is True))

    def test_post_settings_sets_ext_read(self):
        status, res = support.post("/api/settings", {"ext_read": True})
        self.assertEqual(status, 200, res)
        self.assertIs(self.mon.cfg.get("ext_read"), True)
        status, res = support.get("/api/settings")
        self.assertIs(res.get("ext_read"), True)


class MergeTest(_Base):
    def entry(self, at, devices):
        return {"at": at, "devices": devices, "error": None, "kind": None, "retry_at": at + EVERY}

    def test_merge_adds_unknown_skips_known_and_extenders(self):
        """FR-004 / edge case: unknown devices are added once; router-listed devices, extender MACs (own and
        other) and invalid MACs are not."""
        mon = self.monitor()
        self.need(mon, "_merge_ext_devices")
        t = 1_000_000.0
        mon.ext_clients = {A: self.entry(t, [dev(X, "192.168.0.150", "tablet"), dev(Z, "192.168.0.152"),
                                             dev(A, "192.168.0.201"), dev(B, "192.168.0.202"),
                                             dev("not-a-mac", "192.168.0.160"),
                                             dev(Y.lower().replace("-", ":"), "192.168.0.151")])}
        out = mon._merge_ext_devices([dev(Z, "192.168.0.152", "router-listed")], t)
        macs = [d["mac"] for d in out]
        self.assertEqual(sorted(macs), sorted([Z, X, Y]))
        self.assertEqual(next(d for d in out if d["mac"] == Z)["hostname"], "router-listed")

    def test_freshness_window(self):
        """FR-004: readings older than 2 x 120 + 5 s are ignored."""
        mon = self.monitor()
        self.need(mon, "_merge_ext_devices")
        t = 1_000_000.0
        mon.ext_clients = {A: self.entry(t - (2 * EVERY + 5), [dev(X, "192.168.0.150")]),
                           B: self.entry(t - (2 * EVERY + 6), [dev(Y, "192.168.0.151")]),
                           C: {"error": "Save the extender password in Settings to read its devices",
                               "kind": "nopass"}}
        out = mon._merge_ext_devices([], t)
        self.assertEqual([d["mac"] for d in out], [X])

    def test_via(self):
        """US2-2: ext_via names the extender (or its model) whose fresh list has the device."""
        mon = self.monitor()
        self.need(mon, "ext_via")
        t = 1_000_000.0
        mon.ext_clients = {A: self.entry(t, [dev(X, "192.168.0.150")]), B: self.entry(t, [dev(Y, "192.168.0.151")]),
                           C: self.entry(t - 1000, [dev(Z, "192.168.0.152")])}
        self.assertEqual(mon.ext_via(X, t), "Living room RE450")
        self.assertEqual(mon.ext_via(Y, t), "RE200")
        self.assertIsNone(mon.ext_via(Z, t))                 # stale
        self.assertIsNone(mon.ext_via("08-11-22-33-44-09", t))


class SummaryTest(_Base):
    def test_extra_devices_online_with_via_and_clients(self):
        """SC-002 / US2-1 / US2-2: two extra devices from a stubbed extender appear online with "via"; the mesh
        entry shows the count, error and read time."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150", "tablet"), dev(Y, "192.168.0.151", "phone")],
                                         IP_B: []})
        mon = self.monitor()
        t = time.time()
        self.read(mon, t)
        mon._handle_devices([dev(Z, "192.168.0.152", "laptop")], None, None, t)
        rows = {r["mac"]: r for r in mon.db.q("SELECT * FROM devices")}
        for m in (X, Y, Z):
            self.assertEqual(rows.get(m, {}).get("online"), 1, (m, rows.get(m)))
        s = netmon.summary(mon.db, mon)
        devs = {d["mac"]: d for d in s["devices"]}
        self.assertEqual(devs[X].get("via"), "Living room RE450")
        self.assertEqual(devs[Y].get("via"), "Living room RE450")
        self.assertIn("via", devs[Z])
        self.assertIsNone(devs[Z]["via"])
        mesh = {m["mac"]: m for m in s["mesh"]}
        self.assertEqual(mesh[A].get("clients"), 2)
        self.assertEqual(mesh[B].get("clients"), 0)
        self.assertIn("clients", mesh[C])
        self.assertIsNone(mesh[C]["clients"])
        self.assertIsNone(mesh[A].get("read_error", "missing"))
        self.assertEqual(mesh[A].get("read_at"), t)

    def test_summary_reports_missing_password(self):
        """US2-3: the Mesh tab says the extender password is needed."""
        self.passwords(ext=False)
        mon = self.monitor()
        self.read(mon, time.time())
        mesh = {m["mac"]: m for m in netmon.summary(mon.db, mon)["mesh"]}
        self.assertIn("extender password", (mesh[A].get("read_error") or "").lower())
        self.assertEqual(support.EXT_READ_CALLS, [])

    def test_extender_macs_not_added_as_devices(self):
        """Edge case: an extender listing its own or another extender's MAC adds no device row for them."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(A, "192.168.0.201"), dev(B, "192.168.0.202"),
                                                dev(X, "192.168.0.150")], IP_B: []})
        mon = self.monitor()
        t = time.time()
        self.read(mon, t)
        mon._handle_devices([], None, None, t)
        macs = {r["mac"] for r in mon.db.q("SELECT mac FROM devices")}
        self.assertIn(X, macs)
        self.assertNotIn(A, macs)
        self.assertNotIn(B, macs)


class StubRouter:
    client_cls_name = None
    stats_note = None
    health = None
    can_reboot = False

    def __init__(self, devices):
        self.devices = devices

    def read(self):
        return list(self.devices), None


class PollTest(_Base):
    def test_poll_reads_extenders_before_devices(self):
        """FR-003/FR-004: poll_once reads the extenders, then the merged list reaches the device table."""
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150", "tablet")]})
        mon = self.monitor(nodes(b_ip=None))
        mon.router = StubRouter([dev(Z, "192.168.0.152", "laptop")])
        with mock.patch.object(netprobe, "internet_check", lambda: (True, 5.0)), support.no_network() as attempts:
            mon.poll_once()
        self.assertEqual(attempts, [])
        self.assertEqual(support.EXT_READ_CALLS, [(IP_A, EXT_PW)])
        rows = {r["mac"]: r for r in mon.db.q("SELECT * FROM devices")}
        self.assertEqual(rows.get(X, {}).get("online"), 1, rows)
        self.assertEqual(rows.get(Z, {}).get("online"), 1, rows)

    def test_poll_with_setting_off_reads_nothing(self):
        self.passwords()
        support.EXT_READ_RESULTS.update({IP_A: [dev(X, "192.168.0.150")]})
        mon = self.monitor(nodes(b_ip=None), ext_read=False)
        mon.router = StubRouter([dev(Z, "192.168.0.152")])
        with mock.patch.object(netprobe, "internet_check", lambda: (True, 5.0)):
            mon.poll_once()
        self.assertEqual(support.EXT_READ_CALLS, [])
        self.assertNotIn(X, {r["mac"] for r in mon.db.q("SELECT mac FROM devices")})


class DemoTest(unittest.TestCase):
    def test_fake_extender_reader_no_network(self):
        """FR-009: demo extender reading never touches the network."""
        self.assertTrue(hasattr(netmon, "FakeExtenderReader"), "FakeExtenderReader is not implemented yet")
        reader = netmon.FakeExtenderReader()
        with support.no_network() as attempts:
            out = reader("192.168.0.201", "demo")
        self.assertEqual(attempts, [])
        self.assertIsInstance(out, list)
        for d in out:
            self.assertTrue({"mac", "ip", "hostname", "conn", "active"} <= set(d), d)
            self.assertTrue(netmon.valid_mac(d["mac"]), d)


if __name__ == "__main__":
    unittest.main()
