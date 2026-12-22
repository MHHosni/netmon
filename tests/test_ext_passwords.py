"""3.11.0: a separate password for each extender (specs/010-extender-passwords, task T002).

Covers FR-001..FR-008 and acceptance scenarios 1-6. Secrets live only under the test KEYRING_SERVICE
("netmon-selftest", set by support); every name a test may set is deleted in setUp and tearDown. EXT_READER and
restart_extender are stubs: no test reaches a real extender. All MACs, names and passwords are made up."""
import json
import os
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
dev = support.dev

# Isolated-monitor extenders (made up, locally administered)
A, B, C = "02-AB-00-00-00-01", "02-AB-00-00-00-02", "02-AB-00-00-00-03"
IP_A, IP_B, IP_C = "192.168.0.231", "192.168.0.232", "192.168.0.233"
UNKNOWN = "02-AB-00-00-00-99"                     # never configured anywhere
PW_A, PW_B, PW_SHARED, PW_ROUTER = "own-pw-alpha-7Q", "own-pw-bravo-3Z", "shared-pw-ext-9K", "router-pw-x-5M"

# The demo instance's configured extenders (support.DEFAULT_MESH_NODES, also in the test config.json)
DEMO_NODES = [netmon.norm_mac(n["mac"]) for n in support.DEFAULT_MESH_NODES]
DEMO_NAME = {netmon.norm_mac(n["mac"]): n["name"] for n in support.DEFAULT_MESH_NODES}
D1, D2, D3 = DEMO_NODES

ALL_MACS = (A, B, C, UNKNOWN) + tuple(DEMO_NODES)


def own_name(mac):
    return "extender:" + netmon.norm_mac(mac)


def wipe():
    for n in support.TEST_SECRETS:
        netstore.delete_secret(n)
    for m in ALL_MACS:
        netstore.delete_secret(own_name(m))


def iso_nodes():
    return [{"mac": A, "model": "RE450", "name": "Hallway Alpha", "ip": IP_A},
            {"mac": B, "model": "RE200", "name": "Attic Bravo", "ip": IP_B},
            {"mac": C, "model": "RE300", "name": "Porch Charlie", "ip": IP_C}]


def lower_colon(mac):
    return mac.lower().replace("-", ":")


class SecretNameTest(unittest.TestCase):
    """FR-001 / FR-002."""

    def setUp(self):
        wipe()
        self.addCleanup(wipe)

    def test_secret_name(self):
        self.assertTrue(hasattr(netstore, "ext_secret_name"), "ext_secret_name is not implemented yet")
        self.assertEqual(netstore.ext_secret_name("02-AB-00-00-00-01"), "extender:02-AB-00-00-00-01")
        self.assertEqual(netstore.ext_secret_name("02:ab:00:00:00:01"), "extender:02-AB-00-00-00-01")
        self.assertEqual(netstore.ext_secret_name("02ab00000001"), "extender:02-AB-00-00-00-01")

    def test_ext_password_order(self):
        self.assertTrue(hasattr(netstore, "ext_password"), "ext_password is not implemented yet")
        self.assertIsNone(netstore.ext_password(A))
        netstore.set_secret("router", PW_ROUTER)
        self.assertIsNone(netstore.ext_password(A), "the router password is not an extender password")
        netstore.set_secret("extender", PW_SHARED)
        self.assertEqual(netstore.ext_password(A), PW_SHARED)
        netstore.set_secret(own_name(A), PW_A)
        self.assertEqual(netstore.ext_password(A), PW_A)
        self.assertEqual(netstore.ext_password(lower_colon(A)), PW_A, "any MAC spelling")
        self.assertEqual(netstore.ext_password(B), PW_SHARED)


class _Iso(unittest.TestCase):
    def setUp(self):
        wipe()
        support.EXT_READ_CALLS.clear()
        support.EXT_READ_RESULTS.clear()
        self.mons = []

    def tearDown(self):
        wipe()
        for m in self.mons:
            support.close_monitor(m)
        support.EXT_READ_CALLS.clear()
        support.EXT_READ_RESULTS.clear()

    def monitor(self, **cfg):
        cfg.setdefault("router_type", "tplink")
        mon = support.make_monitor(iso_nodes(), demo=False, **cfg)
        self.mons.append(mon)
        return mon


class ReadPerExtenderTest(_Iso):
    """FR-003, scenarios 2 and 3."""

    def test_each_node_gets_its_own_password(self):
        netstore.set_secret(own_name(A), PW_A)
        netstore.set_secret(own_name(B), PW_B)
        netstore.set_secret("extender", PW_SHARED)
        netstore.set_secret("router", PW_ROUTER)
        support.EXT_READ_RESULTS.update({IP_A: [], IP_B: [], IP_C: []})
        mon = self.monitor(ext_read=True)
        mon._read_extenders(time.time())
        self.assertEqual(sorted(support.EXT_READ_CALLS), [(IP_A, PW_A), (IP_B, PW_B), (IP_C, PW_SHARED)])

    def test_node_without_any_password_only_that_one_skipped(self):
        netstore.set_secret(own_name(A), PW_A)
        netstore.set_secret("router", PW_ROUTER)          # never used for reading
        support.EXT_READ_RESULTS.update({IP_A: [dev("08-11-22-33-44-01", "192.168.0.50", "made-up-phone")],
                                         IP_B: [], IP_C: []})
        mon = self.monitor(ext_read=True)
        mon._read_extenders(time.time())
        self.assertEqual(support.EXT_READ_CALLS, [(IP_A, PW_A)], "only the node with a password is contacted")
        ea = mon.ext_clients.get(A) or {}
        self.assertNotEqual(ea.get("kind"), "nopass", ea)
        self.assertEqual(len(ea.get("devices") or []), 1, ea)
        for mac, name in ((B, "Attic Bravo"), (C, "Porch Charlie")):
            with self.subTest(mac=mac):
                e = mon.ext_clients.get(mac) or {}
                self.assertEqual(e.get("kind"), "nopass", e)
                self.assertIn(name, e.get("error") or "", e)
                self.assertIn("password", (e.get("error") or "").lower(), e)


class RestartPasswordTest(_Iso):
    """FR-004, scenario 2: own, else shared, else router."""

    def restart(self):
        calls = []

        def fake(ip, password, username="admin"):
            calls.append((ip, password))
            return "FakeExtenderClient"
        mon = self.monitor()
        with mock.patch.object(netmon, "restart_extender", fake):
            res = mon.action_restart_extender(A)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0][0], IP_A)
        return calls[0][1]

    def test_own_password_first(self):
        netstore.set_secret(own_name(A), PW_A)
        netstore.set_secret("extender", PW_SHARED)
        netstore.set_secret("router", PW_ROUTER)
        self.assertEqual(self.restart(), PW_A)

    def test_shared_when_no_own(self):
        netstore.set_secret(own_name(B), PW_B)            # another extender's own password is never used
        netstore.set_secret("extender", PW_SHARED)
        netstore.set_secret("router", PW_ROUTER)
        self.assertEqual(self.restart(), PW_SHARED)

    def test_router_last(self):
        netstore.set_secret(own_name(B), PW_B)
        netstore.set_secret("router", PW_ROUTER)
        self.assertEqual(self.restart(), PW_ROUTER)


class _Demo(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        wipe()
        self.t0 = time.time() - 0.001

    def tearDown(self):
        wipe()
        super().tearDown()

    def new_security_events(self):
        return [r["message"] or "" for r in self.mon.db.q("SELECT * FROM events WHERE kind='security' AND ts>=?",
                                                           (self.t0,))]


class SettingsGetTest(_Demo):
    """FR-005, scenarios 1 and 6."""

    def test_flags_per_node_never_values(self):
        netstore.set_secret(own_name(D1), PW_A)
        netstore.set_secret("extender", PW_SHARED)
        netstore.set_secret("router", PW_ROUTER)
        status, s = support.get("/api/settings")
        self.assertEqual(status, 200, s)
        self.assertIn("extender_passwords", s)
        self.assertEqual(s["extender_passwords"], {D1: True, D2: False, D3: False})
        raw = json.dumps(s)
        for pw in (PW_A, PW_SHARED, PW_ROUTER):
            self.assertNotIn(pw, raw)


class SettingsPostTest(_Demo):
    """FR-006 / FR-008, scenarios 1, 4 and 6."""

    def save(self, **data):
        return support.post("/api/settings", data)

    def test_store_configured_only(self):
        status, res = self.save(extender_passwords={lower_colon(D1): PW_A, UNKNOWN: PW_B, D2: ""})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(netstore.get_secret(own_name(D1)), PW_A, "configured MAC in any spelling is stored")
        self.assertIsNone(netstore.get_secret(own_name(UNKNOWN)), "unknown MAC must be ignored")
        self.assertIsNone(netstore.get_secret(own_name(D2)), "empty string means keep (nothing stored)")
        self.assertIsNone(netstore.get_secret("extender"), "the shared password is untouched")

    def test_empty_keeps_existing(self):
        netstore.set_secret(own_name(D2), PW_B)
        self.save(extender_passwords={D2: ""})
        self.assertEqual(netstore.get_secret(own_name(D2)), PW_B)

    def test_truncated_to_128(self):
        self.save(extender_passwords={D1: "p" * 300})
        self.assertEqual(netstore.get_secret(own_name(D1)), "p" * 128)

    def test_clear_one(self):
        netstore.set_secret(own_name(D1), PW_A)
        netstore.set_secret(own_name(D2), PW_B)
        netstore.set_secret("extender", PW_SHARED)
        status, res = self.save(extender_passwords_clear=[lower_colon(D1)])
        self.assertTrue(res.get("ok"), res)
        self.assertIsNone(netstore.get_secret(own_name(D1)))
        self.assertEqual(netstore.get_secret(own_name(D2)), PW_B)
        self.assertEqual(netstore.get_secret("extender"), PW_SHARED, "the shared password stays")
        _, s = support.get("/api/settings")
        self.assertEqual(s.get("extender_passwords"), {D1: False, D2: True, D3: False})

    def test_clear_unknown_ignored(self):
        netstore.set_secret(own_name(UNKNOWN), PW_B)
        self.save(extender_passwords_clear=[UNKNOWN])
        self.assertEqual(netstore.get_secret(own_name(UNKNOWN)), PW_B, "only configured extenders can be cleared")

    def test_security_event_names_extender_never_password(self):
        self.save(extender_passwords={D1: PW_A})
        ev = self.new_security_events()
        self.assertTrue(any(DEMO_NAME[D1] in m for m in ev), ev)
        self.t0 = time.time() - 0.001
        self.save(extender_passwords_clear=[D1])
        ev2 = self.new_security_events()
        self.assertTrue(any(DEMO_NAME[D1] in m for m in ev2), ev2)
        allmsg = " ".join(r["message"] or "" for r in self.mon.db.q("SELECT * FROM events"))
        self.assertNotIn(PW_A, allmsg)

    def test_needs_pin(self):
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = self.save(extender_passwords={D1: PW_A})
        self.assertEqual(status, 403, res)
        self.assertTrue(res.get("need_pin"), res)
        self.assertIsNone(netstore.get_secret(own_name(D1)))


class RemovalTest(_Demo):
    """FR-007, scenario 5."""

    def test_unmark_deletes_own_password(self):
        netstore.set_secret(own_name(D1), PW_A)
        netstore.set_secret(own_name(D2), PW_B)
        status, res = support.post("/api/mesh_node", {"mac": D1, "on": False})
        self.assertEqual(status, 200, res)
        self.assertIsNone(netstore.get_secret(own_name(D1)))
        self.assertEqual(netstore.get_secret(own_name(D2)), PW_B, "other extenders keep theirs")

    def test_forget_secrets_deletes_all(self):
        # forget_secrets loads config itself: support's config.json holds DEFAULT_MESH_NODES (demo never saves it)
        for i, m in enumerate(DEMO_NODES):
            netstore.set_secret(own_name(m), f"made-up-{i}")
        for n in support.TEST_SECRETS:
            netstore.set_secret(n, "made-up-x")
        netmon.forget_secrets()
        for name in [own_name(m) for m in DEMO_NODES] + list(support.TEST_SECRETS):
            with self.subTest(name=name):
                self.assertIsNone(netstore.get_secret(name))


class DashboardTest(unittest.TestCase):
    """Scenario 1 (UI) and the innerHTML rule."""

    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def test_sends_new_fields(self):
        for key in ("extender_passwords", "extender_passwords_clear"):
            self.assertTrue(re.search(r"\b%s\b" % key, self.html), f"dashboard never sends {key}")

    def test_one_field_per_extender(self):
        self.assertTrue("s-epw-" in self.html or "s-epws" in self.html, "no per-extender password inputs")

    def test_inner_html_only_cleared(self):
        for m in re.finditer(r"innerHTML\s*(\+?=)\s*([^;,)]*)", self.html):
            self.assertEqual(m.group(1), "=", m.group(0))
            self.assertIn(m.group(2).strip(), ('""', "''"), m.group(0))


if __name__ == "__main__":
    unittest.main()
