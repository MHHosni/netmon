"""3.10.2 (T002): hosts listed under each extender (specs/009-extender-hosts).

Written before the feature exists (FR-008), so these fail until T003/T004 are done.
Covers FR-001..FR-007 and acceptance scenarios 1-5. Monitors are isolated (support.make_monitor, demo=False unless
the test is about demo); extender readings are put straight into Monitor.ext_clients, so nothing is ever read from
a real extender. All MACs, addresses and names are made up."""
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

A, B, C = "34-60-F9-5E-71-0A", "D8-07-B6-33-4C-6B", "34-60-F9-5E-C4-82"     # configured extenders
H1, H2, H3, H4 = "02-AB-00-00-00-01", "02-AB-00-00-00-02", "02-AB-00-00-00-03", "02-AB-00-00-00-04"
EVERY = 120
WINDOW = 2 * EVERY + 5
T = 1_000_000.0
HOST_KEYS = {"mac", "ip", "name", "conn", "known"}
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def nodes():
    return [{"mac": A, "model": "RE450", "name": "Living room RE450", "ip": "192.168.0.201"},
            {"mac": B, "model": "RE200", "name": "", "ip": "192.168.0.202"},
            {"mac": C, "model": "RE450", "name": "Garage RE450", "ip": "192.168.0.203"}]


def entry(at, devices):
    return {"at": at, "devices": devices, "error": None, "kind": None, "retry_at": at + EVERY}


class _Base(unittest.TestCase):
    def setUp(self):
        self.mons = []
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        p = mock.patch.object(netmon, "vendor_of", lambda mac: "")       # deterministic maker lookup
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        for m in self.mons:
            support.close_monitor(m)

    def monitor(self, demo=False, **cfg):
        cfg.setdefault("router_type", "tplink")
        mon = support.make_monitor(nodes(), demo=demo, **cfg)
        self.mons.append(mon)
        return mon

    def hosts(self, mon, devices, node=A, t=T, at=None, known=None):
        self.assertTrue(hasattr(mon, "ext_hosts"), "Monitor.ext_hosts is not implemented yet")
        mon.ext_clients = {netmon.norm_mac(node): entry(T if at is None else at, devices)}
        return mon.ext_hosts(node, t, known or {})


# ------------------------------------------------------------------ freshness
class FreshnessTest(_Base):
    def test_fresh_reading_gives_list(self):
        """FR-001 / scenario 1: a fresh reading gives a list (also right at the 2 x 120 + 5 s edge)."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad")])
        self.assertIsInstance(out, list)
        self.assertEqual([h["mac"] for h in out], [H1])
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad")], at=T - WINDOW)
        self.assertIsInstance(out, list, "a reading exactly 245 s old is still fresh")

    def test_stale_reading_gives_none(self):
        """Scenario 3: older than 2 x 120 + 5 s -> None."""
        mon = self.monitor()
        self.assertIsNone(self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad")], at=T - WINDOW - 1))

    def test_no_reading_or_no_password_gives_none(self):
        """Scenario 3: reading off (no entry), no password (nopass entry without "at") -> None."""
        mon = self.monitor()
        self.assertTrue(hasattr(mon, "ext_hosts"), "Monitor.ext_hosts is not implemented yet")
        mon.ext_clients = {}
        self.assertIsNone(mon.ext_hosts(A, T, {}))
        mon.ext_clients = {A: {"error": "Save the extender password in Settings to read its devices",
                               "kind": "nopass"}}
        self.assertIsNone(mon.ext_hosts(A, T, {}))

    def test_node_mac_is_normalized(self):
        mon = self.monitor()
        self.assertTrue(hasattr(mon, "ext_hosts"), "Monitor.ext_hosts is not implemented yet")
        mon.ext_clients = {A: entry(T, [dev(H1, "192.168.0.150", "Kids-iPad")])}
        out = mon.ext_hosts(A.lower().replace("-", ":"), T, {})
        self.assertEqual([h["mac"] for h in (out or [])], [H1])

    def test_no_network(self):
        """FR-006: building the list contacts nobody."""
        mon = self.monitor()
        with support.no_network() as attempts:
            self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad")])
        self.assertEqual(attempts, [])


# --------------------------------------------------------------------- fields
class FieldsTest(_Base):
    def test_exact_keys_and_normalized_mac(self):
        """FR-002: exactly mac, ip, name, conn, known; MAC normalized."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1.lower().replace("-", ":"), "192.168.0.150", "Kids-iPad", "HOST_5G")])
        self.assertEqual(len(out), 1, out)
        h = out[0]
        self.assertEqual(set(h), HOST_KEYS)
        self.assertEqual(h, {"mac": H1, "ip": "192.168.0.150", "name": "Kids-iPad", "conn": "HOST_5G",
                             "known": False})

    def test_ip_private_lan_only(self):
        """FR-002: ip is a private LAN IPv4 or ""."""
        mon = self.monitor()
        cases = [("192.168.0.150", "192.168.0.150"), (" 10.1.2.3 ", "10.1.2.3"), ("8.8.8.8", ""),
                 ("0.0.0.0", ""), ("not-an-ip", ""), ("", ""), (None, ""), ("192.168.0.150/24", "")]
        for raw, want in cases:
            with self.subTest(ip=raw):
                out = self.hosts(mon, [dev(H1, raw, "Kids-iPad")])
                self.assertEqual(out[0]["ip"], want)

    def test_conn_is_string(self):
        mon = self.monitor()
        for raw, want in (("HOST_2G", "HOST_2G"), (None, ""), ("", ""), (5, "5")):
            with self.subTest(conn=raw):
                out = self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad", conn=raw)])
                self.assertEqual(out[0]["conn"], want)
                self.assertIsInstance(out[0]["conn"], str)

    def test_known_flag(self):
        """FR-002: known is True exactly for MACs in the devices table."""
        mon = self.monitor()
        known = {H1: {"mac": H1, "name": "", "hostname": "Kids-iPad", "ip": "192.168.0.150"}}
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad"), dev(H2, "192.168.0.151", "Game-Console")],
                         known=known)
        flags = {h["mac"]: h["known"] for h in out}
        self.assertIs(flags[H1], True)
        self.assertIs(flags[H2], False)


# ----------------------------------------------------------------------- name
class NameTest(_Base):
    def test_known_label_wins(self):
        """Scenario 2 / FR-003: the name the user gave a known device beats the extender's hostname."""
        mon = self.monitor()
        known = {H1: {"mac": H1, "name": "Kids tablet (blue)", "hostname": "Kids-iPad", "ip": "192.168.0.150"}}
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "iPad-ext-name")], known=known)
        self.assertEqual(out[0]["name"], "Kids tablet (blue)")
        self.assertEqual(out[0]["name"], netmon.label_of(known[H1]))

    def test_known_without_custom_name_uses_label_of(self):
        mon = self.monitor()
        known = {H1: {"mac": H1, "name": "", "hostname": "Kids-iPad", "ip": "192.168.0.150"}}
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "iPad-ext-name")], known=known)
        self.assertEqual(out[0]["name"], "Kids-iPad")

    def test_hostname_when_unknown(self):
        mon = self.monitor()
        with mock.patch.object(netmon, "vendor_of", lambda mac: "Acme Devices"):
            out = self.hosts(mon, [dev(H1, "192.168.0.150", "Game-Console")])
        self.assertEqual(out[0]["name"], "Game-Console")

    def test_vendor_when_no_hostname(self):
        mon = self.monitor()
        with mock.patch.object(netmon, "vendor_of", lambda mac: "Acme Devices"):
            out = self.hosts(mon, [dev(H1, "192.168.0.150", "")])
        self.assertEqual(out[0]["name"], "Acme Devices")

    def test_mac_when_nothing_else(self):
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "")])
        self.assertEqual(out[0]["name"], H1)

    def test_control_characters_removed_and_trimmed(self):
        """FR-003: control characters (\\x00-\\x1f, \\x7f) never reach the name; it is trimmed."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", " \tKids\x00-iPad\x1b[31m\x7f\r\n ")])
        name = out[0]["name"]
        self.assertIsNone(CONTROL.search(name), repr(name))
        self.assertEqual(name, name.strip())
        self.assertTrue(name.startswith("Kids"), repr(name))
        self.assertIn("iPad", name)

    def test_control_characters_removed_from_known_label(self):
        mon = self.monitor()
        known = {H1: {"mac": H1, "name": "Tablet\x07\x1b", "hostname": "", "ip": "192.168.0.150"}}
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "")], known=known)
        self.assertEqual(out[0]["name"], "Tablet")

    def test_name_at_most_64(self):
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "x" * 100)])
        self.assertEqual(out[0]["name"], "x" * 64)
        known = {H2: {"mac": H2, "name": "y" * 90, "hostname": "", "ip": "192.168.0.151"}}
        out = self.hosts(mon, [dev(H2, "192.168.0.151", "")], known=known)
        self.assertEqual(out[0]["name"], "y" * 64)


# ------------------------------------------------------------------- skipping
class SkipTest(_Base):
    def test_invalid_macs_skipped(self):
        """Scenario 5 / FR-002: entries without a valid MAC are never listed."""
        mon = self.monitor()
        out = self.hosts(mon, [dev("not-a-mac", "192.168.0.160", "bad-1"), dev("", "192.168.0.161", "bad-2"),
                               dev(None, "192.168.0.162", "bad-3"), dev("02-AB-00-00-00", "192.168.0.163", "bad-4"),
                               dev(H1, "192.168.0.150", "Kids-iPad")])
        self.assertEqual([h["mac"] for h in out], [H1])

    def test_duplicates_skipped(self):
        """Scenario 5: the same MAC (in any spelling) is listed once."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "Kids-iPad"),
                               dev(H1.lower().replace("-", ":"), "192.168.0.150", "Kids-iPad"),
                               dev(H1.replace("-", ""), "192.168.0.155", "Kids-iPad-2")])
        self.assertEqual([h["mac"] for h in out], [H1])

    def test_extender_macs_skipped(self):
        """Scenario 5: this extender's own MAC and any other configured extender's MAC are never listed."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(A, "192.168.0.201", "RE450"), dev(B.lower(), "192.168.0.202", "RE200"),
                               dev(C.replace("-", ":"), "192.168.0.203", "RE450"),
                               dev(H1, "192.168.0.150", "Kids-iPad")])
        self.assertEqual([h["mac"] for h in out], [H1])


# ---------------------------------------------------------------- sort / cap
class OrderTest(_Base):
    def test_sorted_case_insensitive(self):
        """FR-004: sorted by name, ignoring case."""
        mon = self.monitor()
        out = self.hosts(mon, [dev(H1, "192.168.0.150", "charlie"), dev(H2, "192.168.0.151", "Alpha"),
                               dev(H3, "192.168.0.152", "beta"), dev(H4, "192.168.0.153", "Delta")])
        self.assertEqual([h["name"] for h in out], ["Alpha", "beta", "charlie", "Delta"])

    def test_at_most_200(self):
        """FR-004: at most 200 hosts."""
        mon = self.monitor()
        many = [dev(f"02-AB-00-00-{k // 256:02X}-{k % 256:02X}", f"192.168.{1 + k // 250}.{1 + k % 250}",
                    f"host-{k:03d}") for k in range(250)]
        out = self.hosts(mon, many)
        self.assertEqual(len(out), 200)
        names = [h["name"] for h in out]
        self.assertEqual(names, sorted(names, key=str.lower))
        self.assertEqual(len({h["mac"] for h in out}), 200)


# -------------------------------------------------------------------- summary
class SummaryTest(_Base):
    def mesh(self, mon):
        return {m["mac"]: m for m in netmon.summary(mon.db, mon)["mesh"]}

    def test_hosts_and_clients(self):
        """FR-001 / FR-004 / scenario 1-3: fresh -> hosts list and clients == len(hosts); stale / no reading /
        no password -> both None."""
        mon = self.monitor()
        t = time.time()
        mon.ext_clients = {
            A: entry(t, [dev(H1, "192.168.0.150", "Kids-iPad"), dev(H2, "192.168.0.151", "Game-Console"),
                         dev(A, "192.168.0.201", "RE450"), dev("not-a-mac", "192.168.0.160", "bad"),
                         dev(H1.lower(), "192.168.0.150", "Kids-iPad")]),
            B: entry(t - WINDOW - 30, [dev(H3, "192.168.0.152", "Laptop")]),
            # C: no reading at all
        }
        mesh = self.mesh(mon)
        for mac in (A, B, C):
            self.assertIn("hosts", mesh[mac], f"{mac}: summary has no 'hosts'")
        hosts = mesh[A]["hosts"]
        self.assertIsInstance(hosts, list)
        self.assertEqual([h["mac"] for h in hosts], [H2, H1])          # sorted: Game-Console, Kids-iPad
        for h in hosts:
            self.assertEqual(set(h), HOST_KEYS)
        self.assertEqual(mesh[A]["clients"], len(hosts))
        self.assertEqual(mesh[A]["clients"], 2)
        self.assertIsNone(mesh[B]["hosts"])
        self.assertIsNone(mesh[B]["clients"])
        self.assertIsNone(mesh[C]["hosts"])
        self.assertIsNone(mesh[C]["clients"])

    def test_no_password_keeps_hint(self):
        """Scenario 3: no password -> no host list, the error line is still there."""
        mon = self.monitor(ext_read=True)
        mon._read_extenders(time.time())                       # no extender password saved: nopass, nobody read
        mesh = self.mesh(mon)
        self.assertIn("hosts", mesh[A], "summary has no 'hosts'")
        self.assertIsNone(mesh[A]["hosts"])
        self.assertIn("extender password", (mesh[A].get("read_error") or "").lower())

    def test_known_hosts_use_device_table(self):
        """Scenario 1-2: a host in the devices table is known and shows its custom name."""
        mon = self.monitor()
        mon.db.x("INSERT INTO devices (mac, name, hostname, ip, first_seen, last_seen, online) VALUES (?,?,?,?,?,?,?)",
                 (H1, "Kids tablet (blue)", "Kids-iPad", "192.168.0.150", 1.0, 1.0, 1))
        t = time.time()
        mon.ext_clients = {A: entry(t, [dev(H1, "192.168.0.150", "iPad-ext-name"),
                                        dev(H2, "192.168.0.151", "Game-Console")])}
        hosts = {h["mac"]: h for h in (self.mesh(mon)[A].get("hosts") or [])}
        self.assertIn(H1, hosts, "summary hosts missing")
        self.assertIs(hosts[H1]["known"], True)
        self.assertEqual(hosts[H1]["name"], "Kids tablet (blue)")
        self.assertIs(hosts[H2]["known"], False)
        self.assertEqual(hosts[H2]["name"], "Game-Console")


# ----------------------------------------------------------------------- demo
DEMO_EXT_IPS = ("192.168.0.201", "192.168.0.202", "192.168.0.203")


class DemoTest(_Base):
    def router_macs(self):
        return {netmon.norm_mac(m) for m, _, _ in netmon.FakeRouter.DEVICES}

    def test_fake_reader_includes_known_device(self):
        """FR-007: the demo extender lists include at least one device the (fake) router also lists."""
        reader = netmon.FakeExtenderReader()
        with support.no_network() as attempts:
            macs = {netmon.norm_mac(d["mac"]) for ip in DEMO_EXT_IPS for d in reader(ip, "demo")}
        self.assertEqual(attempts, [])
        self.assertTrue(macs & self.router_macs(), f"no FakeRouter device in the demo extender lists: {sorted(macs)}")

    def test_demo_summary_shows_known_host(self):
        """FR-007: in demo, the Mesh tab data has host lists, and at least one host is known."""
        mon = self.monitor(demo=True, ext_read=True)
        for mac, ip, host in netmon.FakeRouter.DEVICES:                   # what NetMon already knows
            mon.db.x("INSERT INTO devices (mac, hostname, ip, first_seen, last_seen, online) VALUES (?,?,?,?,?,?)",
                     (mac, host, ip, 1.0, 1.0, 1))
        with support.no_network() as attempts:
            mon._read_extenders(time.time())
        self.assertEqual(attempts, [])
        mesh = netmon.summary(mon.db, mon)["mesh"]
        lists = [m.get("hosts") for m in mesh]
        self.assertTrue(any(isinstance(h, list) and h for h in lists), f"no demo host list: {lists}")
        known = [h for lst in lists if lst for h in lst if h["known"]]
        self.assertTrue(known, "no demo host is a device NetMon already knows")


# ------------------------------------------------------------------ dashboard
class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def body(self, name):
        m = re.search(r"^function\s+" + name + r"\s*\(.*?(?=^(?:async\s+)?function\s|^const\s|^let\s|</script>)",
                      self.html, re.S | re.M)
        self.assertIsNotNone(m, f"dashboard.html has no top-level function {name}()")
        return m.group(0)

    def test_host_list_function_is_used(self):
        """Scenario 1: hostList() exists and is called (from the extender's read line)."""
        self.body("hostList")
        self.assertGreaterEqual(len(re.findall(r"\bhostList\s*\(", self.html)), 2, "hostList() is never called")
        self.assertTrue("devices connected" in self.html, "no 'devices connected' header text")

    def test_collapse_state_survives_refresh(self):
        """Scenario 4: the collapsed set is a top-level Set (not rebuilt on every render) and is toggled."""
        self.assertTrue(re.search(r"(?m)^(?:const|let)\s+hostsCollapsed\s*=\s*new Set\b", self.html),
                        "no top-level `const hostsCollapsed = new Set(...)`")
        self.assertTrue(re.search(r"hostsCollapsed\.has\(", self.html), "hostsCollapsed is never read")
        self.assertTrue(re.search(r"hostsCollapsed\.(?:add|delete)\(", self.html), "hostsCollapsed is never toggled")

    def test_known_hosts_open_drawer(self):
        """Scenario 1: clicking a known host opens its device panel."""
        b = self.body("hostList")
        self.assertIn("openDrawer", b)
        self.assertIn(".known", b)

    def test_host_text_as_text(self):
        """FR-005: host data goes through el(..., {text}) / textContent, never innerHTML or inline handlers."""
        b = self.body("hostList")
        self.assertNotIn("innerHTML", b)
        self.assertNotRegex(b, r"insertAdjacentHTML|outerHTML|document\.write")
        self.assertRegex(b, r"\btext\s*:")
        self.assertRegex(b, r"\bBAND\b", "band shown via BAND")


if __name__ == "__main__":
    unittest.main()
