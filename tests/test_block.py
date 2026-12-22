"""3.10.0 US3 (T004): block and unblock devices (specs/008-block-extenders-log).

Covers FR-006, FR-007, FR-008, FR-009, US3-1..6, SC-003 and the edge cases (already blocked / not blocked, router
busy). The MR/VR Access Control functions run against FakeMRClient (no router); RouterReader is the real class
(support.REAL) given fake clients; Monitor tests use isolated monitors with a spy driver; API tests use the shared
demo instance."""
import os
import re
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netprobe  # noqa: E402
drivers = support.drivers

TV, PHONE, TABLET = "AA-BB-CC-DD-EE-01", "AA-BB-CC-DD-EE-02", "AA-BB-CC-DD-EE-03"
NODE_A, NODE_B = "34-60-F9-5E-71-0A", "D8-07-B6-33-4C-6B"
RADIO_A = "32-60-F9-5E-71-0A"           # locally administered, same last four bytes as NODE_A
STANDIN_B = "32-4C-6B-AA-BB-CC"         # RE200 (NODE_B) MAC-translation stand-in for a client ...AA-BB-CC
DEMO_ANKER = "7C-E9-13-3D-11-A1"        # FakeRouter device, not protected


# ------------------------------------------------------------------ fake MR client
class FakeActItem:
    GET, SET, ADD, DEL, GL = 1, 2, 3, 4, 5

    def __init__(self, type, oid, stack="0,0,0,0,0,0", pstack="0,0,0,0,0,0", attrs=None):
        self.type, self.oid, self.stack, self.pstack, self.attrs = type, oid, stack, pstack, attrs

    def __repr__(self):
        return f"ActItem({self.type}, {self.oid!r}, stack={self.stack!r}, attrs={self.attrs!r})"


def host(n, mac, name="TV", parent="0", type_="1"):
    return {"stack": f"{n},0,0,0,0,0", "type": type_, "entryName": name, "isParentCtrl": parent, "mac": mac}


class FakeMRClient:
    """A TP-Link MR/VR client: req_act(acts) -> (raw_text, merged) in the MR raw format. Records every act.
    store=False: the router accepts ADD but doesn't keep it; delete=False: DEL is accepted but ignored."""
    ActItem = FakeActItem

    def __init__(self, enable=True, blacklist=True, hosts=None, store=True, delete=True):
        self.enable, self.blacklist = enable, blacklist
        self.hosts = list(hosts or [])
        self.store, self.delete = store, delete
        self.acts = []
        self.calls = []

    def authorize(self):
        self.calls.append("authorize")

    def logout(self):
        self.calls.append("logout")

    def req_act(self, acts):
        acts = list(acts)
        self.acts.extend(acts)
        self.calls.append(("req_act", [(a.type, a.oid) for a in acts]))
        lines = []
        for i, a in enumerate(acts):
            if a.type == FakeActItem.GET and a.oid == "FIREWALL":
                lines += [f"[0,0,0,0,0,0]{i}", f"enable={int(self.enable)}", f"defaultAction={int(self.blacklist)}"]
            elif a.type == FakeActItem.GL and a.oid == "INTERNAL_HOST":
                for h in self.hosts:
                    lines += [f"[{h['stack']}]{i}", f"type={h['type']}", f"entryName={h['entryName']}",
                              f"isParentCtrl={h['isParentCtrl']}", f"mac={h['mac']}"]
            elif a.type == FakeActItem.ADD and a.oid == "INTERNAL_HOST":
                kv = dict(x.split("=", 1) for x in (a.attrs or []))
                n = max([int(h["stack"].split(",")[0]) for h in self.hosts] or [0]) + 1
                if self.store:
                    self.hosts.append(host(n, kv.get("mac", ""), kv.get("entryName", ""), kv.get("isParentCtrl", "0"),
                                           kv.get("type", "1")))
                lines.append(f"[{n},0,0,0,0,0]{i}")
            elif a.type == FakeActItem.DEL and a.oid == "INTERNAL_HOST":
                if self.delete:
                    self.hosts = [h for h in self.hosts if h["stack"] != a.stack]
        lines.append("[error]0")
        return "\n".join(lines) + "\n", {}

    def of(self, type_, oid=None):
        return [a for a in self.acts if a.type == type_ and (oid is None or a.oid == oid)]


SAMPLE = ("[1,0,0,0,0,0]0\ntype=1\nentryName=TV\nisParentCtrl=0\nmac=AA:BB:CC:DD:EE:01\n"
          "[2,0,0,0,0,0]0\ntype=1\nentryName=Kid tablet\nisParentCtrl=1\nmac=AA:BB:CC:DD:EE:03\n"
          "[error]0\n[3,0,0,0,0,0]0\nmac=AA:BB:CC:DD:EE:09\n")


class MrAclTest(unittest.TestCase):
    """FR-006, US3-1/2/5/6 and edge cases, against drivers.mr_* (MR/VR Access Control, experimental)."""

    def need(self, *names):
        for n in names:
            self.assertTrue(hasattr(drivers, n), f"drivers.{n} is not implemented yet")

    def test_constant(self):
        self.need("MR_ACL")
        self.assertEqual(drivers.MR_ACL, {"fw": "FIREWALL", "host": "INTERNAL_HOST"})

    def test_parse_keeps_stacks_and_stops_at_error(self):
        self.need("mr_parse")
        rows = drivers.mr_parse(SAMPLE)
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual([r["__stack"] for r in rows], ["1,0,0,0,0,0", "2,0,0,0,0,0"])
        self.assertEqual([int(r["__index"]) for r in rows], [0, 0])
        self.assertEqual((rows[0]["entryName"], rows[0]["isParentCtrl"], rows[0]["mac"], rows[0]["type"]),
                         ("TV", "0", "AA:BB:CC:DD:EE:01", "1"))
        self.assertEqual(rows[1]["entryName"], "Kid tablet")
        self.assertEqual(drivers.mr_parse(""), [])
        self.assertEqual(drivers.mr_parse("[error]0\n"), [])

    def test_acl_state(self):
        self.need("mr_acl_state")
        for en, bl in ((True, True), (True, False), (False, True), (False, False)):
            with self.subTest(enable=en, blacklist=bl):
                c = FakeMRClient(enable=en, blacklist=bl)
                self.assertEqual(drivers.mr_acl_state(c), {"enable": en, "blacklist": bl})
                gets = c.of(FakeActItem.GET, "FIREWALL")
                self.assertEqual(len(gets), 1)
                self.assertEqual(sorted(gets[0].attrs), ["defaultAction", "enable"])
                self.assertEqual(c.of(FakeActItem.SET), [])

    def test_blocked_list(self):
        self.need("mr_blocked")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:01", "TV"),
                                host(2, "AA:BB:CC:DD:EE:03", "Kid tablet", parent="1"),   # parental control
                                host(3, "aa:bb:cc:dd:ee:02", "Phone", parent=""),
                                host(4, "not-a-mac", "Broken")])
        rows = drivers.mr_blocked(c)
        self.assertEqual([(r["mac"], r["name"], r["stack"]) for r in rows],
                         [(TV, "TV", "1,0,0,0,0,0"), (PHONE, "Phone", "3,0,0,0,0,0")])
        gl = c.of(FakeActItem.GL, "INTERNAL_HOST")
        self.assertEqual(len(gl), 1)
        self.assertEqual(sorted(gl[0].attrs), sorted(["type", "entryName", "isParentCtrl", "mac"]))

    def test_block_refused_unless_blacklist_on(self):
        """US3-5: Access Control off or in whitelist mode -> refuse; never switch it on or change its mode."""
        self.need("mr_block")
        for en, bl in ((False, True), (True, False), (False, False)):
            with self.subTest(enable=en, blacklist=bl):
                c = FakeMRClient(enable=en, blacklist=bl)
                with self.assertRaises(RuntimeError) as cm:
                    drivers.mr_block(c, PHONE, "Phone")
                self.assertIn("Access Control", str(cm.exception))
                self.assertEqual(c.of(FakeActItem.ADD), [])
                self.assertEqual(c.of(FakeActItem.SET), [])
                self.assertEqual(c.of(FakeActItem.DEL), [])
                self.assertEqual(c.hosts, [])

    def test_block_adds_and_verifies(self):
        """US3-1: ADD INTERNAL_HOST with the contract's attributes, then re-read."""
        self.need("mr_block")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:01", "TV")])
        drivers.mr_block(c, "aa-bb-cc-dd-ee-02", "Phone")
        adds = c.of(FakeActItem.ADD, "INTERNAL_HOST")
        self.assertEqual(len(adds), 1, c.acts)
        self.assertEqual(adds[0].attrs, ["type=1", "entryName=Phone", "isParentCtrl=0", "mac=AA:BB:CC:DD:EE:02"])
        after = c.acts[c.acts.index(adds[0]) + 1:]
        self.assertTrue(any(a.type == FakeActItem.GL and a.oid == "INTERNAL_HOST" for a in after),
                        "the entry must be verified by re-reading after ADD")
        self.assertEqual(c.of(FakeActItem.SET), [])
        self.assertIn("AA:BB:CC:DD:EE:02", [h["mac"] for h in c.hosts])

    def test_block_name_truncated(self):
        self.need("mr_block")
        c = FakeMRClient()
        drivers.mr_block(c, PHONE, "N" * 50)
        self.assertIn("entryName=" + "N" * 31, c.of(FakeActItem.ADD)[0].attrs)

    def test_block_name_cannot_inject_fields(self):
        """Security: a device name (router hostname, attacker-controlled) must not add lines/fields to the raw
        request."""
        self.need("mr_block")
        c = FakeMRClient()
        drivers.mr_block(c, PHONE, "x\r\nmac=11:22:33:44:55:66")
        attrs = c.of(FakeActItem.ADD)[0].attrs
        for a in attrs:
            self.assertNotIn("\n", a)
            self.assertNotIn("\r", a)
        self.assertEqual([a for a in attrs if a.startswith("mac=")], ["mac=AA:BB:CC:DD:EE:02"])

    def test_block_already_listed_is_noop(self):
        """Edge case: blocking an already blocked device succeeds and changes nothing."""
        self.need("mr_block")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:02", "Phone")])
        drivers.mr_block(c, PHONE, "Phone")
        self.assertEqual(c.of(FakeActItem.ADD), [])
        self.assertEqual(len(c.hosts), 1)

    def test_block_not_stored_raises(self):
        """US3-6: router accepted ADD but the entry isn't there on re-reading -> failure."""
        self.need("mr_block")
        c = FakeMRClient(store=False)
        with self.assertRaises(RuntimeError) as cm:
            drivers.mr_block(c, PHONE, "Phone")
        self.assertIn("did not store", str(cm.exception))

    def test_unblock_deletes_by_stack(self):
        """US3-2: DEL INTERNAL_HOST with the entry's stack, then re-read."""
        self.need("mr_unblock")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:01", "TV"), host(5, "AA:BB:CC:DD:EE:02", "Phone")])
        drivers.mr_unblock(c, "aa:bb:cc:dd:ee:02")
        dels = c.of(FakeActItem.DEL, "INTERNAL_HOST")
        self.assertEqual(len(dels), 1)
        self.assertEqual(dels[0].stack, "5,0,0,0,0,0")
        after = c.acts[c.acts.index(dels[0]) + 1:]
        self.assertTrue(any(a.type == FakeActItem.GL for a in after), "unblock must verify by re-reading")
        self.assertEqual([h["mac"] for h in c.hosts], ["AA:BB:CC:DD:EE:01"])
        self.assertEqual(c.of(FakeActItem.SET), [])

    def test_unblock_not_listed_is_noop(self):
        self.need("mr_unblock")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:01", "TV")])
        drivers.mr_unblock(c, PHONE)
        self.assertEqual(c.of(FakeActItem.DEL), [])

    def test_unblock_still_there_raises(self):
        self.need("mr_unblock")
        c = FakeMRClient(hosts=[host(1, "AA:BB:CC:DD:EE:02", "Phone")], delete=False)
        with self.assertRaises(RuntimeError):
            drivers.mr_unblock(c, PHONE)


# ------------------------------------------------------------------ RouterReader
class LibClient:
    """A tplinkrouterc6u client that has the library's own block_device/unblock_device."""

    def __init__(self):
        self.calls = []

    def authorize(self):
        self.calls.append("authorize")

    def logout(self):
        self.calls.append("logout")

    def block_device(self, mac, name=None):
        self.calls.append(("block_device", netmon.norm_mac(mac), name))

    def unblock_device(self, mac):
        self.calls.append(("unblock_device", netmon.norm_mac(mac)))

    def get_blocked_devices(self):
        self.calls.append("get_blocked_devices")
        return []

    def req_act(self, acts):
        raise AssertionError("the library path must not send raw Access Control requests")


class RouterReaderBlockTest(unittest.TestCase):
    """FR-006: the TP-Link driver uses the library when it can block, else the experimental MR path; every call
    signs in, acts and signs out."""

    def reader(self, client):
        rr = support.REAL["RouterReader"]({"router_host": "http://192.168.0.1", "router_username": "admin",
                                            "router_client": "auto"}, "pw")
        rr._make_client = lambda: client
        for n in ("block", "unblock", "blocked"):
            self.assertTrue(hasattr(rr, n), f"RouterReader.{n} is not implemented yet")
        return rr

    def test_can_block(self):
        self.assertTrue(getattr(support.REAL["RouterReader"], "can_block", False))

    def test_library_path(self):
        c = LibClient()
        rr = self.reader(c)
        rr.block(PHONE, "Phone")
        self.assertEqual(c.calls, ["authorize", ("block_device", PHONE, "Phone"), "logout"])
        c.calls.clear()
        rr.unblock(PHONE)
        self.assertEqual(c.calls, ["authorize", ("unblock_device", PHONE), "logout"])
        c.calls.clear()
        rr.blocked()
        self.assertEqual(c.calls, ["authorize", "get_blocked_devices", "logout"])
        self.assertFalse(getattr(rr, "block_experimental", True))

    def test_mr_path(self):
        c = FakeMRClient()
        rr = self.reader(c)
        rr.block(PHONE, "Phone")
        self.assertEqual(len(c.of(FakeActItem.ADD, "INTERNAL_HOST")), 1)
        self.assertEqual((c.calls[0], c.calls[-1]), ("authorize", "logout"))
        self.assertIs(getattr(rr, "block_experimental", None), True)
        self.assertIn(PHONE, [netmon.norm_mac(d["mac"]) for d in rr.blocked()])
        rr.unblock(PHONE)
        self.assertEqual(len(c.of(FakeActItem.DEL, "INTERNAL_HOST")), 1)
        self.assertEqual(c.calls.count("authorize"), c.calls.count("logout"))

    def test_mr_refusal_still_logs_out(self):
        c = FakeMRClient(enable=False)
        rr = self.reader(c)
        with self.assertRaises(Exception) as cm:
            rr.block(PHONE, "Phone")
        self.assertIn("Access Control", str(cm.exception))
        self.assertEqual(c.calls[-1], "logout")
        self.assertEqual(c.of(FakeActItem.ADD), [])
        self.assertEqual(c.of(FakeActItem.SET), [])


class OtherDriversTest(unittest.TestCase):
    def test_other_drivers_cannot_block(self):
        """US3-4: Universal and the non-TP-Link drivers report can_block = False."""
        for cls in (drivers.UniversalDriver, drivers.AsusDriver, drivers.MikroTikDriver, drivers.HuaweiDriver,
                    drivers.ZteDriver, drivers.HuaweiHgDriver):
            with self.subTest(driver=cls.__name__):
                self.assertIs(getattr(cls, "can_block", None), False)

    def test_fake_router_simulates_blocking(self):
        """FR-009: demo blocking happens in memory, without any network access."""
        self.assertIs(getattr(netmon.FakeRouter, "can_block", None), True)
        fr = netmon.FakeRouter()
        with support.no_network() as attempts:
            fr.block(PHONE, "Phone")
            self.assertIn(PHONE, [netmon.norm_mac(d["mac"]) for d in fr.blocked()])
            fr.unblock(PHONE)
            self.assertNotIn(PHONE, [netmon.norm_mac(d["mac"]) for d in fr.blocked()])
        self.assertEqual(attempts, [])


# ------------------------------------------------------------------ Monitor.action_block
class SpyRouter(netmon.FakeRouter):
    can_block = True

    def __init__(self, fail=None):
        super().__init__()
        self.calls = []
        self.fail = fail
        self.lock_held_on_read = []
        self.mon = None

    def block(self, mac, name=None):
        self.calls.append(("block", netmon.norm_mac(mac)))
        if self.fail:
            raise self.fail

    def unblock(self, mac):
        self.calls.append(("unblock", netmon.norm_mac(mac)))
        if self.fail:
            raise self.fail

    def blocked(self):
        self.calls.append(("blocked",))
        return []

    def read(self):
        if self.mon is not None:
            self.lock_held_on_read.append(self.mon.router_lock.locked())
        return super().read()


class ActionBlockTest(unittest.TestCase):
    """FR-007 / US3-1..4 / SC-003 on an isolated (demo-flagged) monitor with a spy driver."""

    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=[{"mac": NODE_A, "model": "RE450", "name": "RE450 (71:0A)"},
                                                    {"mac": NODE_B, "model": "RE200", "name": "RE200"}])
        self.spy = SpyRouter()
        self.mon.router = self.spy
        self.assertTrue(hasattr(self.mon, "action_block"), "Monitor.action_block is not implemented yet")
        t = time.time()
        for mac, ip, name in ((TV, "192.168.0.50", "Living room TV"), (PHONE, "192.168.0.51", "")):
            self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                          "VALUES(?,?,?,?,?,?,?,1)", (mac, name, "phone" if not name else "", ip, "WIFI", t, t))

    def tearDown(self):
        support.close_monitor(self.mon)

    def block_events(self):
        return self.mon.db.q("SELECT * FROM events WHERE kind='block' ORDER BY rowid")

    def blocked_kv(self):
        return self.mon.db.kv_get("blocked", {}) or {}

    def test_block_then_unblock(self):
        """US3-1/2 + SC-003: two block events, kv updated, empty list at the end."""
        res = self.mon.action_block(TV, True)
        self.assertIs(res.get("ok"), True, res)
        self.assertTrue(res.get("message"))
        self.assertEqual(self.spy.calls, [("block", TV)])
        kv = self.blocked_kv()
        self.assertIn(TV, kv)
        self.assertIn("name", kv[TV])
        self.assertIn("at", kv[TV])
        ev = self.block_events()
        self.assertEqual(len(ev), 1)
        self.assertTrue(ev[0]["message"].startswith("Blocked "), ev[0])
        res = self.mon.action_block(TV, False)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(self.spy.calls[-1], ("unblock", TV))
        self.assertEqual(self.blocked_kv(), {})
        ev = self.block_events()
        self.assertEqual(len(ev), 2)
        self.assertTrue(ev[1]["message"].startswith("Unblocked "), ev[1])

    def test_mac_is_normalised(self):
        res = self.mon.action_block("aa:bb:cc:dd:ee:01", True)
        self.assertIs(res.get("ok"), True, res)
        self.assertIn(TV, self.blocked_kv())

    def test_invalid_mac(self):
        for bad in ("", None, "nonsense", "AA-BB-CC-DD-EE", 12345):
            with self.subTest(mac=bad):
                res = self.mon.action_block(bad, True)
                self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.spy.calls, [])
        self.assertEqual(self.block_events(), [])

    def protected_cases(self):
        t = time.time()
        pc, rtr = "08-00-27-00-00-13", "50-C7-BF-00-00-01"
        for mac, ip in ((pc, support.DEMO_PC_IP), (rtr, netmon.router_ip(self.mon.cfg))):
            self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                          "VALUES(?,?,?,?,?,?,?,1)", (mac, "", "", ip, "WIRED", t, t))
        return {"this PC (by IP)": pc, "router (by IP)": rtr, "extender": NODE_A, "extender (other)": NODE_B,
                "extender radio": RADIO_A, "extender stand-in": STANDIN_B}

    def test_protected_devices_refused(self):
        """US3-3: this PC, the router, extenders, radios and stand-ins are refused; the driver is never called."""
        for what, mac in self.protected_cases().items():
            with self.subTest(what=what):
                self.assertTrue(self.mon.protected_reason(mac), f"{what} must be protected")
                res = self.mon.action_block(mac, True)
                self.assertIs(res.get("ok"), False, res)
                self.assertTrue(res.get("message"), res)
        self.assertEqual(self.spy.calls, [])
        self.assertEqual(self.block_events(), [])
        self.assertEqual(self.blocked_kv(), {})

    def test_this_pc_by_local_mac_refused(self):
        """US3-3: this PC's own adapters (local_macs) are protected even without a matching IP."""
        own = "08-00-27-AB-CD-EF"
        with mock.patch.object(netmon, "local_macs", lambda: {own}, create=True):
            self.assertTrue(self.mon.protected_reason(own))
            res = self.mon.action_block(own, True)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.spy.calls, [])

    def test_ordinary_device_not_protected(self):
        self.assertIsNone(self.mon.protected_reason(TV))

    def test_driver_without_block(self):
        """US3-4: a driver that can't block -> refused with an explanation, driver not called."""
        self.spy.can_block = False
        res = self.mon.action_block(TV, True)
        self.assertIs(res.get("ok"), False, res)
        self.assertRegex(res.get("message", "").lower(), r"can.t block")
        self.assertEqual(self.spy.calls, [])
        self.assertEqual(self.block_events(), [])

    def test_router_busy(self):
        """Edge case: the router refuses (another admin signed in) -> error shown, nothing recorded."""
        self.spy.fail = RuntimeError("user already logged in")
        res = self.mon.action_block(TV, True)
        self.assertIs(res.get("ok"), False, res)
        self.assertTrue(res.get("message"))
        self.assertEqual(self.block_events(), [])
        self.assertEqual(self.blocked_kv(), {})

    def test_already_blocked_is_success(self):
        self.assertTrue(self.mon.action_block(TV, True).get("ok"))
        self.assertTrue(self.mon.action_block(TV, True).get("ok"))
        self.assertIn(TV, self.blocked_kv())

    def test_block_waits_for_router_session(self):
        """FR-008: block/unblock never overlaps a router read session (one lock)."""
        self.assertIsInstance(getattr(self.mon, "router_lock", None), type(threading.Lock()))
        self.mon.router_lock.acquire()
        try:
            th = threading.Thread(target=self.mon.action_block, args=(TV, True), daemon=True)
            th.start()
            th.join(0.4)
            self.assertEqual(self.spy.calls, [], "block ran while the router session lock was held")
        finally:
            self.mon.router_lock.release()
        th.join(5)
        self.assertEqual(self.spy.calls, [("block", TV)])

    def test_poll_reads_under_router_lock(self):
        """FR-008: poll_once holds router_lock around the driver read."""
        self.assertTrue(hasattr(self.mon, "router_lock"), "Monitor.router_lock is not implemented yet")
        self.spy.mon = self.mon
        with mock.patch.object(netprobe, "internet_check", lambda: (True, 5.0)):
            self.mon.poll_once()
        self.assertEqual(self.spy.lock_held_on_read, [True])
        self.assertFalse(self.mon.router_lock.locked())


class UniversalBlockTest(unittest.TestCase):
    def test_universal_refused(self):
        """US3-4: Universal mode can't block; nothing is scanned or contacted."""
        mon = support.make_monitor(demo=False, router_type="universal")
        try:
            self.assertTrue(hasattr(mon, "action_block"), "Monitor.action_block is not implemented yet")
            with mock.patch.object(mon.universal, "read", side_effect=AssertionError("no scan")), \
                    support.no_network() as attempts:
                res = mon.action_block(TV, True)
            self.assertIs(res.get("ok"), False, res)
            self.assertRegex(res.get("message", "").lower(), r"can.t block")
            self.assertEqual(attempts, [])
            self.assertEqual(mon.db.q("SELECT * FROM events WHERE kind='block'"), [])
        finally:
            support.close_monitor(mon)


# ------------------------------------------------------------------ HTTP API (demo instance)
class BlockApiTest(support.DemoStateMixin, unittest.TestCase):
    """FR-007: POST /api/block is SENSITIVE; GET /api/blocked is regular; summary carries the block state."""

    def setUp(self):
        super().setUp()
        support.wait_for(lambda: self.mon.db.q("SELECT 1 FROM devices WHERE mac=?", (DEMO_ANKER,)), 30,
                         "demo device in the list")

    def tearDown(self):
        try:
            if hasattr(self.mon, "action_block"):
                self.mon.action_block(DEMO_ANKER, False)
        finally:
            super().tearDown()

    def block_events(self):
        return self.mon.db.q("SELECT * FROM events WHERE kind='block'")

    def test_block_and_unblock(self):
        before = len(self.block_events())
        status, res = support.post("/api/block", {"mac": DEMO_ANKER, "block": True})
        self.assertEqual(status, 200, res)
        self.assertIs(res.get("ok"), True, res)
        status, res = support.get("/api/blocked")
        self.assertEqual(status, 200, res)
        self.assertTrue({"can_block", "experimental", "devices"} <= set(res), res)
        self.assertIs(res.get("can_block"), True, res)
        self.assertIn(DEMO_ANKER, [d["mac"] for d in res.get("devices", [])])
        d = next(d for d in res["devices"] if d["mac"] == DEMO_ANKER)
        self.assertTrue({"mac", "name", "at"} <= set(d), d)
        status, s = support.get("/api/summary")
        dev = next(x for x in s["devices"] if x["mac"] == DEMO_ANKER)
        self.assertIs(dev.get("blocked"), True)
        self.assertIn("can_block", s["status"])
        self.assertIn("block_experimental", s["status"])
        status, res = support.post("/api/block", {"mac": DEMO_ANKER, "block": False})
        self.assertEqual(status, 200, res)
        self.assertIs(res.get("ok"), True, res)
        status, res = support.get("/api/blocked")
        self.assertNotIn(DEMO_ANKER, [d["mac"] for d in res.get("devices", [])])
        status, s = support.get("/api/summary")
        dev = next(x for x in s["devices"] if x["mac"] == DEMO_ANKER)
        self.assertIs(dev.get("blocked"), False)
        self.assertEqual(len(self.block_events()), before + 2)

    def test_block_needs_pin_when_set(self):
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.post("/api/block", {"mac": DEMO_ANKER, "block": True})
        self.assertEqual(status, 403, res)
        self.assertIs(res.get("need_pin"), True, res)
        self.assertNotIn(DEMO_ANKER, self.mon.db.kv_get("blocked", {}) or {})

    def test_block_needs_token(self):
        for tok in (False, "wrong"):
            with self.subTest(token=tok):
                status, res = support.post("/api/block", {"mac": DEMO_ANKER, "block": True}, token=tok)
                self.assertEqual(status, 403, res)
        self.assertNotIn(DEMO_ANKER, self.mon.db.kv_get("blocked", {}) or {})

    def test_block_bad_input_refused(self):
        for body in ({"mac": "nonsense", "block": True}, {"block": True}, {"mac": DEMO_ANKER, "block": "yes"},
                     {"mac": DEMO_ANKER}):
            with self.subTest(body=body):
                status, res = support.post("/api/block", body)
                self.assertRefused(status, res)
        self.assertNotIn(DEMO_ANKER, self.mon.db.kv_get("blocked", {}) or {})

    def test_block_extender_refused(self):
        status, res = support.post("/api/block", {"mac": NODE_A, "block": True})
        self.assertRefused(status, res)
        self.assertNotIn(NODE_A, self.mon.db.kv_get("blocked", {}) or {})

    def test_blocked_regular_class(self):
        """GET /api/blocked: token only, even with a PIN set and not recently entered; 403 without the token."""
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.get("/api/blocked")
        self.assertEqual(status, 200, res)
        self.assertTrue({"can_block", "experimental", "devices"} <= set(res), res)
        status, res = support.get("/api/blocked", token=False)
        self.assertEqual(status, 403, res)

    def test_blocked_locked_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        status, res = support.get("/api/blocked")
        self.assertEqual(status, 423, res)


if __name__ == "__main__":
    unittest.main()
