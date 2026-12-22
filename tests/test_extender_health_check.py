"""Extender health (3.7.0), user story 1: direct checks of confirmed addresses only, live status, API."""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netprobe  # noqa: E402
import netstore  # noqa: E402

A, B, C = (n["mac"] for n in support.DEFAULT_MESH_NODES)


def nodes(**ips):
    """DEFAULT_MESH_NODES with the given confirmed addresses: nodes(A='192.168.0.201')."""
    out = []
    for n in support.DEFAULT_MESH_NODES:
        n = dict(n)
        key = {A: "A", B: "B", C: "C"}[n["mac"]]
        if key in ips:
            n["ip"] = ips[key]
        out.append(n)
    return out


class CheckTargetsTest(unittest.TestCase):
    def setUp(self):
        support.PROBE_CALLS.clear()
        support.PROBE_RESULTS.clear()

    def tearDown(self):
        support.PROBE_RESULTS.clear()

    def test_only_confirmed_private_addresses_are_checked(self):
        mon = support.make_monitor(nodes(A="192.168.0.201", B="8.8.8.8", C="not-an-ip"))
        mon.mesh_scan = {B: {"ip": "192.168.0.150"}, C: {"ip": "192.168.0.151"}}   # scan suggestions only
        support.run_health(mon, {A: True, B: True, C: True})
        self.assertEqual(support.PROBE_CALLS, ["192.168.0.201"])
        support.close_monitor(mon)

    def test_loopback_broadcast_and_empty_are_never_checked(self):
        for bad in ("127.0.0.1", "192.168.0.255", "", "0.0.0.0", "10.0.0.0"):
            support.PROBE_CALLS.clear()
            mon = support.make_monitor(nodes(A=bad))
            support.run_health(mon, {A: True})
            self.assertEqual(support.PROBE_CALLS, [], bad)
            support.close_monitor(mon)

    def test_check_state_values(self):
        mon = support.make_monitor(nodes(A="192.168.0.201", B="8.8.8.8"))
        support.run_health(mon, {})
        st = {n["mac"]: n for n in netmon.mesh_health(mon.db, mon, 24)["nodes"]}
        self.assertEqual(st[A]["check_state"], "checked")
        self.assertEqual(st[B]["check_state"], "invalid_address")
        self.assertEqual(st[C]["check_state"], "no_address")
        self.assertIsNone(st[C]["live"])
        self.assertIsNone(st[B]["live"])
        support.close_monitor(mon)

    def test_answer_and_no_answer(self):
        mon = support.make_monitor(nodes(A="192.168.0.201"))
        support.PROBE_RESULTS["192.168.0.201"] = 4.5
        support.run_health(mon, {A: True}, t=1000.0)
        h = mon.ext_health[netmon.norm_mac(A)]
        self.assertIs(h["answering"], True)
        self.assertEqual(h["ms"], 4.5)
        self.assertEqual(h["last_ok"], 1000.0)
        support.PROBE_RESULTS["192.168.0.201"] = None
        support.run_health(mon, {A: True}, t=1030.0)
        h = mon.ext_health[netmon.norm_mac(A)]
        self.assertIs(h["answering"], False)
        self.assertEqual(h["last_ok"], 1000.0)
        rows = mon.db.q("SELECT ok, ms, listed FROM mesh_checks ORDER BY ts")
        self.assertEqual([(r["ok"], r["listed"]) for r in rows], [(1, 1), (0, 1)])
        self.assertEqual(rows[0]["ms"], 4.5)
        self.assertIsNone(rows[1]["ms"])
        support.close_monitor(mon)

    def test_checks_run_when_router_unreadable(self):
        mon = support.make_monitor(nodes(A="192.168.0.201"))
        support.run_health(mon, {}, router_ok=False)
        self.assertEqual(support.PROBE_CALLS, ["192.168.0.201"])
        self.assertIsNone(mon.db.q("SELECT listed FROM mesh_checks")[0]["listed"])
        support.close_monitor(mon)

    def test_history_keyed_by_mac_survives_address_change(self):
        mon = support.make_monitor(nodes(A="192.168.0.201"))
        support.run_health(mon, {A: True}, t=1000.0)
        mon.cfg["mesh_nodes"][0]["ip"] = "192.168.0.202"
        support.run_health(mon, {A: True}, t=1030.0)
        self.assertEqual(support.PROBE_CALLS, ["192.168.0.201", "192.168.0.202"])
        self.assertEqual(len(mon.db.q("SELECT * FROM mesh_checks WHERE mac=?", (netmon.norm_mac(A),))), 2)
        support.close_monitor(mon)

    def test_three_slow_extenders_checked_in_parallel(self):
        mon = support.make_monitor(nodes(A="192.168.0.201", B="192.168.0.202", C="192.168.0.203"))
        support.PROBE_DELAY[0] = 0.6          # one after another would take 1.8 s
        try:
            t0 = time.perf_counter()
            support.run_health(mon, {})
            took = time.perf_counter() - t0
        finally:
            support.PROBE_DELAY[0] = 0.0
        self.assertLess(took, 1.2)
        self.assertEqual(sorted(support.PROBE_CALLS), ["192.168.0.201", "192.168.0.202", "192.168.0.203"])
        support.close_monitor(mon)


class ProbeFunctionTest(unittest.TestCase):
    """The real probe, against a listener on this PC only (loopback)."""

    def _real_probe(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("netmon_real_probe", netprobe.__file__)
        with open(netprobe.__file__, encoding="utf-8") as f:
            src = f.read()
        start = src.index("def probe_extender(")
        end = src.index("\ndef ", start + 10)
        ns = {"socket": socket, "time": time, "lan_ip": lambda v: v,  # loopback allowed for this test only
              "TCP_CONNECT": socket.create_connection,
              "ping_extender": lambda ip, timeout=1.0: None}  # 3.7.1 ping fallback: never pings here
        exec(compile(src[start:end], "probe_extender", "exec"), ns)
        return ns["probe_extender"]

    def test_connects_writes_nothing_and_times(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        got = []

        def accept():
            c, _ = srv.accept()
            c.settimeout(1)
            try:
                got.append(c.recv(100))
            except OSError:
                got.append(b"")
            c.close()

        th = threading.Thread(target=accept, daemon=True)
        th.start()
        probe = self._real_probe()
        ms = probe("127.0.0.1", 2.0, ports=(port,))
        th.join(3)
        srv.close()
        self.assertIsNotNone(ms)
        self.assertGreaterEqual(ms, 0)
        self.assertEqual(got, [b""])         # connection closed without sending a byte

    def test_closed_port_returns_none_quickly(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        probe = self._real_probe()
        t0 = time.perf_counter()
        self.assertIsNone(probe("127.0.0.1", 1.0, ports=(port,)))
        self.assertLess(time.perf_counter() - t0, 2.5)

    def test_refuses_non_home_addresses(self):
        # the module's own probe uses lan_ip: public, loopback and junk never get a connection attempt
        with open(netprobe.__file__, encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("def probe_extender("):src.index("\ndef ", src.index("def probe_extender(") + 10)]
        self.assertIn("lan_ip(", body)
        self.assertNotIn(".send", body)
        self.assertNotIn("sendall", body)


class MeshHealthApiTest(support.DemoStateMixin, unittest.TestCase):
    def test_needs_token(self):
        status, _ = support.get("/api/mesh_health?hours=24", token=False)
        self.assertIn(status, (401, 403))

    def test_locked_returns_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/mesh_health?hours=24")
        self.assertEqual(status, 423)

    def test_not_sensitive_when_unlocked(self):
        self.set_pin()
        self.guard.unlocked_until = time.time() + 300
        self.guard.elevated_until = 0
        status, body = support.get("/api/mesh_health?hours=24")
        self.assertEqual(status, 200, body)

    def test_hours_clamped_and_shape(self):
        for q, want in (("0", 1), ("99999", 744), ("abc", 24), ("168", 168)):
            status, body = support.get(f"/api/mesh_health?hours={q}")
            self.assertEqual(status, 200)
            self.assertEqual(body["hours"], want, q)
            self.assertIsInstance(body["nodes"], list)

    def test_no_secrets_in_response(self):
        netstore.set_secret("router", "router-secret-xyz")
        netstore.set_secret("extender", "ext-secret-xyz")
        _, body = support.get("/api/mesh_health?hours=24")
        text = str(body).lower()
        self.assertNotIn("secret-xyz", text)
        self.assertNotIn("password", text)

    def test_summary_mesh_entries_have_health(self):
        _, body = support.get("/api/summary")
        self.assertTrue(body["mesh"])
        for m in body["mesh"]:
            self.assertIn("health", m)
            self.assertIn(m["health"]["check_state"], ("checked", "no_address", "invalid_address"))


if __name__ == "__main__":
    unittest.main()
