"""3.7.1 upgrades: ping check for extenders, router-reported address, snooze and quiet hours, Start with Windows,
and the small fixes N01-N03. Nothing here pings a real address, opens a socket to an extender or writes the real
registry: ping and TCP go to recording fakes, Start with Windows to netmon.FakeRunKey."""
import os
import re
import subprocess
import sys
import time
import unittest
import warnings
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import webapi  # noqa: E402
import netstore  # noqa: E402
import netprobe  # noqa: E402
dev = support.dev
A = support.DEFAULT_MESH_NODES[0]["mac"]          # RE450 (71:0A)
IP = "192.168.0.201"


def ping_result(text, code=0):
    return type("R", (), {"returncode": code, "stdout": text, "stderr": ""})()


class FakePing:
    def __init__(self, text="", code=0, exc=None):
        self.calls, self.text, self.code, self.exc = [], text, code, exc

    def __call__(self, args, **kw):
        self.calls.append((list(args), kw))
        if self.exc:
            raise self.exc
        return ping_result(self.text, self.code)


class FakeConnect:
    """Stands in for socket.create_connection: raises the given error for every port, or 'succeeds'."""

    def __init__(self, exc=None):
        self.calls, self.exc = [], exc

    def __call__(self, addr, timeout=None):
        self.calls.append(addr)
        if self.exc:
            raise self.exc
        return type("S", (), {"close": lambda self: None})()


# ------------------------------------------------------------------ U01 ping
class PingFallbackTest(unittest.TestCase):
    def setUp(self):
        self.real = support.REAL["probe_extender"]
        self._connect, self._ping = netprobe.TCP_CONNECT, netprobe.PING_RUNNER

    def tearDown(self):
        netprobe.TCP_CONNECT, netprobe.PING_RUNNER = self._connect, self._ping

    def run_probe(self, connect, ping, ip=IP):
        netprobe.TCP_CONNECT, netprobe.PING_RUNNER = connect, ping
        return self.real(ip, 1.0)

    def test_ping_answers_when_ports_are_closed(self):
        ping = FakePing("Reply from 192.168.0.201: bytes=32 time=4ms TTL=64")
        ms = self.run_probe(FakeConnect(socket_timeout()), ping)
        self.assertEqual(ms, 4.0)
        args, kw = ping.calls[0]
        self.assertEqual(args[0], netprobe.sys_exe("ping"))   # full path since 3.15.1
        self.assertEqual(args[1:3], ["-n", "1"])
        self.assertEqual(args[3], "-w")
        self.assertEqual(args[-1], IP)
        self.assertNotEqual(kw.get("shell"), True)
        self.assertTrue(kw.get("creationflags", 0) & 0x08000000, "ping must run without a window")
        self.assertIn("timeout", kw)

    def test_sub_millisecond_and_other_languages(self):
        ms = self.run_probe(FakeConnect(socket_timeout()), FakePing("Reply from 192.168.0.201: bytes=32 time<1ms TTL=64"))
        self.assertIsNotNone(ms)
        self.assertLessEqual(ms, 1.0)
        ms = self.run_probe(FakeConnect(socket_timeout()), FakePing("Antwort von 192.168.0.201: Bytes=32 Zeit=3ms TTL=64"))
        self.assertEqual(ms, 3.0)

    def test_unreachable_reply_is_no_answer(self):
        ping = FakePing("Reply from 192.168.0.113: Destination host unreachable.", code=0)
        self.assertIsNone(self.run_probe(FakeConnect(socket_timeout()), ping))

    def test_ping_timeout_or_error_is_no_answer(self):
        self.assertIsNone(self.run_probe(FakeConnect(socket_timeout()),
                                         FakePing(exc=subprocess.TimeoutExpired("ping", 1))))
        self.assertIsNone(self.run_probe(FakeConnect(socket_timeout()), FakePing(exc=OSError("no ping"))))
        self.assertIsNone(self.run_probe(FakeConnect(socket_timeout()), FakePing("Request timed out.", code=1)))

    def test_refused_connection_counts_as_an_answer(self):
        ping = FakePing()
        ms = self.run_probe(FakeConnect(ConnectionRefusedError()), ping)
        self.assertIsNotNone(ms)
        self.assertEqual(ping.calls, [], "no ping needed when the device answered")

    def test_open_port_needs_no_ping(self):
        ping = FakePing()
        self.assertIsNotNone(self.run_probe(FakeConnect(), ping))
        self.assertEqual(ping.calls, [])

    def test_only_private_addresses(self):
        for bad in ("8.8.8.8", "192.168.0.1; calc", "-n 5 192.168.0.1", "", "localhost"):
            connect, ping = FakeConnect(socket_timeout()), FakePing("TTL=64 time=1ms")
            self.assertIsNone(self.run_probe(connect, ping, ip=bad), bad)
            self.assertEqual((connect.calls, ping.calls), ([], []), bad)

    def test_tests_never_ping_for_real(self):
        self.assertIs(self._ping, support._fake_ping_runner)


def socket_timeout():
    return TimeoutError("timed out")


# ------------------------------------------------------- U02 router address
class RouterAddressTest(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=[{"mac": A, "model": "RE450", "name": "RE450 (71:0A)"}])
        self.addCleanup(support.close_monitor, self.mon)

    def router_ip(self, devices):
        self.mon._handle_mesh(devices, netmon.now())
        return self.mon.db.kv_get("mesh_state", {})[A].get("router_ip")

    def test_exact_mac_address_is_reported(self):
        self.assertEqual(self.router_ip([dev(A, "192.168.0.170"), dev("32-60-F9-5E-71-0A", "0.0.0.0")]),
                         "192.168.0.170")

    def test_lookalikes_never_supply_it(self):
        self.assertIsNone(self.router_ip([dev("32-70-F9-5E-71-0A", "192.168.0.112")]))
        self.assertIsNone(self.router_ip([dev("32-60-F9-5E-71-0A", "0.0.0.0")]))

    def test_exact_mac_without_address(self):
        self.assertIsNone(self.router_ip([dev(A, "0.0.0.0")]))

    def test_summary_carries_it(self):
        support.demo()
        support.wait_next_poll(support.demo().monitor)
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        for m in s["mesh"]:
            self.assertIn("router_ip", m)
        af82 = next(m for m in s["mesh"] if m["mac"] == "34-60-F9-5E-C4-82")
        self.assertEqual(af82["router_ip"], "192.168.0.120")      # demo: listed under its own MAC
        a90a = next(m for m in s["mesh"] if m["mac"] == A)
        self.assertIsNone(a90a["router_ip"])                      # demo: only a lookalike has an address


# ---------------------------------------------------- U03 snooze, quiet hours
class MuteTest(unittest.TestCase):
    def setUp(self):
        n = [dict(x) for x in support.DEFAULT_MESH_NODES]
        n[0]["ip"] = IP
        self.mon = support.make_monitor(n)
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))
        self.addCleanup(support.close_monitor, self.mon)
        self.addCleanup(support.PROBE_RESULTS.clear)

    def flap(self, t0):
        t = t0
        for ch in "+--+--+--+":
            t += 30
            support.PROBE_RESULTS[IP] = 3.0 if ch == "+" else None
            support.run_health(self.mon, {A: True}, t=t)
        return t

    def mesh_events(self):
        return [e["message"] for e in self.mon.db.q("SELECT * FROM events WHERE kind='mesh'")]

    def test_snooze_hides_warning_but_keeps_event(self):
        res = self.mon.set_mesh_snooze(A, 2)
        self.assertTrue(res["ok"], res)
        self.flap(time.time())
        self.assertTrue(any("keeps dropping" in m for m in self.mesh_events()))
        self.assertEqual(self.notes, [])

    def test_unsnoozed_warning_notifies(self):
        self.flap(time.time())
        self.assertTrue(any("unstable" in t.lower() for t, _ in self.notes), self.notes)

    def test_expired_snooze_notifies_again(self):
        self.mon.db.kv_set("mesh_snooze", {netmon.norm_mac(A): time.time() - 1})
        self.assertIsNone(self.mon.ext_muted(A, time.time()))

    def test_snooze_hides_disconnect_notification(self):
        self.mon.set_mesh_snooze(A, 1)
        t = time.time()
        self.mon._handle_mesh([dev(A, "192.168.0.170")], t)
        self.mon._handle_mesh([], t + 60)
        self.assertTrue(any("disconnected" in m for m in self.mesh_events()))
        self.assertEqual(self.notes, [])

    def test_snooze_validation(self):
        for mac, hours in ((A, 25), (A, -1), (A, "x"), (A, 1.5), (A, True), ("11-22-33-44-55-66", 2), ("bad", 2)):
            self.assertFalse(self.mon.set_mesh_snooze(mac, hours)["ok"], (mac, hours))
        self.assertEqual(self.mon.db.kv_get("mesh_snooze", {}), {})
        self.assertTrue(self.mon.set_mesh_snooze(A, 4)["ok"])
        until = self.mon.db.kv_get("mesh_snooze", {})[netmon.norm_mac(A)]
        self.assertAlmostEqual(until, time.time() + 4 * 3600, delta=60)
        self.assertTrue(self.mon.set_mesh_snooze(A, 0)["ok"])          # 0 cancels
        self.assertNotIn(netmon.norm_mac(A), self.mon.db.kv_get("mesh_snooze", {}))

    def test_quiet_hours(self):
        self.mon.cfg.update(mesh_quiet_start="22:00", mesh_quiet_end="07:00")
        at = lambda h, m: datetime(2026, 12, 2, h, m).timestamp()
        self.assertEqual(self.mon.ext_muted(A, at(23, 30)), "quiet")
        self.assertEqual(self.mon.ext_muted(A, at(6, 59)), "quiet")
        self.assertIsNone(self.mon.ext_muted(A, at(7, 0)))
        self.assertIsNone(self.mon.ext_muted(A, at(12, 0)))
        self.mon.cfg.update(mesh_quiet_start="13:00", mesh_quiet_end="14:00")
        self.assertEqual(self.mon.ext_muted(A, at(13, 30)), "quiet")
        self.mon.cfg.update(mesh_quiet_start="08:00", mesh_quiet_end="08:00")    # same time = off
        self.assertIsNone(self.mon.ext_muted(A, at(8, 0)))
        self.mon.cfg.update(mesh_quiet_start="", mesh_quiet_end="")
        self.assertIsNone(self.mon.ext_muted(A, at(23, 30)))

    def test_quiet_hours_hide_warning_but_keep_event(self):
        self.mon.cfg.update(mesh_quiet_start="00:00", mesh_quiet_end="23:59")
        self.flap(datetime(2026, 12, 2, 10, 0).timestamp())
        self.assertTrue(any("keeps dropping" in m for m in self.mesh_events()))
        self.assertEqual(self.notes, [])

    def test_defaults(self):
        self.assertEqual(netstore.DEFAULT_CONFIG["mesh_quiet_start"], "")
        self.assertEqual(netstore.DEFAULT_CONFIG["mesh_quiet_end"], "")


class MuteApiTest(support.DemoStateMixin, unittest.TestCase):
    def tearDown(self):
        self.mon.db.kv_set("mesh_snooze", {})
        super().tearDown()

    def test_snooze_endpoint(self):
        status, res = support.post("/api/mesh_snooze", {"mac": A, "hours": 4})
        self.assertEqual(status, 200, res)
        self.assertTrue(res["ok"], res)
        status, s = support.get("/api/summary")
        node = next(m for m in s["mesh"] if m["mac"] == A)
        self.assertGreater(node["snoozed_until"], time.time() + 3 * 3600)
        status, res = support.post("/api/mesh_snooze", {"mac": A, "hours": 99})
        self.assertRefused(status, res)

    def test_snooze_needs_token_not_pin(self):
        status, _ = support.post("/api/mesh_snooze", {"mac": A, "hours": 1}, token=False)
        self.assertIn(status, (401, 403))
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.post("/api/mesh_snooze", {"mac": A, "hours": 1})
        self.assertEqual(status, 200, res)                     # regular class: no PIN needed

    def test_quiet_hours_saved_and_validated(self):
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1",
                                                     "mesh_quiet_start": "22:30", "mesh_quiet_end": "06:45"})
        self.assertTrue(res.get("ok"), res)
        self.assertEqual((self.mon.cfg["mesh_quiet_start"], self.mon.cfg["mesh_quiet_end"]), ("22:30", "06:45"))
        status, s = support.get("/api/settings")
        self.assertEqual((s["mesh_quiet_start"], s["mesh_quiet_end"]), ("22:30", "06:45"))
        for bad in ("25:00", "7", "12:60", "ab:cd", 5):
            status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1", "poll_seconds": 33,
                                                         "mesh_quiet_start": bad, "mesh_quiet_end": "06:00"})
            self.assertFalse(res.get("ok"), bad)
            self.assertEqual(self.mon.cfg["mesh_quiet_start"], "22:30", bad)
            self.assertNotEqual(self.mon.cfg["poll_seconds"], 33, "nothing is saved on a bad value")
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1",
                                                     "mesh_quiet_start": "", "mesh_quiet_end": ""})
        self.assertTrue(res.get("ok"), res)


# ------------------------------------------------------ U06 Start with Windows
class AutostartTest(unittest.TestCase):
    def setUp(self):
        self._auto = netmon.AUTOSTART
        netmon.AUTOSTART = netmon.FakeRunKey()
        os.makedirs(os.path.dirname(support.STARTUP_LNK), exist_ok=True)

    def tearDown(self):
        netmon.AUTOSTART = self._auto
        if os.path.exists(support.STARTUP_LNK):
            os.remove(support.STARTUP_LNK)

    def test_on_writes_quoted_exe_and_removes_old_shortcut(self):
        open(support.STARTUP_LNK, "w").close()
        res = netmon.autostart_set(True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(netmon.AUTOSTART.get(), f'"{sys.executable}"')
        self.assertFalse(os.path.exists(support.STARTUP_LNK))
        self.assertEqual(netmon.autostart_state(), {"available": True, "on": True})

    def test_off_removes_both(self):
        netmon.autostart_set(True)
        open(support.STARTUP_LNK, "w").close()
        self.assertTrue(netmon.autostart_set(False)["ok"])
        self.assertIsNone(netmon.AUTOSTART.get())
        self.assertFalse(os.path.exists(support.STARTUP_LNK))
        self.assertEqual(netmon.autostart_state(), {"available": True, "on": False})

    def test_old_shortcut_alone_counts_as_on(self):
        open(support.STARTUP_LNK, "w").close()
        self.assertTrue(netmon.autostart_state()["on"])

    def test_unavailable_from_source(self):
        netmon.AUTOSTART = None
        self.assertEqual(netmon.autostart_state(), {"available": False, "on": False})
        self.assertFalse(netmon.autostart_set(True)["ok"])

    def test_real_key_is_the_per_user_run_key(self):
        with open(os.path.join(support.CODE_DIR, "netmon.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn(r"Software\Microsoft\Windows\CurrentVersion\Run", src)
        self.assertIn("HKEY_CURRENT_USER", src)
        self.assertNotIn("HKEY_LOCAL_MACHINE", src)

    def test_tests_never_use_the_real_registry(self):
        support.demo()
        self.assertIsInstance(self._auto, netmon.FakeRunKey)
        self.assertFalse(getattr(sys, "frozen", False))


class AutostartApiTest(support.DemoStateMixin, unittest.TestCase):
    def tearDown(self):
        netmon.AUTOSTART.delete()
        super().tearDown()

    def test_settings_report_it(self):
        status, s = support.get("/api/settings")
        self.assertEqual(s["autostart"], {"available": True, "on": False})

    def test_switch_needs_pin_when_set(self):
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.post("/api/autostart", {"on": True})
        self.assertEqual(status, 403, res)
        self.assertTrue(res.get("need_pin"), res)
        self.assertIsNone(netmon.AUTOSTART.get())

    def test_switch_on_and_off(self):
        status, res = support.post("/api/autostart", {"on": True})
        self.assertTrue(res.get("ok"), res)
        self.assertTrue(netmon.autostart_state()["on"])
        self.assertTrue(any("Start with Windows" in e["message"] for e in self.security_events()))
        status, res = support.post("/api/autostart", {"on": False})
        self.assertTrue(res.get("ok"), res)
        self.assertFalse(netmon.autostart_state()["on"])
        status, res = support.post("/api/autostart", {"on": "yes"})
        self.assertRefused(status, res)


# ----------------------------------------------------------------- N01-N03
class AlertLimitTest(support.DemoStateMixin, unittest.TestCase):
    def test_bad_limits_refused_and_nothing_saved(self):
        self.mon.cfg["alert_router_cpu"], self.mon.cfg["alert_router_mem"] = 90, 95
        for bad in ("abc", "", 30, 101, -5, 85.5, True, None):
            for key in ("alert_router_cpu", "alert_router_mem"):
                status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1",
                                                             "poll_seconds": 33, key: bad})
                self.assertFalse(res.get("ok"), (key, bad))
                self.assertIn("50", res.get("message", ""))
                self.assertEqual((self.mon.cfg["alert_router_cpu"], self.mon.cfg["alert_router_mem"]), (90, 95))
                self.assertNotEqual(self.mon.cfg["poll_seconds"], 33)

    def test_good_limits(self):
        for good, want in ((0, 0), ("0", 0), (50, 50), ("85", 85), (100, 100)):
            status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1",
                                                         "alert_router_cpu": good, "alert_router_mem": good})
            self.assertTrue(res.get("ok"), (good, res))
            self.assertEqual(self.mon.cfg["alert_router_cpu"], want)


class LoadGapTest(unittest.TestCase):
    def test_gap_restarts_the_timer(self):
        mon = support.make_monitor(poll_seconds=60, alert_router_cpu=90, alert_router_mem=0)
        self.addCleanup(support.close_monitor, mon)
        notes = []
        mon.notify = lambda title, msg: notes.append(title)
        r = type("R", (), {"health": {"cpu": 95.0, "mem": 10.0}})()
        mon._handle_health(r, 1000)
        mon._handle_health(r, 1120)
        mon._handle_health(r, 1520)          # 400 s without a reading: more than max(180, 3 x 60)
        mon._handle_health(r, 1600)
        self.assertEqual(notes, [], "load from before the gap must not count")
        mon._handle_health(r, 1700)
        mon._handle_health(r, 1830)          # 5 minutes after the gap
        self.assertEqual(len(notes), 1)

    def test_no_gap_still_alerts_after_5_minutes(self):
        mon = support.make_monitor(poll_seconds=60, alert_router_cpu=90, alert_router_mem=0)
        self.addCleanup(support.close_monitor, mon)
        notes = []
        mon.notify = lambda title, msg: notes.append(title)
        r = type("R", (), {"health": {"cpu": 95.0, "mem": 10.0}})()
        for t in range(1000, 1400, 60):
            mon._handle_health(r, t)
        self.assertEqual(len(notes), 1)


class DashboardFileTest(unittest.TestCase):
    def test_dashboard_file_is_closed(self):
        mon = support.make_monitor()
        self.addCleanup(support.close_monitor, mon)
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always", ResourceWarning)
            webapi.make_handler(mon.db, mon, mon.guard)
            import gc
            gc.collect()
        self.assertEqual([x for x in w if issubclass(x.category, ResourceWarning)], [])


class DashboardUiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(support.CODE_DIR, "dashboard.html"), encoding="utf-8") as f:
            cls.html = f.read()

    def test_controls_present(self):
        for needle in ("Use this address", "/api/mesh_snooze", "s-qstart", "s-qend", "s-autostart", "/api/autostart",
                       "router_ip", "snoozed_until"):
            self.assertIn(needle, self.html)
        self.assertNotRegex(self.html, r"innerHTML\s*=\s*(?!\"\")")


if __name__ == "__main__":
    unittest.main()
