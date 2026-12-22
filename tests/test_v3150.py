"""NetMon 3.15.0 (spec 019): traffic per device, activity timeline, router guard, open ports, extender signal and
extender export. Written before the code (tests first). No test reaches the network, the router or an extender."""
import csv
import json
import os
import time
import unittest
from unittest import mock

import support
import netmon
import netprobe
import netstore
import webapi

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTER_IP = "192.168.0.1"
ROUTER_MAC = "50-C7-BF-AA-BB-CC"
OTHER_MAC = "11-22-33-44-55-66"
PHONE, LAPTOP = "AA-BB-CC-00-00-01", "AA-BB-CC-00-00-02"


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


class StubRouter:
    client_cls_name = None
    stats_note = None
    health = None
    can_reboot = False

    def __init__(self, devices, stats=None):
        self.devices, self.stats, self.reads = devices, stats, 0

    def read(self):
        self.reads += 1
        return list(self.devices), self.stats


class _Base(unittest.TestCase):
    def setUp(self):
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        self.mons = []
        self.notes = []
        support.GATEWAY_ANSWER[0] = None
        support.EXT_READ_CALLS.clear()
        support.EXT_READ_RESULTS.clear()
        support.PORT_CHECKS.clear()

    def tearDown(self):
        for n in support.TEST_SECRETS:
            netstore.delete_secret(n)
        for m in self.mons:
            support.close_monitor(m)
        support.GATEWAY_ANSWER[0] = None

    def monitor(self, **cfg):
        cfg.setdefault("router_type", "tplink")
        cfg.setdefault("router_host", "http://" + ROUTER_IP)
        mon = support.make_monitor(demo=False, **cfg)
        mon.notify = lambda title, msg: self.notes.append((title, msg))
        self.mons.append(mon)
        return mon

    def events(self, mon, kind=None):
        rows = mon.db.q("SELECT * FROM events ORDER BY ts")
        return [r for r in rows if kind is None or r["kind"] == kind]


# ------------------------------------------------------------------ B. speed and traffic per device
class TrafficPerDevice(_Base):
    def test_demo_router_reports_counters(self):                       # FR-B4
        devs, stats = netmon.FakeRouter().read()
        self.assertTrue(stats, "demo should report per-device counters")
        macs = {d["mac"] for d in devs}
        self.assertTrue(set(stats) & macs)
        for s in stats.values():
            self.assertIsInstance(s["bytes"], int)

    def test_rate_and_month(self):                                     # FR-B1
        mon = self.monitor()
        devs = [support.dev(PHONE, "192.168.0.20", "phone")]
        t = time.time() - 60
        mon._handle_devices(devs, {PHONE: {"bytes": 1_000_000, "ip": "192.168.0.20"}}, None, t)
        mon._handle_devices(devs, {PHONE: {"bytes": 7_000_000, "ip": "192.168.0.20"}}, None, t + 60)
        d = {x["mac"]: x for x in netmon.summary(mon.db, mon)["devices"]}[PHONE]
        self.assertAlmostEqual(d["rate"], 100_000, delta=1)
        self.assertEqual(d["month"], 6_000_000)
        self.assertEqual(d["today"], 6_000_000)

    def test_stale_rate_is_none(self):                                 # FR-B1
        mon = self.monitor()
        devs = [support.dev(PHONE, "192.168.0.20", "phone")]
        t = time.time() - 4000
        mon._handle_devices(devs, {PHONE: {"bytes": 1_000, "ip": "192.168.0.20"}}, None, t)
        mon._handle_devices(devs, {PHONE: {"bytes": 9_000, "ip": "192.168.0.20"}}, None, t + 60)
        d = {x["mac"]: x for x in netmon.summary(mon.db, mon)["devices"]}[PHONE]
        self.assertIsNone(d["rate"])

    def test_traffic_hint_when_router_has_no_counters(self):           # FR-B2
        mon = self.monitor()
        mon.status["per_device_stats"] = False
        tr = netmon.summary(mon.db, mon)["traffic"]
        self.assertIn(tr["source"], ("pc_only", "none"))
        self.assertIn("Statistics", tr["hint"])
        self.assertIn("this PC", tr["hint"])
        mon.status["per_device_stats"] = True
        tr = netmon.summary(mon.db, mon)["traffic"]
        self.assertEqual(tr["source"], "router")

    def test_dashboard_columns_and_family(self):                       # FR-B3
        html = read("dashboard.html")
        self.assertIn("<th>Speed</th>", html)
        self.assertIn("This month", html)
        self.assertIn("d.rate", html)
        self.assertIn("week_bytes", html)
        self.assertIn("month_bytes", html)

    def test_family_week_and_month(self):                              # FR-B3
        mon = self.monitor(family=[{"id": "f1", "name": "Sara"}])
        mon._handle_devices([support.dev(PHONE, "192.168.0.20", "phone")], None, None, time.time())
        mon.db.x("UPDATE devices SET owner='f1' WHERE mac=?", (PHONE,))
        mon.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (time.time() - 10, PHONE, 5000, None))
        m = netmon.family_view(mon.db, mon)["members"][0]
        self.assertEqual(m["week_bytes"], 5000)
        self.assertEqual(m["month_bytes"], 5000)


# ------------------------------------------------------------------ C. activity timeline
class Timeline(_Base):
    def test_device_daily_and_hour_bytes(self):                        # FR-C1
        mon = self.monitor()
        t = time.time()
        mon._handle_devices([support.dev(PHONE, "192.168.0.20", "phone")], None, None, t - 3600)
        mon.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t - 1800, PHONE, 4000, None))
        mon.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t - 86400 * 2, PHONE, 1000, None))
        d = netmon.device_detail(mon.db, mon, PHONE, 7)
        self.assertEqual(len(d["daily"]), 7)
        for e in d["daily"]:
            self.assertEqual(set(e) >= {"day", "online_secs", "bytes"}, True)
        self.assertEqual(sum(e["bytes"] or 0 for e in d["daily"]), 5000)
        self.assertEqual(len(d["hour_bytes"]), 24)
        self.assertEqual(sum(d["hour_bytes"]), 5000)

    def test_family_timeline_union(self):                              # FR-C2
        mon = self.monitor(family=[{"id": "f1", "name": "Sara"}])
        t = time.time()
        for mac in (PHONE, LAPTOP):
            mon._handle_devices([support.dev(mac, "192.168.0.2" + mac[-1], "x")], None, None, t)
            mon.db.x("UPDATE devices SET owner='f1' WHERE mac=?", (mac,))
        mon.db.x("DELETE FROM sessions")
        mon.db.x("INSERT INTO sessions VALUES(?,?,?,?)", (PHONE, t - 3600, t - 1800, "offline"))
        mon.db.x("INSERT INTO sessions VALUES(?,?,?,?)", (LAPTOP, t - 2700, t - 900, "offline"))
        mon.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t - 1000, PHONE, 300, None))
        mon.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t - 1000, LAPTOP, 700, None))
        v = netmon.family_timeline(mon.db, mon, "f1", 7)
        self.assertEqual(len(v["daily"]), 7)
        self.assertAlmostEqual(sum(e["online_secs"] for e in v["daily"]), 2700, delta=2)   # union, not 3600
        self.assertEqual(sum(e["bytes"] or 0 for e in v["daily"]), 1000)
        self.assertEqual(len(v["hour_bytes"]), 24)
        self.assertIsNone(netmon.family_timeline(mon.db, mon, "f9", 7))

    def test_pc_sites(self):                                           # FR-C3
        conns = [{"ip": "142.250.1.1", "port": 443, "process": "chrome.exe"},
                 {"ip": "142.250.1.1", "port": 443, "process": "chrome.exe"},
                 {"ip": "20.1.2.3", "port": 443, "process": "Teams.exe"},
                 {"ip": "192.168.0.1", "port": 80, "process": "NetMon.exe"},
                 {"ip": "127.0.0.1", "port": 8765, "process": "NetMon.exe"}]
        cache = [{"name": "www.youtube.com", "ip": "142.250.1.1"}]
        with mock.patch.object(netprobe, "CONN_READER", lambda: conns), \
                mock.patch.object(netprobe, "DNS_CACHE_RUNNER", lambda: cache):
            sites = netprobe.pc_sites()
        ips = [s["ip"] for s in sites]
        self.assertEqual(ips[0], "142.250.1.1")
        self.assertNotIn("192.168.0.1", ips)
        self.assertNotIn("127.0.0.1", ips)
        top = sites[0]
        self.assertEqual(top["name"], "www.youtube.com")
        self.assertEqual(top["process"], "chrome.exe")
        self.assertEqual(top["connections"], 2)
        self.assertIsNone(next(s for s in sites if s["ip"] == "20.1.2.3")["name"])

    def test_pc_sites_hooks_are_stubbed(self):                         # tests never read the real PC
        self.assertNotEqual(netprobe.CONN_READER, getattr(netprobe, "read_connections", None))
        self.assertNotEqual(netprobe.DNS_CACHE_RUNNER, getattr(netprobe, "read_dns_cache", None))


# ------------------------------------------------------------------ D. router guard
class RouterGuard(_Base):
    def setUp(self):
        super().setUp()
        netstore.set_secret("router", "test-pw")
        self.arp = {}
        self.p = mock.patch.object(netprobe, "arp_table", lambda: dict(self.arp))
        self.p.start()
        self.p2 = mock.patch.object(netprobe, "internet_check", lambda: (True, 5.0))
        self.p2.start()

    def tearDown(self):
        self.p.stop()
        self.p2.stop()
        super().tearDown()

    def poll(self, mon):
        with support.no_network() as attempts:
            mon.poll_once()
        self.assertEqual(attempts, [])

    def home(self, mon):
        mon.router = StubRouter([support.dev(PHONE, "192.168.0.20", "phone")])
        self.arp = {ROUTER_IP: ROUTER_MAC}
        self.poll(mon)
        return mon.router

    def test_learns_home_router(self):                                 # FR-D1
        mon = self.monitor()
        self.home(mon)
        self.assertEqual(mon.db.kv_get("home_router"), {"ip": ROUTER_IP, "mac": ROUTER_MAC})
        self.assertIsNone(mon.status.get("away"))

    def test_different_mac_no_login(self):                             # FR-D2
        mon = self.monitor()
        r = self.home(mon)
        reads = r.reads
        self.arp = {ROUTER_IP: OTHER_MAC}
        self.poll(mon)
        self.poll(mon)
        self.assertEqual(r.reads, reads, "must not log in to a different device")
        self.assertEqual(mon.status["away"]["kind"], "new_router")
        self.assertEqual(mon.status["away"]["mac"], OTHER_MAC)
        sec = [e for e in self.events(mon, "security") if "different device" in e["message"]]
        self.assertEqual(len(sec), 1)
        self.assertEqual(len([n for n in self.notes if "different" in n[1]]), 1)

    def test_away_pauses_everything(self):                             # FR-D2
        mon = self.monitor(ext_read=True)
        r = self.home(mon)
        reads = r.reads
        self.assertEqual(mon.db.q("SELECT online FROM devices WHERE mac=?", (PHONE,))[0]["online"], 1)
        self.arp = {"10.0.0.1": OTHER_MAC}
        support.GATEWAY_ANSWER[0] = "10.0.0.1"
        support.PORT_CHECKS.clear()
        self.poll(mon)
        self.assertEqual(r.reads, reads)
        self.assertEqual(mon.status["away"]["kind"], "away")
        self.assertEqual(mon.status["away"]["gateway"], "10.0.0.1")
        self.assertIn(ROUTER_IP, support.PORT_CHECKS)          # nudged ARP once
        self.assertEqual(support.EXT_READ_CALLS, [])
        self.assertEqual(mon.db.q("SELECT online FROM devices WHERE mac=?", (PHONE,))[0]["online"], 0)
        self.poll(mon)
        away = [e for e in self.events(mon, "system") if "Away from your home network" in e["message"]]
        self.assertEqual(len(away), 1)
        # back home
        self.arp = {ROUTER_IP: ROUTER_MAC}
        support.GATEWAY_ANSWER[0] = ROUTER_IP
        self.poll(mon)
        self.assertGreater(r.reads, reads)
        self.assertIsNone(mon.status.get("away"))
        self.assertEqual(len([e for e in self.events(mon) if "Back on your home network" in e["message"]]), 1)

    def test_unknown_mac_does_nothing(self):                           # FR-D5
        mon = self.monitor()
        mon.router = StubRouter([])
        self.arp = {}
        self.poll(mon)
        self.poll(mon)
        self.assertEqual(mon.router.reads, 2)
        self.assertIsNone(mon.db.kv_get("home_router"))

    def test_missing_entry_same_gateway_reads(self):                   # FR-D5: never stuck when ARP has no entry
        mon = self.monitor()
        r = self.home(mon)
        reads = r.reads
        self.arp = {}
        support.GATEWAY_ANSWER[0] = ROUTER_IP
        self.poll(mon)
        self.assertEqual(r.reads, reads + 1)

    def test_guard_off(self):                                          # FR-D6
        mon = self.monitor(router_guard=False)
        r = self.home(mon)
        reads = r.reads
        self.arp = {ROUTER_IP: OTHER_MAC}
        self.poll(mon)
        self.assertEqual(r.reads, reads + 1)

    def test_default_config(self):
        self.assertIs(netstore.DEFAULT_CONFIG.get("router_guard"), True)
        self.assertIs(netstore.DEFAULT_CONFIG.get("notify_ports"), True)

    def test_saving_password_forgets_home_router(self):                # FR-D4
        mon = self.monitor()
        self.home(mon)
        res = netmon.save_settings(mon, {"router_host": ROUTER_IP, "password": "new-pw"}, mock.MagicMock())
        self.assertTrue(res["ok"], res)
        self.assertIsNone(mon.db.kv_get("home_router"))

    def test_dashboard_notice(self):                                   # FR-D4
        html = read("dashboard.html")
        self.assertIn("st.away", html)
        self.assertIn("Use this router", html)


# ------------------------------------------------------------------ E. open ports
SOAP_ENTRY = """<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANPPPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol>
<NewInternalPort>3389</NewInternalPort><NewInternalClient>192.168.0.113</NewInternalClient><NewEnabled>1</NewEnabled>
<NewPortMappingDescription>Remote &amp; Desktop</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"""

DESC_XML = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>/upnp/control/WANCommonIFC1</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
<controlURL>/upnp/control/WANPPPConn1</controlURL></service></serviceList></device></root>"""


class FakePortsWan:
    def __init__(self, maps):
        self.maps = maps
        self.calls = 0

    def port_mappings(self):
        self.calls += 1
        return [dict(m) for m in self.maps]


def mapping(ext, client="192.168.0.20", proto="TCP", port=None, desc="app"):
    return {"proto": proto, "ext_port": ext, "int_client": client, "int_port": port or ext, "desc": desc,
            "enabled": True, "remote": ""}


class OpenPorts(_Base):
    def test_parse_entry(self):                                        # FR-E1
        m = netmon.parse_port_mapping(SOAP_ENTRY)
        self.assertEqual(m, {"proto": "TCP", "ext_port": 3389, "int_client": "192.168.0.113", "int_port": 3389,
                             "desc": "Remote & Desktop", "enabled": True, "remote": ""})
        self.assertIsNone(netmon.parse_port_mapping("<x/>"))

    def test_find_connection_service(self):                            # FR-E1
        url, st = netmon.find_service_url(DESC_XML, "http://192.168.0.1:1900/igd.xml",
                                          ("WANIPConnection", "WANPPPConnection"))
        self.assertEqual(url, "http://192.168.0.1:1900/upnp/control/WANPPPConn1")
        self.assertIn("WANPPPConnection", st)
        url, _ = netmon.find_service_url(DESC_XML.replace(b"/upnp/control/WANPPPConn1", b"http://8.8.8.8/x"),
                                         "http://192.168.0.1:1900/igd.xml", ("WANPPPConnection",))
        self.assertIsNone(url, "control address must be on the home network")

    def test_port_mappings_loop(self):                                 # FR-E1
        w = netmon.UPnPWan(ROUTER_IP)
        w.conn_url, w.conn_type = "http://192.168.0.1:1900/ctl", "urn:schemas-upnp-org:service:WANPPPConnection:1"
        seen = []

        def fake_call(action, args):
            seen.append(args["NewPortMappingIndex"])
            if args["NewPortMappingIndex"] >= 2:
                raise OSError("HTTP 500: SpecifiedArrayIndexInvalid")
            return SOAP_ENTRY
        w._soap_call = fake_call
        ms = w.port_mappings()
        self.assertEqual(len(ms), 2)
        self.assertEqual(seen, [0, 1, 2])
        self.assertEqual(netmon.FakeWan().port_mappings() and True, True)

    def test_risk(self):                                               # FR-E2
        self.assertIn("Remote Desktop", netmon.port_risk(mapping(3389), ROUTER_IP))
        self.assertIn("file sharing", netmon.port_risk(mapping(445), ROUTER_IP).lower())
        self.assertIn("router", netmon.port_risk(mapping(8080, client=ROUTER_IP), ROUTER_IP).lower())
        self.assertIsNone(netmon.port_risk(mapping(25565), ROUTER_IP))

    def test_new_port_alerts_after_baseline(self):                     # FR-E3
        mon = self.monitor()
        mon._handle_devices([support.dev(PHONE, "192.168.0.20", "Phone")], None, None, time.time())
        mon.wan = FakePortsWan([mapping(25565)])
        mon.ports_tick(time.time(), force=True)
        self.assertEqual([e for e in self.events(mon, "security") if "port" in e["message"].lower()], [])
        mon.wan.maps.append(mapping(3389))
        mon.ports_tick(time.time(), force=True)
        mon.ports_tick(time.time(), force=True)
        new = [e for e in self.events(mon, "security") if "3389" in e["message"]]
        self.assertEqual(len(new), 1, new)
        self.assertIn("Phone", new[0]["message"])
        self.assertEqual(len([n for n in self.notes if "3389" in n[1]]), 1)
        v = netmon.port_view(mon.db, mon)
        rows = {p["ext_port"]: p for p in v["ports"]}
        self.assertTrue(rows[3389]["risky"])
        self.assertFalse(rows[25565]["risky"])
        self.assertEqual(rows[3389]["device"], "Phone")

    def test_notify_off(self):                                         # FR-E3
        mon = self.monitor(notify_ports=False)
        mon.wan = FakePortsWan([])
        mon.ports_tick(time.time(), force=True)
        mon.wan.maps.append(mapping(23))
        mon.ports_tick(time.time(), force=True)
        self.assertEqual(self.notes, [])
        self.assertEqual(len([e for e in self.events(mon, "security") if "23" in e["message"]]), 1)

    def test_not_due_yet(self):                                        # FR-E3: every 10 minutes
        mon = self.monitor()
        mon.wan = FakePortsWan([])
        t = time.time()
        mon.ports_tick(t)
        mon.ports_tick(t + 60)
        self.assertEqual(mon.wan.calls, 1)
        mon.ports_tick(t + 601)
        self.assertEqual(mon.wan.calls, 2)

    def test_api(self):                                                # FR-E4
        st, v = support.get("/api/ports")
        self.assertEqual(st, 200, v)
        self.assertIn("ports", v)
        st, v = support.post("/api/ports_check", {})
        self.assertEqual(st, 200, v)
        self.assertTrue(v["ports"], "demo has port mappings")
        st, v = support.post("/api/ports_check", {})
        self.assertEqual(st, 429)

    def test_classified(self):                                         # FR-E4, FR-G1
        src = read("webapi.py")
        sens = src[src.index("SENSITIVE = {"):src.index("}", src.index("SENSITIVE = {"))]
        self.assertIn("/api/export_mesh", sens)
        for p in ("/api/ports", "/api/ports_check", "/api/pc_sites", "/api/family_timeline"):
            self.assertNotIn(p + '"', sens)
            self.assertIn(f'"{p}"', src)


# ------------------------------------------------------------------ F. extender signal
class FakeDev:
    def __init__(self, mac, ip, signal=None):
        self.macaddr, self.ipaddr, self.hostname, self.type, self.active = mac, ip, "", "HOST_5G", True
        if signal is not None:
            self.signal = signal


class FakeClient:
    def __init__(self, devs):
        self.devs = devs

    def authorize(self):
        pass

    def logout(self):
        pass

    def get_status(self):
        return type("S", (), {"devices": self.devs, "cpu_usage": None, "mem_usage": None})()


class ExtenderSignal(_Base):
    def test_signal_passed_through(self):                              # FR-F1
        rr = support.REAL["RouterReader"]({"router_host": "http://192.168.0.1", "router_username": "admin",
                                           "router_client": "auto"}, "pw")
        ext = "34-60-F9-5E-71-0A"
        rr._make_client = lambda: FakeClient([FakeDev(ext, "192.168.0.120", -58), FakeDev(PHONE, "192.168.0.20")])
        devs, _ = rr.read()
        by = {d["mac"]: d for d in devs}
        self.assertEqual(by[ext]["signal"], -58)
        self.assertIsNone(by[PHONE].get("signal"))
        self.assertEqual(rr.mesh_signal, {ext: -58})

    def test_no_signal_no_mesh_signal(self):                           # FR-F1 (VR600: none reported)
        rr = support.REAL["RouterReader"]({"router_host": "http://192.168.0.1", "router_username": "admin",
                                           "router_client": "auto"}, "pw")
        rr._make_client = lambda: FakeClient([FakeDev(PHONE, "192.168.0.20")])
        rr.read()
        self.assertFalse(rr.mesh_signal)


# ------------------------------------------------------------------ G. extender export
class ExtenderExport(_Base):
    def fill(self, mon):
        t = time.time()
        mac = support.DEFAULT_MESH_NODES[0]["mac"]
        for i in range(5):
            mon.db.x("INSERT INTO mesh_checks VALUES(?,?,?,?,?,?,?)",
                     (t - 600 + i * 60, mac, 0 if i == 2 else 1, None if i == 2 else 4.0, 1, -60, 1 if i == 2 else 0))
        return mac

    def test_csv(self):                                                # FR-G1
        mon = self.monitor()
        self.fill(mon)
        res = netmon.export_mesh(mon.db, mon, "csv", 7)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["path"].startswith(str(support.EXPORT_DIR)))
        with open(res["path"], encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0], ["Time", "Extender", "MAC", "Answering", "Response ms", "Listed by router",
                                   "Signal dBm", "Drop"])
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[1][1], support.DEFAULT_MESH_NODES[0]["name"])

    def test_json_summary(self):                                       # FR-G1
        mon = self.monitor()
        mac = self.fill(mon)
        res = netmon.export_mesh(mon.db, mon, "json", 7)
        with open(res["path"], encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(len(data["checks"]), 5)
        s = {x["mac"]: x for x in data["summary"]}[mac]
        self.assertEqual(s["drops"], 1)
        self.assertAlmostEqual(s["uptime_pct"], 80, delta=0.5)

    def test_bad_input(self):
        mon = self.monitor()
        self.assertFalse(netmon.export_mesh(mon.db, mon, "xml", 7)["ok"])
        self.assertFalse(netmon.export_mesh(mon.db, mon, "csv", 999)["ok"])

    def test_activity_json_has_extenders(self):                        # FR-G2
        mon = self.monitor()
        self.fill(mon)
        res = netmon.export_log(mon.db, mon, "json", 7)
        with open(res["path"], encoding="utf-8") as f:
            data = json.load(f)
        self.assertIn("extenders", data)
        self.assertTrue(any(x.get("drops") == 1 for x in data["extenders"]))


class Release(unittest.TestCase):                                      # FR-H1
    def test_version(self):
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 15, 0))   # later versions keep it

    def test_security_md(self):
        s = read("SECURITY.md")
        for w in ("3.15.0", "different device", "port mappings", "DNS cache", "export_mesh"):
            self.assertIn(w, s)


if __name__ == "__main__":
    unittest.main()
