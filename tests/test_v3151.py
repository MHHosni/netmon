"""NetMon 3.15.1 (spec 020): this PC's Wi-Fi signal and activity per Wi-Fi device. Written before the code.
No test runs netsh or reaches the router."""
import os
import time
import unittest

import support
import netmon
import netprobe
import netstore
import webapi
import wifiscan

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHONE, TV = "AA-BB-CC-00-00-01", "AA-BB-CC-00-00-03"

CONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : TP-Link Wireless USB Adapter
    GUID                   : 0d1f2e3c-1111-2222-3333-444455556666
    Physical address       : 00:11:22:33:44:55
    Interface type         : Primary
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : 50:c7:bf:aa:bb:cc
    Band                   : 5 GHz
    Channel                : 36
    Connected Akm-cipher   : [ akm = 00-0f-ac:02, cipher = 00-0f-ac:04 ]
    Link Quality           : 82
    Network type           : Infrastructure
    Radio type             : 802.11ac
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Connection mode        : Auto Connect
    Receive rate (Mbps)    : 433.3
    Transmit rate (Mbps)   : 390
    Signal                 : 82%
    Rssi                   : -54
    Profile                : HomeNet

    Hosted network status  : Not available
"""

# Same report in another Windows language: labels translated, values unchanged.
GERMAN = """
Es ist 1 Schnittstelle auf dem System vorhanden:

    Name                   : WLAN
    Beschreibung           : TP-Link Wireless USB Adapter
    GUID                   : 0d1f2e3c-1111-2222-3333-444455556666
    Physische Adresse      : 00:11:22:33:44:55
    Status                 : Verbunden
    SSID                   : HomeNet
    AP-BSSID               : 50:c7:bf:aa:bb:cc
    Band                   : 2,4 GHz
    Kanal                  : 6
    Netzwerktyp            : Infrastruktur
    Funktyp                : 802.11n
    Authentifizierung      : WPA2-Personal
    Empfangsrate (MBit/s)  : 144,4
    Übertragungsrate (MBit/s) : 130
    Signal                 : 35%
    Profil                 : HomeNet
"""

DISCONNECTED = """
There is 1 interface on the system:

    Name                   : WiFi
    Description            : TP-Link Wireless USB Adapter
    GUID                   : 0d1f2e3c-1111-2222-3333-444455556666
    Physical address       : 00:11:22:33:44:55
    Interface type         : Primary
    State                  : disconnected
    Radio status           : Hardware On
                             Software On
"""


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


def runner_with(text, code=0):
    calls = []

    def run(args, **kw):
        calls.append(list(args))
        return type("R", (), {"returncode": code, "stdout": text.encode("utf-8"), "stderr": b""})()
    return run, calls


# ------------------------------------------------------------------ A. this PC's Wi-Fi signal
class ParseInterface(unittest.TestCase):
    def test_connected_english(self):                                  # FR-A1
        i = wifiscan.parse_interface(CONNECTED)
        self.assertTrue(i["connected"])
        self.assertEqual(i["ssid"], "HomeNet")
        self.assertEqual(i["bssid"], "50-C7-BF-AA-BB-CC")
        self.assertEqual((i["band"], i["channel"], i["signal"], i["rssi"]), ("5", 36, 82, -54))
        self.assertEqual((i["rx_mbps"], i["tx_mbps"]), (433.3, 390.0))
        self.assertEqual(i["radio"], "802.11ac")

    def test_other_language(self):                                     # FR-A1
        i = wifiscan.parse_interface(GERMAN)
        self.assertTrue(i["connected"])
        self.assertEqual((i["bssid"], i["band"], i["signal"]), ("50-C7-BF-AA-BB-CC", "2.4", 35))
        self.assertEqual(i["channel"], 6)
        self.assertEqual((i["rx_mbps"], i["tx_mbps"]), (144.4, 130.0))

    def test_disconnected(self):                                       # FR-A1
        i = wifiscan.parse_interface(DISCONNECTED)
        self.assertFalse(i["connected"])
        self.assertIsNone(i["signal"])

    def test_garbage(self):
        self.assertFalse(wifiscan.parse_interface("")["connected"])
        self.assertFalse(wifiscan.parse_interface("Signal : 500%")["connected"])


class RunPcWifi(unittest.TestCase):
    def tearDown(self):
        netprobe.WIFI_RUNNER = support._fake_wifi_runner

    def test_fixed_command_no_shell(self):                             # FR-A2
        run, calls = runner_with(CONNECTED)
        netprobe.WIFI_RUNNER = run
        st, info = netprobe.run_pc_wifi()
        self.assertEqual(st, "ok")
        self.assertEqual(calls, [[netprobe.sys_exe("netsh"), "wlan", "show", "interfaces"]])
        self.assertEqual(info["signal"], 82)

    def test_not_connected(self):                                      # FR-A2
        netprobe.WIFI_RUNNER = runner_with(DISCONNECTED)[0]
        self.assertEqual(netprobe.run_pc_wifi()[0], "not_connected")

    def test_no_adapter(self):                                         # FR-A2 (the default test stub)
        self.assertEqual(netprobe.run_pc_wifi()[0], "no_adapter")

    def test_demo(self):                                               # FR-A2
        st, info = netprobe.run_pc_wifi(demo=True)
        self.assertEqual(st, "ok")
        self.assertTrue(0 < info["signal"] <= 100)


class PcWifiApi(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(demo=False, router_type="tplink", router_host="http://192.168.0.1")

    def tearDown(self):
        netprobe.WIFI_RUNNER = support._fake_wifi_runner
        support.close_monitor(self.mon)

    def test_quality_and_cache(self):                                  # FR-A3
        run, calls = runner_with(GERMAN)
        netprobe.WIFI_RUNNER = run
        v = self.mon.pc_wifi()
        self.assertEqual((v["status"], v["quality"]), ("ok", "weak"))
        self.assertTrue(v["hint"])
        self.mon.pc_wifi()
        self.assertEqual(len(calls), 1, "cached for 30 s")
        self.assertEqual(netmon.wifi_quality(75), "good")
        self.assertEqual(netmon.wifi_quality(50), "fair")
        self.assertEqual(netmon.wifi_quality(None), None)

    def test_endpoint_present_and_regular(self):                       # FR-A3
        src = read("webapi.py")
        self.assertIn('"/api/pc_wifi"', src)
        sens = src[src.index("SENSITIVE = {"):src.index("}", src.index("SENSITIVE = {"))]
        self.assertNotIn("/api/pc_wifi", sens)

    def test_dashboard_card(self):                                     # FR-A4
        html = read("dashboard.html")
        for s in ('id="pcwifi"', "/api/pc_wifi", "This PC's Wi-Fi", "Connected by cable"):
            self.assertIn(s, html)


# ------------------------------------------------------------------ B. activity per Wi-Fi device
class FakeDev:
    def __init__(self, mac, ip, sent=None, recv=None):
        self.macaddr, self.ipaddr, self.hostname, self.type, self.active = mac, ip, "", "HOST_5G", True
        if sent is not None:
            self.packets_sent, self.packets_received = sent, recv


class FakeClient:
    def __init__(self, devs):
        self.devs = devs

    def authorize(self):
        pass

    def logout(self):
        pass

    def get_status(self):
        return type("S", (), {"devices": self.devs, "cpu_usage": None, "mem_usage": None})()


class Activity(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(demo=False, router_type="tplink", router_host="http://192.168.0.1")

    def tearDown(self):
        support.close_monitor(self.mon)

    def test_driver_passes_packets(self):                              # FR-B1
        rr = support.REAL["RouterReader"]({"router_host": "http://192.168.0.1", "router_username": "admin",
                                           "router_client": "auto"}, "pw")
        rr._make_client = lambda: FakeClient([FakeDev(PHONE, "192.168.0.20", 100, 400), FakeDev(TV, "192.168.0.30")])
        devs, _ = rr.read()
        by = {d["mac"]: d for d in devs}
        self.assertEqual(by[PHONE]["packets"], 500)
        self.assertIsNone(by[TV].get("packets"))

    def dev(self, mac, packets):
        d = support.dev(mac, "192.168.0.20")
        d["packets"] = packets
        return d

    def test_pps_and_level(self):                                      # FR-B2, FR-B3
        t = time.time()
        self.mon._handle_devices([self.dev(PHONE, 1000), self.dev(TV, 50)], None, None, t - 60)
        self.mon._handle_devices([self.dev(PHONE, 13000), self.dev(TV, 110)], None, None, t)
        self.assertAlmostEqual(self.mon.device_pps(PHONE), 200.0)
        s = netmon.summary(self.mon.db, self.mon)
        by = {d["mac"]: d for d in s["devices"]}
        self.assertEqual(by[PHONE]["activity"], "busy")
        self.assertEqual(by[TV]["activity"], "quiet")
        self.assertTrue(s["traffic"]["activity"])
        self.assertEqual(netmon.activity_level(10), "active")
        self.assertIsNone(netmon.activity_level(None))

    def test_counter_reset_skipped(self):                              # FR-B2
        t = time.time()
        self.mon._handle_devices([self.dev(PHONE, 9000)], None, None, t - 60)
        self.mon._handle_devices([self.dev(PHONE, 30)], None, None, t)
        self.assertIsNone(self.mon.device_pps(PHONE))

    def test_stale(self):                                              # FR-B2
        t = time.time() - 3600
        self.mon._handle_devices([self.dev(PHONE, 0)], None, None, t - 60)
        self.mon._handle_devices([self.dev(PHONE, 6000)], None, None, t)
        self.assertIsNone(self.mon.device_pps(PHONE))

    def test_demo_reports_packets(self):                               # FR-B4
        devs, _ = netmon.FakeRouter().read()
        self.assertTrue(any(d.get("packets") for d in devs))

    def test_dashboard(self):                                          # FR-B4
        html = read("dashboard.html")
        for s in ("d.activity", '<option value="busy">Busiest now</option>', "pkt/s"):
            self.assertIn(s, html)


class Release(unittest.TestCase):
    def test_version(self):                                            # FR-C1
        self.assertGreaterEqual(tuple(map(int, netmon.VERSION.split("."))), (3, 15, 1))   # later versions keep it

    def test_docs(self):                                               # FR-C1
        sec = read("SECURITY.md")
        self.assertIn("3.15.1", sec)
        self.assertIn("netsh wlan show interfaces", sec)
        self.assertIn("3.15.1", read("README.md"))


if __name__ == "__main__":
    unittest.main()
