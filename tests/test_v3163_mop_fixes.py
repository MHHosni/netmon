"""NetMon 3.16.3 security fixes (spec 025): UPnP redirects and the PIN for the mesh list. Written before the code.
The two web servers here run on 127.0.0.1 only; nothing reaches the network."""
import http.server
import os
import threading
import unittest
import urllib.error
from unittest import mock

import support
import netmon
import netstore

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESC = b"""<root><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>/ctl</controlURL></service></serviceList></device></root>"""


class RedirectTest(unittest.TestCase):
    def setUp(self):
        self.hits = hits = []

        class Target(http.server.BaseHTTPRequestHandler):
            def reply(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(DESC)
            do_GET = do_POST = reply

            def log_message(self, *a):
                pass
        self.target = self.serve(Target)

        class Hostile(Target):
            def reply(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(302)
                self.send_header("Location", self.server.goes_to)
                self.end_headers()
            do_GET = do_POST = reply
        self.hostile = self.serve(Hostile)
        self.hostile.goes_to = f"http://127.0.0.1:{self.target.server_port}/api/secret"
        self.start = f"http://127.0.0.1:{self.hostile.server_port}/igd.xml"
        self.wan = netmon.UPnPWan("192.168.0.1")

    def serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        return s

    def allow(self, *starts):
        """The start address stands in for a device on the LAN; every other address gets the real check."""
        real = netmon.upnp_url_ok
        return mock.patch.object(netmon, "upnp_url_ok", lambda u: u in starts or real(u))

    def test_description_redirect_refused(self):
        with self.allow(self.start), self.assertRaises(urllib.error.HTTPError):
            self.wan._find_control(self.start)
        self.assertEqual(self.hits, [], "the redirect target must never be contacted")

    def test_counter_redirect_refused(self):
        self.wan.control_url = self.start
        with self.assertRaises(urllib.error.HTTPError):
            self.wan._soap("GetTotalBytesReceived", "NewTotalBytesReceived")
        self.assertEqual(self.hits, [])

    def test_port_mapping_redirect_refused(self):
        self.wan.conn_url, self.wan.conn_type = self.start, "urn:schemas-upnp-org:service:WANIPConnection:1"
        with self.assertRaises(urllib.error.HTTPError):
            self.wan._soap_call("GetGenericPortMappingEntry", {"NewPortMappingIndex": 0})
        self.assertEqual(self.hits, [])

    def test_redirect_to_home_address_still_works(self):
        with self.allow(self.start, self.hostile.goes_to):
            _, st = self.wan._find_control(self.start)
        self.assertEqual(self.hits, ["/api/secret"])

    def test_no_plain_urlopen_for_upnp(self):
        src = open(os.path.join(KIT, "netmon.py"), encoding="utf-8").read()
        cls = src[src.index("class UPnPWan"):src.index("counter_delta = insights.counter_delta")]
        self.assertNotIn("urlopen", cls)
        det = src[src.index("def detect_router(cfg)"):]
        self.assertIn("fetch(loc, opener=upnp_open)", det[:2500])


class DetectionStillWorksTest(unittest.TestCase):
    """The size-limited requests that recognise ZTE and Huawei routers must keep being sent."""
    def test_brand_checks_are_sent(self):
        import netprobe
        urls = []

        class Page:
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return b"<html></html>"

        def fake(req, timeout=None):
            urls.append(req.full_url)
            return Page()
        cfg = dict(netstore.DEFAULT_CONFIG, router_type="auto", router_host="http://192.168.1.1")
        with mock.patch.object(netmon.urllib.request, "urlopen", fake), \
                mock.patch.object(netmon.UPnPWan, "_ssdp", lambda *a, **k: []), \
                mock.patch.object(netprobe, "port_open", lambda *a, **k: False), \
                mock.patch.object(netmon.drivers, "_sendarp", lambda *a, **k: None), \
                mock.patch.object(netprobe, "arp_table", lambda: {}), support.no_network():
            support.REAL["detect_router"](cfg)
        self.assertTrue(any("goform_get_cmd_process" in u for u in urls), urls)
        self.assertTrue(any("SesTokInfo" in u for u in urls), urls)


class MeshNodePinTest(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.mac = netmon.norm_mac(self.mon.cfg["mesh_nodes"][0]["mac"])
        self.secret = netstore.ext_secret_name(self.mac)
        netstore.set_secret(self.secret, "made-up-pw")
        self.addCleanup(netstore.delete_secret, self.secret)

    def macs(self):
        return [netmon.norm_mac(n["mac"]) for n in self.mon.cfg["mesh_nodes"]]

    def test_needs_recent_pin(self):
        self.set_pin()
        self.guard.elevated_until = 0
        before = self.macs()
        for body in ({"mac": self.mac, "on": False}, {"mac": "AA-BB-CC-00-00-01", "on": True}):
            status, res = support.post("/api/mesh_node", body)
            self.assertEqual(status, 403, res)
            self.assertIs(res.get("need_pin"), True, res)
        self.assertEqual(self.macs(), before)
        self.assertEqual(netstore.get_secret(self.secret), "made-up-pw")

    def test_without_pin_still_works(self):
        status, res = support.post("/api/mesh_node", {"mac": self.mac, "on": False})
        self.assertEqual(status, 200, res)
        self.assertNotIn(self.mac, self.macs())
        self.assertIsNone(netstore.get_secret(self.secret))


class DashboardTest(unittest.TestCase):
    def test_cancel_puts_checkbox_back(self):
        src = open(os.path.join(KIT, "dashboard.html"), encoding="utf-8").read()
        line = next(x for x in src.splitlines() if '$("d-mesh").addEventListener' in x)
        self.assertIn("r.ok===false", line)
        self.assertIn("e.target.checked=!e.target.checked", line)


if __name__ == "__main__":
    unittest.main()
