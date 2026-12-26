"""NetMon on somebody else's PC (3.17.0): a taken port, a second Windows user, no WebView2, a different router."""
import importlib.machinery
import importlib.util
import os
import re
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import support
import netmon
import netprobe
import netstore
import webapi


def read(*p):
    with open(os.path.join(support.CODE_DIR, *p), encoding="utf-8") as f:
        return f.read()


class Ports(unittest.TestCase):
    def setUp(self):
        with socket.socket() as s:                       # a free port with free neighbours
            s.bind(("127.0.0.1", 0))
            self.port = min(s.getsockname()[1], 60000)

    def serve(self, port, name):
        class H(BaseHTTPRequestHandler):
            server_version, sys_version = name, ""

            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        s = ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)

    def test_free_port_is_used(self):
        self.assertEqual(webapi.pick_port(self.port), (self.port, False))

    def test_other_program_on_the_port(self):
        self.serve(self.port, "SomeOtherApp/1.0")
        port, running = webapi.pick_port(self.port)
        self.assertFalse(running)
        self.assertGreater(port, self.port)

    def test_program_that_never_answers(self):
        s = socket.create_server(("127.0.0.1", self.port))
        self.addCleanup(s.close)
        with mock.patch.object(webapi, "PORT_ANSWER", 0.2):
            port, running = webapi.pick_port(self.port)
        self.assertEqual((port > self.port, running), (True, False))

    def test_running_netmon_is_found_also_on_a_later_port(self):
        self.serve(self.port, "SomeOtherApp")
        self.serve(self.port + 1, "NetMon")
        self.assertEqual(webapi.pick_port(self.port), (self.port + 1, True))

    def test_netmon_of_another_windows_user(self):
        self.serve(self.port, "NetMon")
        self.assertEqual(webapi.pick_port(self.port), (self.port, True))
        with mock.patch.object(webapi, "_owner_is_me", return_value=False):
            port, running = webapi.pick_port(self.port)
        self.assertEqual((port > self.port, running), (True, False))

    def test_port_windows_reserves(self):
        real = socket.socket.bind
        def bind(s, a):
            if a[1] == self.port:
                raise PermissionError(10013, "reserved")
            return real(s, a)
        with mock.patch.object(socket.socket, "bind", bind):
            self.assertGreater(webapi.pick_port(self.port)[0], self.port)

    def test_real_dashboard_is_recognised(self):
        d = support.demo()
        self.assertEqual(webapi.pick_port(d.port), (d.port, True))

    def test_setup_does_not_trust_the_port(self):
        for f in (("installer", "NetMon.iss"), ("release_files", "Install.bat")):
            self.assertNotIn("ConnectAsync", read(*f), f)
            self.assertIn("Win32_Process", read(*f), f)


class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(support.CODE_DIR, "NetMon.pyw")
        loader = importlib.machinery.SourceFileLoader("netmon_app_pcs", path)
        cls.app = importlib.util.module_from_spec(importlib.util.spec_from_loader("netmon_app_pcs", loader))
        loader.exec_module(cls.app)

    def ready(self, keys):
        import winreg

        class Key:
            def __init__(self, path): self.path = path
            def __enter__(self): return self
            def __exit__(self, *a): pass

        def open_key(root, path, *a):
            if not any(path.endswith(k) for k in keys):
                raise FileNotFoundError
            return Key(next(k for k in keys if path.endswith(k)))
        with mock.patch.object(winreg, "OpenKey", open_key), \
                mock.patch.object(winreg, "QueryValueEx", lambda k, n: (keys[k.path], 1)):
            return self.app.webview2_ready()

    def test_webview2_check(self):
        net, wv = r"NDP\v4\Full", "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        self.assertTrue(self.ready({net: 533320, wv: "120.0.1.2"}))
        self.assertFalse(self.ready({net: 533320}), "no WebView2")
        self.assertFalse(self.ready({net: 533320, wv: "0.0.0.0"}), "removed WebView2")
        self.assertFalse(self.ready({net: 533320, wv: "80.0.1.2"}), "too old")
        self.assertFalse(self.ready({net: 378389, wv: "120.0.1.2"}), "old .NET Framework")
        self.assertFalse(self.ready({}))

    def test_browser_is_used_without_webview2(self):
        src = read("NetMon.pyw")
        self.assertRegex(src, r"if webview is not None and not webview2_ready\(\):\s+webview = None")
        self.assertIn("def use_browser():", src)
        self.assertGreaterEqual(src.count("use_browser()"), 3)         # defined, no WebView2, window failed


class FirstStart(unittest.TestCase):
    def test_defaults_hold_nobodys_network(self):
        c = netstore.DEFAULT_CONFIG
        self.assertEqual((c["mesh_nodes"], c["family"], c["wifi_own_ssids"], c["router_host_auto"], c["router_type"]),
                         ([], [], [], True, "auto"))

    def test_other_gateways(self):
        for ip in ("192.168.1.1", "192.168.100.1", "10.0.0.138", "172.16.0.1"):
            cfg = dict(netstore.DEFAULT_CONFIG)
            with mock.patch.object(netprobe, "GATEWAY_FINDER", lambda ip=ip: ip), \
                    mock.patch.object(netstore, "get_secret", lambda *a, **k: None):
                netmon.apply_auto_router(cfg)
            self.assertIn(ip, cfg["router_host"])

    def fresh(self, gateway):
        """A new install's first check: nothing saved, no router password, nothing in the ARP table."""
        mon = support.make_monitor(mesh_nodes=[], demo=False)
        self.addCleanup(support.close_monitor, mon)
        for target, name, value in ((netprobe, "GATEWAY_FINDER", lambda: gateway[0]),
                                    (netprobe, "arp_table", lambda: {}), (netprobe, "internet_check", lambda *a: (False, None)),
                                    (netstore, "save_config", lambda c: None), (netstore, "get_secret", lambda *a, **k: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        return mon

    def test_no_network_at_all(self):
        mon = self.fresh([None])
        for _ in range(3):
            mon.poll_once()
        self.assertTrue(mon.status["needs_setup"])
        self.assertIsNotNone(mon.status["last_poll"])
        self.assertIn("scanning", mon.status["router_error"])

    def test_network_comes_up_after_start(self):
        gw = [None]
        mon = self.fresh(gw)
        mon.poll_once()
        self.assertEqual(mon.cfg["router_host"], "http://192.168.0.1")
        gw[0] = "192.168.100.1"
        mon.poll_once()
        self.assertEqual(mon.cfg["router_host"], "http://192.168.100.1")


if __name__ == "__main__":
    unittest.main()
