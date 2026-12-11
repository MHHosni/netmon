"""3.14.1 (bandit B310): UPnP discovery only fetches http(s) addresses on the home network.

Any device on the LAN can answer NetMon's SSDP search with a LOCATION, and the description it serves names the
control URL. Neither may point NetMon at a local file or at a server on the internet."""
import unittest
from unittest import mock

import support  # noqa: F401  (stubs hardware before netmon is used)
import netmon

DESC = """<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0">{base}<device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>{ctl}</controlURL></service></serviceList></device></root>"""


class FakeResp:
    def __init__(self, body):
        self.body = body.encode()

    def read(self, n=-1):
        return self.body if n is None or n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class UpnpAddressTest(unittest.TestCase):
    def setUp(self):
        self.wan = netmon.UPnPWan("192.168.0.1")
        self.opened = []

    def opener(self, body):
        def urlopen(req, timeout=None):
            self.opened.append(req if isinstance(req, str) else req.full_url)
            return FakeResp(body)
        return urlopen

    def test_url_check(self):
        ok = ["http://192.168.0.1:1900/igd.xml", "http://10.0.0.1/desc.xml", "https://172.16.5.4:5000/x"]
        bad = ["file:///C:/Windows/win.ini", "http://8.8.8.8/igd.xml", "http://example.com/igd.xml",
               "ftp://192.168.0.1/x", "http://user:pw@192.168.0.1/x", "http://127.0.0.1:8765/api/show",
               "", None, "http://[::1]/x", "javascript:alert(1)"]
        for u in ok:
            self.assertTrue(netmon.upnp_url_ok(u), u)
        for u in bad:
            self.assertFalse(netmon.upnp_url_ok(u), u)

    def test_refuses_file_location(self):
        with mock.patch.object(netmon.urllib.request, "urlopen", self.opener(DESC.format(base="", ctl="/ctl"))):
            with self.assertRaises(ValueError):
                self.wan._find_control("file:///C:/Windows/win.ini")
        self.assertEqual(self.opened, [], "nothing may be opened")

    def test_refuses_internet_location(self):
        with mock.patch.object(netmon.urllib.request, "urlopen", self.opener(DESC.format(base="", ctl="/ctl"))):
            with self.assertRaises(ValueError):
                self.wan._find_control("http://203.0.113.9/igd.xml")
        self.assertEqual(self.opened, [])

    def test_refuses_control_url_on_internet(self):
        body = DESC.format(base="", ctl="http://203.0.113.9/ctl")
        with mock.patch.object(netmon.urllib.request, "urlopen", self.opener(body)):
            self.assertEqual(self.wan._find_control("http://192.168.0.1:1900/igd.xml"), (None, None))

    def test_refuses_urlbase_to_file(self):
        body = DESC.format(base="<URLBase>file:///C:/</URLBase>", ctl="Windows/win.ini")
        with mock.patch.object(netmon.urllib.request, "urlopen", self.opener(body)):
            self.assertEqual(self.wan._find_control("http://192.168.0.1:1900/igd.xml"), (None, None))

    def test_accepts_router(self):
        body = DESC.format(base="", ctl="/upnp/control/WANCommonIFC1")
        with mock.patch.object(netmon.urllib.request, "urlopen", self.opener(body)):
            url, st = self.wan._find_control("http://192.168.0.1:1900/igd.xml")
        self.assertEqual(url, "http://192.168.0.1:1900/upnp/control/WANCommonIFC1")
        self.assertIn("WANCommonInterfaceConfig", st)

    def test_discover_skips_bad_ssdp_answers(self):
        body = DESC.format(base="", ctl="/ctl")
        with mock.patch.object(self.wan, "_ssdp", return_value=["file:///C:/x", "http://198.51.100.7/igd.xml"]), \
                mock.patch.object(netmon.urllib.request, "urlopen", self.opener(body)):
            self.assertTrue(self.wan.discover())
        self.assertTrue(all(netmon.upnp_url_ok(u) for u in self.opened), self.opened)
        self.assertTrue(self.wan.control_url.startswith("http://192.168.0.1"))


if __name__ == "__main__":
    unittest.main()
