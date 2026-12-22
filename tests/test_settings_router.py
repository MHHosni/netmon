"""R4: router address rules in POST /api/settings (save_settings): private IPv4 literal only, and changing
where the password goes (address or username) needs the password again."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402


class RouterAddressTest(support.DemoStateMixin, unittest.TestCase):
    def _save(self, **data):
        return support.post("/api/settings", data)

    def test_refused_addresses(self):
        for host in ("localhost", "http://localhost", "8.8.8.8", "http://8.8.8.8", "http://127.0.0.1",
                     "127.0.0.1", "http://169.254.1.1", "http://user:pass@192.168.0.1", "http://admin@192.168.0.1",
                     "http://192.168.0.1/admin", "http://192.168.0.1/?a=1", "http://192.168.0.1#x"):
            with self.subTest(host=host):
                try:
                    status, res = self._save(router_host=host)
                    self.assertEqual(status, 200, res)
                    self.assertFalse(res.get("ok"), res)
                    self.assertTrue(res.get("message"), res)
                    self.assertEqual(self.mon.cfg["router_host"], self._cfg["router_host"])
                finally:
                    self.mon.cfg["router_host"] = self._cfg["router_host"]   # each sub-case starts clean

    def test_private_literal_accepted(self):
        for host in ("http://192.168.0.1", "192.168.0.1"):
            with self.subTest(host=host):
                status, res = self._save(router_host=host)
                self.assertEqual(status, 200, res)
                self.assertTrue(res.get("ok"), res)
                self.assertEqual(self.mon.cfg["router_host"].rstrip("/"), "http://192.168.0.1")


class PasswordReentryTest(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        netstore.set_secret("router", "old-test-pw")     # a router password is saved (test keyring service)

    def _save(self, **data):
        return support.post("/api/settings", data)

    def test_change_address_without_password_refused(self):
        status, res = self._save(router_host="http://192.168.0.254", router_username="admin")
        self.assertEqual(status, 200, res)
        self.assertFalse(res.get("ok"), res)
        self.assertIn("password", res.get("message", "").lower(), res)
        self.assertEqual(self.mon.cfg["router_host"], "http://192.168.0.1")
        self.assertEqual(netstore.get_secret("router"), "old-test-pw")

    def test_change_username_without_password_refused(self):
        status, res = self._save(router_host="http://192.168.0.1", router_username="root")
        self.assertFalse(res.get("ok"), res)
        self.assertIn("password", res.get("message", "").lower(), res)
        self.assertEqual(self.mon.cfg["router_username"], "admin")

    def test_change_with_new_password_accepted(self):
        status, res = self._save(router_host="http://192.168.0.254", router_username="root", password="new-test-pw")
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(self.mon.cfg["router_host"], "http://192.168.0.254")
        self.assertEqual(self.mon.cfg["router_username"], "root")
        self.assertEqual(netstore.get_secret("router"), "new-test-pw")

    def test_unchanged_address_needs_no_password(self):
        status, res = self._save(router_host="http://192.168.0.1", router_username="admin", poll_seconds=40)
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(self.mon.cfg["poll_seconds"], 40)
        self.assertEqual(netstore.get_secret("router"), "old-test-pw")


class StoredHostnameTest(unittest.TestCase):
    """A config.json from an older version may hold a hostname; the password must not be sent there."""

    def test_driver_not_built_for_hostname(self):
        for host in ("http://tplinkwifi.net", "http://8.8.8.8", "http://127.0.0.1"):
            with self.subTest(host=host):
                mon = support.make_monitor(router_host=host, router_type="tplink")
                self.addCleanup(support.close_monitor, mon)
                mon.demo = False
                mon.router = None
                with mock.patch.object(netstore, "get_secret", side_effect=lambda n: "pw" if n == "router" else None):
                    self.assertIsNone(mon._router())     # the stub driver raises if NetMon tries to build it

    def test_driver_built_for_ip_literal(self):
        mon = support.make_monitor(router_host="http://192.168.0.1", router_type="tplink")
        self.addCleanup(support.close_monitor, mon)
        mon.demo = False
        mon.router = None
        with mock.patch.object(netstore, "get_secret", side_effect=lambda n: "pw" if n == "router" else None):
            with self.assertRaises(RuntimeError):        # reaches the (stubbed) driver constructor
                mon._router()


if __name__ == "__main__":
    unittest.main()
