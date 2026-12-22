"""3.14.1: the router address is found automatically (the PC's default gateway) instead of assuming 192.168.0.1.

Rules (also in SECURITY.md):
- A new install (no config.json) has router_host_auto on; an existing config.json without the key keeps its saved
  address (auto off), so upgrading never moves a working setup.
- The detected address is used only while no router password is saved, and only if it is a home-network address:
  a laptop on another network (a cafe, a hotel) never sends the saved router password to that network's router.
- Saving Settings fixes the address (auto off).
- Tests never read the real route table (support.GATEWAY_ANSWER feeds the stub)."""
import json
import os
import threading
import unittest

import support
import netmon
import netstore  # noqa: E402
import netprobe  # noqa: E402


class RouterAutoTest(unittest.TestCase):
    def setUp(self):
        netstore.KEYRING_SERVICE = "netmon-selftest"
        netstore.delete_secret("router")
        support.GATEWAY_ANSWER[0] = None
        self.cfg_path = netstore.CONFIG_PATH
        self.saved = open(self.cfg_path, encoding="utf-8").read() if os.path.exists(self.cfg_path) else None

    def tearDown(self):
        netstore.delete_secret("router")
        support.GATEWAY_ANSWER[0] = None
        if self.saved is None:
            if os.path.exists(self.cfg_path):
                os.remove(self.cfg_path)
        else:
            with open(self.cfg_path, "w", encoding="utf-8") as f:
                f.write(self.saved)

    def cfg(self, **over):
        c = dict(netstore.DEFAULT_CONFIG)
        c.update(over)
        return c

    def test_stubbed_in_tests(self):
        support.GATEWAY_ANSWER[0] = "10.9.8.7"
        self.assertEqual(netprobe.GATEWAY_FINDER(), "10.9.8.7")

    def test_new_install_is_auto(self):
        if os.path.exists(self.cfg_path):
            os.remove(self.cfg_path)
        self.assertIs(netstore.load_config()["router_host_auto"], True)

    def test_existing_config_keeps_its_address(self):
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump({"router_host": "http://192.168.0.1", "poll_seconds": 60}, f)
        c = netstore.load_config()
        self.assertIs(c["router_host_auto"], False)
        self.assertEqual(c["router_host"], "http://192.168.0.1")

    def test_uses_gateway_when_auto_and_no_password(self):
        support.GATEWAY_ANSWER[0] = "192.168.1.254"
        c = self.cfg(router_host_auto=True)
        self.assertTrue(netmon.apply_auto_router(c))
        self.assertEqual(c["router_host"], "http://192.168.1.254")

    def test_other_private_ranges(self):
        for gw in ("10.0.0.138", "172.16.0.1", "192.168.100.1"):
            support.GATEWAY_ANSWER[0] = gw
            c = self.cfg(router_host_auto=True)
            netmon.apply_auto_router(c)
            self.assertEqual(c["router_host"], "http://" + gw)

    def test_never_moves_once_password_saved(self):
        netstore.set_secret("router", "test-only")
        support.GATEWAY_ANSWER[0] = "10.20.30.1"
        c = self.cfg(router_host_auto=True, router_host="http://192.168.0.1")
        self.assertFalse(netmon.apply_auto_router(c))
        self.assertEqual(c["router_host"], "http://192.168.0.1")

    def test_ignores_bad_answers(self):
        for gw in (None, "", "8.8.8.8", "127.0.0.1", "0.0.0.0", "169.254.1.1", "not-an-ip"):
            support.GATEWAY_ANSWER[0] = gw
            c = self.cfg(router_host_auto=True, router_host="http://192.168.0.1")
            self.assertFalse(netmon.apply_auto_router(c), gw)
            self.assertEqual(c["router_host"], "http://192.168.0.1", gw)

    def test_lookup_error_is_harmless(self):
        def boom():
            raise OSError("no route")
        old = netprobe.GATEWAY_FINDER
        netprobe.GATEWAY_FINDER = boom
        try:
            c = self.cfg(router_host_auto=True, router_host="http://192.168.0.1")
            self.assertFalse(netmon.apply_auto_router(c))
        finally:
            netprobe.GATEWAY_FINDER = old

    def test_off_means_off(self):
        support.GATEWAY_ANSWER[0] = "10.0.0.1"
        c = self.cfg(router_host_auto=False, router_host="http://192.168.0.1")
        self.assertFalse(netmon.apply_auto_router(c))

    def test_saving_settings_fixes_the_address(self):
        mon = support.make_monitor(demo=True, router_host_auto=True)
        try:
            res = netmon.save_settings(mon, {"router_host": "192.168.8.1"}, threading.Lock())
            self.assertTrue(res.get("ok"), res)
            self.assertIs(mon.cfg["router_host_auto"], False)
            self.assertEqual(mon.cfg["router_host"], "http://192.168.8.1")
        finally:
            support.close_monitor(mon)

    def test_real_lookup_returns_home_address_or_none(self):
        # Shape only: the real function must exist and be separate from the stub; it is not called here.
        self.assertTrue(callable(getattr(netprobe, "default_gateway", None)))


if __name__ == "__main__":
    unittest.main()
