"""R5: token, Host, Origin, Sec-Fetch-Site, PIN (SENSITIVE) and app-lock checks the new features rely on."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
EXT = "34-60-F9-5E-71-0A"


class TokenAndHeadersTest(support.DemoStateMixin, unittest.TestCase):
    def test_get_without_token_403(self):
        status, body = support.get("/api/summary", token=False)
        self.assertEqual(status, 403)
        self.assertTrue(body.get("need_token"))

    def test_get_wrong_token_403(self):
        status, _ = support.get("/api/summary", token="wrong-token")
        self.assertEqual(status, 403)

    def test_post_new_endpoints_without_token_403(self):
        for path, body in (("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"}),
                           ("/api/restart_extender", {"mac": EXT}), ("/api/open_admin", {"mac": EXT})):
            status, _ = support.post(path, body, token=False)
            self.assertEqual(status, 403, path)
        self.assertFalse(self.node(EXT).get("ip"))

    def test_foreign_host_header_403(self):
        for host in ("evil.example", f"evil.example:{support.TEST_PORT}", "192.168.0.5"):
            status, _ = support.get("/api/summary", headers={"Host": host})
            self.assertEqual(status, 403, host)
        status, _ = support.post("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"}, headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        self.assertFalse(self.node(EXT).get("ip"))

    def test_localhost_host_header_allowed(self):
        status, _ = support.get("/api/summary", headers={"Host": f"localhost:{support.TEST_PORT}"})
        self.assertEqual(status, 200)

    def test_foreign_origin_403(self):
        status, _ = support.post("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"},
                                 headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        status, _ = support.get("/api/summary", headers={"Origin": "http://127.0.0.1:8765"})  # other port
        self.assertEqual(status, 403)
        self.assertFalse(self.node(EXT).get("ip"))

    def test_own_origin_allowed(self):
        status, _ = support.get("/api/summary", headers={"Origin": f"http://127.0.0.1:{support.TEST_PORT}"})
        self.assertEqual(status, 200)

    def test_cross_site_fetch_403(self):
        status, _ = support.get("/api/summary", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)


class PinTest(support.DemoStateMixin, unittest.TestCase):
    SENSITIVE_CALLS = (
        ("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"}),
        ("/api/restart_extender", {"mac": EXT}),
        ("/api/restart_router", {}),
        ("/api/settings", {"router_host": "http://192.168.0.1"}),
    )

    def test_sensitive_endpoints_need_recent_pin(self):
        self.set_pin()
        self.guard.elevated_until = 0
        for path, body in self.SENSITIVE_CALLS:
            with self.subTest(path=path):
                status, res = support.post(path, body)
                self.assertEqual(status, 403, res)
                self.assertTrue(isinstance(res, dict) and res.get("need_pin"), res)
        self.assertFalse(self.node(EXT).get("ip"), "mesh_ip must not save without the PIN")
        self.assertEqual(support.EXTENDER_CALLS, [])

    def test_mesh_ip_allowed_after_pin_entry(self):
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.post("/api/unlock", {"pin": "123456"})
        self.assertEqual(status, 200)
        self.assertTrue(res["ok"], res)
        status, res = support.post("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"})
        self.assertEqual(status, 200, res)
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(self.node(EXT).get("ip"), "192.168.0.160")


class AppLockTest(support.DemoStateMixin, unittest.TestCase):
    def test_locked_app_returns_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/summary")
        self.assertEqual(status, 423)
        for path, body in (("/api/mesh_ip", {"mac": EXT, "ip": "192.168.0.160"}), ("/api/open_admin", {}),
                           ("/api/device", {"mac": EXT, "name": "x"})):
            status, _ = support.post(path, body)
            self.assertEqual(status, 423, path)
        status, res = support.get("/api/lockstate")           # OPEN_GET still works
        self.assertEqual(status, 200)
        self.assertTrue(res["locked"])
        self.assertFalse(self.node(EXT).get("ip"))


if __name__ == "__main__":
    unittest.main()
