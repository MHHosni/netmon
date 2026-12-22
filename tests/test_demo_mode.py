"""Demo mode never reaches the real router: saving Settings or testing keeps the FakeRouter, even when a
router password is stored (Constitution VI; demo must not use the real keyring password)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402


class DemoKeepsFakeRouterTest(support.DemoStateMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        netstore.set_secret("router", "test-router-pw")

    def test_save_settings_keeps_fake_router(self):
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1", "poll_seconds": 30})
        self.assertTrue(res.get("ok"), res)
        self.assertIsInstance(self.mon._router(), netmon.FakeRouter)

    def test_reset_router_keeps_fake_router(self):
        self.mon.reset_router()
        self.assertIsInstance(self.mon._router(), netmon.FakeRouter)

    def test_router_type_change_keeps_fake_router(self):
        status, res = support.post("/api/settings", {"router_host": "http://192.168.0.1", "router_type": "asus"})
        self.assertTrue(res.get("ok"), res)
        self.assertIsInstance(self.mon._router(), netmon.FakeRouter)

    def test_poll_after_save_still_reads_demo_devices(self):
        support.post("/api/settings", {"router_host": "http://192.168.0.1"})
        support.wait_next_poll(self.mon)
        self.assertTrue(self.mon.status.get("router_ok"), self.mon.status)
        self.assertIsNone(self.mon.status.get("router_error"), self.mon.status)


class DemoExtenderHealthTest(support.DemoStateMixin, unittest.TestCase):
    """3.7.0: demo shows fake extender health and never checks a real address."""

    def test_every_fake_extender_checked_with_fake_probe(self):
        support.PROBE_CALLS.clear()
        saved = [dict(n) for n in self.mon.cfg["mesh_nodes"]]
        support.wait_next_poll(self.mon)
        self.assertEqual(support.PROBE_CALLS, [])            # the real (stubbed) probe is never used in demo
        status, body = support.get("/api/mesh_health?hours=24")
        self.assertEqual(status, 200)
        self.assertTrue(body["nodes"])
        for n in body["nodes"]:
            self.assertEqual(n["check_state"], "checked", n)
            self.assertIsNotNone(n["live"], n)
            self.assertIsNotNone(n["live"]["answering"], n)
        self.assertEqual(self.mon.cfg["mesh_nodes"], saved)    # demo addresses are never written to config
        self.assertTrue(any(n["live"]["signal"] is not None for n in body["nodes"]))
        self.assertTrue(any(n["live"]["signal"] is None for n in body["nodes"]))


if __name__ == "__main__":
    unittest.main()
