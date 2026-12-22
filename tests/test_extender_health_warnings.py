"""Extender health (3.7.0), user story 2: drops, warnings, quiet period after restart, settings."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

A = support.DEFAULT_MESH_NODES[0]["mac"]
IP = "192.168.0.201"


class Run:
    """Drives one isolated monitor through a sequence of checks, 30 s apart."""

    def __init__(self, **cfg):
        n = [dict(x) for x in support.DEFAULT_MESH_NODES]
        n[0]["ip"] = IP
        self.mon = support.make_monitor(n, **cfg)
        self.notes = []
        self.mon.notify = lambda title, msg: self.notes.append((title, msg))
        self.t = 100000.0

    def step(self, answer, listed=True, router_ok=True, dt=30):
        self.t += dt
        support.PROBE_RESULTS[IP] = 3.0 if answer else None
        support.run_health(self.mon, {A: listed}, router_ok=router_ok, t=self.t)

    def seq(self, pattern, **kw):
        for ch in pattern:
            self.step(ch == "+", **kw)

    def events(self):
        return [e["message"] for e in self.mon.db.q("SELECT * FROM events WHERE kind='mesh' ORDER BY ts")]

    def drops(self):
        return self.mon.db.q("SELECT SUM(drop_start) d FROM mesh_checks")[0]["d"] or 0

    def close(self):
        support.close_monitor(self.mon)


class DropTest(unittest.TestCase):
    def tearDown(self):
        support.PROBE_RESULTS.clear()

    def test_two_failures_after_an_answer_is_one_drop(self):
        r = Run()
        r.seq("+-")
        self.assertEqual(r.drops(), 0)
        r.seq("--")
        self.assertEqual(r.drops(), 1)            # marked once, on the 2nd failure
        r.close()

    def test_failures_before_any_answer_are_not_drops(self):
        r = Run()
        r.seq("----")
        self.assertEqual(r.drops(), 0)
        r.close()

    def test_gap_resets_so_nothing_spanning_sleep_counts(self):
        r = Run()
        r.seq("++")
        r.mon._reset_presence(reason="gap")
        r.seq("--")
        self.assertEqual(r.drops(), 0)
        r.close()

    def test_restart_quiet_period(self):
        r = Run()
        r.seq("++")
        r.mon.cfg["mesh_nodes"][0]["ip"] = IP
        res = r.mon.action_restart_extender(A)
        self.assertTrue(res["ok"], res)
        r.ext_q = r.mon.ext_health[netmon.norm_mac(A)]["quiet_until"]
        r.t = r.ext_q - 290
        r.seq("--+--+--+")                       # would be 3 drops, but inside the quiet period
        self.assertEqual(r.drops(), 0)
        self.assertFalse([e for e in r.events() if "keeps dropping" in e])
        r.close()


class WarningTest(unittest.TestCase):
    def tearDown(self):
        support.PROBE_RESULTS.clear()

    def test_flapping_once_per_hour_then_rearmed(self):
        r = Run()
        r.seq("+--+--+--+")                      # 3 drops in ~5 minutes
        flap = [e for e in r.events() if "keeps dropping" in e]
        self.assertEqual(len(flap), 1)
        self.assertEqual(len([n for n in r.notes if n[0] == "Mesh extender unstable"]), 1)
        r.seq("--+--+")                          # more drops within the hour: no second warning
        self.assertEqual(len([e for e in r.events() if "keeps dropping" in e]), 1)
        for _ in range(125):                     # a full hour with no new drop re-arms it
            r.step(True)
        r.seq("--+--+--+")
        self.assertEqual(len([e for e in r.events() if "keeps dropping" in e]), 2)
        r.close()

    def test_limit_setting_is_used(self):
        r = Run(mesh_drop_alert=5)
        r.seq("+--+--+--+--+")                   # 4 drops: below 5
        self.assertFalse([e for e in r.events() if "keeps dropping" in e])
        r.seq("--+")
        self.assertEqual(len([e for e in r.events() if "keeps dropping" in e]), 1)
        r.close()

    def test_listed_but_not_answering(self):
        r = Run()
        r.seq("+--", listed=True)
        self.assertFalse([e for e in r.events() if "isn't answering" in e])
        r.seq("-", listed=True)                  # 3rd failure in a row
        self.assertEqual(len([e for e in r.events() if "isn't answering" in e]), 1)
        r.seq("---", listed=True)
        self.assertEqual(len([e for e in r.events() if "isn't answering" in e]), 1)
        r.seq("+", listed=True)                  # views agree again: re-armed
        r.seq("---", listed=True)
        self.assertEqual(len([e for e in r.events() if "isn't answering" in e]), 2)
        self.assertIn("Mesh extender not answering", [n[0] for n in r.notes])
        r.close()

    def test_answering_but_not_listed(self):
        r = Run()
        r.seq("++", listed=False)
        self.assertFalse([e for e in r.events() if "no longer lists" in e])
        r.seq("+", listed=False)
        self.assertEqual(len([e for e in r.events() if "no longer lists" in e]), 1)
        self.assertIn("Mesh extender not linked", [n[0] for n in r.notes])
        r.close()

    def test_no_disagreement_warnings_while_router_unreadable(self):
        for ok in (False, None):
            r = Run()
            r.seq("+-----", listed=True, router_ok=ok)
            r.seq("++++", listed=False, router_ok=ok)
            self.assertFalse([e for e in r.events() if "answering" in e or "lists" in e], ok)
            r.close()

    def test_notification_setting_off_still_records_event(self):
        r = Run(notify_mesh_health=False)
        r.seq("+--+--+--+")
        self.assertEqual(len([e for e in r.events() if "keeps dropping" in e]), 1)
        self.assertEqual(r.notes, [])
        r.close()


class HealthSettingsTest(support.DemoStateMixin, unittest.TestCase):
    def _base(self):
        _, s = support.get("/api/settings")
        return {"router_host": s["router_host"], "router_username": s["router_username"],
                "router_type": s["router_type"]}

    def test_get_includes_new_settings(self):
        status, s = support.get("/api/settings")
        self.assertEqual(status, 200)
        self.assertIs(s["notify_mesh_health"], True)
        self.assertEqual(s["mesh_drop_alert"], 3)

    def test_valid_limits_saved(self):
        for v in (2, 20, "7"):
            status, res = support.post("/api/settings", dict(self._base(), mesh_drop_alert=v))
            self.assertEqual(status, 200, res)
            self.assertTrue(res["ok"], res)
            self.assertEqual(self.mon.cfg["mesh_drop_alert"], int(v))

    def test_invalid_limits_rejected_and_nothing_saved(self):
        for v in (1, 21, "abc", 3.5, "", None, True):
            before = dict(self.mon.cfg)
            body = dict(self._base(), mesh_drop_alert=v, notify_internet=not self.mon.cfg["notify_internet"])
            status, res = support.post("/api/settings", body)
            self.assertEqual(status, 400, (v, res))
            self.assertFalse(res.get("ok"))
            self.assertIn("2 to 20", res["message"])
            self.assertEqual(self.mon.cfg, before, v)

    def test_notify_flag_saved_as_bool(self):
        status, res = support.post("/api/settings", dict(self._base(), notify_mesh_health=False))
        self.assertTrue(res["ok"], res)
        self.assertIs(self.mon.cfg["notify_mesh_health"], False)
        support.post("/api/settings", dict(self._base(), notify_mesh_health="yes"))
        self.assertIs(self.mon.cfg["notify_mesh_health"], False)   # only a real true turns it on
        support.post("/api/settings", dict(self._base(), notify_mesh_health=True))
        self.assertIs(self.mon.cfg["notify_mesh_health"], True)


if __name__ == "__main__":
    unittest.main()
