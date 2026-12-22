"""Extender health (3.7.0), user story 3: period figures, chart series, analytics agreement, pruning."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

A = netmon.norm_mac(support.DEFAULT_MESH_NODES[0]["mac"])
B = netmon.norm_mac(support.DEFAULT_MESH_NODES[1]["mac"])


def monitor_with_rows(rows, **ips):
    n = [dict(x) for x in support.DEFAULT_MESH_NODES]
    n[0]["ip"] = ips.get("A", "192.168.0.201")
    mon = support.make_monitor(n)
    for r in rows:
        mon.db.x("INSERT INTO mesh_checks(ts, mac, ok, ms, listed, signal, drop_start) VALUES(?,?,?,?,?,?,?)", r)
    return mon


def node(res, mac):
    return next(x for x in res["nodes"] if netmon.norm_mac(x["mac"]) == mac)


class PeriodTest(unittest.TestCase):
    def test_exact_figures(self):
        t = time.time() - 3600
        rows = []
        for i in range(20):                        # 20 checks, 2 failed, 1 drop, ms 2..20 on answered checks
            ok = 0 if i in (5, 6) else 1
            rows.append((t + i * 30, A, ok, None if not ok else float(i + 1), 1, None, 1 if i == 6 else 0))
        mon = monitor_with_rows(rows)
        p = node(netmon.mesh_health(mon.db, mon, 24), A)["period"]
        self.assertEqual(p["checks"], 20)
        self.assertEqual(p["uptime_pct"], 90.0)
        self.assertEqual(p["drops"], 1)
        self.assertEqual(p["drops_per_day"], 1.0)
        answered = [float(i + 1) for i in range(20) if i not in (5, 6)]
        self.assertAlmostEqual(p["ms_avg"], round(sum(answered) / len(answered), 1))
        self.assertEqual(p["ms_max"], 20.0)
        support.close_monitor(mon)

    def test_drops_per_day_over_a_week(self):
        t = time.time() - 86400
        rows = [(t + i * 60, A, 1, 3.0, 1, None, 1 if i % 10 == 0 else 0) for i in range(70)]   # 7 drops
        mon = monitor_with_rows(rows)
        p = node(netmon.mesh_health(mon.db, mon, 168), A)["period"]
        self.assertEqual(p["drops"], 7)
        self.assertEqual(p["drops_per_day"], 1.0)
        support.close_monitor(mon)

    def test_window_excludes_older_rows_and_null_without_rows(self):
        old = time.time() - 3 * 86400
        mon = monitor_with_rows([(old, A, 0, None, 1, None, 1)])
        self.assertIsNone(node(netmon.mesh_health(mon.db, mon, 24), A)["period"])
        self.assertEqual(node(netmon.mesh_health(mon.db, mon, 168), A)["period"]["drops"], 1)
        support.close_monitor(mon)

    def test_series_buckets(self):
        t = time.time() - 6 * 86400 + 100          # keep rows clear of the 24 h boundary
        rows = [(t + i * 300, A, 1, 5.0, 1, None, 0) for i in range(6 * 288)]
        mon = monitor_with_rows(rows)
        raw = node(netmon.mesh_health(mon.db, mon, 24), A)["series"]
        self.assertEqual(len(raw), 288)            # raw rows within 24 h
        week = node(netmon.mesh_health(mon.db, mon, 168), A)["series"]
        self.assertTrue(all(abs(p["ts"] % 900 - 450) < 1e-6 for p in week))
        month = node(netmon.mesh_health(mon.db, mon, 720), A)["series"]
        self.assertTrue(all(abs(p["ts"] % 3600 - 1800) < 1e-6 for p in month))
        self.assertTrue(all(p["ok_pct"] == 100.0 and p["ms"] == 5.0 for p in month))
        support.close_monitor(mon)

    def test_analytics_matches_api(self):
        t = time.time() - 7200
        rows = [(t + i * 30, A, 0 if i % 7 in (3, 4) else 1, 4.0, 1, None, 1 if i % 7 == 4 else 0)
                for i in range(200)]
        mon = monitor_with_rows(rows)
        api = node(netmon.mesh_health(mon.db, mon, 24), A)["period"]
        an = {netmon.norm_mac(m["mac"]): m for m in netmon.analytics(mon.db, mon, 1)["mesh_health"]}
        self.assertEqual(an[A]["uptime_pct"], api["uptime_pct"])
        self.assertEqual(an[A]["drops"], api["drops"])
        self.assertEqual(an[A]["check_state"], "checked")
        self.assertEqual(an[B]["check_state"], "no_address")
        self.assertIsNone(an[B]["uptime_pct"])
        support.close_monitor(mon)


class PruneTest(unittest.TestCase):
    def test_prune_removes_old_rows_only(self):
        old, new = time.time() - 100 * 86400, time.time() - 60
        mon = monitor_with_rows([(old, A, 1, 3.0, 1, None, 0), (new, A, 1, 3.0, 1, None, 0)])
        mon.db.prune(90)
        self.assertEqual([r["ts"] for r in mon.db.q("SELECT ts FROM mesh_checks")], [new])
        support.close_monitor(mon)

    def test_removed_extender_history_kept_until_pruned(self):
        mon = monitor_with_rows([(time.time() - 60, A, 1, 3.0, 1, None, 0)])
        mon.cfg["mesh_nodes"] = mon.cfg["mesh_nodes"][1:]
        support.run_health(mon, {})
        self.assertEqual(len(mon.db.q("SELECT * FROM mesh_checks WHERE mac=?", (A,))), 1)
        support.close_monitor(mon)


if __name__ == "__main__":
    unittest.main()
