"""3.17.0 FR-13: exact speed per device from the router's STAT_ENTRY list (totalBytesRx/totalBytesTx), asked once a check.

The list has one row per IP address; clients behind an extender carry the extender's MAC, so rows match by IP."""
import unittest
from types import SimpleNamespace

import support
import drivers
import netmon

ROW = {"hostType": "wired", "hostName": "PC", "macAddress": "02:00:00:00:00:01", "ipAddress": "3232235540",   # 192.168.0.20
       "totalBytesRx": "13611300000", "totalBytesTx": "2202420000", "currBytesRx": "2535335", "currBytesTx": "112767"}
EXT = "02:00:00:00:00:EE"
A, B = "02-00-00-00-00-0A", "02-00-00-00-00-0B"


class Act:
    GL = 5

    def __init__(self, type, oid, attrs=None):
        self.type, self.oid, self.attrs = type, oid, attrs or []


class Client:
    """Like TPLinkMRClient: get_status() asks for STAT_ENTRY itself and drops errors."""
    def __init__(self, rows=(ROW,), fail=False, asks=True):
        self.rows, self.fail, self.asks, self.sent = list(rows), fail, asks, []

    def authorize(self): pass
    def logout(self): pass

    def req_act(self, acts):
        self.sent.append([a.oid for a in acts])
        if acts[0].oid == "STAT_ENTRY":
            if self.fail:
                raise RuntimeError("500")
            return "raw", self.rows if len(self.rows) > 1 else dict(self.rows[0])
        return "", {}

    def get_status(self):
        if self.asks:
            try:
                self.req_act([Act(5, "STAT_ENTRY")])
            except Exception:
                pass
        return SimpleNamespace(cpu_usage=None, mem_usage=None, devices=[])


class ReadStats(unittest.TestCase):
    def read(self, client):
        r = support.REAL["RouterReader"]({"router_host": "http://192.168.0.1"}, "x")
        r._make_client = lambda: client
        old, netmon._find_actitem = netmon._find_actitem, lambda: Act
        self.addCleanup(setattr, netmon, "_find_actitem", old)
        olddsl, drivers.mr_dsl = drivers.mr_dsl, lambda c: None
        self.addCleanup(setattr, drivers, "mr_dsl", olddsl)
        _, stats = r.read()
        return r, stats, [s for s in client.sent if s == ["STAT_ENTRY"]]

    def test_reads_rx_and_tx_totals_with_the_ip(self):
        _, stats, _ = self.read(Client())
        s, = stats.values()
        self.assertEqual((s["bytes"], s["ip"]), (15813720000, "192.168.0.20"))
        self.assertTrue(s["at"])

    def test_the_slow_list_is_asked_only_once(self):
        self.assertEqual(len(self.read(Client())[2]), 1)

    def test_not_asked_again_after_an_error(self):
        r, stats, sent = self.read(Client(fail=True))
        self.assertIsNone(stats)
        self.assertEqual(len(sent), 1)
        self.assertIn("refused", r.stats_note)

    def test_asks_itself_when_the_library_does_not(self):
        _, stats, sent = self.read(Client(asks=False))
        self.assertEqual((len(stats), len(sent)), (1, 1))

    def test_older_totalBytes_format_still_works(self):
        _, stats, _ = self.read(Client([{"macAddress": "02:00:00:00:00:01", "ipAddress": "192.168.0.20", "totalBytes": "77"}]))
        self.assertEqual([(s["bytes"], s["ip"]) for s in stats.values()], [(77, "192.168.0.20")])

    def test_rows_sharing_a_mac_are_all_kept(self):
        rows = [dict(ROW, macAddress=EXT, ipAddress=str(3232235520 + i)) for i in (20, 21)]
        self.assertEqual({s["ip"] for s in self.read(Client(rows))[1].values()}, {"192.168.0.20", "192.168.0.21"})

    def test_bad_rows_are_ignored(self):
        rows = [dict(ROW, totalBytesRx="x"), dict(ROW, ipAddress="99999999999999"), dict(ROW, totalBytesTx="-5"), ROW]
        self.assertEqual([s["ip"] for s in self.read(Client(rows))[1].values()], ["192.168.0.20"])


def dev(mac, ip):
    return {"mac": mac, "ip": ip, "hostname": mac[-2:], "conn": "HOST_5G", "active": True}


def stat(ip, n, at, mac="02-00-00-00-00-EE"):
    return {f"{mac}@{ip}": {"bytes": n, "ip": ip, "mac": mac, "at": at, "wide": True}}


class Attribute(unittest.TestCase):
    def setUp(self):
        self.mon = support.make_monitor(demo=False, router_type="tplink", router_host="http://192.168.0.1")
        self.addCleanup(support.close_monitor, self.mon)
        self.mon.notify = lambda *a: None
        self.db, self.mon.hist = self.mon.db, True

    def poll(self, t, stats, devs=((A, "192.168.0.20"), (B, "192.168.0.21")), pc=None):
        self.mon._handle_devices([dev(*d) for d in devs], stats, pc, t)

    def used(self, mac):
        return self.db.q("SELECT COALESCE(SUM(bytes),0) n FROM traffic WHERE mac=?", (mac,))[0]["n"]

    def test_devices_behind_an_extender_get_their_own_speed(self):
        t = netmon.now() - 30
        self.poll(t, {**stat("192.168.0.20", 1000, t), **stat("192.168.0.21", 5000, t)})
        self.poll(t + 30, {**stat("192.168.0.20", 31000, t + 30), **stat("192.168.0.21", 11000, t + 30)})
        self.assertEqual((self.mon.device_rate(A), self.mon.device_rate(B)), (1000, 200))
        self.assertEqual((self.used(A), self.used(B)), (30000, 6000))

    def test_speed_uses_the_time_the_list_was_read(self):
        t = netmon.now() - 30
        self.poll(t, stat("192.168.0.20", 0, t + 2))
        self.poll(t + 30, stat("192.168.0.20", 24000, t + 26))
        self.assertEqual(self.mon.device_rate(A), 1000)

    def test_router_restart_gives_no_false_speed_or_huge_usage(self):
        t = netmon.now() - 30
        self.poll(t, stat("192.168.0.20", 3_000_000_000, t))
        self.poll(t + 30, stat("192.168.0.20", 500, t + 30))
        self.assertIsNone(self.mon.device_rate(A))
        self.assertEqual(self.used(A), 500)

    def test_an_address_passed_to_another_device_starts_again(self):
        t = netmon.now() - 30
        self.poll(t, stat("192.168.0.20", 1000, t), [(A, "192.168.0.20")])
        self.poll(t + 30, stat("192.168.0.20", 900000, t + 30), [(B, "192.168.0.20")])
        self.assertIsNone(self.mon.device_rate(B))
        self.assertEqual(self.used(B), 0)

    def test_one_missed_list_does_not_count_this_pc_twice(self):
        t = netmon.now() - 60
        self.mon.pc_mac = A
        self.poll(t, stat("192.168.0.20", 0, t), pc=0)
        self.poll(t + 30, None, pc=4000)
        self.poll(t + 60, stat("192.168.0.20", 9000, t + 60), pc=5000)
        self.assertEqual(self.used(A), 9000)

    def test_this_pc_is_still_counted_when_the_router_leaves_it_out(self):
        t = netmon.now() - 30
        self.mon.pc_mac = A
        self.poll(t, stat("192.168.0.21", 0, t), pc=0)
        self.poll(t + 30, stat("192.168.0.21", 60, t + 30), pc=3000)
        self.assertEqual(self.used(A), 3000)


if __name__ == "__main__":
    unittest.main()
