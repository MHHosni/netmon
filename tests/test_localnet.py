"""3.17.0 FR-14: local traffic. This PC's connections to home devices, its local amount, estimates and history."""
import time
import unittest
from pathlib import Path

import support
import netprobe
import netmon
import localnet

ROOT = Path(support.PROJECT_ROOT)
PC, TV, PHONE = "02-00-00-00-00-20", "02-00-00-00-00-01", "02-00-00-00-00-02"
MB = 1_000_000


def conn(ip, port=50000, lport=445, pid=4):
    return {"ip": ip, "port": port, "lport": lport, "pid": pid}


class Base(unittest.TestCase):
    def setUp(self):
        self.m = support.make_monitor(mesh_nodes=[], demo=False)
        self.addCleanup(support.close_monitor, self.m)
        self.t = time.time() - 600
        self.m.pc_mac = PC
        for mac, ip, name in ((PC, "192.168.0.20", "My PC"), (TV, "192.168.0.11", "TV"), (PHONE, "192.168.0.12", "Phone")):
            self.m.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) VALUES(?,?,?,?,?,?,?,1)",
                        (mac, name, name, ip, "WIFI", self.t, time.time()))

    def see(self, t, *conns):
        self.m.local_seen(list(conns), "192.168.0.20", t)

    def nic(self, *points):
        self.m.nic.extend(points)

    def view(self, t=None):
        return localnet.local_view(self.m.db, self.m, netmon, t)

    def dev(self, v, mac):
        return next(d for d in v["devices"] if d["mac"] == mac)


class Connections(Base):
    def test_only_home_devices_count(self):
        self.see(self.t, conn("192.168.0.11"), conn("8.8.8.8", 443, 50001), conn("127.0.0.1"), conn("192.168.0.1", 80, 50002),
                 conn("192.168.0.20"), conn("10.8.0.1", 443, 50003), conn("192.168.0.12", 80, 50004, pid=netprobe.os.getpid()))
        self.assertEqual(list(self.m.local_open), ["192.168.0.11"])

    def test_purpose_comes_from_the_port(self):
        self.assertEqual(localnet.purpose(445, 50000), "Shared folders")
        self.assertEqual(localnet.purpose(50000, 3389), "Remote desktop")
        self.assertEqual(localnet.purpose(50000, 9100), "Printing")
        self.assertEqual(localnet.purpose(50000, 50001), "Other")

    def test_history_row_opens_and_closes(self):
        for i in range(4):
            self.see(self.t + 6 * i, conn("192.168.0.11"))
        self.assertIsNone(self.m.db.q("SELECT * FROM local_conns")[0]["end"])
        self.see(self.t + 18 + localnet.GONE_AFTER + 1)
        r = self.m.db.q("SELECT * FROM local_conns")
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["mac"], r[0]["services"], round(r[0]["end"] - r[0]["start"])), (TV, "Shared folders", 18))
        self.assertFalse(self.m.local_open)

    def test_a_blip_is_not_history(self):
        self.see(self.t, conn("192.168.0.11"))
        self.see(self.t + 60)
        self.assertEqual(self.m.db.q("SELECT * FROM local_conns"), [])

    def test_restart_closes_what_was_open(self):
        self.see(self.t, conn("192.168.0.11")); self.see(self.t + 6, conn("192.168.0.11"))
        netmon.Monitor(self.m.cfg, self.m.db)
        self.assertEqual(round(self.m.db.q("SELECT end FROM local_conns")[0]["end"] - self.t), 6)

    def test_history_is_pruned(self):
        self.m.db.x("INSERT INTO local_conns(mac,ip,services,start,last,end) VALUES(?,?,?,?,?,?)", (TV, "192.168.0.11", "Web page", 1, 2, 2))
        self.m.db.prune(30)
        self.assertEqual(self.m.db.q("SELECT * FROM local_conns"), [])


class Amounts(Base):
    def count(self, nic, router, conns, secs=30, t=None):
        t = t or self.t
        for i in range(0, secs + 1, 6):
            self.see(t + i, *conns)
        self.nic((t, 0), (t + secs, nic))
        self.m.local_count(t, t + secs, router, t + secs)
        return t + secs

    def test_one_device_gets_the_whole_amount(self):
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11")])
        v = self.view(t)
        self.assertAlmostEqual(v["pc"]["local"], 5 * MB)
        self.assertEqual((self.dev(v, TV)["kind"], self.dev(v, TV)["local"]), ("measured", v["pc"]["local"]))
        self.assertEqual(self.m.local_open["192.168.0.11"]["bytes"], 150 * MB)

    def test_two_devices_share_a_total(self):
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11"), conn("192.168.0.12")])
        v = self.view(t)
        for mac in (TV, PHONE):
            self.assertEqual((self.dev(v, mac)["kind"], self.dev(v, mac)["local"]), ("shared", None))
        self.assertEqual((self.dev(v, TV)["among"], self.dev(v, TV)["bytes"]), (2, None))   # nothing measured for it alone yet

    def test_small_differences_are_nothing(self):
        t = self.count(105 * MB, 100 * MB, [conn("192.168.0.11")])
        self.assertEqual(self.view(t)["pc"]["local"], 0)

    def test_a_shortfall_is_carried_over(self):
        t = self.count(80 * MB, 100 * MB, [])                                   # the router counted ahead
        self.nic((t + 30, 200 * MB))                                            # now this PC catches up: not local traffic
        self.m.local_count(t, t + 30, 100 * MB, t + 30)
        self.assertEqual(self.view(t + 30)["pc"]["local"], 0)

    def test_unknown_without_samples_or_with_ipv6_internet(self):
        self.m.local_count(self.t, self.t + 30, 5, self.t + 30)
        self.assertIsNone(self.view(self.t + 30)["pc"]["local"])
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11"), conn("2606:4700::1111", 443, 50001)])
        self.assertIsNone(self.view(t)["pc"]["local"])
        self.assertEqual(self.dev(self.view(t), TV)["kind"], "connected")

    def test_old_amount_is_not_shown_as_now(self):
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11")])
        self.assertIsNone(self.view(t + 600)["pc"]["local"])

    def test_adapter_reading_is_interpolated(self):
        self.nic((100, 0), (102, 200))
        self.assertEqual(self.m.nic_at(101), 100)
        self.assertIsNone(self.m.nic_at(99)); self.assertIsNone(self.m.nic_at(103))
        self.nic((200, 900))
        self.assertIsNone(self.m.nic_at(150))                                   # a hole: no guess

    def test_router_counters_feed_the_amount(self):
        t = self.t
        self.see(t, conn("192.168.0.11")); self.see(t + 6, conn("192.168.0.11"))
        self.nic((t, 0), (t + 30, 160 * MB))
        row = lambda n, at: {PC + "@192.168.0.20": {"bytes": n, "ip": "192.168.0.20", "mac": PC, "at": at, "wide": True}}
        self.m.count_usage(row(1000, t), {"192.168.0.20": PC}, None, t)
        self.m.count_usage(row(1000 + 10 * MB, t + 30), {"192.168.0.20": PC}, None, t + 30)
        self.assertAlmostEqual(self.m.local["rate"], 5 * MB)


class Estimates(Base):
    def test_internet_packets_are_not_local(self):
        self.assertEqual(localnet.estimate_local(450, 285_000), 0)              # measured: 633 bytes a packet
        self.assertEqual(localnet.estimate_local(5, 100), 0)
        self.assertIsNone(localnet.estimate_local(None, 100)); self.assertIsNone(localnet.estimate_local(500, None))

    def test_many_packets_little_internet(self):
        self.assertEqual(localnet.estimate_local(1000, 0), 1_500_000)

    def test_view_kinds(self):
        t = time.time()
        self.m.dev_pps[PHONE] = (1000, t); self.m.dev_rate[PHONE] = (0, t)
        v = self.view(t)
        self.assertEqual((self.dev(v, PHONE)["kind"], self.dev(v, PHONE)["local"]), ("est", 1_500_000))
        self.assertEqual((self.dev(v, TV)["kind"], self.dev(v, TV)["local"]), ("none", None))


def mdns(kind, answers=1, reply=True):
    name = b"".join(bytes([len(x)]) + x.encode() for x in kind.split(".")) + b"\x00"
    return b"\x00\x01" + (b"\x84\x00" if reply else b"\x00\x00") + b"\x00\x01" + bytes([0, answers]) + b"\x00" * 4 + name + b"\x00\x0c\x00\x01"


class Offers(Base):
    def test_mdns_reply(self):
        self.assertEqual(localnet.offers_in(mdns("_airplay._tcp.local")), {"AirPlay"})
        self.assertEqual(localnet.offers_in(mdns("_IPP._tcp.local")), {"Printing"})
        self.assertEqual(localnet.offers_in(mdns("_unknown._tcp.local")), set())
        self.assertEqual(localnet.offers_in(mdns("_airplay._tcp.local", answers=0)), set())
        self.assertEqual(localnet.offers_in(mdns("_airplay._tcp.local", reply=False)), set())

    def test_ssdp_reply_and_junk(self):
        self.assertEqual(localnet.offers_in(b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaServer:1\r\nLOCATION: http://8.8.8.8/x\r\n\r\n"), {"Media sharing"})
        self.assertEqual(localnet.offers_in(b"HTTP/1.1 200 OK\r\nSERVER: MediaServer\r\n\r\n"), set())
        for junk in (b"", b"\x00", b"\xff" * 2000, b"HTTP/1.1 200 OK"):
            self.assertEqual(localnet.offers_in(junk), set())

    def finder(self, *found):
        calls = []
        old = localnet.OFFER_FINDER
        localnet.OFFER_FINDER = lambda ip: calls.append(ip) or list(found)
        self.addCleanup(lambda: setattr(localnet, "OFFER_FINDER", old))
        return calls

    def test_asked_only_while_the_tab_is_open_and_rarely(self):
        calls, t = self.finder(("192.168.0.11", "AirPlay"), ("8.8.8.8", "Printing"), ("192.168.0.11", "Casting")), time.time()
        self.m.find_offers("192.168.0.20", t)
        self.assertEqual(calls, [])                                             # nobody is looking
        self.view(t)
        self.m.find_offers("192.168.0.20", t + 1); self.m.find_offers("192.168.0.20", t + 60)
        self.assertEqual(calls, ["192.168.0.20"])
        v = self.view(t + 2)
        self.assertEqual(self.dev(v, TV)["offers"], ["AirPlay", "Casting"])
        self.assertEqual(self.dev(v, PHONE)["offers"], [])
        self.assertNotIn("8.8.8.8", self.m.offers)

    def test_offers_unknown_before_the_first_answer(self):
        self.assertIsNone(self.dev(self.view(), TV)["offers"])


class Graph(Amounts):
    def test_graph_and_total_so_far(self):
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11")])
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["graph"], d["bytes"], round(d["since"] - self.t)), ([5 * MB], 150 * MB, 0))

    def test_no_graph_for_a_shared_total(self):
        t = self.count(160 * MB, 10 * MB, [conn("192.168.0.11"), conn("192.168.0.12")])
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["graph"], d["bytes"]), ([None], None))


class KeptTotals(Amounts):
    """FR-16: a total is never thrown away; what couldn't be measured makes it "at least"."""
    TVC, PHC = conn("192.168.0.11"), conn("192.168.0.12", 50001)

    def window(self, t, total, seen, internet=0):
        """One 30-second router check: total is the adapter's counter at its end, seen(i) the connections at second i."""
        for i in range(6, 31, 6):
            self.see(t + i, *seen(i))
        self.nic((t + 30, total))
        self.m.local_count(t, t + 30, internet, t + 30)
        return t + 30

    def start(self):
        self.see(self.t, self.TVC); self.nic((self.t, 0))
        return self.window(self.t, 150 * MB, lambda i: [self.TVC])

    def row(self, ip="192.168.0.11"):
        return self.m.db.q("SELECT * FROM local_conns WHERE ip=? ORDER BY start DESC", (ip,))[0]

    def test_another_device_does_not_erase_the_total(self):
        t = self.start()
        self.assertFalse(self.dev(self.view(t), TV)["partial"])
        t = self.window(t, 250 * MB, lambda i: [self.TVC, self.PHC])
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["kind"], d["bytes"], d["partial"]), ("shared", 150 * MB, True))
        t = self.window(t + 0, 290 * MB, lambda i: [self.TVC] + ([self.PHC] if i == 6 else []))
        t = self.window(t, 350 * MB, lambda i: [self.TVC])                      # alone again: it goes on counting
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["kind"], d["bytes"], d["partial"]), ("measured", 210 * MB, True))

    def test_a_short_visitor_that_already_left_still_shares_the_window(self):
        t = self.start()
        t = self.window(t, 250 * MB, lambda i: [self.TVC] + ([self.PHC] if i == 6 else []))
        self.assertNotIn("192.168.0.12", self.m.local_open)
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["bytes"], d["partial"], d["among"]), (150 * MB, True, 2))

    def test_sharing_while_nothing_moves_loses_nothing(self):
        t = self.window(self.start(), 150 * MB, lambda i: [self.TVC, self.PHC])
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["bytes"], d["partial"]), (150 * MB, False))

    def test_a_time_that_cannot_be_measured_makes_it_at_least(self):
        t = self.window(self.start(), 200 * MB, lambda i: [self.TVC], float("inf"))
        d = self.dev(self.view(t), TV)
        self.assertEqual((d["bytes"], d["partial"]), (150 * MB, True))

    def test_history_keeps_the_amount_and_the_mark(self):
        t = self.window(self.start(), 250 * MB, lambda i: [self.TVC, self.PHC])
        self.see(t + 40)
        self.assertEqual((self.row()["bytes"], self.row()["partial"]), (150 * MB, 1))
        h = {x["name"]: x for x in self.view(t + 41)["history"]}
        self.assertEqual((h["TV"]["bytes"], h["TV"]["partial"]), (150 * MB, True))

    def test_the_last_window_of_a_closed_connection_is_counted(self):
        t = self.window(self.start(), 180 * MB, lambda i: [self.TVC] if i == 6 else [])
        self.assertFalse(self.m.local_open)
        self.assertEqual((self.row()["bytes"], self.row()["partial"]), (180 * MB, 0))

    def test_closed_connections_are_not_kept_forever(self):
        t = self.window(self.start(), 180 * MB, lambda i: [self.TVC] if i == 6 else [])
        self.window(t, 190 * MB, lambda i: [])
        self.assertEqual(self.m._local_gone, [])

    def test_a_database_from_before_gets_the_column(self):
        import sqlite3, tempfile, netstore
        p = Path(tempfile.mkdtemp()) / "old.db"
        c = sqlite3.connect(p)
        c.execute("CREATE TABLE local_conns (mac TEXT, ip TEXT, services TEXT, start REAL, last REAL, end REAL, bytes INTEGER)")
        c.execute("INSERT INTO local_conns VALUES('m','192.168.0.11','Web page',1,2,2,NULL)")
        c.commit(); c.close()
        db = netstore.DB(p)
        self.addCleanup(db.conn.close)
        r = db.q("SELECT * FROM local_conns")[0]
        self.assertEqual((r["bytes"], r["partial"]), (None, 0))


class Api(unittest.TestCase):
    def test_demo_view_has_every_kind_and_no_real_reader(self):
        m = support.make_monitor(mesh_nodes=[], demo=True)
        self.addCleanup(support.close_monitor, m)
        old = netprobe.LOCAL_READER, localnet.NIC_READER
        def refuse(*a): raise AssertionError("demo read the real PC")
        netprobe.LOCAL_READER = localnet.NIC_READER = refuse
        self.addCleanup(lambda: (setattr(netprobe, "LOCAL_READER", old[0]), setattr(localnet, "NIC_READER", old[1])))
        m._handle_devices(*m.router.read(), None, time.time())
        m.local_tick(time.time())
        v = localnet.local_view(m.db, m, netmon)
        m.local_count(1, 2, 5, 2)                                               # the made-up router counters don't blank it
        self.assertIsNotNone(m.local)
        self.assertTrue(v["demo"]); self.assertGreater(v["pc"]["local"], 0); self.assertTrue(v["history"])
        self.assertLessEqual({"measured", "est", "none"}, {d["kind"] for d in v["devices"]} | {"measured"})

    def test_needs_the_token(self):
        self.assertIn('"/api/local_traffic"', (ROOT / "webapi.py").read_text(encoding="utf-8"))

    def test_page(self):
        s = (ROOT / "dashboard.html").read_text(encoding="utf-8")
        self.assertTrue("/api/local_traffic" in s and 'id="lt-now"' in s and 'id="lt-rest"' in s)
        self.assertNotIn("made-up", s.split('id="t-map"')[1].split("</section>")[0])


if __name__ == "__main__":
    unittest.main()
