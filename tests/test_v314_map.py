"""3.14.0 network map (specs/013-v3140-release, FR-008; FR-010 classification).

NetworkMapTest  FR-008: network_map(db, monitor) on an isolated monitor: one internet node (online = internet up),
                one router node (with the router address), one node per configured extender (online from mesh state),
                a node per device seen in the last 24 h (id = MAC, label, category, online, ip, this_pc), links
                device -> extender (extender's host list) or router, conn on links, at most 250 device nodes
                (online first, then newest).
MapApiTest      FR-008 / FR-010: GET /api/map with the token; 403 without; regular class (no PIN; 423 locked).
MapDashboardTest FR-008: a "map" tab button, the SVG built with createElementNS, no innerHTML other than "".

Link ends: the spec doesn't name them; "from"/"to" and "source"/"target" are both accepted.
"""
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon

RE450A, RE200, RE450B = (n["mac"] for n in support.DEFAULT_MESH_NODES)
CONNS = {"WIRED", "HOST_2G", "HOST_5G", ""}


def ends(link):
    for a, b in (("from", "to"), ("source", "target"), ("a", "b")):
        if a in link and b in link:
            return link[a], link[b]
    raise AssertionError(f"link without recognisable ends: {link}")


def kind(node):
    return node.get("type") or node.get("kind") or node.get("role")


class NetworkMapTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(netmon, "network_map"), "netmon.network_map is missing (FR-008)")
        self.mon = support.make_monitor()
        self.addCleanup(support.close_monitor, self.mon)
        self.t = netmon.now()
        self.mon.status["internet_ok"] = True
        self.mon.db.kv_set("mesh_state", {RE450A: {"online": True, "ip": "192.168.0.120", "links": ["HOST_5G"],
                                                   "last_seen": self.t},
                                          RE200: {"online": False, "ip": None, "links": [], "last_seen": None}})

    def add_dev(self, mac, host, ip, conn="HOST_5G", online=1, age=60, name=""):
        self.mon.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                      "VALUES(?,?,?,?,?,?,?,?)", (mac, name, host, ip, conn, self.t - age - 10, self.t - age, online))

    def build(self):
        m = netmon.network_map(self.mon.db, self.mon)
        self.assertIsInstance(m, dict)
        self.assertIsInstance(m.get("nodes"), list)
        self.assertIsInstance(m.get("links"), list)
        json.dumps(m)                                         # must be JSON-serialisable for /api/map
        return m

    def device_nodes(self, m, macs=None):
        known = {r["mac"] for r in self.mon.db.q("SELECT mac FROM devices")} if macs is None else set(macs)
        return [n for n in m["nodes"] if n.get("id") in known and kind(n) not in ("extender", "router", "internet")]

    def node_of(self, m, ident):
        hits = [n for n in m["nodes"] if n.get("id") == ident or netmon.norm_mac(n.get("mac") or "") == ident]
        self.assertEqual(len(hits), 1, f"expected one node for {ident}: {hits}")
        return hits[0]

    def internet(self, m):
        hits = [n for n in m["nodes"] if n.get("id") == "internet" or kind(n) == "internet"]
        self.assertEqual(len(hits), 1, hits)
        return hits[0]

    def router(self, m):
        hits = [n for n in m["nodes"] if n.get("id") == "router" or kind(n) == "router"]
        self.assertEqual(len(hits), 1, hits)
        return hits[0]

    def link_of(self, m, dev_id):
        ls = [lk for lk in m["links"] if dev_id in ends(lk)]
        self.assertEqual(len(ls), 1, f"a device has exactly one link: {ls}")
        a, b = ends(ls[0])
        return ls[0], (b if a == dev_id else a)

    def test_internet_router_extenders(self):                 # FR-008 fixed nodes
        m = self.build()
        self.assertIs(self.internet(m)["online"], True)
        r = self.router(m)
        self.assertIn("192.168.0.1", json.dumps(r), "the router node carries the router address")
        self.assertTrue(r.get("label"))
        ext = [self.node_of(m, mac) for mac in (RE450A, RE200, RE450B)]
        self.assertIs(ext[0]["online"], True)
        self.assertIs(ext[1]["online"], False)
        self.assertFalse(ext[2]["online"])
        self.assertEqual(ext[1].get("label"), "RE200")
        rid, iid = self.router(m)["id"], self.internet(m)["id"]
        pairs = [set(ends(lk)) for lk in m["links"]]
        self.assertIn({iid, rid}, pairs, "internet -> router link")
        for e in ext:
            self.assertIn({rid, e["id"]}, pairs, f"router -> extender link for {e}")

    def test_internet_down(self):
        self.mon.status["internet_ok"] = False
        self.assertIs(self.internet(self.build())["online"], False)

    def test_extender_count_follows_config(self):
        self.mon.cfg["mesh_nodes"] = self.mon.cfg["mesh_nodes"][:1]
        m = self.build()
        self.node_of(m, RE450A)
        for mac in (RE200, RE450B):
            self.assertFalse([n for n in m["nodes"] if mac in (n.get("id"), netmon.norm_mac(n.get("mac") or ""))],
                             "an extender no longer configured is not on the map")

    def test_device_nodes_and_links(self):                    # FR-008 device nodes, links, conn
        self.add_dev("A8-51-AB-58-C3-93", "LGwebOSTV", "192.168.0.111", "WIRED")
        self.add_dev("7C-2A-CA-6A-0F-44", "Kids-iPad", "192.168.0.106", "HOST_2G")
        self.add_dev("94-89-78-5B-27-C8", "Study-PC", "192.168.0.113", "HOST_5G")
        self.mon.pc_mac = "94-89-78-5B-27-C8"
        self.mon.ext_clients[netmon.norm_mac(RE450A)] = {"at": self.t, "devices": [
            {"mac": "7C-2A-CA-6A-0F-44", "ip": "192.168.0.106", "hostname": "Kids-iPad"}]}
        m = self.build()
        tv = self.node_of(m, "A8-51-AB-58-C3-93")
        for k in ("id", "label", "category", "online", "ip", "this_pc"):
            self.assertIn(k, tv)
        self.assertEqual(tv["ip"], "192.168.0.111")
        self.assertEqual(tv["category"], "tv")
        self.assertIs(tv["online"], True)
        self.assertIs(tv["this_pc"], False)
        self.assertIs(self.node_of(m, "94-89-78-5B-27-C8")["this_pc"], True)
        lk, other = self.link_of(m, "A8-51-AB-58-C3-93")
        self.assertEqual(other, self.router(m)["id"], "a device not behind an extender links to the router")
        self.assertEqual(lk.get("conn"), "WIRED")
        lk, other = self.link_of(m, "7C-2A-CA-6A-0F-44")
        self.assertEqual(other, self.node_of(m, RE450A)["id"], "a device in an extender's host list links to it")
        self.assertEqual(lk.get("conn"), "HOST_2G")
        for lk in m["links"]:
            self.assertIn(lk.get("conn", ""), CONNS, lk)

    def test_only_last_24_hours(self):                        # FR-008
        self.add_dev("A8-51-AB-58-C3-93", "TV", "192.168.0.111", online=0, age=3600)
        self.add_dev("F4-14-BF-71-4D-AE", "Washer", "192.168.0.110", online=0, age=2 * 86400)
        m = self.build()
        ids = {n.get("id") for n in m["nodes"]}
        self.assertIn("A8-51-AB-58-C3-93", ids)
        self.assertIs(self.node_of(m, "A8-51-AB-58-C3-93")["online"], False)
        self.assertNotIn("F4-14-BF-71-4D-AE", ids, "a device last seen 2 days ago is not on the map")

    def test_cap_250_online_first_then_newest(self):         # FR-008: at most 250 device nodes
        rows = []
        for i in range(300):
            mac = "02-00-00-00-%02X-%02X" % (i // 256, i % 256)
            online = 1 if i < 20 else 0
            age = 5000 + i * 100 if not online else 30        # offline: higher i = older
            rows.append((mac, "", f"dev{i}", "192.168.1.%d" % (i % 250), "HOST_5G", self.t - age - 10, self.t - age,
                         online))
        with self.mon.db.lock:
            self.mon.db.conn.executemany("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                                         "VALUES(?,?,?,?,?,?,?,?)", rows)
            self.mon.db.conn.commit()
        macs = [r[0] for r in rows]
        m = self.build()
        devs = self.device_nodes(m, macs)
        self.assertEqual(len(devs), 250)
        ids = {n["id"] for n in devs}
        self.assertTrue(set(macs[:20]) <= ids, "every online device is kept")
        self.assertTrue(set(macs[20:250]) <= ids, "then the newest offline ones")
        self.assertFalse(ids & set(macs[250:]), "the oldest are dropped")
        self.assertEqual(len([lk for lk in m["links"] if set(ends(lk)) & ids]), 250)

    def test_text_is_data(self):                              # device names are passed as plain data
        self.add_dev("02-11-22-33-44-55", "<img src=x onerror=alert(1)>", "192.168.0.140")
        n = self.node_of(self.build(), "02-11-22-33-44-55")
        self.assertEqual(n["label"], "<img src=x onerror=alert(1)>")


class MapApiTest(support.DemoStateMixin, unittest.TestCase):
    def test_get_map(self):                                   # FR-008
        status, res = support.get("/api/map")
        self.assertEqual(status, 200, res)
        self.assertIsInstance(res.get("nodes"), list)
        self.assertIsInstance(res.get("links"), list)
        ids = {n.get("id") for n in res["nodes"]}
        self.assertIn("7C-E9-13-3D-11-A1", ids, "an online demo device is on the map")
        self.assertEqual(len([n for n in res["nodes"] if n.get("id") == "internet" or kind(n) == "internet"]), 1)

    def test_needs_token(self):
        status, res = support.get("/api/map", token=False)
        self.assertEqual(status, 403, res)

    def test_no_pin_needed(self):                             # regular class
        self.set_pin()
        self.guard.elevated_until = 0
        status, res = support.get("/api/map")
        self.assertEqual(status, 200, res)

    def test_locked_423(self):
        self.set_pin()
        self.mon.cfg["lock_on_open"] = True
        self.guard.unlocked_until = 0
        self.guard.elevated_until = 0
        status, _ = support.get("/api/map")
        self.assertEqual(status, 423)


class MapDashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def test_map_and_family_tabs(self):                       # FR-008, FR-007
        self.assertRegex(self.html, r'<button[^>]*data-t="map"', "no Map tab button")
        self.assertRegex(self.html, r'<button[^>]*data-t="family"', "no Family tab button")
        self.assertIn('id="t-map"', self.html)
        self.assertIn('id="t-family"', self.html)
        self.assertIn("/api/map", self.html)
        self.assertIn("/api/family", self.html)

    def test_svg_built_with_dom_calls(self):                  # FR-008
        self.assertIn("createElementNS", self.html)
        self.assertIn("http://www.w3.org/2000/svg", self.html)

    def test_no_html_injection(self):                         # constitution: text through textContent only
        for m in re.finditer(r"\.innerHTML\s*(\+?=)\s*([^;]*)", self.html):
            self.assertEqual(m.group(1), "=", m.group(0))
            self.assertRegex(m.group(2).strip(), r'^(""|\'\')', m.group(0))
        for bad in ("insertAdjacentHTML", "outerHTML", "document.write", "DOMParser"):
            self.assertNotIn(bad, self.html)


if __name__ == "__main__":
    unittest.main()
