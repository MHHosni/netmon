"""Local traffic (3.17.0, specs/027-v3170 FR-14): what this PC does with other devices at home, and an estimate for
devices on the router's own Wi-Fi. Addresses, ports and byte counts only; contents are never read. Never imports netmon."""
import collections
import ipaddress
import os
import socket
import threading
import time
import traceback

import netprobe
from netprobe import lan_ip
from netstore import log, now
from presence import router_ip

TICK, SEE_EVERY = 2, 6             # seconds between adapter readings, and between connection lists
GONE_AFTER = 20                    # a connection not seen for this long has ended
NIC_HOLE = 10                      # adapter readings further apart than this aren't interpolated
FLOOR_RATE, FLOOR_SHARE = 12_500, 0.15   # below 0.1 Mbps or 15 % of the internet use, the difference is timing noise
EST_PPS, EST_BYTES, PACKET_MAX = 200, 400, 1500
HISTORY_MAX = 30
GRAPH_SECONDS, GRAPH_MAX = 1800, 60
OFFERS_EVERY, OFFERS_WAIT, LOOKING = 300, 2.5, 60
PURPOSES = {445: "Shared folders", 139: "Shared folders", 2049: "Shared folders", 548: "Shared folders",
            3389: "Remote desktop", 5900: "Remote desktop", 22: "Remote terminal", 9100: "Printing", 631: "Printing",
            515: "Printing", 7000: "AirPlay", 7100: "AirPlay", 8008: "Casting", 8009: "Casting", 554: "Camera video",
            8554: "Camera video", 32400: "Media sharing", 8200: "Media sharing", 2869: "Media sharing",
            3689: "Media sharing", 10243: "Media sharing", 80: "Web page", 443: "Web page", 8080: "Web page", 8443: "Web page"}

OFFERS = {"_airplay._tcp": "AirPlay", "_raop._tcp": "AirPlay", "_googlecast._tcp": "Casting", "_ipp._tcp": "Printing",
          "_ipps._tcp": "Printing", "_printer._tcp": "Printing", "_pdl-datastream._tcp": "Printing", "_smb._tcp": "Shared folders",
          "_rfb._tcp": "Remote desktop", "_ssh._tcp": "Remote terminal", "_hap._tcp": "Smart home", "_matter._tcp": "Smart home",
          "_spotify-connect._tcp": "Spotify", "_rtsp._tcp": "Camera video"}
SSDP = {b":device:mediaserver:": "Media sharing", b":device:mediarenderer:": "Media playback", b":service:dial:": "Casting"}

_nic = {"ip": None, "name": None, "at": 0}


def read_nic(ip):
    """Bytes received + sent by the network adapter that has this address, or None (psutil, no administrator rights)."""
    import psutil
    t = now()
    if _nic["ip"] != ip or not 0 <= t - _nic["at"] < 60:
        name = next((n for n, a in psutil.net_if_addrs().items() if any(x.address == ip for x in a)), None)
        _nic.update(ip=ip, name=name, at=t)
    c = psutil.net_io_counters(pernic=True).get(_nic["name"]) if _nic["name"] else None
    return c.bytes_recv + c.bytes_sent if c else None


NIC_READER = read_nic              # replaced in tests


def _dns_name(kind):
    return b"".join(bytes([len(x)]) + x.encode() for x in kind.split("."))


_OFFER_NAMES = {_dns_name(k): v for k, v in OFFERS.items()}


def offers_in(data):
    """The known services in one reply to our questions (mDNS or SSDP); anything else in it is ignored."""
    low = data.lower()
    if low.startswith(b"http/1.1 200"):
        st = next((x for x in low.split(b"\r\n") if x.startswith(b"st:")), b"")
        return {v for k, v in SSDP.items() if k in st}
    if len(data) < 12 or not data[2] & 0x80 or data[6:8] == b"\x00\x00":     # a reply, with at least one answer
        return set()
    return {v for k, v in _OFFER_NAMES.items() if k in low[12:]}


def find_services(my_ip):
    """[(address, service)] of the devices that answer the standard discovery questions within OFFERS_WAIT seconds. Replies
    come back to the asking socket; no port is opened for others and no link in a reply is followed."""
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(my_ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for i, kind in enumerate(OFFERS):
            s.sendto(bytes([0, i]) + b"\x00\x00\x00\x01" + b"\x00" * 6 + _dns_name(kind + ".local") + b"\x00\x00\x0c\x00\x01", ("224.0.0.251", 5353))
        s.sendto(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n', ("239.255.255.250", 1900))
        end = time.monotonic() + OFFERS_WAIT
        while len(out) < 2000 and (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, addr = s.recvfrom(9000)
            except TimeoutError:
                break
            except OSError:
                continue
            out += [(addr[0], x) for x in offers_in(data)]
    return out


OFFER_FINDER = find_services       # replaced in tests


def purpose(lport, port):
    return PURPOSES.get(lport) or PURPOSES.get(port) or "Other"


def estimate_local(pps, rate):
    """Bytes a second of local traffic at most: the Wi-Fi packets that a device's internet use can't explain. 0 when
    there are few of them, None when its packets or its internet use aren't known."""
    if pps is None or rate is None:
        return None
    extra = pps - rate / EST_BYTES
    return int(extra * PACKET_MAX) if extra >= EST_PPS else 0


def _global6(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 6 and not a.ipv4_mapped and a.is_global
    except ValueError:
        return False


class LocalMixin:
    def init_local(self):
        self.nic = collections.deque(maxlen=900)      # (time, bytes) of this PC's adapter
        self.local = None                             # {"rate", "ts", "ips"} over the last router check
        self.local_open = {}                          # ip -> connection seen now
        self._local_gone = []                         # (ip, connection) that ended since the last router check
        self.local_hist = collections.deque(maxlen=GRAPH_MAX * 3)   # (time, rate, addresses) per router check
        self.offers = {}                              # address -> services, from the last questions
        self.offers_at = self.local_looked = 0        # last questions; last time the Map tab asked
        self._local_carry = 0
        self._local_v6 = 0                            # when an IPv6 internet connection was last seen
        self._local_seen_at = self._local_ticks = 0
        self._local_est = {}                          # demo only
        self.db.x("UPDATE local_conns SET end=last WHERE end IS NULL")

    def local_loop(self):
        while not self.stop.is_set():
            try:
                self.local_tick(now())
            except Exception:
                log("Local traffic error:\n" + traceback.format_exc())
                self.stop.wait(30)
            self.stop.wait(TICK)

    def local_tick(self, t):
        if self.demo:
            return self._local_demo(t)
        if self.status.get("away"):
            self.nic.clear()
            self.local = None
            return self._local_close(t, everything=True)
        ip = netprobe.local_ip_towards(router_ip(self.cfg))
        n = NIC_READER(ip) if ip else None
        if n is not None:
            self.nic.append((t, n))
        if not 0 <= t - self._local_seen_at < SEE_EVERY:
            self.local_seen(netprobe.LOCAL_READER(), ip, t)
        if ip and self._offers_due(t):
            threading.Thread(target=self.find_offers, args=(ip, t), daemon=True).start()

    def _offers_due(self, t):
        return 0 <= t - self.local_looked < LOOKING and not 0 <= t - self.offers_at < OFFERS_EVERY

    def find_offers(self, my_ip, t):
        """Ask the home network what its devices offer: only while someone looks at the Map tab, at most every 5 minutes."""
        if not self._offers_due(t):
            return
        self.offers_at = t
        net, found = str(my_ip).rpartition(".")[0], {}
        try:
            for ip, what in OFFER_FINDER(my_ip):
                if lan_ip(ip) and ip.rpartition(".")[0] == net and ip != my_ip and what:
                    found.setdefault(ip, set()).add(what)
        except OSError as e:
            log(f"Couldn't ask what devices offer: {e}")
        self.offers = found

    def local_seen(self, conns, my_ip, t):
        """One list of this PC's connections; only devices on this home network count, never NetMon itself."""
        self._local_seen_at = t
        net = str(my_ip or "").rpartition(".")[0]
        skip, found = {my_ip, router_ip(self.cfg)}, {}
        for c in conns or []:
            ip = str(c.get("ip") or "").split("%")[0]
            ip = ip[7:] if ip.startswith("::ffff:") else ip
            if _global6(ip):
                self._local_v6 = t
            if c.get("pid") == os.getpid() or ip in skip or not net or not lan_ip(ip) or ip.rpartition(".")[0] != net:
                continue
            found.setdefault(ip, set()).add(purpose(c.get("lport"), c.get("port")))
        self._local_close(t)
        for ip, what in found.items():
            o = self.local_open.get(ip)
            if o is None:
                self.local_open[ip] = {"start": t, "last": t, "what": what, "bytes": 0, "partial": False, "saved": 0}
                continue
            o["last"] = t
            o["what"] |= what
            if t - o["saved"] >= 30:
                self._local_save(ip, o, t)

    def _local_close(self, t, everything=False):
        for ip, o in list(self.local_open.items()):
            if everything or not 0 <= t - o["last"] <= GONE_AFTER:
                del self.local_open[ip]
                self._local_gone = [x for x in self._local_gone if 0 <= t - x[1]["last"] < 600] + [(ip, o)]
                if o["saved"]:
                    self._local_save(ip, o, t, end=o["last"])

    def _local_save(self, ip, o, t, end=None):
        what = ", ".join(sorted(o["what"] - {"Other"}) or ["Other"])
        if not o["saved"]:
            r = self.db.q("SELECT mac FROM devices WHERE ip=? ORDER BY online DESC, last_seen DESC LIMIT 1", (ip,))
            self.db.x("INSERT INTO local_conns(mac,ip,services,start,last,end,bytes,partial) VALUES(?,?,?,?,?,?,?,?)",
                      (r[0]["mac"] if r else "", ip, what, o["start"], o["last"], end, o["bytes"], int(o["partial"])))
        else:
            self.db.x("UPDATE local_conns SET services=?, last=?, end=?, bytes=?, partial=? WHERE ip=? AND start=?",
                      (what, o["last"], end, o["bytes"], int(o["partial"]), ip, o["start"]))
        o["saved"] = t

    def nic_at(self, at):
        """The adapter's counter at a moment, between the two readings around it; None where there was a gap."""
        prev = None
        for p in list(self.nic):
            if p[0] >= at:
                if p[0] == at:
                    return p[1]
                if prev is None or p[0] - prev[0] > NIC_HOLE or p[1] < prev[1]:
                    return None
                return prev[1] + (p[1] - prev[1]) * (at - prev[0]) / (p[0] - prev[0])
            prev = p
        return None

    def local_count(self, a, b, internet, t):
        """This PC's local amount between two readings of the router's counter: its adapter's bytes minus the internet's.
        It goes to the one device connected then. With several, or when it can't be measured, their totals become "at least"."""
        if self.demo:
            return
        gone = self._local_gone
        busy = [(ip, o) for ip, o in gone + list(self.local_open.items()) if o["last"] >= a and o["start"] <= b]
        self._local_gone = [x for x in self._local_gone if x[1]["last"] >= b]
        n0, n1 = self.nic_at(a), self.nic_at(b)
        if n0 is None or n1 is None or n1 < n0 or b <= a or self._local_v6 >= a or internet == float("inf"):
            self.local, self._local_carry = None, 0
            return self._local_add(busy, None, t)
        extra = n1 - n0 - internet + self._local_carry
        self._local_carry = max(extra, -internet / 2) if extra < 0 else 0     # the router counted ahead: settle next time
        if extra < max(FLOOR_RATE * (b - a), FLOOR_SHARE * internet):
            extra = 0
        ips = sorted({ip for ip, o in busy})
        self.local = {"rate": extra / (b - a), "ts": t, "ips": ips}
        self.local_hist.append((t, extra / (b - a), ips))
        if extra:
            self._local_add(busy, extra if len(ips) == 1 else None, t)

    def _local_add(self, busy, n, t):
        """Add n bytes to the latest of these connections; None: an unknown amount, so what is known becomes "at least"."""
        for ip, o in busy if n is None else busy[-1:]:
            if n is None:
                o["partial"] = True
            else:
                o["bytes"] += int(n)
            if o["saved"] and self.local_open.get(ip) is not o:
                self._local_save(ip, o, t, end=o["last"])

    def _local_demo(self, t):
        """Made-up traffic for demo mode: a TV on the shared folders, now and then a tablet too, and a busy speaker."""
        d = {h: (m, ip) for m, ip, h in self.router.DEVICES}
        tv, pad = d["Living-Room"], d["Kids-iPad"]
        if not self._local_ticks:
            for (m, ip), what, ago, secs, n in ((tv, "Shared folders", 9000, 4100, 3_200_000_000), (pad, "Shared folders", 14000, 240, 86_000_000),
                                                (d["Front-Camera"], "Camera video", 20000, 900, 0)):
                self.db.x("INSERT INTO local_conns(mac,ip,services,start,last,end,bytes,partial) VALUES(?,?,?,?,?,?,?,?)",
                          (m, ip, what, t - ago, t - ago + secs, t - ago + secs, n, int(m != pad[0])))
        self._local_ticks += 1
        if 0 <= t - self._local_seen_at < SEE_EVERY:
            return
        both = self._local_ticks // 20 % 3 == 2
        conns = [{"ip": tv[1], "lport": 445, "port": 50000}] + ([{"ip": pad[1], "lport": 445, "port": 50001}] if both else [])
        self.local_seen(conns, "192.168.0.113", t)
        self.local = {"rate": 4_800_000 + 600_000 * (self._local_ticks % 7 - 3) / 3, "ts": t, "ips": list(self.local_open)}
        self.local_hist.append((t, self.local["rate"], self.local["ips"]))
        for o in self.local_open.values():
            o["partial"] |= both
            o["bytes"] += 0 if both else int(self.local["rate"] * SEE_EVERY)
        self.offers_at, self.offers = t, {tv[1]: {"AirPlay"}, d["Anker"][1]: {"Casting", "Spotify"}, d["Front-Camera"][1]: {"Camera video"}}
        self._local_est = {d["Anker"][0]: 800_000}


def _amount(x):
    """The known total and whether it is only "at least" that; nothing known at all is None."""
    return {"bytes": None if x["partial"] and not x["bytes"] else x["bytes"], "partial": bool(x["partial"])}


def local_view(db, monitor, core, t=None, looking=True):
    """GET /api/local_traffic. "local" is bytes a second; None means NetMon can't know it. looking: the Map tab is open."""
    t = t or now()
    if looking:
        monitor.local_looked = t
    cur = monitor.local
    if cur and not 0 <= t - cur["ts"] <= 3 * max(20, monitor.cfg["poll_seconds"]):
        cur = None
    opened, devs, pc_name = dict(monitor.local_open), [], ""
    names = {d["mac"]: core.label_of(d) for d in db.q("SELECT * FROM devices")}
    for d in db.q("SELECT * FROM devices WHERE online=1"):
        if d["mac"] == monitor.pc_mac:
            pc_name = core.label_of(d)
            continue
        cat = core.device_category(d, monitor)[0]
        if cat == "router":
            continue
        rate, pps, o = monitor.device_rate(d["mac"], t), monitor.device_pps(d["mac"], t), opened.pop(d["ip"], None)
        local, what = None, ""
        if o:
            what = ", ".join(sorted(o["what"] - {"Other"}) or ["Other"])
            kind = "connected" if not cur or d["ip"] not in cur["ips"] else "measured" if len(cur["ips"]) == 1 else "shared"
            local = cur["rate"] if kind == "measured" else None
        else:
            local = monitor._local_est.get(d["mac"], 0 if pps is not None else None) if monitor.demo else estimate_local(pps, rate)
            kind = "none" if local is None else "est"
        devs.append({"mac": d["mac"], "name": core.label_of(d), "category": cat, "net": rate, "local": local, "kind": kind, "what": what,
                     "offers": sorted(monitor.offers.get(d["ip"], ())) if monitor.offers_at else None})
        if o:
            devs[-1].update(_amount(o), since=o["start"], among=len(cur["ips"]) if cur else 0, graph=[r if ips == [d["ip"]] else None for at, r, ips in list(monitor.local_hist)
                                                                       if at >= max(o["start"], t - GRAPH_SECONDS)][-GRAPH_MAX:])
    devs.sort(key=lambda x: (not x["what"], -(x["local"] or 0), -(x["net"] or 0), x["name"].lower()))
    hist = db.q("SELECT * FROM local_conns ORDER BY (end IS NULL) DESC, last DESC LIMIT ?", (HISTORY_MAX,))
    return {"pc": {"name": pc_name, "net": monitor.device_rate(monitor.pc_mac, t) if monitor.pc_mac else None,
                   "local": cur["rate"] if cur else None}, "devices": devs, "now": t, "demo": bool(monitor.demo),
            "history": [{"name": names.get(h["mac"]) or h["ip"], "what": h["services"], "start": h["start"], "end": h["end"],
                         **_amount(h)} for h in hist]}
