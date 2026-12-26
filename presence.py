"""NetMon: finds devices the router leaves out of its list, with NetMon's own ARP check (3.16.1). Read only.
PresenceMixin is part of netmon.Monitor; the ARP requests go through netprobe.arp_probe (stubbed in tests)."""
import collections
import threading
import traceback
from urllib.parse import urlparse

import netprobe
from netprobe import lan_ip
from netstore import log, norm_mac, now

PRESENCE_LEAD = 8          # start the ARP check this many seconds before the next router read (3.16.1)
PRESENCE_MIN = 30          # known devices are asked at most this often, however quick the router reads (3.17.0)
REFRESH_GAP = 10           # seconds between uses of the Refresh button (each one logs in to the router)
PRESENCE_FULL_EVERY = 300  # seconds between checks of the whole /24; known addresses are checked before every read
PRESENCE_KNOWN = 7 * 86400 # "known" = seen in the last week
PRESENCE_OWNER = 3 * 86400 # how long an address still counts as a device's own when an extender answers for it


def router_ip(cfg):
    return urlparse(cfg["router_host"] if "://" in cfg["router_host"] else "http://" + cfg["router_host"]).hostname


def mesh_match(node_mac, mac):
    """True if `mac` is one of the extender's own interfaces. TP-Link extenders use extra
    'locally administered' MACs derived from the label MAC: same last 4 bytes, or same bytes 2-3 and 5
    with only the first byte's admin bits changed."""
    try:
        a = [int(x, 16) for x in norm_mac(node_mac).split("-")]
        b = [int(x, 16) for x in norm_mac(mac).split("-")]
    except ValueError:
        return False
    if len(a) != 6 or len(b) != 6:
        return False
    if a == b or a[2:] == b[2:]:
        return True
    if a[3:] == b[3:] and b[0] & 0x02:  # private MAC ending in the extender's last 3 bytes
        return True
    return (a[0] & ~0x06) == (b[0] & ~0x06) and a[1] == b[1] and a[2] == b[2] and a[4] == b[4]


class PresenceMixin:
    # --- devices the router leaves out (3.16.1): NetMon's own ARP check, read only ---
    def presence_scan(self, t):
        """Ask the known addresses (and every PRESENCE_FULL_EVERY seconds the whole /24) who answers."""
        if self.demo or self.status.get("away") or self.status.get("source") == "universal":
            return               # another network is never scanned; the universal driver already scans by itself
        me = lan_ip(netprobe.local_ip_towards(router_ip(self.cfg)) or "")
        if not me or me.rsplit(".", 1)[0] != (router_ip(self.cfg) or "").rsplit(".", 1)[0]:
            return
        base = me.rsplit(".", 1)[0] + "."
        ips = {r["ip"] for r in self.db.q("SELECT ip FROM devices WHERE last_seen>?", (t - PRESENCE_KNOWN,))}
        ips |= set(self.presence_full[1])
        ips = sorted(ip for ip in ips if ip and ip.startswith(base) and ip != me)
        table = netprobe.arp_probe(ips)
        self.presence = {"ts": t, "table": table}
        if t - self.presence_full[0] >= PRESENCE_FULL_EVERY:
            full = netprobe.arp_probe([f"{base}{i}" for i in range(1, 255) if f"{base}{i}" != me])
            self.presence_full = (t, full)
            self.presence = {"ts": t, "table": {**full, **table}}

    def presence_wait(self, t):
        """Seconds until the next check, so that it ends shortly before the next router read."""
        poll, last = self.cfg["poll_seconds"], self.last_poll_ts or t
        due = last + poll - PRESENCE_LEAD
        if self.presence["ts"] >= last:          # this round's check is done: wait for the next round
            due = self.presence["ts"] + poll
        if poll < PRESENCE_MIN:                  # quick router reads: don't wake phones more often (3.17.0)
            due = max(due, self.presence["ts"] + PRESENCE_MIN)
        return max(5, due - t)

    def _presence_check(self, t):
        # only after a recent poll: that is when the router guard last confirmed this is the home network
        if not self.last_poll_ts or t - self.last_poll_ts > max(65, 2 * self.cfg["poll_seconds"] + 5):
            return
        try:
            with self.presence_lock:
                self.presence_scan(t)
        except Exception:
            log("Device check error:\n" + traceback.format_exc())

    def presence_loop(self):
        while not self.stop.is_set():
            self.stop.wait(self.presence_wait(now()))
            if not self.stop.is_set():
                self._presence_check(now())

    def refresh_devices(self, t=None):
        """The Devices tab's Refresh button (3.16.2): check the known addresses, then read the router at once. Runs in
        the background; the page waits for status.last_poll to pass "ts". The poll keeps its own pauses (rejected
        password, back-off), and the next check covers the whole range."""
        t = now() if t is None else t
        if self.status.get("away"):
            return {"ok": False, "status": "away", "message": "Device checks are paused while you're away from home."}
        if t - self.refresh_last < REFRESH_GAP:
            return {"ok": False, "status": "wait", "message": "Refreshed a moment ago; try again in a few seconds."}
        self.refresh_last = t

        def work():
            self.presence_full = (t, self.presence_full[1])      # known addresses only: quick
            self._presence_check(t)
            self.presence_full = (0, self.presence_full[1])
            self.wake.set()
        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "status": "started", "ts": t}

    def _merge_scan_devices(self, devices, t):
        """Add devices that answered the ARP check but are missing from the router's list. Never replaces a router
        entry, and never adds the router, this PC or an extender."""
        if t - self.presence["ts"] > max(65, 2 * self.cfg["poll_seconds"] + 5) or not self.presence["table"]:
            return devices
        table = self.presence["table"]
        nodes = [n for n in self.cfg.get("mesh_nodes") or [] if n.get("mac")]
        skip = {router_ip(self.cfg), netprobe.local_ip_towards(router_ip(self.cfg))}
        skip |= {lan_ip(n.get("ip") or "") for n in nodes}
        active = [d for d in devices if d["active"] and d["ip"] not in ("", "0.0.0.0")]
        ips, macs = {d["ip"] for d in active} | skip, {d["mac"] for d in active}
        rows = self.db.q("SELECT mac, ip, last_seen FROM devices")
        answers = collections.Counter(table.values())
        out = list(devices)
        for ip, mac in table.items():
            if ip in ips or mac in macs:
                continue
            if answers[mac] > 1 or any(mesh_match(n["mac"], mac) for n in nodes):
                # an extender or repeater answering for a device behind it: use the device last seen at this address
                own = [r for r in rows if r["ip"] == ip and t - (r["last_seen"] or 0) < PRESENCE_OWNER
                       and not any(mesh_match(n["mac"], r["mac"]) for n in nodes)]
                mac = max(own, key=lambda r: r["last_seen"])["mac"] if own else None
                if not mac or mac in macs:
                    continue
            macs.add(mac)
            out.append({"mac": mac, "ip": ip, "hostname": "", "conn": "", "active": True, "scan": True})
        return out
