"""Monthly data limit, weekly summary, new-version notice, outage report, fake-device limit and local network speeds
(3.17.0, specs/027-v3170). Never imports netmon; the web layer passes what it needs."""
import collections
import json
import re
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

import netprobe
from netprobe import lan_ip
from netstore import log, now
from presence import router_ip

GB = 1024 ** 3
DAY = 86400
LIMIT_MAX_GB = 100000
WEEKLY_LATE = 2 * DAY              # a summary missed while the PC was off is still sent for this long
RELEASES_API = "https://api.github.com/repos/MHHosni/netmon/releases/latest"
RELEASES_PAGE = "https://github.com/MHHosni/netmon/releases/tag/v"
UPDATE_EVERY, UPDATE_LATER = DAY, 7 * DAY
FLOOD_MAX, FLOOD_WINDOW = 5, 3600  # brand-new devices accepted from NetMon's own checks, per hour
FLOOD_SETUP_MAX = 64               # in the first hour of a new install
FLOOD_WARN_EVERY = DAY
SLOW_LINK, FAST_LINK = 100, 1000   # Mbps
PACKET_MAX = 1500                  # bytes a home-network packet can carry
RESPONSE_EVERY = 25                # seconds between response-time checks while the Home speed tab is open

NOTIFY_AR = {                      # notification titles (netmon.NOTIFY_AR)
    "Monthly data limit reached": "بلغت الحد الشهري للبيانات",
    "80% of your monthly data used": "استُهلك 80% من بياناتك الشهرية",
    "Your week with NetMon": "أسبوعك مع NetMon",
    "New NetMon version": "إصدار جديد من NetMon",
    "This PC's cable is slow": "كابل هذا الكمبيوتر بطيء",
    "NetMon opened in your browser": "فُتح NetMon في متصفحك",
    "For its own window, install Microsoft Edge WebView2 Runtime.":
        "ليفتح في نافذته الخاصة، ثبّت Microsoft Edge WebView2 Runtime.",
    "Unusually many new devices": "أجهزة جديدة كثيرة على غير العادة",
}


def _day(ts):
    return datetime.fromtimestamp(ts)


# ------------------------------------------------------------------ monthly data limit
def period(t, start_day):
    """(start, end) timestamps of the billing month that holds t; start_day is 1 to 28."""
    d = _day(t).replace(hour=0, minute=0, second=0, microsecond=0)
    start = d.replace(day=start_day)
    if d.day < start_day:
        start = (d.replace(day=1) - timedelta(days=1)).replace(day=start_day)
    end = (start.replace(day=1) + timedelta(days=32)).replace(day=start_day)
    return start.timestamp(), end.timestamp()


def data_limit(db, monitor, t=None):
    t = now() if t is None else t
    cfg = monitor.cfg
    limit, first = cfg.get("data_limit_gb") or 0, min(28, max(1, int(cfg.get("data_month_day") or 1)))
    start, end = period(t, first)
    r = db.q("SELECT SUM(rx) rx, SUM(tx) tx FROM wan WHERE ts>=?", (start,))[0]
    used = (r["rx"] or 0) + (r["tx"] or 0) + sum(monitor.pending)
    out = {"limit_gb": limit, "month_day": first, "used": used, "start": start, "end": end,
           "day": (_day(t).date() - _day(start).date()).days + 1, "days": (_day(end).date() - _day(start).date()).days,
           "forecast": used / (t - start) * (end - start) if t - start >= DAY else None, "percent": None}
    if limit:
        out["percent"] = round(100 * used / (limit * GB), 1)
    return out


def set_data_limit(monitor, data):
    limit, first = data.get("limit_gb"), data.get("month_day")
    if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not 0 <= limit <= LIMIT_MAX_GB:
        return {"ok": False, "message": "The limit must be a number of GB from 0 (off) to 100000."}
    if isinstance(first, bool) or not isinstance(first, int) or not 1 <= first <= 28:
        return {"ok": False, "message": "The month must start on a day from 1 to 28."}
    monitor.cfg.update(data_limit_gb=limit, data_month_day=first)
    return {"ok": True, "message": "Saved."}


# ------------------------------------------------------------------ outages, weekly summary
def find_outages(checks, gap):
    """[{start, end, router}] from checks in time order. router: did the router answer throughout (None = unknown)?"""
    out, cur, prev = [], None, None
    for c in checks:
        if prev and c["ts"] - prev > gap and cur:        # NetMon wasn't running: the outage record ends
            out.append(cur)
            cur = None
        if not c["internet_ok"]:
            cur = cur or {"start": c["ts"], "end": c["ts"], "router": None}
            cur["end"] = c["ts"]
            if c["router_ok"] is not None:
                cur["router"] = bool(c["router_ok"]) and cur["router"] is not False
        elif cur:
            cur["end"] = c["ts"]
            out.append(cur)
            cur = None
        prev = c["ts"]
    if cur:
        out.append(cur)
    return out


def _checks(db, start, end):
    return db.q("SELECT ts, internet_ok, router_ok FROM checks WHERE ts>=? AND ts<=? ORDER BY ts", (start, end))


def _gap(monitor):
    return max(180, 3 * monitor.cfg["poll_seconds"])


def weekly_summary(db, monitor, t=None):
    end = now() if t is None else t
    start = end - 7 * DAY
    chk = _checks(db, start, end)
    outs = find_outages(chk, _gap(monitor))
    days = collections.Counter()
    for r in db.q("SELECT ts, rx, tx FROM wan WHERE ts>=? AND ts<=?", (start, end)):
        days[_day(r["ts"]).strftime("%Y-%m-%d")] += (r["rx"] or 0) + (r["tx"] or 0)
    top = None
    if monitor.status.get("per_device_stats"):           # else only this PC is counted: no fair ranking
        rows = db.q("SELECT t.mac, d.name, d.hostname, SUM(t.bytes) b FROM traffic t LEFT JOIN devices d ON d.mac=t.mac "
                    "WHERE t.ts>=? AND t.ts<=? GROUP BY t.mac ORDER BY b DESC LIMIT 1", (start, end))
        if rows and rows[0]["b"]:
            top = {"name": rows[0]["name"] or rows[0]["hostname"] or rows[0]["mac"], "bytes": rows[0]["b"]}
    busy = max(days.items(), key=lambda x: x[1]) if days else None
    return {"start": start, "end": end, "checks": len(chk),
            "uptime": sum(1 for c in chk if c["internet_ok"]) / len(chk) if chk else None,
            "outages": len(outs), "downtime": sum(o["end"] - o["start"] for o in outs), "bytes": sum(days.values()),
            "new_devices": db.q("SELECT COUNT(*) n FROM devices WHERE first_seen>=? AND first_seen<=?", (start, end))[0]["n"],
            "busiest": {"ts": datetime.strptime(busy[0], "%Y-%m-%d").timestamp(), "bytes": busy[1]} if busy and busy[1] else None,
            "top": top}


def weekly_moment(t, weekday, hhmm):
    """The latest scheduled time at or before t (weekday 0 = Monday)."""
    d = _day(t)
    m = (d - timedelta(days=(d.weekday() - weekday) % 7)).replace(hour=int(hhmm[:2]), minute=int(hhmm[3:]), second=0, microsecond=0)
    return (m if m <= d else m - timedelta(days=7)).timestamp()


# ------------------------------------------------------------------ new-version notice
def fetch_latest():
    """The latest published NetMon release from GitHub (fixed address, read only, nothing about the user is sent)."""
    req = urllib.request.Request(RELEASES_API, headers={"User-Agent": "NetMon", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=10) as r:   # nosec B310: constant https address
        return json.loads(r.read(1024 * 1024))


UPDATE_READER = fetch_latest       # replaced in tests: GitHub is never contacted by the test suite


def version_tuple(text):
    m = re.fullmatch(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})", str(text or ""), re.ASCII)
    return tuple(int(x) for x in m.groups()) if m else None


def update_view(db, monitor, current):
    if monitor.cfg.get("check_updates", True) is False:
        return None
    st = db.kv_get("update") or {}
    new, cur = version_tuple(st.get("version")), version_tuple(current)
    if not new or not cur or new <= cur:
        return None
    later = db.kv_get("update_later") or {}
    if later.get("version") == st["version"] and now() < later.get("until", 0):
        return None
    return {"version": st["version"], "url": RELEASES_PAGE + st["version"]}


# ------------------------------------------------------------------ outage report for the provider
def outage_report(db, monitor, days, t=None):
    end = now() if t is None else t
    start = end - days * DAY
    chk = _checks(db, start, end)
    outs = find_outages(chk, _gap(monitor))
    known = [o["router"] for o in outs if o["router"] is not None]
    return {"start": max(start, chk[0]["ts"]) if chk else start, "end": end, "days": days, "outages": outs,
            "downtime": sum(o["end"] - o["start"] for o in outs), "checks": len(chk),
            "router_ok": None if len(known) < len(outs) or not known else all(known)}


def _dur(s):
    m = int(round(s / 60))
    return f"{int(s)} s" if s < 60 else f"{m} min" if m < 60 else f"{m // 60} h {m % 60} min"


def _stamp(ts):
    return _day(ts).strftime("%Y-%m-%d %H:%M")


def _pdf(lines):
    """A plain A4 text PDF. lines: (size, [(x, text), ...]); standard fonts, so Latin text only."""
    pages, y = [[]], 800
    for size, cells in lines:
        if y < 60:
            pages.append([])
            y = 800
        for x, text in cells:
            safe = str(text).encode("latin-1", "replace").decode("latin-1")
            safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            pages[-1].append(f"BT /F1 {size} Tf {x} {y} Td ({safe}) Tj ET")
        y -= int(size * 1.7)
    n = len(pages)
    objs = ["<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Count {n} /Kids [{' '.join(f'{4 + 2 * i} 0 R' for i in range(n))}] >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    for i, p in enumerate(pages):
        body = "\n".join(p)
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> "
                    f"/Contents {5 + 2 * i} 0 R >>")
        objs.append(f"<< /Length {len(body.encode('latin-1'))} >>\nstream\n{body}\nendstream")
    out, at = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        at.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode() + b"".join(b"%010d 00000 n \n" % a for a in at)
    return out + f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()


def export_outages(db, monitor, folder, fmt, days):
    """Write the outage report (English; no device names or addresses) to folder."""
    if fmt not in ("csv", "pdf"):
        return {"ok": False, "message": "Choose PDF or CSV."}
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 90:
        return {"ok": False, "message": "Choose a range of 1 to 90 days."}
    r = outage_report(db, monitor, days)
    word = {True: "Yes", False: "No", None: "Not known"}
    rows = [(_stamp(o["start"]), _stamp(o["end"]), _dur(o["end"] - o["start"]), word[o["router"]]) for o in r["outages"]]
    head = ("Started", "Back", "Lasted", "Router working")
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"NetMon-outages-{datetime.now():%Y%m%d-%H%M%S}.{fmt}"
    if fmt == "csv":
        import csv
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            csv.writer(f).writerows([head, *rows])
    else:
        cols = (50, 180, 310, 420)
        lines = [(18, [(50, "Internet outage report")]),
                 (11, [(50, f"{_stamp(r['start'])} to {_stamp(r['end'])}")]),
                 (11, [(50, f"Outages: {len(rows)}. Total time without internet: {_dur(r['downtime'])}.")])]
        if r["router_ok"]:
            lines.append((11, [(50, "The router answered during every outage, so the home network was working.")]))
        lines += [(11, []), (11, list(zip(cols, head)))] + [(10, list(zip(cols, x))) for x in rows]
        lines += [(10, []), (9, [(50, "Recorded by NetMon on a PC in the home. Times are local and accurate to about a minute.")])]
        path.write_bytes(_pdf(lines))
    return {"ok": True, "path": str(path), "rows": len(rows), "message": f"Saved the outage report to {path}"}


# ------------------------------------------------------------------ this PC's link
def read_link(ip):
    """{"name", "mbps", "wifi"} of the network adapter that has this address, or None (reads Windows' own figures)."""
    try:
        import psutil
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            if any(a.address == ip for a in addrs) and name in stats:
                return {"name": name, "mbps": stats[name].speed or None,
                        "wifi": bool(re.search(r"wi-?fi|wlan|wireless", name, re.I))}
    except Exception as e:
        log(f"Link speed not readable: {type(e).__name__}")
    return None


LINK_READER = read_link            # replaced in tests


HISTORY_EVERY = 30                 # seconds between saved history rows when the checks run more often than this


def counter_delta(cur, prev):
    """Delta of an ever-increasing counter, handling 32-bit wrap-around and resets."""
    if prev is None or cur is None:
        return None
    if cur >= prev:
        return cur - prev
    if prev > 2 ** 31 and prev < 2 ** 32:  # 32-bit counter wrapped (UPnP counters wrap at 4 GB)
        return cur + 2 ** 32 - prev
    return cur  # counter reset (router reboot)


class InsightsMixin:
    # --- checks quicker than every 30 seconds (3.17.0): the same alerts and history size as at 30 seconds ---
    hist = True                    # whether this check's readings go into the history
    _hist_ts = 0
    _last_check = None

    def needed(self, n):
        """How many checks in a row take as long as n checks at 30 seconds, so quick checks don't warn on a blip."""
        poll = self.cfg["poll_seconds"]
        return n if self.demo or poll >= HISTORY_EVERY else -(-(n - 1) * HISTORY_EVERY // poll) + 1

    def history_due(self, t):
        poll = self.cfg["poll_seconds"]
        if self.demo or poll >= HISTORY_EVERY or not 0 <= t - self._hist_ts < HISTORY_EVERY - poll / 4:
            self._hist_ts = t
            return True
        return False

    def save_check(self, t, ok, ms, router_ok, clients):
        """One "checks" row when due, and always when the internet or the router changed state."""
        state = (ok, router_ok)
        if self.hist or state != self._last_check:
            self.db.x("INSERT INTO checks VALUES(?,?,?,?,?)",
                      (t, int(ok), ms, None if router_ok is None else int(router_ok), clients))
        self._last_check = state

    def add_usage(self, table, mac, n):
        """Usage since the last check, kept until save_usage writes it."""
        d = self.__dict__.setdefault("_usage", {})
        d[(table, mac)] = d.get((table, mac), 0) + n

    def count_usage(self, stats, ip_to_mac, pc_delta, t):
        """Speed and data per device from the router's byte counters (matched by address: clients behind an extender
        share its MAC). This PC's own counter is used only while the router doesn't count this PC (3.17.0)."""
        last, counted = self.last_counters, set()
        for key, s in (stats or {}).items():
            mac = ip_to_mac.get(s.get("ip")) or (key if key.count("-") == 5 and "@" not in key else None)
            if not mac:
                continue
            k, at, n = f"{mac}@{s.get('ip')}", s.get("at") or t, s["bytes"]
            prev = last.pop(k, None)
            last[k] = [n, at]                        # moved to the end: the oldest entries go first below
            if not isinstance(prev, list) or not 0 < at - prev[1] < 3600:
                continue                             # first sight, or NetMon wasn't watching: not this device's usage now
            counted.add(mac)
            back = n < prev[0]
            delta = n if back and s.get("wide") else counter_delta(n, prev[0])
            if delta:
                self.add_usage("traffic", mac, delta)
            if mac == self.pc_mac:
                self.local_count(prev[1], at, delta if not back else float("inf"), t)
            if back:
                self.dev_rate.pop(mac, None)         # the router restarted: no speed until the next check
            else:
                self.dev_rate[mac] = (delta / (at - prev[1]), t)
        if self.pc_mac in counted:
            self._pc_counted = t
        elif self.pc_mac and pc_delta is not None and not 0 <= t - self._pc_counted <= 3 * max(20, self.cfg["poll_seconds"]):
            if not stats:                            # counted here from now on: don't add it again from the router later
                for k in [k for k in last if k.startswith(self.pc_mac + "@")]:
                    del last[k]
            if pc_delta:
                self.add_usage("traffic", self.pc_mac, pc_delta)
            if self.counters_at and 0 < t - self.counters_at < 3600:
                self.dev_rate[self.pc_mac] = (pc_delta / (t - self.counters_at), t)
        self.counters_at = t
        for k in list(last)[:-500]:
            del last[k]
        if stats:
            self.db.kv_set("last_counters", last)

    def save_usage(self, t):
        if not self.hist:
            return
        for (table, mac), n in self.__dict__.pop("_usage", {}).items():
            if table == "packets":
                self.db.x("INSERT INTO packets VALUES(?,?,?)", (t, mac, n))
            else:
                self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t, mac, n, None))

    def init_insights(self):
        self._pc_counted = 0                     # when the router last counted this PC
        self.flood = None                        # {"ts", "count"} of the last burst of made-up devices
        self._flood_new = collections.deque()    # when brand-new devices were accepted from NetMon's own checks
        self._flood_held = set()
        self.responses = {}                      # ip -> last response in ms (None = no answer)
        self.router_pings = collections.deque(maxlen=20)
        self._responses_at = 0
        self._responses_lock = threading.Lock()

    def say(self, en, ar):
        return ar if self.cfg.get("lang") == "ar" else en

    def insights_tick(self, t):
        for step in (self._limit_tick, self._weekly_tick):
            try:
                step(t)
            except Exception as e:
                log(f"{step.__name__} error: {type(e).__name__}: {e}")

    def slow_tick(self, version):
        for step in (self._link_tick, lambda: self._update_tick(version)):
            try:
                step()
            except Exception as e:
                log(f"Link or update check error: {type(e).__name__}: {e}")

    def _limit_tick(self, t):
        v = data_limit(self.db, self, t)
        level = 0 if v["percent"] is None else 100 if v["percent"] >= 100 else 80 if v["percent"] >= 80 else 0
        key = [v["start"], v["limit_gb"]]
        st = self.db.kv_get("data_limit_told") or {}
        told = st.get("level", 0) if st.get("key") == key else 0
        if level <= told:
            return
        self.db.kv_set("data_limit_told", {"key": key, "level": level})
        limit, left = f"{v['limit_gb']:g}", v["days"] - v["day"]
        if level == 100:
            self.db.event("system", f"You've reached your monthly data limit of {limit} GB.")
            self.notify("Monthly data limit reached", self.say(f"You've used all {limit} GB of this month's data.",
                                                               f"استهلكت كامل بيانات هذا الشهر: {limit} ج.ب."))
        else:
            self.db.event("system", f"You've used 80% of your monthly data limit of {limit} GB.")
            self.notify("80% of your monthly data used",
                        self.say(f"{v['used'] / GB:.0f} of {limit} GB used. Days left this month: {left}.",
                                 f"استُهلك {v['used'] / GB:.0f} من {limit} ج.ب. الأيام المتبقية هذا الشهر: {left}."))

    def _weekly_tick(self, t):
        due = weekly_moment(t, self.cfg["weekly_day"], self.cfg["weekly_time"])
        sent = self.db.kv_get("weekly_sent")
        if sent is not None and sent >= due:
            return
        self.db.kv_set("weekly_sent", due)
        if sent is None or t - due > WEEKLY_LATE or self.cfg.get("notify_weekly", True) is False:
            return
        s = weekly_summary(self.db, self, t)
        if not s["checks"]:
            return
        up, gb, mins = f"{100 * s['uptime']:.1f}%", f"{s['bytes'] / GB:.0f}", int(s["downtime"] // 60)
        self.notify("Your week with NetMon", self.say(
            f"Internet up {up}. Outages: {s['outages']} ({mins} min). Data used: {gb} GB. New devices: {s['new_devices']}.",
            f"الإنترنت متاح {up}. الانقطاعات: {s['outages']} ({mins} دقيقة). البيانات: {gb} ج.ب. أجهزة جديدة: {s['new_devices']}."))

    def _update_tick(self, version):
        if self.demo or self.cfg.get("check_updates", True) is False:
            return
        st = self.db.kv_get("update") or {}
        if now() - st.get("at", 0) < UPDATE_EVERY:
            return
        st["at"] = now()                         # one try a day, also when GitHub can't be reached
        self.db.kv_set("update", st)
        rel = UPDATE_READER()
        new = version_tuple(rel.get("tag_name")) if isinstance(rel, dict) else None
        if not new or rel.get("draft") or rel.get("prerelease"):
            return
        text = ".".join(map(str, new))
        first = st.get("told") != text and new > (version_tuple(version) or new)
        self.db.kv_set("update", {"at": st["at"], "version": text, "told": text if first else st.get("told")})
        if first:
            self.notify("New NetMon version", self.say(f"NetMon {text} is available. You have {version}.",
                                                       f"يتوفر NetMon {text}. لديك الإصدار {version}."))

    def _link_tick(self):
        if self.demo or self.status.get("away"):
            return
        link = LINK_READER(netprobe.local_ip_towards(router_ip(self.cfg)))
        if not link or link["wifi"] or not link["mbps"]:
            return
        st = self.db.kv_get("cable_link") or {}
        if link["mbps"] >= FAST_LINK:
            if st.get("fast") != link["name"] or st.get("told"):
                self.db.kv_set("cable_link", {"fast": link["name"], "told": False})
        elif link["mbps"] <= SLOW_LINK and st.get("fast") == link["name"] and not st.get("told"):
            self.db.kv_set("cable_link", {"fast": link["name"], "told": True})
            self.db.event("system", f"This PC's cable connection dropped to {link['mbps']} Mbps. A worn or loose cable is the usual cause.")
            self.notify("This PC's cable is slow", self.say(
                f"The connection dropped to {link['mbps']} Mbps. Check or replace the network cable.",
                f"انخفضت سرعة الاتصال إلى {link['mbps']} م.بت/ث. افحص كابل الشبكة أو استبدله."))

    # --- fake-device limit ---
    def new_device_ok(self, d, t, own_check):
        """May this brand-new device be added? Only devices found by NetMon's own network checks are ever limited."""
        if not own_check:
            return True
        at = self.db.kv_get("baseline_at")
        cap = FLOOD_SETUP_MAX if at is None and not self.db.kv_get("baseline_done", False) or at and t - at < FLOOD_WINDOW else FLOOD_MAX
        while self._flood_new and t - self._flood_new[0] >= FLOOD_WINDOW:
            self._flood_new.popleft()
        if len(self._flood_new) < cap:
            self._flood_new.append(t)
            self._flood_held.discard(d["mac"])
            return True
        if not self.flood or t - self.flood["ts"] >= FLOOD_WARN_EVERY:
            self._flood_held.clear()
            self.flood = {"ts": t, "count": 0}
        if len(self._flood_held) < 10000:
            self._flood_held.add(d["mac"])
        return False

    def flood_tick(self, t):
        """After each device round: one warning per burst."""
        held = len(self._flood_held)
        if not self.flood or not held or held == self.flood["count"]:
            return
        first = not self.flood["count"]
        self.flood["count"] = held
        if first:
            self.db.event("security", f"Unusually many new devices appeared at once. NetMon held back {held} of them, because "
                                      "one device may be pretending to be many.")
            self.notify("Unusually many new devices", self.say(
                f"NetMon held back {held} new devices. One device may be pretending to be many.",
                f"أوقف NetMon إضافة أجهزة جديدة عددها {held}. قد يكون جهاز واحد يتظاهر بأنه أجهزة كثيرة."))

    # --- local network speed ---
    def measure_responses(self):
        """Ping the router and the online devices once, at most every RESPONSE_EVERY seconds (in the background)."""
        if self.status.get("away") or time.monotonic() - self._responses_at < RESPONSE_EVERY and self._responses_at:
            return
        if not self._responses_lock.acquire(blocking=False):
            return
        self._responses_at = time.monotonic()

        def work():
            try:
                router = router_ip(self.cfg)
                ips = [lan_ip(r["ip"] or "") for r in self.db.q("SELECT ip FROM devices WHERE online=1 LIMIT 100")]
                ips = [router] + sorted({ip for ip in ips if ip and ip != router})
                if self.demo:
                    found = [1.0 + sum(map(int, ip.split("."))) % 9 for ip in ips]
                else:
                    with ThreadPoolExecutor(12) as pool:
                        found = list(pool.map(netprobe.ping_extender, ips))
                self.router_pings.append(found[0])
                self.responses = dict(zip(ips, found))
            except Exception as e:
                log(f"Response check error: {type(e).__name__}: {e}")
            finally:
                self._responses_lock.release()
        threading.Thread(target=work, daemon=True).start()


def estimate(pps):
    """The most data (bytes a second) this many packets a second could carry. The TP-Link VR600 reports only packets
    per Wi-Fi device, and small packets (games, calls) carry far less, so it is always shown as "up to about"."""
    return None if pps is None else int(pps * PACKET_MAX)


def local_speed(db, monitor, core):
    """GET /api/local_speed: every speed inside the home NetMon knows. Unknown values are None."""
    monitor.measure_responses()
    link = {"name": "Ethernet", "mbps": 1000, "wifi": False} if monitor.demo else LINK_READER(
        netprobe.local_ip_towards(router_ip(monitor.cfg)))
    st = monitor.status
    devs = []
    for d in db.q("SELECT * FROM devices WHERE online=1"):
        pc = d["mac"] == monitor.pc_mac
        cat = core.device_category(d, monitor)[0]
        if cat == "router":
            continue
        ip = lan_ip(d["ip"] or "")
        rate = monitor.device_rate(d["mac"])
        devs.append({"rate": rate, "est": estimate(monitor.device_pps(d["mac"])) if rate is None else None,
                     "mac": d["mac"], "name": core.label_of(d), "conn": d["conn"], "via": monitor.ext_via(d["mac"], now()),
                     "this_pc": pc, "link": link["mbps"] if pc and link else None,
                     "ms": monitor.responses.get(ip), "asked": ip in monitor.responses})
    devs.sort(key=lambda x: (not x["this_pc"], -(x["rate"] or x["est"] or 0), x["ms"] is None, x["name"].lower()))
    pings = list(monitor.router_pings)
    good = [p for p in pings if p is not None]
    return {"link": link and {k: link[k] for k in ("mbps", "wifi")}, "slow_cable": bool(
                link and not link["wifi"] and link["mbps"] and link["mbps"] <= SLOW_LINK),
            "pc_rx": st.get("pc_rx"), "pc_tx": st.get("pc_tx"),
            "router": {"ms": round(sum(good) / len(good), 1) if good else None, "asked": len(pings), "lost": len(pings) - len(good)},
            "devices": devs, "demo": monitor.demo}


def overview(db, monitor, version):
    """GET /api/insights: the Overview cards."""
    return {"limit": data_limit(db, monitor), "week": weekly_summary(db, monitor), "update": update_view(db, monitor, version),
            "flood": monitor.flood if monitor.flood and monitor.flood["count"] else None}
