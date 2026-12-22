"""NetMon Wi-Fi channel scanner (3.8.0): reads Windows' list of nearby access points, tells the user's own access
points from the neighbours', and scores each channel. Pure functions only: running the scan, storing it and the
API live in netmon.py. NetMon only recommends a channel; it never changes a router or extender setting."""
import re
from collections import Counter

# Fixed command: nothing from the user, the network or the config is ever added to it.
WIFI_CMD = ["netsh", "wlan", "show", "networks", "mode=bssid"]
WIFI_TIMEOUT = 15            # seconds; the scan is stopped after this
WIFI_IF_CMD = ["netsh", "wlan", "show", "interfaces"]   # 3.15.1: this PC's own Wi-Fi connection (fixed command)
SSID_MAX = 32                # a Wi-Fi network name is at most 32 bytes

CH_24 = (1, 6, 11)           # the three channels that don't overlap on 2.4 GHz
# 5 GHz is compared by 80 MHz block (3.8.1): most routers use 80 MHz, where these four channels are used together.
BLOCKS_5 = ((36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161))
CH_5_PREFERRED = (36, 40, 44, 48, 149, 153, 157, 161)     # 165 is 20 MHz only: charted, never suggested
CH_5_DFS = (52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144)
DFS_FACTOR = 0.7             # a DFS channel is recommended only when it scores at least 30 % lower
NO_CHANGE_SLACK = 1.1        # current channel within 10 % of the best: no change needed

MESSAGES = {
    "no_adapter": "This PC has no Wi-Fi adapter, so NetMon can't scan Wi-Fi channels. Scanning needs a PC with Wi-Fi "
                  "(it can stay connected by cable).",
    "location_denied": "Windows blocked the Wi-Fi scan. Turn on Location (Settings → Privacy & security → Location, "
                       "and allow desktop apps to access your location), then scan again.",
    "none_visible": "No Wi-Fi networks were found. Check that Wi-Fi is turned on on this PC (the Wi-Fi button in "
                    "Quick Settings, or airplane mode off), then scan again.",
    "unreadable": "NetMon couldn't understand Windows' list of Wi-Fi networks. Try again; if this keeps happening, "
                  "the Windows version may show it differently.",
    "timeout": "The Wi-Fi scan took longer than 15 seconds and was stopped. Try again in a minute.",
    "error": "Windows couldn't scan for Wi-Fi networks. Check that Wi-Fi is turned on and the Wi-Fi adapter is "
             "working, then try again.",
    "wait": "A scan was just made. Please wait a few seconds before scanning again.",
    "busy": "A scan is already running.",
}

_MAC = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")
_PCT = re.compile(r"^(\d{1,3})\s*%$")
_GHZ = re.compile(r"^(\d+(?:[.,]\d+)?)\s*GHz$", re.I)
_INT = re.compile(r"^\d{1,4}$")
_UTIL = re.compile(r"^\d+\s*\(\s*(\d{1,3})\s*%\s*\)$")
_SSID_LABEL = re.compile(r"\d+\s*$")


def decode(raw):
    """netsh writes in the console code page; try UTF-8 first, then the Windows OEM code page."""
    if isinstance(raw, str):
        return raw
    raw = raw or b""
    for enc in ("utf-8", "oem"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1")


def clean_ssid(value):
    text = "".join(ch for ch in str(value or "") if ch.isprintable())
    return text.strip()[:SSID_MAX]


def norm_mac(mac):
    m = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()
    return "-".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def _band_of(channel):
    if 1 <= channel <= 14:
        return "2.4"
    if 32 <= channel <= 177:
        return "5"
    return None


def _valid(ap):
    ch, sig, band = ap.get("channel"), ap.get("signal"), ap.get("band")
    if ch is None or sig is None or not 0 <= sig <= 100:
        return False
    if band is None:
        band = _band_of(ch)
        ap["band"] = band
    limits = {"2.4": (1, 14), "5": (32, 177), "6": (1, 233)}.get(band)
    return bool(limits) and limits[0] <= ch <= limits[1]


def parse(text):
    """Access points from `netsh wlan show networks mode=bssid`. Labels are translated in other Windows languages,
    so values are recognised by their shape and position: a MAC starts an access point; the first `NN%` is the
    signal; `N GHz` is the band; the first whole number at the signal's indent is the channel (station counts and
    capacities are indented deeper); `N (NN %)` is the channel utilisation."""
    aps, ssid, cur, sig_indent, ap_indent = [], "", None, None, 0
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        indent = len(line) - len(line.lstrip())
        label, _, value = line.partition(":")
        value = value.strip()
        if indent == 0:
            if _SSID_LABEL.search(label) and label.strip():
                ssid, cur = clean_ssid(line.partition(":")[2]), None
            continue
        if _MAC.match(value):
            cur = {"ssid": ssid, "bssid": norm_mac(value), "band": None, "channel": None, "signal": None,
                   "util": None}
            aps.append(cur)
            sig_indent, ap_indent = None, indent
            continue
        if cur is None or indent <= ap_indent:
            continue
        m = _PCT.match(value)
        if m and cur["signal"] is None:
            cur["signal"], sig_indent = int(m.group(1)), indent
            continue
        m = _GHZ.match(value)
        if m:
            g = m.group(1)
            cur["band"] = "2.4" if g.startswith("2") else ("5" if g.startswith("5") else ("6" if g.startswith("6") else None))
            continue
        m = _UTIL.match(value)
        if m:
            cur["util"] = min(100, int(m.group(1)))
            continue
        if _INT.match(value) and cur["channel"] is None and (sig_indent is None or indent == sig_indent):
            cur["channel"] = int(value)
    return [a for a in aps if _valid(a)]


def read_scan(returncode, text):
    """(status, access points). status is "ok" or a failure kind from MESSAGES."""
    aps = parse(text)
    if aps:
        return "ok", aps
    low = (text or "").lower()
    if "ms-settings:privacy-location" in low or "location permission" in low:
        return "location_denied", []
    if "no wireless interface" in low:
        return "no_adapter", []
    has_ssid = any(l[:1].strip() and ":" in l and _SSID_LABEL.search(l.partition(":")[0]) for l in low.splitlines())
    if not has_ssid and re.search(r"(?<![\d.])0(?![\d.])", low):
        return "none_visible", []
    if returncode not in (0, None) and not has_ssid:
        return "error", []
    return "unreadable", []


def own_match(mac, ref):
    """True when `mac` is one of the radios of the device with MAC `ref`: same bytes 2-5 and the same first byte
    apart from the locally-administered bit; the last byte may differ (one radio per band or network)."""
    a, b = norm_mac(mac), norm_mac(ref)
    if not a or not b:
        return False
    x = [int(v, 16) for v in a.split("-")]
    y = [int(v, 16) for v in b.split("-")]
    return x[1:5] == y[1:5] and (x[0] | 0x02) == (y[0] | 0x02)


def weight(ap):
    """Stronger and busier neighbours count more."""
    return (ap["signal"] / 100.0) * (1 + (ap["util"] or 0) / 100.0)


def score_24(neigh, channel):
    return sum(weight(a) * (1 - abs(a["channel"] - channel) / 5.0) for a in neigh if abs(a["channel"] - channel) <= 4)


def block_of(channel):
    """The 80 MHz block (first, last channel) a 5 GHz channel belongs to, or None (e.g. 165)."""
    for lo, hi in BLOCKS_5:
        if lo <= channel <= hi:
            return (lo, hi)
    return None


def score_5(neigh, channel):
    """Every neighbour in the same 80 MHz block counts in full (Windows doesn't report their width, so they are
    assumed to use the whole block); neighbours on exactly this channel count half again."""
    same = sum(weight(a) for a in neigh if a["channel"] == channel)
    b = block_of(channel)
    if b is None:
        return same
    return sum(weight(a) for a in neigh if block_of(a["channel"]) == b) + 0.5 * same


def _avg(scans, band, own, fn, channel):
    vals = [fn([a for a in s if a["band"] == band and not own(a)], channel) for s in scans]
    return sum(vals) / len(vals) if vals else 0.0


def _band(scans, band, own, candidates, fn, order):
    latest = scans[-1] if scans else []
    neigh = [a for a in latest if a["band"] == band and not own(a)]
    mine = [a["channel"] for a in latest if a["band"] == band and own(a)]
    scores = {c: round(_avg(scans, band, own, fn, c), 4) for c in candidates}
    best = min(candidates, key=lambda c: (scores[c], order.index(c) if c in order else 99))
    current = Counter(mine).most_common(1)[0][0] if mine else None
    cur_score = None
    if current is not None:
        cur_score = scores[current] if current in scores else round(_avg(scans, band, own, fn, current), 4)
    near = (lambda c: sum(1 for a in neigh if abs(a["channel"] - c) <= 4)) if band == "2.4" else \
        (lambda c: sum(1 for a in neigh if a["channel"] == c))
    return {"candidates": list(candidates), "scores": scores, "best": best, "best_score": scores[best],
            "current": current, "current_score": cur_score,
            "no_change": current is not None and (current == best or cur_score <= scores[best] * NO_CHANGE_SLACK + 0.05),
            "neighbours": dict(Counter(a["channel"] for a in neigh)), "near_best": near(best),
            "near_current": near(current) if current is not None else None, "scans": len(scans), "best_dfs": False}


def recommend(scans, is_own):
    """Per band: crowding score of each candidate channel averaged over `scans` (lists of access points, oldest
    first), the best channel, the current channel of the user's own access points (latest scan) and whether a change
    is worth it. 6 GHz is only counted."""
    scans = [s for s in scans if s] or [[]]
    seen = [a for s in scans for a in s]
    c24 = list(CH_24) + ([13] if any(a["band"] == "2.4" and a["channel"] in (12, 13) for a in seen) else [])
    out = {"2.4": _band(scans, "2.4", is_own, c24, score_24, c24)}
    five = _band(scans, "5", is_own, CH_5_PREFERRED + CH_5_DFS, score_5, list(CH_5_PREFERRED + CH_5_DFS))
    sc = five["scores"]

    def lowest(chans):
        return min(chans, key=lambda c: (sc[c], chans.index(c)))

    def pick(pref):                     # a DFS channel only when it is clearly (30 %) less crowded
        dfs = lowest(CH_5_DFS)
        return dfs if sc[dfs] < sc[pref] * DFS_FACTOR else pref

    best = pick(lowest(CH_5_PREFERRED))
    # Some router regions don't offer 149-161: then name the best channel outside that block as well.
    second = pick(lowest((36, 40, 44, 48))) if block_of(best) == (149, 161) else None
    latest_neigh = [a for a in scans[-1] if a["band"] == "5" and not is_own(a)]

    def near(c):
        b = block_of(c)
        return sum(1 for a in latest_neigh if (block_of(a["channel"]) == b if b else a["channel"] == c))

    cur = five["current"]
    five.update(best=best, best_score=sc[best], best_dfs=best in CH_5_DFS, best_block=list(block_of(best)),
                near_best=near(best), near_current=near(cur) if cur is not None else None,
                current_block=list(block_of(cur)) if cur is not None and block_of(cur) else None,
                second=second, second_dfs=second in CH_5_DFS if second else False)
    five["no_change"] = cur is not None and (cur == best or block_of(cur) == block_of(best)
                                             or five["current_score"] <= sc[best] * NO_CHANGE_SLACK + 0.05)
    out["5"] = five
    out["6"] = {"aps": sum(1 for a in scans[-1] if a["band"] == "6")}
    return out


# ------------------------------------------------------------------ this PC's own connection (3.15.1)
_NUM = re.compile(r"^-?\d+(?:[.,]\d+)?$")
_NEG = re.compile(r"^-\d{2,3}$")


def _num(value):
    try:
        return float(str(value).replace(",", "."))
    except ValueError:
        return None


def parse_interface(text):
    """This PC's Wi-Fi connection from `netsh wlan show interfaces` (first interface only). Labels are translated in
    other Windows languages, so values are recognised by shape: the first MAC is the adapter, the second the access
    point; the first `NN%` is the signal; `N GHz` the band; a negative two- or three-digit number the RSSI; the first
    whole number after the access point is the channel (English "Channel" wins when present); the two numbers under
    labels with "Mbps"/"MBit" are the receive and transmit rates. Connected means an access point and a signal."""
    info = {"connected": False, "ssid": "", "bssid": "", "band": None, "channel": None, "signal": None, "rssi": None,
            "rx_mbps": None, "tx_mbps": None, "radio": ""}
    macs, rates, after_ap = 0, [], False
    for line in (text or "").splitlines():
        if ":" not in line or not line[:1].isspace():
            if macs and line.strip() and not line[:1].isspace():
                break                      # a second interface or the end of the first
            continue
        label, _, value = line.partition(":")
        key, value = label.strip(), value.strip()
        low = key.lower()
        if _MAC.match(value):
            macs += 1
            if macs == 2:
                info["bssid"], after_ap = norm_mac(value), True
            continue
        if low == "ssid" or (low.endswith("ssid") and "bssid" not in low):
            info["ssid"] = clean_ssid(value)
            continue
        m = _PCT.match(value)
        if m and info["signal"] is None:
            sig = int(m.group(1))
            info["signal"] = sig if 0 <= sig <= 100 else None
            continue
        m = _GHZ.match(value)
        if m:
            g = m.group(1)
            info["band"] = "2.4" if g.startswith("2") else ("5" if g.startswith("5") else ("6" if g.startswith("6") else None))
            continue
        if _NEG.match(value):
            info["rssi"] = int(value)
            continue
        if "mbps" in low or "mbit" in low:
            r = _num(value)
            if r is not None:
                rates.append(r)
            continue
        if low == "radio type" or value.lower().startswith("802.11"):
            info["radio"] = value[:16]
            continue
        if low == "channel" and _INT.match(value):
            info["channel"] = int(value)
            continue
        if after_ap and info["channel"] is None and _INT.match(value) and low not in ("link quality",):
            ch = int(value)
            if _band_of(ch) or 1 <= ch <= 233:
                info["channel"] = ch
    if len(rates) >= 1:
        info["rx_mbps"] = rates[0]
    if len(rates) >= 2:
        info["tx_mbps"] = rates[1]
    if info["band"] is None and info["channel"]:
        info["band"] = _band_of(info["channel"])
    info["connected"] = bool(info["bssid"] and info["signal"] is not None)
    if not info["connected"]:
        for k in ("signal", "rssi", "channel", "band", "rx_mbps", "tx_mbps"):
            info[k] = None
    return info


def read_interface(returncode, text):
    """(status, info): ok, not_connected or no_adapter."""
    info = parse_interface(text)
    if info["connected"]:
        return "ok", info
    has_adapter = any(_MAC.match(l.partition(":")[2].strip()) for l in (text or "").splitlines() if ":" in l)
    if "no wireless interface" in (text or "").lower() or not has_adapter:
        return "no_adapter", info
    return "not_connected", info
