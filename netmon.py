#!/usr/bin/env python3
"""
NetMon core - home network monitor for a TP-Link Archer VR600 v3 (and similar TP-Link routers).

Normally started through the app (NetMon.pyw / the desktop shortcut).
Command line, for troubleshooting:
  py netmon.py probe     check the router + UPnP + PC counters and print what's available
  py netmon.py demo      run the dashboard in a browser with fake data
"""
import collections
import concurrent.futures
import html
import importlib
import json
import os
import random
import re
import shutil
import socket
import sys
import threading
import time
import traceback
import urllib.request
import xml.etree.ElementTree as ET

import drivers
import wifiscan
from datetime import datetime
from pathlib import Path
from http.server import ThreadingHTTPServer
from urllib.parse import urljoin, urlparse
import netstore
import netprobe
import webapi
from netstore import APP_DIR, DATA_DIR, DB, DB_PATH, log, norm_mac, now, redact
from netprobe import is_private_host, lan_ip
from presence import PresenceMixin, mesh_match, router_ip

VERSION = "3.16.3"
DEVELOPER = "MHosni"                                 # shown as "Developed by MHosni" (3.14.0)

DASHBOARD_PATH = os.path.join(APP_DIR, "dashboard.html")
EXPORT_DIR = Path.home() / "Downloads"           # where the activity log is exported (3.10.0)


def is_random_mac(mac):
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except Exception:
        return False


def ext_standin_of(node_mac, mac):
    """True if `mac` is the stand-in MAC a TP-Link range extender (MAC translation, e.g. RE200) shows the router
    for one of its clients: locally administered, first byte = the extender's 4th byte (lowest two bits ignored),
    2nd-3rd bytes = the extender's 5th-6th bytes; the last three bytes are the client's own (3.9.1)."""
    try:
        a = [int(x, 16) for x in norm_mac(node_mac).split("-")]
        b = [int(x, 16) for x in norm_mac(mac).split("-")]
    except (ValueError, AttributeError):
        return False
    if len(a) != 6 or len(b) != 6:
        return False
    return bool(b[0] & 0x02) and (b[0] & ~0x03) == (a[3] & ~0x03) and b[1] == a[4] and b[2] == a[5]


def to_int(v):
    try:
        return int(float(v))
    except Exception:
        return None


def midnight_ts():
    return datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def month_start_ts():
    return datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()


def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def apply_auto_router(cfg):
    """While router_host_auto is on and no router password is saved, use the default gateway as the router address
    if it is a home-network address. Once a password is saved the address never moves on its own, so a laptop on
    another network never sends it to a different router. Returns True if the address changed (3.14.1)."""
    if not cfg.get("router_host_auto") or netstore.get_secret("router"):
        return False
    try:
        gw = netprobe.GATEWAY_FINDER()
    except Exception as e:
        log(f"Default gateway lookup failed: {e}")
        return False
    ip = lan_ip(gw) if gw else None
    if not ip:
        return False
    host = f"http://{ip}"
    if host == cfg.get("router_host", "").rstrip("/"):
        return False
    cfg["router_host"] = host
    log(f"Router address found automatically: {ip}")
    return True


OUI_PATH = os.path.join(DATA_DIR, "oui.txt")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
_oui = None
_oui_lock = threading.Lock()


def parse_oui(text):
    out = {}
    for m in re.finditer(r"(?m)^\s*([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s+(.+?)\s*$", text):
        out[m.group(1).upper()] = m.group(2).strip()
    return out


def load_oui():
    global _oui
    with _oui_lock:
        if _oui is None and os.path.exists(OUI_PATH):
            try:
                with open(OUI_PATH, encoding="utf-8", errors="ignore") as f:
                    _oui = parse_oui(f.read())
            except OSError:
                _oui = {}
        return _oui or {}


def refresh_oui():
    global _oui
    try:
        if os.path.exists(OUI_PATH) and now() - os.path.getmtime(OUI_PATH) < 120 * 86400:
            load_oui()
            return
        req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0 NetMon"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read().decode("utf-8", errors="ignore")
        table = parse_oui(data)
        if len(table) > 1000:
            tmp = OUI_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(data)
            os.replace(tmp, OUI_PATH)
            with _oui_lock:
                _oui = table
            log(f"Device maker list updated ({len(table)} makers)")
    except Exception as e:
        log(f"Couldn't download the device maker list (will retry next start): {e}")
        load_oui()


def vendor_of(mac):
    mac = norm_mac(mac)
    if is_random_mac(mac):
        return "Private address (no maker info)"
    return load_oui().get(mac[:8], "")

# ------------------------------------------------------------ friendly errors


def friendly_error(e, cfg):
    t = f"{type(e).__name__}: {e}"
    low = t.lower()
    host = router_ip(cfg)
    if isinstance(e, ModuleNotFoundError) or "no module named" in low:
        return ("missing", "A part of NetMon is missing. Run Install.bat again.", 0)
    m = re.search(r"forbid time:\s*(\d+)", low)
    forbid = int(m.group(1)) if m else 0
    if "password" in low or "forbid" in low or "unauthori" in low or "auth" in low and "fail" in low:
        if forbid > 0:
            return ("auth", f"The router rejected the login and has blocked logins for {forbid} seconds "
                            f"after too many tries. Wait, then check the password in Settings.", forbid)
        return ("auth", f"The router rejected the username or password. In Settings, use the router's own local "
                        f"admin login (the one for {host}) - for TP-Link, not your TP-Link ID.", 0)
    if any(k in low for k in ("connection", "timed out", "timeout", "max retries", "unreachable",
                              "refused", "no route", "name or service")):
        return ("unreachable", f"Can't reach the router at {host}. Check that this PC is connected to your "
                               f"home network and the router address in Settings is right.", 0)
    if "already" in low and ("login" in low or "session" in low or "user" in low):
        return ("busy", "Someone is logged in to the router's web page. Log out there; NetMon will retry.", 0)
    return ("other", f"Router error: {t}", 0)

# ------------------------------------------------------------------ database

WANCIC = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"


UPNP_MAX_BYTES = 1_000_000


def upnp_url_ok(url):
    """UPnP addresses come from any device on the LAN (SSDP replies and the XML they point to): only http(s) to a
    home-network IP literal is fetched, never a local file, the internet, this PC's own ports or a name (3.14.1)."""
    try:
        u = urlparse(str(url or ""))
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            return False
        return lan_ip(u.hostname) is not None
    except ValueError:
        return False


class _UpnpRedirects(urllib.request.HTTPRedirectHandler):
    """A device could announce a home-network address and then redirect elsewhere: check every hop (3.16.3)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not upnp_url_ok(newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to an address outside the home network refused",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def upnp_open(req, timeout=4):
    """Open a UPnP address that passed upnp_url_ok; redirects must pass it too."""
    return urllib.request.build_opener(_UpnpRedirects).open(req, timeout=timeout)


def find_service_url(xml, location, kinds):
    """The control address of the first service whose type contains one of `kinds` in a UPnP description, as
    (url, service type); (None, None) when there is none or it isn't a home-network http address."""
    root = ET.fromstring(xml)  # nosec B314 - size-capped; Python's expat limits entity expansion
    base = location
    for el in root.iter():
        if el.tag.endswith("URLBase") and el.text:
            base = el.text.strip()
    for svc in root.iter():
        if not svc.tag.endswith("service"):
            continue
        st = ctl = None
        for c in svc:
            if c.tag.endswith("serviceType"):
                st = (c.text or "").strip()
            elif c.tag.endswith("controlURL"):
                ctl = (c.text or "").strip()
        if st and ctl and any(k in st for k in kinds):
            url = urljoin(base, ctl)
            return (url, st) if upnp_url_ok(url) else (None, None)
    return None, None


PORTS_MAX = 64                   # read at most this many port mappings
PORTS_EVERY = 600                # check the router's port mappings every 10 minutes
PORTS_MANUAL_GAP = 10            # at most one "Check now" every 10 seconds
RISKY_PORTS = {21: "FTP file transfer (sends passwords unencrypted)", 22: "SSH remote login",
               23: "Telnet remote login (unencrypted)", 135: "Windows remote procedure calls",
               139: "Windows file sharing", 445: "Windows file sharing", 1433: "SQL Server database",
               3306: "MySQL database", 3389: "Remote Desktop", 5900: "VNC remote screen"}


def parse_port_mapping(text):
    """One GetGenericPortMappingEntry reply as a dict, or None when it isn't one."""
    def f(name):
        m = re.search(rf"<{name}>(.*?)</{name}>", text or "", re.S)
        return html.unescape(m.group(1).strip()) if m else None
    ext, client = to_int(f("NewExternalPort")), f("NewInternalClient")
    if ext is None or not client:
        return None
    return {"proto": (f("NewProtocol") or "").upper()[:4], "ext_port": ext, "int_client": client[:64],
            "int_port": to_int(f("NewInternalPort")), "desc": clean_text(f("NewPortMappingDescription") or "", 80),
            "enabled": (f("NewEnabled") or "1") not in ("0", "false"), "remote": (f("NewRemoteHost") or "")[:64]}


def port_risk(m, router):
    """Why a port mapping is risky, or None."""
    if m.get("int_client") == router:
        return "Opens the router itself to the internet (its admin page or another service)"
    return RISKY_PORTS.get(m.get("int_port")) or RISKY_PORTS.get(m.get("ext_port"))


class UPnPWan:
    def __init__(self, router_host):
        self.router_host = router_host
        self.control_url = None
        self.service_type = WANCIC
        self.last_error = None

    def _ssdp(self, timeout=2.5):
        found = []
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
               "ST: {st}\r\n\r\n")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.settimeout(0.5)
            local = netprobe.local_ip_towards(self.router_host)
            if local:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
                except OSError:
                    pass
            for st in ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", WANCIC, "upnp:rootdevice"):
                sock.sendto(msg.format(st=st).encode(), ("239.255.255.250", 1900))
            end = time.time() + timeout
            while time.time() < end:
                try:
                    data, addr = sock.recvfrom(65507)
                except socket.timeout:
                    continue
                m = re.search(rb"(?im)^location:\s*(\S+)", data)
                if m:
                    loc = m.group(1).decode(errors="ignore")
                    if loc not in found:
                        found.append((loc, addr[0]))
        except OSError as e:
            self.last_error = f"SSDP: {e}"
        finally:
            sock.close()
        # prefer replies from the router itself
        found.sort(key=lambda x: x[1] != self.router_host)
        return [loc for loc, _ in found]

    def _find_control(self, location, kinds=("WANCommonInterfaceConfig",)):
        if not upnp_url_ok(location):
            raise ValueError("not a home-network http address")
        with upnp_open(location) as r:  # checked by upnp_url_ok
            xml = r.read(UPNP_MAX_BYTES)
        return find_service_url(xml, location, kinds)

    def _locations(self):
        guesses = [f"http://{self.router_host}:{p}{path}" for p, path in
                   ((1900, "/igd.xml"), (1900, "/rootDesc.xml"), (5000, "/rootDesc.xml"),
                    (49152, "/description.xml"), (37215, "/upnpdev/igd.xml"))]
        return self._ssdp() + guesses

    def discover(self):
        for loc in self._locations():
            try:
                url, st = self._find_control(loc)
                if url:
                    self.control_url, self.service_type = url, st
                    log(f"UPnP internet counters found at {url}")
                    return True
            except Exception as e:
                self.last_error = f"{loc}: {e}"
        return False

    def _soap(self, action, field):
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:{action} xmlns:u="{self.service_type}"/></s:Body></s:Envelope>').encode()
        req = urllib.request.Request(self.control_url, data=body, method="POST", headers={
            "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{self.service_type}#{action}"'})
        with upnp_open(req) as r:  # control_url passed upnp_url_ok
            text = r.read(UPNP_MAX_BYTES).decode(errors="ignore")
        m = re.search(rf"<{field}>\s*(\d+)\s*</{field}>", text)
        if not m:
            raise ValueError(f"no {field} in reply")
        return int(m.group(1))

    # --- port mappings (3.15.0): read only; NetMon never adds or removes one ---
    conn_url = conn_type = None

    def _soap_call(self, action, args):
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:{action} xmlns:u="{self.conn_type}">' +
                "".join(f"<{k}>{int(v)}</{k}>" for k, v in args.items()) +
                f'</u:{action}></s:Body></s:Envelope>').encode()
        req = urllib.request.Request(self.conn_url, data=body, method="POST", headers={
            "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{self.conn_type}#{action}"'})
        with upnp_open(req) as r:  # conn_url passed upnp_url_ok
            return r.read(UPNP_MAX_BYTES).decode(errors="ignore")

    def port_mappings(self):
        """The router's UPnP port mappings, or None when its connection service can't be found."""
        if not self.conn_url:
            for loc in self._locations():
                try:
                    url, st = self._find_control(loc, ("WANIPConnection", "WANPPPConnection"))
                except Exception as e:
                    self.last_error = f"{loc}: {e}"
                    continue
                if url:
                    self.conn_url, self.conn_type = url, st
                    break
            else:
                return None
        out = []
        for i in range(PORTS_MAX):
            try:
                m = parse_port_mapping(self._soap_call("GetGenericPortMappingEntry", {"NewPortMappingIndex": i}))
            except Exception:
                break                  # the router answers an error after the last entry
            if m is None:
                break
            out.append(m)
        return out

    def read(self):
        """Returns (total_bytes_received, total_bytes_sent) or None."""
        if not self.control_url and not self.discover():
            return None
        try:
            return (self._soap("GetTotalBytesReceived", "NewTotalBytesReceived"),
                    self._soap("GetTotalBytesSent", "NewTotalBytesSent"))
        except Exception as e:
            self.last_error = str(e)
            self.control_url = None  # rediscover next time
            return None


def counter_delta(cur, prev):
    """Delta of an ever-increasing counter, handling 32-bit wrap-around and resets."""
    if prev is None or cur is None:
        return None
    if cur >= prev:
        return cur - prev
    if prev > 2 ** 31 and prev < 2 ** 32:  # 32-bit counter wrapped (UPnP counters wrap at 4 GB)
        return cur + 2 ** 32 - prev
    return cur  # counter reset (router reboot)

# ------------------------------------------------------- this PC's counters


class PCCounter:
    def __init__(self):
        try:
            import psutil
            self.psutil = psutil
        except Exception:
            self.psutil = None

    def read(self):
        if not self.psutil:
            return None
        tot_rx = tot_tx = 0
        for name, c in self.psutil.net_io_counters(pernic=True).items():
            if "loopback" in name.lower() or name.lower().startswith("lo"):
                continue
            tot_rx += c.bytes_recv
            tot_tx += c.bytes_sent
        return tot_rx, tot_tx

# ------------------------------------------------------------- router access


def _find_actitem():
    for mod in ("tplinkrouterc6u.client.mr", "tplinkrouterc6u.common.helper",
                "tplinkrouterc6u.common.package", "tplinkrouterc6u"):
        try:
            m = importlib.import_module(mod)
        except Exception:
            continue
        if hasattr(m, "ActItem"):
            return m.ActItem
        for cls in ("TPLinkMRClient", "TPLinkMRClientBase"):
            c = getattr(m, cls, None)
            if c is not None and hasattr(c, "ActItem"):
                return c.ActItem
    return None


def _find_dicts_with(obj, key, out=None, depth=0):
    if out is None:
        out = []
    if depth > 8:
        return out
    if isinstance(obj, dict):
        if key in obj:
            out.append(obj)
        for v in obj.values():
            _find_dicts_with(v, key, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _find_dicts_with(v, key, out, depth + 1)
    return out


class RouterReader:
    """TP-Link / Mercusys driver (tplinkrouterc6u)."""
    key, label = "tplink", "TP-Link / Mercusys"
    needs_login, can_reboot = True, True
    can_block = True              # block/unblock (3.10.0): the library where it can, else the MR/VR Access Control
    line = None                   # DSL line from the MR/VR family (3.12.0), None when not reported
    mesh_signal = None            # {MAC: dBm} from the router's client list, where the library reports it (3.15.0)
    block_experimental = False    # True once the client turns out to be the MR/VR family (e.g. Archer VR600)
    health = None

    def __init__(self, cfg, password):
        self.cfg, self.password = cfg, password
        self.client_cls_name = None
        self.stats_note = None

    def _acl(self, fn):
        client = self._make_client()
        self.block_experimental = not hasattr(client, "block_device")
        client.authorize()
        try:
            return fn(client)
        finally:
            try:
                client.logout()
            except Exception:
                pass

    @staticmethod
    def _lib_acl_ok(client):
        get = getattr(client, "get_access_control", None)
        if get is None:
            return
        st = get()
        if not getattr(st, "enable", False) or getattr(st, "mode", "blacklist") != "blacklist":
            raise RuntimeError("Access Control is off or in whitelist mode on the router. Turn on Access Control in "
                               "Blacklist mode once on the router's page (Advanced → Security → Access Control).")

    def block(self, mac, name=""):
        def go(c):
            if hasattr(c, "block_device"):
                self._lib_acl_ok(c)
                return c.block_device(norm_mac(mac), name)
            if hasattr(c, "req_act"):
                return drivers.mr_block(c, mac, name)
            raise RuntimeError("This router model can't block devices from NetMon.")
        return self._acl(go)

    def unblock(self, mac):
        def go(c):
            if hasattr(c, "unblock_device"):
                return c.unblock_device(norm_mac(mac))
            if hasattr(c, "req_act"):
                return drivers.mr_unblock(c, mac)
            raise RuntimeError("This router model can't block devices from NetMon.")
        return self._acl(go)

    def blocked(self):
        def go(c):
            if hasattr(c, "get_blocked_devices"):
                return [{"mac": norm_mac(getattr(d, "macaddr", None) or getattr(d, "mac", "")),
                         "name": str(getattr(d, "hostname", "") or "")} for d in c.get_blocked_devices() or []]
            if hasattr(c, "req_act"):
                return [{"mac": r["mac"], "name": r["name"]} for r in drivers.mr_blocked(c)]
            return []
        return self._acl(go)

    def _make_client(self):
        lib = importlib.import_module("tplinkrouterc6u")
        host = self.cfg["router_host"]
        user = self.cfg.get("router_username") or "admin"
        name = self.cfg.get("router_client", "auto")
        if name and name != "auto" and hasattr(lib, name):
            cls = getattr(lib, name)
            try:
                client = cls(host, self.password, user)
            except TypeError:
                client = cls(host, self.password)
        else:
            client = lib.TplinkRouterProvider.get_client(host, self.password)
        self.client_cls_name = type(client).__name__
        return client

    def read(self):
        client = self._make_client()
        self.block_experimental = not hasattr(client, "block_device")
        self.line = None
        client.authorize()
        try:
            status = client.get_status()
            if self.block_experimental and hasattr(client, "req_act"):
                try:
                    self.line = drivers.mr_dsl(client)   # VDSL line (3.12.0, read-only, experimental)
                except Exception:
                    self.line = None
            # tplinkrouterc6u reports cpu_usage / mem_usage as fractions between 0 and 1 (None if the model doesn't)
            self.health = {"cpu": drivers.to_pct(getattr(status, "cpu_usage", None), fraction=True),
                           "mem": drivers.to_pct(getattr(status, "mem_usage", None), fraction=True)}
            stats = self._read_stat_entries(client)
        finally:
            try:
                client.logout()
            except Exception:
                pass
        devices, signals = [], {}
        for d in getattr(status, "devices", None) or []:
            mac = norm_mac(getattr(d, "macaddr", None) or getattr(d, "macaddress", None))
            if not mac:
                continue
            conn = getattr(d, "type", "")
            conn = getattr(conn, "name", None) or str(conn or "")
            sig = to_int(getattr(d, "signal", None))      # dBm where the library reports it (3.15.0)
            sig = sig if sig is not None and -120 <= sig < 0 else None
            if sig is not None:
                signals[mac] = sig
            ps, pr = to_int(getattr(d, "packets_sent", None)), to_int(getattr(d, "packets_received", None))
            packets = (ps or 0) + (pr or 0) if (ps is not None or pr is not None) else None   # 3.15.1 (VR600: Wi-Fi only)
            devices.append({"mac": mac,
                            "ip": str(getattr(d, "ipaddr", None) or getattr(d, "ipaddress", "") or ""),
                            "hostname": str(getattr(d, "hostname", "") or ""),
                            "conn": conn, "active": bool(getattr(d, "active", True)), "signal": sig,
                            "packets": packets})
        self.mesh_signal = signals      # the monitor keeps only the extenders' entries (_mesh_signals)
        return devices, stats

    def reboot(self):
        client = self._make_client()
        client.authorize()
        client.reboot()  # the router drops the connection while restarting; no logout needed

    def _read_stat_entries(self, client):
        ActItem = _find_actitem()
        if ActItem is None or not hasattr(client, "req_act"):
            self.stats_note = "router library has no raw request support"
            return None
        try:
            res = client.req_act([ActItem(ActItem.GL, "STAT_ENTRY")])
        except Exception as e:
            self.stats_note = f"router refused statistics request: {e}"
            return None
        out = {}
        for r in _find_dicts_with(res, "totalBytes"):
            key = norm_mac(r.get("macAddress")) if r.get("macAddress") else str(r.get("ipAddress", ""))
            b = to_int(r.get("totalBytes"))
            if key and b is not None:
                out[key] = {"bytes": b, "ip": str(r.get("ipAddress", ""))}
        self.stats_note = None if out else "router returned no per-device statistics (feature off or unsupported)"
        return out or None


def restart_extender(ip, password, username="admin"):
    """Sign in to a TP-Link extender's own web interface and restart it. Raises on failure."""
    lib = importlib.import_module("tplinkrouterc6u")
    client = lib.TplinkRouterProvider.get_client(f"http://{ip}", password)
    client.authorize()
    if not hasattr(client, "reboot"):
        raise RuntimeError("this extender model can't be restarted remotely")
    client.reboot()
    return type(client).__name__


DRIVER_CLASSES = {"tplink": RouterReader, "asus": drivers.AsusDriver, "mikrotik": drivers.MikroTikDriver,
                  "huawei": drivers.HuaweiDriver, "huawei_hg": drivers.HuaweiHgDriver, "zte": drivers.ZteDriver}


def local_macs():
    """MAC addresses of this PC's own network adapters (never blocked)."""
    try:
        import psutil
        return {norm_mac(a.address) for addrs in psutil.net_if_addrs().values() for a in addrs
                if a.family == getattr(psutil, "AF_LINK", -1) and a.address}
    except Exception:
        return set()


def detect_router(cfg):
    """Look at what the router reveals WITHOUT logging in, and suggest a driver."""
    host = router_ip(cfg)
    base = cfg["router_host"].rstrip("/")
    info = {}

    def fetch(url, limit=200_000, opener=None):
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 NetMon"})
        with (opener or urllib.request.urlopen)(req, timeout=4) as r:
            return r.read(limit).decode("utf-8", "ignore"), dict(r.headers)
    try:
        w = UPnPWan(host)
        for loc in w._ssdp(timeout=2):
            if urlparse(loc).hostname == host:
                text, _ = fetch(loc, opener=upnp_open)
                info["upnp"] = " ".join(re.findall(r"<(?:manufacturer|modelName|modelNumber|friendlyName|modelDescription)>"
                                                   r"([^<]{1,80})<", text))
                break
    except Exception:
        pass
    try:
        text, headers = fetch(base + "/")
        m = re.search(r"<title>([^<]{0,120})</title>", text, re.I)
        info["title"] = (m.group(1) if m else "") + " " + " ".join(re.findall(r"(?:ZXHN|HG|Archer|RT-|GT-|TUF-|DG|B\d{3})[\w-]{2,12}", text)[:5])
        info["server"] = headers.get("Server", "")
        info["hg"] = drivers.hg_csrf(text) is not None      # Huawei HG/DG web interface (DG8045, HG633, ...)
    except Exception:
        pass
    try:
        text, _ = fetch(base + "/goform/goform_get_cmd_process?isTest=false&cmd=LD", 2000)
        info["goform"] = text.strip().startswith("{")
    except Exception:
        pass
    try:
        text, _ = fetch(base + "/api/webserver/SesTokInfo", 2000)
        info["hilink"] = "<SesInfo>" in text or "<TokInfo>" in text
    except Exception:
        pass
    info["api8728"] = netprobe.port_open(host, 8728, 0.6)
    mac = None
    try:
        if os.name == "nt":
            mac = drivers._sendarp(host)
        else:
            mac = netprobe.arp_table().get(host)
    except Exception:
        pass
    info["vendor"] = vendor_of(mac) if mac else ""
    res = drivers.classify(info)
    res["model"] = (info.get("upnp") or info.get("title") or "").strip()[:80]
    res["label"] = drivers.DRIVER_INFO[res["type"]]["label"]
    return res


class FakeRouter:
    DEVICES = [
        ("7C-E9-13-3D-11-A1", "192.168.0.102", "Anker"),
        ("7C-2A-CA-6A-0F-44", "192.168.0.106", "Kids-iPad"),
        ("5C-96-66-2E-B7-19", "192.168.0.122", "Unknown"),
        ("F4-14-BF-71-4D-AE", "192.168.0.110", "Washing-Machine"),
        ("A8-51-AB-58-C3-93", "192.168.0.111", "Living-Room"),
        ("30-56-0F-19-E2-9D", "192.168.0.126", "Unknown"),
        ("32-4C-6B-5B-27-C8", "192.168.0.113", "Study-PC"),
        ("2C-2B-F9-A4-06-70", "192.168.0.115", "Front-Camera"),
    ]
    client_cls_name = "FakeRouter"
    stats_note = None                               # demo: fake per-device counters (3.15.0)
    can_block, block_experimental = True, False     # demo: blocking is simulated in memory
    mesh_signal = {"32-60-F9-5E-71-0A": -54, "DA-07-B6-33-4C-6A": -71}   # extender link signal (dBm), demo only

    def __init__(self):
        self.tick = 0
        self.health = None
        self._cpu, self._mem = 18.0, 54.0
        self._blocked = {}

    def block(self, mac, name=""):
        self._blocked[norm_mac(mac)] = str(name or "")

    def unblock(self, mac):
        self._blocked.pop(norm_mac(mac), None)

    def blocked(self):
        return [{"mac": m, "name": n} for m, n in self._blocked.items()]

    def read(self):
        self.tick += 1
        self._cpu = max(3, min(99, self._cpu + random.uniform(-6, 6) + (40 if self.tick % 23 == 0 else 0) * 0.5))
        self._mem = max(30, min(92, self._mem + random.uniform(-1.5, 1.5)))
        self.health = {"cpu": round(self._cpu, 1), "mem": round(self._mem, 1)}
        slow = (self.tick // 40) % 2 == 1                      # a resync to a lower speed every 40 reads
        self._crc = getattr(self, "_crc", 120) + random.randint(0, 3)
        self.line = {"status": "Up", "modulation": "VDSL2 17a",
                     "down_kbps": (44_210 if slow else 52_340) + random.randint(-15, 15), "up_kbps": 9_870,
                     "down_max_kbps": 61_500, "up_max_kbps": 12_100,
                     "down_snr_db": round((5.8 if slow else 8.6) + random.uniform(-0.2, 0.2), 1), "up_snr_db": 7.9,
                     "down_atten_db": 14.5, "up_atten_db": 9.1, "crc_down": self._crc, "crc_up": 18,
                     "fec_down": 5_310, "fec_up": 42}
        devs = []
        for mac, ip, host in self.DEVICES:
            if host == "Kids-iPad" and (self.tick // 6) % 2:
                continue
            devs.append({"mac": mac, "ip": ip, "hostname": host, "conn": "WIFI", "active": True})
        devs += [{"mac": "32-60-F9-5E-71-0A", "ip": "0.0.0.0", "hostname": "", "conn": "HOST_2G", "active": True},
                 {"mac": "32-70-F9-5E-71-0A", "ip": "192.168.0.112", "hostname": "", "conn": "GUEST_5G", "active": True},
                 {"mac": "32-60-F9-5E-C4-82", "ip": "0.0.0.0", "hostname": "", "conn": "HOST_2G", "active": True},
                 {"mac": "34-60-F9-5E-C4-82", "ip": "192.168.0.120", "hostname": "RE450", "conn": "HOST_5G",
                  "active": True}]   # listed under its own MAC: offered as "Use this address" (3.7.1)
        if (self.tick // 4) % 3:  # RE200 drops out now and then
            devs.append({"mac": "DA-07-B6-33-4C-6A", "ip": "0.0.0.0", "hostname": "", "conn": "HOST_2G", "active": True})
        if self.tick >= 8:
            devs.append({"mac": "DA-11-22-33-44-55", "ip": "192.168.0.150", "hostname": "", "conn": "HOST_5G",
                         "active": True})
        # per-device byte counters (3.15.0): each device has its own typical rate, so the usage ranking is stable
        if not hasattr(self, "_bytes"):
            self._bytes = {}
        stats = {}
        for i, d in enumerate(devs):
            if not d["ip"] or d["ip"] == "0.0.0.0":
                continue
            per_poll = int((i * 7 % 11 + 1) * 1.8e6 * random.uniform(0.5, 1.5))
            self._bytes[d["mac"]] = self._bytes.get(d["mac"], 50_000_000 * (i + 1)) + per_poll
            stats[d["mac"]] = {"bytes": self._bytes[d["mac"]], "ip": d["ip"]}
            if not hasattr(self, "_pk"):
                self._pk = {}
            self._pk[d["mac"]] = self._pk.get(d["mac"], 10_000 * (i + 1)) + per_poll // (300 * (i + 1) ** 2)   # 3.15.1 packets: busy, active and quiet
            d["packets"] = self._pk[d["mac"]]
        return devs, stats


class FakeExtenderProbe:
    """Demo stand-in for probe_extender: never touches the network. By address: .201 steady, .202 slow,
    .203 drops for a few checks now and then."""

    def __init__(self):
        self.n = {}

    def __call__(self, ip, timeout=2.0):
        k = self.n[ip] = self.n.get(ip, 0) + 1
        kind = int(str(ip).rsplit(".", 1)[-1]) % 3
        if kind == 0:
            return round(random.uniform(2, 6), 1)
        if kind == 1:
            return round(random.uniform(40, 120), 1)
        return None if k % 12 in (5, 6, 7) else round(random.uniform(3, 9), 1)


OFFLINE_AFTER = 240       # seconds without a sighting before a device counts as offline (3.16.2)
EXT_READ_EVERY = 120      # seconds between sign-ins to one extender (they allow one admin session)


def read_extender_clients(ip, password, timeout=10):
    """Sign in to a TP-Link extender at its confirmed address, read its client list, sign out (3.10.0).
    Extenders with TP-Link's "su" web interface (RE450) use NetMon's own client (3.13.0); others the library."""
    http = drivers.SU_HTTP()
    page = http.get(f"http://{ip}/", headers={"Referer": f"http://{ip}/"}, timeout=timeout)
    if drivers.is_su_page(getattr(page, "text", "") or ""):
        out = []
        for c in drivers.SuExtender(ip, password, timeout=timeout, http=http).read():
            mac = norm_mac(c.get("mac"))
            if str(c.get("online", "")) == "0" or not valid_mac(mac):
                continue
            kind = str(c.get("type", ""))
            out.append({"mac": mac, "ip": str(c.get("ip") or ""), "hostname": str(c.get("name") or ""),
                        "conn": "WIRED" if kind == "0" else "HOST_2G" if kind == "1" else "HOST_5G",
                        "active": True})
        return out
    lib = importlib.import_module("tplinkrouterc6u")
    client = lib.TplinkRouterProvider.get_client(f"http://{ip}", password, timeout=timeout)
    client.authorize()
    try:
        status = client.get_status()
    finally:
        try:
            client.logout()
        except Exception:
            pass
    out = []
    for d in getattr(status, "devices", None) or []:
        mac = norm_mac(getattr(d, "macaddr", None) or getattr(d, "macaddress", None))
        if not mac:
            continue
        conn = getattr(d, "type", "")
        out.append({"mac": mac, "ip": str(getattr(d, "ipaddr", None) or getattr(d, "ipaddress", "") or ""),
                    "hostname": str(getattr(d, "hostname", "") or ""),
                    "conn": getattr(conn, "name", None) or str(conn or ""), "active": bool(getattr(d, "active", True))})
    return out


EXT_READER = read_extender_clients   # tests replace this hook


class FakeExtenderReader:
    """Demo stand-in for read_extender_clients: a few made-up clients per extender, no network."""

    def __call__(self, ip, password, timeout=10):
        last = int(str(ip).rsplit(".", 1)[-1]) % 250
        mac, dip, host = FakeRouter.DEVICES[last % len(FakeRouter.DEVICES)]     # one device the router also lists
        return [{"mac": mac, "ip": dip, "hostname": host, "conn": "HOST_2G", "active": True}] +                [{"mac": f"02-DE-00-00-{last:02X}-{k:02X}", "ip": f"192.168.0.{160 + (last * 3 + k) % 60}",
                 "hostname": f"demo-client-{last}-{k}", "conn": "HOST_5G", "active": True} for k in range(1, 3)]


class FakeWan:
    def __init__(self):
        self.rx, self.tx = 2 ** 32 - 300_000_000, 50_000_000  # starts near wrap to exercise it
        self.last_error = None
        self.control_url = "demo"

    def port_mappings(self):
        return [{"proto": "UDP", "ext_port": 3074, "int_client": "192.168.0.108", "int_port": 3074,
                 "desc": "Xbox Live", "enabled": True, "remote": ""},
                {"proto": "TCP", "ext_port": 51413, "int_client": "192.168.0.113", "int_port": 51413,
                 "desc": "Transmission", "enabled": True, "remote": ""},
                {"proto": "TCP", "ext_port": 3389, "int_client": "192.168.0.113", "int_port": 3389,
                 "desc": "Remote Desktop", "enabled": True, "remote": ""}]

    def read(self):
        self.rx = (self.rx + int(random.uniform(2e6, 4e7))) % 2 ** 32
        self.tx = (self.tx + int(random.uniform(2e5, 4e6))) % 2 ** 32
        return self.rx, self.tx

# --------------------------------------------------------------- connectivity

# ------------------------------------------------- LAN scan (finds extender IPs)

WIFI_AUTO_EVERY = 1800                      # automatic Wi-Fi scan every 30 minutes (when turned on)
WIFI_MANUAL_GAP = 10                        # at most one manual scan every 10 seconds
WIFI_WINDOW = 24 * 3600                     # the recommendation averages the scans of the last 24 hours
DEMO_ROUTER_MAC = "50-C7-BF-12-34-56"


def signal_band(dbm):
    """Quality band for an extender's link signal in dBm (None when the router doesn't report it)."""
    if dbm is None:
        return None
    return "good" if dbm >= -60 else ("fair" if dbm >= -70 else "weak")


class Monitor(PresenceMixin):
    def __init__(self, cfg, db, demo=False):
        self.cfg, self.db, self.demo = cfg, db, demo
        self.notify = lambda title, msg: None   # replaced by the app (Windows notifications)
        self.on_show = lambda: None             # replaced by the app (bring the window to the front)
        self.guard = None
        self.wan = FakeWan() if demo else UPnPWan(router_ip(cfg))
        self.pc = PCCounter()
        self.router = FakeRouter() if demo else None
        self.universal = drivers.UniversalDriver(cfg, local_ip_fn=lambda: netprobe.local_ip_towards(router_ip(self.cfg)))
        self.detected = db.kv_get("detected_router")
        if not cfg.get("mesh_nodes") and not demo:
            # Upgrading from a version that had the extenders built in: rebuild the list from their history
            known = list((db.kv_get("mesh_state", {}) or {}).keys())
            if known:
                cfg["mesh_nodes"] = [{"mac": m, "model": "Extender", "name": f"Extender ({m[-5:].replace('-', ':')})"}
                                     for m in known]
                netstore.save_config(cfg)
        self.blocked_until = 0
        self.auth_failed = False
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.fail_internet = 0
        self.internet_down_since = db.kv_get("internet_down_since")
        self.router_down = False
        self.last_wan = None
        self.pending = (0, 0)
        self.mesh_scan = {}
        self.presence = {"ts": 0, "table": {}}   # last ARP check: {ip: mac} that answered (3.16.1)
        self.presence_full = (0, {})             # (time, table) of the last whole-range check
        self.presence_lock = threading.Lock()    # one ARP check at a time
        self.refresh_last = 0                    # last use of the Devices tab's Refresh button (3.16.2)
        self.scan_only = set()                   # MACs online only because of the ARP check (for the log)
        self.health_alert = {}
        self.ext_health = {}         # extender health status per extender MAC (in memory only)
        self.ext_clients = {}        # extender MAC -> last client-list reading (3.10.0, in memory only)
        self.router_lock = threading.Lock()      # one router session at a time: reading vs block/unblock
        self.wifi_lock = threading.Lock()        # one Wi-Fi scan at a time
        self._pc_wifi = (0, None)                # (time, view) of this PC's Wi-Fi, cached for PC_WIFI_TTL (3.15.1)
        self.dev_pps = {}                        # mac -> (packets per second over the last poll, time) (3.15.1)
        self.last_packets = {}                   # mac -> (packet counter, time)
        self.ports_lock = threading.Lock()       # one port-mapping read at a time (3.15.0)
        self.ports_last_manual = 0
        self.wifi_demo = demo
        self.wifi_last_manual = 0.0
        self.wifi_last_auto = 0.0
        self.wifi_router_mac = DEMO_ROUTER_MAC if demo else ""
        self.ext_probe = FakeExtenderProbe() if demo else None   # demo never checks a real address
        self.live = collections.deque(maxlen=450)  # 15 min at 2 s
        self.live_lock = threading.Lock()
        self.last_pc = None
        self.last_counters = db.kv_get("last_counters", {})
        self.dev_rate = {}            # mac -> (bytes per second over the last poll, time) (3.15.0)
        self.counters_at = None       # when the router's per-device counters were last read
        self.pc_mac = None
        self.quiet_next = True       # first poll after start/sleep: don't announce everyone "coming online"
        self.router_fail = 0
        self.router_retry_at = 0
        self.last_poll_ts = None
        self._reset_presence(reason="restart")
        self.status = {"router_ok": None, "router_error": None, "router_error_kind": None,
                       "internet_ok": None, "latency_ms": None, "last_poll": None,
                       "per_device_stats": None, "stats_note": None, "wan_ok": None, "wan_error": None,
                       "pc_ok": self.pc.psutil is not None, "speed_rx": None, "speed_tx": None,
                       "pc_rx": None, "pc_tx": None,
                       "needs_setup": False, "client_class": None, "demo": demo,
                       "poll_seconds": cfg["poll_seconds"], "router_retry_in": None, "started": now(),
                       "version": VERSION, "router_cpu": None, "router_mem": None, "health_supported": None,
                       "health_ts": None, "dsl": None, "can_block": False, "block_experimental": False}

    # --- settings ---
    def router_type(self):
        """The driver in use. 'auto' is resolved once (detection), then remembered."""
        if self.demo:
            return "tplink"
        t = self.cfg.get("router_type", "auto")
        if t in drivers.DRIVER_INFO:
            return t
        if self.cfg.get("router_client", "auto") != "auto":   # upgraded from a TP-Link-only NetMon
            return "tplink"
        if not self.detected:
            try:
                self.detected = detect_router(self.cfg)
            except Exception as e:
                log(f"Router detection failed: {e}")
                self.detected = {"type": "universal", "warnings": [], "vendor": "", "model": "", "label": "Universal"}
            self.db.kv_set("detected_router", self.detected)
            log(f"Detected router: {self.detected.get('vendor') or 'unknown'} -> {self.detected['type']} driver")
        return self.detected["type"]

    def needs_login(self):
        return drivers.DRIVER_INFO[self.router_type()]["login"]

    def has_password(self):
        return self.demo or not self.needs_login() or bool(netstore.get_secret("router"))

    def reset_router(self):
        self.router = FakeRouter() if self.demo else None   # demo never builds a real driver or reads the keyring
        self.auth_failed = False
        self.blocked_until = 0
        self.wan = UPnPWan(router_ip(self.cfg)) if not self.demo else self.wan

    def _router(self):
        if self.demo:
            if not isinstance(self.router, FakeRouter):
                self.router = FakeRouter()
            return self.router
        if self.router is None:
            t = self.router_type()
            if t == "universal":
                self.router = self.universal
            else:
                if not is_private_host(self.cfg["router_host"]):
                    # e.g. a hostname kept from an older version: never send the password there
                    log("Router address isn't a home-network IP address; router login skipped")
                    return None
                pw = netstore.get_secret("router")
                if not pw:
                    return None
                self.router = DRIVER_CLASSES[t](self.cfg, pw)
        return self.router

    def _scan_fallback(self):
        """Universal network scan, used when no router login is set up or the router driver fails."""
        try:
            devices, _ = self.universal.read()
            return devices
        except Exception as e:
            log(f"Network scan failed: {e}")
            return None

    def test_router(self):
        """Run one router read on demand (Settings > Test). Returns a dict for the UI."""
        if now() < self.blocked_until:
            return {"ok": False, "message": f"The router is blocking logins for another "
                                            f"{int(self.blocked_until - now())} seconds. Please wait."}
        self.reset_router()
        r = self._router()
        if r is None:
            return {"ok": False, "message": "Enter the router password first."}
        try:
            devices, stats = r.read()
            if r is self.universal:
                n = len([d for d in devices if d["active"]])
                self.status.update(router_error=None, router_error_kind=None, needs_setup=False)
                self.wake.set()
                return {"ok": True, "message": f"Network scan works: found {n} device{'' if n == 1 else 's'} on your "
                                               "network. No router login needed in Universal mode."}
        except Exception as e:
            kind, msg, forbid = friendly_error(e, self.cfg)
            log(f"Test failed: {type(e).__name__}: {e}")
            self.status.update(router_error=msg, router_error_kind=kind, needs_setup=False)
            if kind == "auth":
                self.auth_failed = True
                self.blocked_until = now() + forbid
                self.status["router_error"] = msg + " NetMon has paused router checks until you save Settings."
            return {"ok": False, "message": msg}
        self.status.update(router_error=None, router_error_kind=None, needs_setup=False)
        if self.router_type() == "tplink" and r.client_cls_name and self.cfg.get("router_client") == "auto":
            self.cfg["router_client"] = r.client_cls_name
            netstore.save_config(self.cfg)
        n = len([d for d in devices if d["ip"] not in ("", "0.0.0.0")])
        self.wake.set()
        return {"ok": True, "message": f"Connected. The router reports {n} device{'' if n == 1 else 's'} on your network."
                + ("" if stats else " (Per-device usage isn't available from this router; NetMon will show "
                                    "total internet usage instead.)")}

    # --- remote actions (Mesh tab) ---
    def action_restart_router(self):
        if self.demo:
            self.db.event("system", "Demo: router restart requested")
            return {"ok": True, "message": "Demo mode: the router would restart now."}
        r = self._router()
        if r is None:
            return {"ok": False, "message": "Set up the router login in Settings first."}
        if not getattr(r, "can_reboot", False):
            return {"ok": False, "open": True, "message": "Restarting needs a router-specific driver. Choose your router "
                    "brand in Settings, or use 'Open page' and restart it from the router's own page."}
        try:
            r.reboot()
        except Exception as e:
            kind, msg, _ = friendly_error(e, self.cfg)
            # a reboot often cuts the connection before the router replies - that still means it worked
            if kind == "unreachable" or "remote end closed" in str(e).lower() or "reset" in str(e).lower():
                pass
            else:
                return {"ok": False, "message": "The router didn't accept the restart: " + msg}
        self.db.event("system", "Router restart requested from NetMon. Internet and Wi-Fi will be back in about 2 minutes; "
                                "the extenders reconnect by themselves.")
        self.router = None
        self.router_retry_at = now() + 90  # don't hammer it while it boots
        return {"ok": True, "message": "Restarting the router. Internet and Wi-Fi will drop for about 1–2 minutes, "
                                       "then the extenders reconnect automatically."}

    def action_restart_extender(self, mac):
        if self.router_type() != "tplink" and not self.demo:
            return {"ok": False, "open": True, "message": "Restarting extenders from NetMon works with TP-Link OneMesh. "
                    "Use 'Open page' and restart it from the extender's own page."}
        return self._restart_tplink_extender(mac)

    def _restart_tplink_extender(self, mac):
        node = next((n for n in self.cfg.get("mesh_nodes") or [] if norm_mac(n["mac"]) == norm_mac(mac)), None)
        if not node:
            return {"ok": False, "message": "Unknown extender."}
        name = node.get("name") or node.get("model")
        ip = lan_ip(node.get("ip") or "")   # only an address the user confirmed ever receives the password
        if not ip:
            return {"ok": False, "message": f"Confirm {name}'s IP address first (Set address on the Mesh tab). "
                                            "NetMon only sends the password to an address you've confirmed."}
        if self.demo:
            self._ext_quiet(node["mac"])
            self.db.event("mesh", f"Demo: restart requested for {name}", node["mac"])
            return {"ok": True, "message": f"Demo mode: {name} would restart now."}
        if not netprobe.port_open(ip, 80, 2):
            return {"ok": False, "message": f"{name} isn't answering at {ip}. If it has lost its connection, NetMon "
                                            "can't reach it - restart the router, or unplug the extender for 10 seconds."}
        pw = netstore.ext_password(node["mac"]) or netstore.get_secret("router")
        if not pw:
            return {"ok": False, "message": "Set up the router login in Settings first."}
        try:
            cls = restart_extender(ip, pw)
            log(f"Extender {name} restarted via {cls}")
        except Exception as e:
            text = str(e).lower()
            if "remote end closed" in text or "reset" in text:
                pass  # connection dropped because it's already restarting
            elif "password" in text or "auth" in text or "login" in text:
                return {"ok": False, "message": f"{name} rejected the password. OneMesh extenders normally use the "
                                                "router's password; if yours is different, enter it in Settings → "
                                                "Extender password.", "open": True}
            else:
                log(f"Extender restart failed: {type(e).__name__}: {e}")
                return {"ok": False, "message": f"NetMon couldn't restart {name} automatically (this model may not "
                                                "support it). Use 'Open page' and choose Reboot there.", "open": True}
        self._ext_quiet(node["mac"])
        self.db.event("mesh", f"Restart requested for {name} from NetMon. It should reconnect in about 1–2 minutes.",
                      node["mac"])
        return {"ok": True, "message": f"Restarting {name}. Devices near it will drop for about 1–2 minutes, then "
                                       "it reconnects to the mesh by itself."}

    def protected_reason(self, mac):
        """Why NetMon must never block this device (None = it may): this PC, the router, the extenders."""
        m = norm_mac(mac)
        row = (self.db.q("SELECT * FROM devices WHERE mac=?", (m,)) or [None])[0]
        ip = (row or {}).get("ip") or ""
        rip = router_ip(self.cfg)
        try:
            pc_ip = netprobe.local_ip_towards(rip)
        except Exception:
            pc_ip = None
        if m == self.pc_mac or m in local_macs() or (ip and pc_ip and ip == pc_ip):
            return "this PC (NetMon would lose the router)"
        if ip and ip == rip:
            return "the router"
        nodes = [n["mac"] for n in self.cfg.get("mesh_nodes") or [] if n.get("mac")]
        if any(norm_mac(n) == m for n in nodes) or self._radio_of(m):
            return "a mesh extender (every device behind it would lose the network)"
        if any(ext_standin_of(n, m) for n in nodes):
            return "an address an extender uses for a device behind it (block the device's real address instead)"
        return None

    def action_block(self, mac, on):
        """Block or unblock a device on the router's Access Control list (3.10.0)."""
        m = valid_mac(mac) if isinstance(mac, str) else None
        if not m or not isinstance(on, bool):
            return {"ok": False, "message": "Unknown device."}
        why = self.protected_reason(m)
        if why:
            return {"ok": False, "message": f"NetMon won't block {why}."}
        r = self._router()
        if r is None or not getattr(r, "can_block", False):
            return {"ok": False, "message": "This router can't block devices from NetMon. Blocking works with the "
                                            "TP-Link driver and the router login (Settings)."}
        row = (self.db.q("SELECT * FROM devices WHERE mac=?", (m,)) or [None])[0]
        name = clean_text(label_of(row) if row else m)
        with self.router_lock:
            try:
                r.block(m, name) if on else r.unblock(m)
            except Exception as e:
                log(f"{'Block' if on else 'Unblock'} failed: {type(e).__name__}: {e}")
                text = str(e) if "Access Control" in str(e) else friendly_error(e, self.cfg)[1]
                return {"ok": False, "message": f"Couldn't {'block' if on else 'unblock'} {name}: {text}"}
        blocked = self.db.kv_get("blocked", {}) or {}
        if on:
            blocked[m] = {"name": name, "at": now()}
        else:
            blocked.pop(m, None)
        self.db.kv_set("blocked", blocked)
        self.db.event("block", f"{'Blocked' if on else 'Unblocked'} {name} ({m}) from NetMon", m)
        return {"ok": True, "message": (f"{name} is blocked: it loses the network within a minute." if on else
                                        f"{name} is unblocked: it can connect again.")}

    def admin_url(self, mac):
        if not mac:
            return self.cfg["router_host"]
        node = next((n for n in self.cfg.get("mesh_nodes") or [] if norm_mac(n["mac"]) == norm_mac(mac)), None)
        if not node:
            return None
        ip = lan_ip(node.get("ip") or "")   # confirmed address only, never one found by scanning
        return f"http://{ip}" if ip else None

    def set_mesh_ip(self, mac, value):
        """Confirm (or clear) the IP address of an extender. Only a confirmed address is used for Restart and
        Open page, because those send the router/extender password."""
        node = next((n for n in self.cfg.get("mesh_nodes") or [] if norm_mac(n["mac"]) == norm_mac(mac)), None)
        if not node:
            return {"ok": False, "message": "Unknown extender."}
        name = node.get("name") or node.get("model") or node["mac"]
        value = str(value or "").strip()
        if not value:
            node.pop("ip", None)
            msg = f"Address for {name} cleared."
        else:
            ip = lan_ip(value)
            if not ip:
                return {"ok": False, "message": "Enter an IP address on your home network, for example 192.168.0.200."}
            if ip == router_ip(self.cfg):
                return {"ok": False, "message": "That's the router's address, not the extender's."}
            my_ip = "192.168.0.113" if self.demo else netprobe.local_ip_towards(router_ip(self.cfg))
            if ip == my_ip:
                return {"ok": False, "message": "That's this PC's address, not the extender's."}
            if any(n is not node and n.get("ip") == ip for n in self.cfg.get("mesh_nodes") or []):
                return {"ok": False, "message": "Another extender already has that address."}
            node["ip"] = ip
            msg = f"Address for {name} confirmed as {ip}."
        if not self.demo:
            netstore.save_config(self.cfg)
        webapi.security_event(self.db, msg)
        return {"ok": True, "message": msg}

    # --- presence history (sessions) ---
    def session_open(self, mac, t):
        if not self.db.q("SELECT 1 FROM sessions WHERE mac=? AND end IS NULL", (mac,)):
            self.db.x("INSERT INTO sessions VALUES(?,?,NULL,NULL)", (mac, t))

    def session_close(self, mac, end, reason):
        self.db.x("UPDATE sessions SET end=MAX(start, ?), reason=? WHERE mac=? AND end IS NULL", (end, reason, mac))

    def _reset_presence(self, end=None, reason="restart"):
        """After a restart or a long pause (PC asleep) we don't know what happened in between:
        close every open session at the last moment we actually saw the device, and start fresh."""
        for d in self.db.q("SELECT mac, last_seen FROM devices WHERE online=1"):
            self.session_close(d["mac"], min(end or now(), d["last_seen"] or now()), reason)
        self.db.x("UPDATE devices SET online=0")
        state = self.db.kv_get("mesh_state", {})
        for mac, st in state.items():
            if st.get("online"):
                self.session_close(mac, min(end or now(), st.get("last_seen") or now()), reason)
            st["online"] = None
        self.db.kv_set("mesh_state", state)
        self.db.x("UPDATE sessions SET end=start, reason=? WHERE end IS NULL", (reason,))  # strays
        self.presence = {"ts": 0, "table": {}}
        self.ext_health = {}   # extender health starts fresh: nothing spanning the gap counts as a drop

    # --- loop ---
    def loop(self):
        while not self.stop.is_set():
            t0 = now()
            try:
                self._check_gap(t0)
                self.poll_once()
                self.last_poll_ts = t0
            except Exception:
                log("Poll error:\n" + traceback.format_exc())
            self.wake.wait(max(5, self.cfg["poll_seconds"] - (now() - t0)))
            self.wake.clear()

    def _check_gap(self, t):
        gap_limit = max(180, 3 * self.cfg["poll_seconds"])
        if self.last_poll_ts and t - self.last_poll_ts > gap_limit:
            mins = int((t - self.last_poll_ts) // 60)
            log(f"Resumed after a {mins} min pause - resetting state")
            self.db.event("system", f"NetMon resumed after a {mins}-minute pause (PC asleep or busy). "
                                    f"Nothing was recorded during that time.")
            self._reset_presence(end=self.last_poll_ts, reason="gap")
            self.quiet_next = True
            self.router = None            # fresh router session
            self.router_fail = 0
            self.router_retry_at = 0
            self.last_wan = None          # don't count the gap as traffic
            self.last_pc = None
            if not self.demo:
                self.wan.control_url = None  # router may have rebooted: rediscover UPnP

    # --- router guard (3.15.0): the router password only ever goes to the router NetMon has seen before ---
    def _arp_mac(self, ip):
        try:
            return norm_mac(netprobe.arp_table().get(ip) or "") or None
        except Exception:
            return None

    def _learn_home_router(self):
        """After a successful read: remember the router's address and MAC (kv home_router)."""
        if self.demo or self.cfg.get("router_guard", True) is False:
            return
        ip = router_ip(self.cfg)
        home = self.db.kv_get("home_router", None) or {}
        if home.get("ip") == ip and home.get("mac"):
            return
        mac = self._arp_mac(ip)
        if mac:
            self.db.kv_set("home_router", {"ip": ip, "mac": mac})
            log(f"Home router remembered: {ip} ({mac})")

    def _router_guard(self, t):
        """True when NetMon may log in to the router now. False when a different device answers at the router's
        address, or when this PC is on another network; status["away"] then says which (FR-D2)."""
        if self.demo or self.cfg.get("router_guard", True) is False:
            self._set_away(None, t)
            return True
        ip = router_ip(self.cfg)
        home = self.db.kv_get("home_router", None) or {}
        if home.get("ip") != ip or not home.get("mac"):
            self._set_away(None, t)            # nothing learned yet (or the router is on another subnet)
            return True
        mac = self._arp_mac(ip)
        if mac is None:
            netprobe.port_open(ip, 80, 0.6)     # a connection attempt makes Windows look the address up
            mac = self._arp_mac(ip)
        if mac == home["mac"]:
            self._set_away(None, t)
            return True
        if mac:
            state = {"kind": "new_router", "gateway": ip, "mac": mac}
        else:
            try:
                gw = netprobe.GATEWAY_FINDER()
            except Exception:
                gw = None
            if not gw or gw == ip:
                self._set_away(None, t)        # can't tell: the login itself will fail if nothing is there
                return True
            state = {"kind": "away", "gateway": gw, "mac": self._arp_mac(gw)}
        state["vendor"] = vendor_of(state["mac"]) if state["mac"] else ""
        self._set_away(state, t)
        return False

    def _set_away(self, state, t):
        prev = (self.status.get("away") or {}).get("kind")
        self.status["away"] = state
        kind = (state or {}).get("kind")
        if kind == prev:
            return
        if kind == "new_router":
            who = state["mac"] + (f", {state['vendor']}" if state["vendor"] else "")
            msg = (f"A different device answers at the router's address {state['gateway']} (MAC {who}). NetMon didn't "
                   "log in, so your router password wasn't sent to it. If you have a new router, enter its password "
                   "in Settings.")
            self.db.event("security", msg)
            self.notify("Router changed?", msg)
        elif kind == "away":
            self._reset_presence(end=t, reason="away")
            self.quiet_next = True
            self.db.event("system", f"Away from your home network (gateway {state['gateway']}). Router, extender and "
                                    "device checks are paused until you're back.")
        elif prev:
            self.quiet_next = True
            self.db.event("system", "Back on your home network. Router checks have resumed.")

    def poll_once(self):
        t = now()
        ok, ms = netprobe.internet_check()
        self._handle_internet(ok, ms)
        pc_delta = self._handle_pc()
        if self.has_password() and not self._router_guard(t):
            # 3.15.0: not the home router (or not home at all): no login, no extender sign-in, health check or scan
            away = self.status["away"]
            self.status.update(router_ok=None, router_error_kind="away", source=None, dsl=None, router_retry_in=None,
                               router_error=("Away from your home network: router, extender and device checks are "
                                             "paused until you're back." if away["kind"] == "away" else
                                             f"A different device answers at the router's address {away['gateway']}. "
                                             "NetMon didn't log in. If you have a new router, enter its password "
                                             "in Settings."))
            self.status["last_poll"] = t
            return

        devices, stats, router_ok, source = [], None, None, None
        rtype = self.router_type()
        r = self._router() if self.has_password() else None
        fallback = False
        if r is None:
            self.status.update(needs_setup=True, router_ok=None, router_error_kind="setup",
                               router_error="Showing devices found by scanning your network. Enter your router login in "
                                            "Settings for exact names, Wi-Fi/cable type and restart.")
            if self.has_password() and rtype != "universal" and not is_private_host(self.cfg["router_host"]):
                self.status["router_error"] = ("The router address in Settings must be its IP address on your home "
                                               "network (for example 192.168.0.1). Showing devices found by scanning.")
            fallback = True
        elif self.auth_failed or now() < self.blocked_until:
            router_ok, fallback = False, True
        elif now() < self.router_retry_at:
            router_ok, fallback = False, True
            self.status["router_retry_in"] = int(self.router_retry_at - now())
        else:
            try:
                with self.router_lock:           # never at the same time as a block/unblock session
                    devices, stats = r.read()
                router_ok, source = True, rtype
                self.router_fail = 0
                self.status.update(router_error=None, router_error_kind=None, needs_setup=False, router_retry_in=None,
                                   client_class=r.client_cls_name, stats_note=r.stats_note,
                                   per_device_stats=bool(stats))
                if not self.demo and rtype == "tplink" and r.client_cls_name and self.cfg.get("router_client") == "auto":
                    self.cfg["router_client"] = r.client_cls_name
                    netstore.save_config(self.cfg)
            except Exception as e:
                router_ok, fallback = False, True
                kind, msg, forbid = friendly_error(e, self.cfg)
                log(f"Router read failed: {type(e).__name__}: {e}")
                self.status.update(router_error=msg, router_error_kind=kind)
                if kind == "auth":
                    self.auth_failed = True  # stop retrying a wrong password so the router doesn't lock us out
                    self.blocked_until = now() + forbid
                    self.status["router_error"] = msg + " NetMon has paused router checks until you save Settings."
                elif kind != "missing":
                    # router rebooting / Wi-Fi dropped / someone logged in: back off 1, 2, 4 ... max 5 min
                    self.router_fail += 1
                    self.router = None  # start a fresh session next time
                    if self.router_fail >= 2:
                        wait = min(300, self.cfg["poll_seconds"] * 2 ** (self.router_fail - 2))
                        self.router_retry_at = now() + wait
                        self.status["router_retry_in"] = int(wait)
        # DSL line (3.9.0): only from a fresh read by a driver that reports it; never a stale value
        self.status["dsl"] = getattr(r, "line", None) if router_ok and source == rtype else None
        self._handle_dsl(self.status["dsl"], t)
        self._handle_health(r if source == rtype else None, t)
        if fallback and r is not self.universal and not self.demo:
            scanned = self._scan_fallback()          # keep the device list working without the router driver
            if scanned is not None:
                devices, stats, source = scanned, None, "universal"
        info = drivers.DRIVER_INFO.get(rtype, {})
        self.status.update(driver=rtype, driver_label=info.get("label", rtype), source=source,
                           can_reboot=bool(getattr(r, "can_reboot", False)), can_restart_ext=(rtype == "tplink"),
                           can_block=bool(getattr(r, "can_block", False)),
                           block_experimental=bool(getattr(r, "block_experimental", False)),
                           experimental=bool(info.get("experimental")),
                           warnings=(self.detected or {}).get("warnings", []) if self.cfg.get("router_type") == "auto"
                           else [])
        self.status["router_ok"] = router_ok
        if router_ok and source == rtype:
            self._learn_home_router()
        self._handle_router_state(router_ok)
        try:
            self._read_extenders(t)
        except Exception:
            log("Extender read error:\n" + traceback.format_exc())
        if source:
            self._handle_devices(devices, stats, pc_delta, t)
        read_ok = router_ok is True and source == rtype
        listed = ({norm_mac(k): bool(v.get("online")) for k, v in (self.db.kv_get("mesh_state", {}) or {}).items()}
                  if read_ok else {})
        try:
            self._handle_ext_health(listed, True if read_ok else (False if router_ok is False else None),
                                    self._mesh_signals(r if read_ok else None), t)
        except Exception:
            log("Extender health error:\n" + traceback.format_exc())
        self.status["last_poll"] = t
        self.status["poll_seconds"] = self.cfg["poll_seconds"]
        self.db.x("INSERT INTO checks VALUES(?,?,?,?,?)",
                  (t, int(ok), ms, None if router_ok is None else int(router_ok),
                   len([d for d in devices if d["ip"] not in ("", "0.0.0.0")])))
        if random.random() < 0.01:
            self.db.prune(self.cfg["history_days"])

    def _handle_dsl(self, line, t):
        """DSL line (3.12.0): history row, and events for drops, returns, resyncs and a low noise margin."""
        if not line:
            return                                   # router not read this time: not a drop
        up = dsl_is_up(line)
        self.db.x("INSERT INTO dsl VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (t, int(up), line.get("down_kbps"), line.get("up_kbps"), line.get("down_snr_db"), line.get("up_snr_db"),
                   line.get("down_atten_db"), line.get("up_atten_db"), line.get("crc_down"), line.get("crc_up")))
        st = self.db.kv_get("dsl_state", None)
        tell = self.cfg.get("notify_dsl", True) is not False
        mbps = lambda v: "?" if v is None else f"{v / 1000:.1f}"
        speed = f"{mbps(line.get('down_kbps'))}/{mbps(line.get('up_kbps'))} Mbps"
        new = dict(st or {}, up=up)
        if st is None:
            new["since"] = t
        elif st.get("up") and not up:
            new["since"] = t
            msg = f"DSL line dropped (it was up at {mbps(st.get('down_kbps'))}/{mbps(st.get('up_kbps'))} Mbps). " \
                  f"Router reports: {line.get('status') or 'no sync'}."
            self.db.event("dsl", msg)
            if tell:
                self.notify("DSL line down", msg)
        elif not st.get("up") and up:
            mins = max(0, int((t - (st.get("since") or t)) // 60))
            new["since"] = t
            msg = f"DSL line back up at {speed} after {mins} min down."
            self.db.event("dsl", msg)
            if tell:
                self.notify("DSL line back up", msg)
        elif up and st.get("down_kbps") and line.get("down_kbps") is not None:
            old = st["down_kbps"]
            if abs(line["down_kbps"] - old) >= 0.1 * old:
                self.db.event("dsl", f"DSL line resynced: {mbps(old)} → {mbps(line['down_kbps'])} Mbps down, "
                                     f"{mbps(st.get('up_kbps'))} → {mbps(line.get('up_kbps'))} Mbps up.")
        snr = line.get("down_snr_db")
        day = time.strftime("%Y-%m-%d", time.localtime(t))
        if up and snr is not None and snr < DSL_LOW_SNR and (st or {}).get("low_snr_day") != day:
            new["low_snr_day"] = day
            msg = (f"DSL noise margin low ({snr:.1f} dB down, below {DSL_LOW_SNR:.0f} dB): the line may drop or slow "
                   "down. Check the phone cable and filters, or ask your provider to check the line.")
            self.db.event("dsl", msg)
            if tell:
                self.notify("DSL noise margin low", msg)
        if up:
            new.update(down_kbps=line.get("down_kbps"), up_kbps=line.get("up_kbps"))
        self.db.kv_set("dsl_state", new)
        self.status["dsl_since"] = new.get("since")

    def _handle_health(self, r, t):
        """Router CPU/memory from the driver, when the router reports it. Alerts after 5 minutes at/above the limit."""
        h = getattr(r, "health", None) if r is not None else None
        cpu, mem = (h or {}).get("cpu"), (h or {}).get("mem")
        if r is None:
            return                                   # no fresh reading this time (router not readable / scan only)
        supported = cpu is not None or mem is not None
        self.status.update(router_cpu=cpu, router_mem=mem, health_supported=supported, health_ts=t if supported else None)
        if not supported:
            return
        self.db.x("INSERT INTO router_health VALUES(?,?,?)", (t, cpu, mem))
        gap = max(180, 3 * (self.cfg.get("poll_seconds") or 60))
        for key, val, limit_key, label in (("cpu", cpu, "alert_router_cpu", "CPU"), ("mem", mem, "alert_router_mem", "memory")):
            limit = self.cfg.get(limit_key) or 0
            state = self.health_alert.setdefault(key, {"since": None, "alerted": False})
            if state.get("last") is not None and t - state["last"] > gap:
                state["since"] = None              # no readings for a while: load from before the gap doesn't count
            state["last"] = t
            if not limit or val is None:
                continue
            if val >= limit:
                state["since"] = state["since"] or t
                if not state["alerted"] and t - state["since"] >= 300:
                    state["alerted"] = True
                    msg = f"Router {label} has been at {val:.0f}% (limit {limit}%) for {int((t - state['since']) // 60)} minutes."
                    self.db.event("router_load", msg)
                    self.notify(f"Router {label} high", msg + " The network may feel slow; a restart usually clears it.")
            else:
                if state["alerted"]:
                    self.db.event("router_load", f"Router {label} back to normal ({val:.0f}%).")
                state.update(since=None, alerted=False)

    # --- extender health (3.7.0) ---
    @staticmethod
    def _ext_fresh():
        return {"answering": None, "ms": None, "last_ok": None, "listed": None, "signal": None, "fails": 0,
                "oks": 0, "in_drop": False, "drops": [], "last_drop": None, "warned": set(), "quiet_until": 0}

    def _ext_quiet(self, mac, secs=300):
        """After a restart from NetMon the extender is expected to be away: don't count drops or warn."""
        self.ext_health.setdefault(norm_mac(mac), self._ext_fresh())["quiet_until"] = now() + secs

    def ext_targets(self):
        """[(node, mac, check_state, ip)]. Only a confirmed home-network address is ever checked; addresses
        found by scanning or in the router's client list never are. Demo gives its fake extenders demo
        addresses (memory only, never saved, never contacted)."""
        out = []
        for i, n in enumerate(self.cfg.get("mesh_nodes") or []):
            raw = n.get("ip")
            raw = raw.strip() if isinstance(raw, str) else raw
            ip = lan_ip(raw) if raw else None
            if ip:
                state = "checked"
            elif raw:
                state = "invalid_address"
            elif self.ext_probe is not None and i < 50:
                ip, state = f"192.168.0.{201 + i}", "checked"
            else:
                state = "no_address"
            out.append((n, norm_mac(n["mac"]), state, ip))
        return out

    def _mesh_signals(self, r):
        """Extender link signal (dBm) from the driver's optional `mesh_signal` {radio MAC: dBm}."""
        raw = getattr(r, "mesh_signal", None) if r is not None else None
        if not isinstance(raw, dict):
            return {}
        out = {}
        for n in self.cfg.get("mesh_nodes") or []:
            for k, v in raw.items():
                if mesh_match(n["mac"], k):
                    try:
                        out[norm_mac(n["mac"])] = float(v)
                    except (TypeError, ValueError):
                        pass
                    break
        return out

    def ext_live(self, mac):
        h = self.ext_health.get(norm_mac(mac)) or {}
        return {"answering": h.get("answering"), "ms": h.get("ms"), "last_ok": h.get("last_ok"),
                "listed": h.get("listed"), "signal": h.get("signal"), "band": signal_band(h.get("signal"))}

    def _handle_ext_health(self, listed, router_ok, signals, t):
        """Check every extender with a confirmed address (in parallel, at most ~2.5 s), store the results,
        count drops and raise warnings. `listed` is the router's view this poll; it only counts when
        router_ok is True."""
        targets = [x for x in self.ext_targets() if x[2] == "checked"]
        if not targets:
            return
        probe = self.ext_probe if self.ext_probe is not None else netprobe.probe_extender
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=len(targets))
        futs = {ex.submit(probe, ip, 2.0): (n, mac, ip) for n, mac, _, ip in targets}
        done, _ = concurrent.futures.wait(futs, timeout=2.5)
        ex.shutdown(wait=False)
        limit = self.cfg.get("mesh_drop_alert")
        limit = min(20, max(2, limit)) if isinstance(limit, int) and not isinstance(limit, bool) else 3
        for f, (n, mac, ip) in futs.items():
            try:
                ms = f.result() if f in done else None
            except Exception:
                ms = None
            ok = ms is not None
            h = self.ext_health.setdefault(mac, self._ext_fresh())
            lst = bool(listed.get(mac, False)) if router_ok is True else None
            quiet = t < h["quiet_until"]
            drop = 0
            if ok:
                h.update(answering=True, ms=round(float(ms), 1), last_ok=t, oks=h["oks"] + 1, fails=0, in_drop=False)
            else:
                h.update(answering=False, oks=0, fails=h["fails"] + 1)
                if h["fails"] == 2 and not h["in_drop"] and h["last_ok"] is not None and not quiet:
                    h["in_drop"], h["last_drop"], drop = True, t, 1
                    h["drops"].append(t)
            h["listed"], h["signal"] = lst, signals.get(mac)
            self.db.x("INSERT INTO mesh_checks(ts, mac, ok, ms, listed, signal, drop_start) VALUES(?,?,?,?,?,?,?)",
                      (t, mac, int(ok), h["ms"] if ok else None, None if lst is None else int(lst), h["signal"], drop))
            self._ext_warnings(n, h, ok, lst, router_ok, quiet, ip, limit, t)

    def _ext_warnings(self, n, h, ok, lst, router_ok, quiet, ip, limit, t):
        name = n.get("name") or n.get("model") or n["mac"]
        w = h["warned"]
        h["drops"] = [d for d in h["drops"] if t - d < 3600]
        if "flapping" in w and h["last_drop"] is not None and t - h["last_drop"] >= 3600:
            w.discard("flapping")                       # a full hour without a new drop re-arms it
        raise_ = []
        if not quiet and "flapping" not in w and len(h["drops"]) >= limit:
            w.add("flapping")
            raise_.append((f"Extender {name} keeps dropping: {len(h['drops'])} drops in the last hour.",
                           "Mesh extender unstable"))
        if router_ok is True:
            if ok or not lst:
                w.discard("listed_silent")
            elif not quiet and h["fails"] >= 3 and "listed_silent" not in w:
                w.add("listed_silent")
                raise_.append((f"Extender {name} is listed by the router but isn't answering at {ip}.",
                               "Mesh extender not answering"))
            if lst or not ok:
                w.discard("answering_unlisted")
            elif not quiet and h["oks"] >= 3 and "answering_unlisted" not in w:
                w.add("answering_unlisted")
                raise_.append((f"Extender {name} answers at {ip} but the router no longer lists it.",
                               "Mesh extender not linked"))
        for msg, title in raise_:
            self.db.event("mesh", msg, n["mac"])          # always recorded, even while snoozed or in quiet hours
            if self.cfg.get("notify_mesh_health", True) and not self.ext_muted(n["mac"], t):
                self.notify(title, msg)

    # --- snooze and quiet hours for extender notifications (3.7.1) ---
    def ext_muted(self, mac, t):
        """"snoozed", "quiet" or None: whether this extender's notifications are held back at time t."""
        until = (self.db.kv_get("mesh_snooze", {}) or {}).get(norm_mac(mac))
        if until and t < until:
            return "snoozed"
        if in_quiet_hours(self.cfg.get("mesh_quiet_start"), self.cfg.get("mesh_quiet_end"), t):
            return "quiet"
        return None

    def set_mesh_snooze(self, mac, hours):
        m = valid_mac(mac) if isinstance(mac, str) else None
        node = next((n for n in self.cfg.get("mesh_nodes") or [] if norm_mac(n["mac"]) == m), None) if m else None
        if not node:
            return {"ok": False, "message": "That isn't one of your extenders."}
        h = whole_number(hours, 0, 24)
        if h is None:
            return {"ok": False, "message": "Snooze for a whole number of hours, 1 to 24 (0 cancels)."}
        t = now()
        snooze = {k: v for k, v in (self.db.kv_get("mesh_snooze", {}) or {}).items() if v > t}
        name = node.get("name") or node.get("model") or m
        if h:
            snooze[m] = t + h * 3600
            msg = f"{name}: notifications snoozed until {datetime.fromtimestamp(snooze[m]):%H:%M}."
        else:
            snooze.pop(m, None)
            msg = f"{name}: notifications are back on."
        self.db.kv_set("mesh_snooze", snooze)
        return {"ok": True, "message": msg, "until": snooze.get(m)}

    def _handle_internet(self, ok, ms):
        self.status.update(internet_ok=ok, latency_ms=ms)
        if ok:
            self.fail_internet = 0
            if self.internet_down_since:
                dur = now() - self.internet_down_since
                msg = (f"Internet is back. It was down from {datetime.fromtimestamp(self.internet_down_since):%H:%M}"
                       f" for {int(dur // 60)} min {int(dur % 60)} s.")
                self.db.event("internet_up", msg)
                if self.cfg["notify_internet"]:
                    self.notify("Internet is back", msg)
                self.internet_down_since = None
                self.db.kv_set("internet_down_since", None)
        else:
            self.fail_internet += 1
            if self.fail_internet == 2 and not self.internet_down_since:
                self.internet_down_since = now() - self.cfg["poll_seconds"]
                self.db.kv_set("internet_down_since", self.internet_down_since)
                self.db.event("internet_down", "Internet connection is down")
                if self.cfg["notify_internet"]:
                    self.notify("Internet is down", "Your internet connection stopped working.")

    def upnp_help_text(self):
        return upnp_help(self.router_type())

    def _upnp_watch(self, ok, t=None):
        """3.14.2: after UPnP has failed for UPNP_NOTICE_AFTER, log it once and notify (at most weekly)."""
        t = now() if t is None else t
        if ok:
            self.upnp_bad_since = None
            return
        if getattr(self, "upnp_bad_since", None) is None:
            self.upnp_bad_since = t
            return
        if t - self.upnp_bad_since < UPNP_NOTICE_AFTER:
            return
        last = self.db.kv_get("upnp_notified") or 0
        if t - last < UPNP_RENOTIFY:
            return
        self.db.kv_set("upnp_notified", t)
        help_text = self.upnp_help_text()
        self.db.event("system", "The router's UPnP isn't answering, so internet speed and usage can't be shown." + " " + help_text)
        if self.cfg.get("notify_upnp", True) is not False:
            self.notify("Turn on UPnP in your router", help_text)

    # --- fast "live" loop: internet counters every LIVE_SECONDS (UPnP needs no router login) ---
    LIVE_SECONDS = 2

    def live_loop(self):
        # One bad reading or a busy database must never stop live speed for the rest of the run (3.14.0).
        while not self.stop.is_set():
            try:
                self._live_run()
            except Exception:
                log("Live counter error:\n" + traceback.format_exc())
                self.stop.wait(10)

    def _live_run(self):
        pending_rx = pending_tx = 0
        pending_since = now()
        last_pc = None
        while not self.stop.is_set():
            t = now()
            away = self.status.get("away")      # 3.15.0: another network's router isn't read
            try:
                cur = None if away else self.wan.read()
            except Exception as e:
                cur = None
                self.wan.last_error = str(e)
            try:
                pc = self.pc.read()
            except Exception:
                pc = None
            pc_rx = pc_tx = None
            if pc and last_pc and t - last_pc[0] < 30:
                secs = max(0.5, t - last_pc[0])
                pc_rx = (counter_delta(pc[0], last_pc[1]) or 0) / secs
                pc_tx = (counter_delta(pc[1], last_pc[2]) or 0) / secs
            last_pc = (t, pc[0], pc[1]) if pc else None
            self.status["wan_ok"] = None if away else cur is not None
            if not away:
                self._upnp_watch(cur is not None, t)
            self.status["wan_error"] = None if cur else self.wan.last_error
            rx_rate = tx_rate = None
            if cur is not None and self.last_wan:
                pt, prx, ptx = self.last_wan
                secs = t - pt
                if 0 < secs < 120:  # ignore long gaps (PC asleep)
                    drx, dtx = counter_delta(cur[0], prx), counter_delta(cur[1], ptx)
                    rx_rate, tx_rate = drx / secs, dtx / secs
                    pending_rx += drx
                    pending_tx += dtx
            self.last_wan = (t, cur[0], cur[1]) if cur is not None else None
            self.status.update(speed_rx=rx_rate, speed_tx=tx_rate, pc_rx=pc_rx, pc_tx=pc_tx)
            self.pending = (pending_rx, pending_tx)
            with self.live_lock:
                self.live.append({"ts": t, "rx": rx_rate, "tx": tx_rate, "pc_rx": pc_rx, "pc_tx": pc_tx})
            if t - pending_since >= 60 and (pending_rx or pending_tx):  # write usage to history once a minute
                self.db.x("INSERT INTO wan VALUES(?,?,?,?)", (t, pending_rx, pending_tx, t - pending_since))
                pending_rx = pending_tx = 0
                pending_since = t
                self.pending = (0, 0)
            elif t - pending_since >= 60:
                pending_since = t
            # UPnP missing: don't hammer discovery, retry every 30 s
            self.stop.wait(self.LIVE_SECONDS if cur is not None else 30)

    # --- slow LAN scan: finds the extenders' IP addresses (the router lists two of them as 0.0.0.0) ---
    def scan_loop(self):
        self.stop.wait(8)
        while not self.stop.is_set():
            try:
                self.scan_once()
            except Exception:
                log("LAN scan error:\n" + traceback.format_exc())
            try:
                self.ports_tick()
            except Exception:
                log("Port mapping check error:\n" + traceback.format_exc())
            self.stop.wait(300)

    # --- open ports (3.15.0): the router's UPnP port mappings, read only ---
    def ports_tick(self, t=None, force=False):
        """Read the port mappings when due (every PORTS_EVERY) or when forced; record and notify new ones. The first
        read is a baseline. Returns the stored state."""
        t = now() if t is None else t
        st = self.db.kv_get("open_ports", None) or {}
        if self.status.get("away") or (not force and t - (st.get("at") or 0) < PORTS_EVERY):
            return st
        with self.ports_lock:
            try:
                maps = self.wan.port_mappings()
                err = None if maps is not None else "The router's UPnP connection service didn't answer."
            except Exception as e:
                maps, err = None, f"Couldn't read the router's port mappings: {e}"
            new = {"at": t, "error": err, "list": maps if maps is not None else st.get("list") or [],
                   "seen": st.get("seen")}
            if maps is not None:
                keys = {f"{m['proto']}:{m['ext_port']}:{m['int_client']}" for m in maps}
                if st.get("seen") is not None:
                    labels = self._labels_by_ip()
                    for m in maps:
                        k = f"{m['proto']}:{m['ext_port']}:{m['int_client']}"
                        if k in st["seen"]:
                            continue
                        who = labels.get(m["int_client"]) or m["int_client"]
                        risk = port_risk(m, router_ip(self.cfg))
                        msg = (f"New port opened to the internet: {m['proto']} {m['ext_port']} → {who} "
                               f"({m['int_client']}:{m['int_port']})" + (f", \"{m['desc']}\"" if m["desc"] else "") +
                               "." + (f" Risky: {risk}." if risk else ""))
                        self.db.event("security", msg)
                        if self.cfg.get("notify_ports", True) is not False:
                            self.notify("Port opened to the internet", msg)
                new["seen"] = sorted(keys)
            self.db.kv_set("open_ports", new)
            return new

    def _labels_by_ip(self):
        return {d["ip"]: label_of(d) for d in self.db.q("SELECT * FROM devices") if d.get("ip")}

    # --- this PC's own Wi-Fi connection (3.15.1): read only, from Windows ---
    def pc_wifi(self, t=None):
        t = now() if t is None else t
        at, view = self._pc_wifi
        if view is not None and 0 <= t - at < PC_WIFI_TTL:
            return view
        status, info = netprobe.run_pc_wifi(demo=self.demo)
        info = info or {}
        q = wifi_quality(info.get("signal")) if status == "ok" else None
        view = {"status": status, "info": info if status == "ok" else None, "quality": q,
                "hint": PC_WIFI_HINTS.get(q) if q else None, "at": t}
        self._pc_wifi = (t, view)
        return view

    # --- Wi-Fi channel scan (3.8.0): recommend only, never changes a router setting ---
    def wifi_scan(self, manual=True, t=None):
        t = now() if t is None else t
        if manual and t - self.wifi_last_manual < WIFI_MANUAL_GAP:
            return {"ok": False, "status": "wait", "message": wifiscan.MESSAGES["wait"]}
        if not self.wifi_lock.acquire(blocking=False):
            return {"ok": False, "status": "busy", "message": wifiscan.MESSAGES["busy"]}
        try:
            if manual:
                self.wifi_last_manual = t
            status, aps = netprobe.run_wifi_scan(self.wifi_demo)
            if status == "ok" and not self.wifi_demo:
                try:
                    self.wifi_router_mac = norm_mac(netprobe.arp_table().get(router_ip(self.cfg)) or "") or self.wifi_router_mac
                except Exception:
                    pass
            if status == "ok":
                for a in aps:
                    self.db.x("INSERT INTO wifi_aps VALUES (?,?,?,?,?,?,?)",
                              (t, a["ssid"], a["bssid"], a["band"], a["channel"], a["signal"], a["util"]))
            msg = "" if status == "ok" else wifiscan.MESSAGES.get(status, wifiscan.MESSAGES["error"])
            self.db.kv_set("wifi_last", {"ts": t, "status": status, "message": msg, "count": len(aps)})
            if status != "ok":
                log(f"Wi-Fi scan: {status}")
            return {"ok": status == "ok", "status": status, "message": msg, "ts": t, "count": len(aps)}
        finally:
            self.wifi_lock.release()

    def wifi_tick(self, t=None):
        """Automatic scan every 30 minutes when the setting is on. True when a scan ran."""
        t = now() if t is None else t
        if self.cfg.get("wifi_auto_scan") is not True or t - self.wifi_last_auto < WIFI_AUTO_EVERY:
            return False
        self.wifi_last_auto = t
        self.wifi_scan(manual=False, t=t)
        return True

    def wifi_loop(self):
        self.stop.wait(20)
        while not self.stop.is_set():
            try:
                self.wifi_tick()
            except Exception:
                log("Wi-Fi scan error:\n" + traceback.format_exc())
            self.stop.wait(60)

    def wifi_is_own(self):
        refs = [n["mac"] for n in self.cfg.get("mesh_nodes") or [] if n.get("mac")]
        if self.wifi_router_mac:
            refs.append(self.wifi_router_mac)
        names = set(self.cfg.get("wifi_own_ssids") or [])

        def own(a):
            if a.get("ssid") and a["ssid"] in names:
                return True
            return any(wifiscan.own_match(a["bssid"], r) or mesh_match(r, a["bssid"]) for r in refs)
        return own

    def set_wifi_mine(self, ssid, on):
        if not isinstance(ssid, str) or not isinstance(on, bool):
            return {"ok": False, "message": "ssid must be text and on must be true or false"}
        name = wifiscan.clean_ssid(ssid)
        if not name or name != ssid.strip() or len(ssid) > wifiscan.SSID_MAX:
            return {"ok": False, "message": "A network name is 1 to 32 printable characters."}
        names = [n for n in self.cfg.get("wifi_own_ssids") or [] if n != name]
        if on:
            if len(names) >= 20:
                return {"ok": False, "message": "At most 20 network names can be marked as yours."}
            names.append(name)
        self.cfg["wifi_own_ssids"] = names
        if not self.demo:
            netstore.save_config(self.cfg)
        return {"ok": True}

    def scan_once(self):
        if self.demo:
            self.mesh_scan = {"34-60-F9-5E-C4-82": {"ip": "192.168.0.120", "ts": now()},
                              "D8-07-B6-33-4C-6B": {"ip": "192.168.0.121", "ts": now()}}
            return
        if self.status.get("away"):          # 3.15.0: never sweep another network
            return
        netprobe.lan_sweep(netprobe.local_ip_towards(router_ip(self.cfg)))
        table = netprobe.arp_table()
        found = {}
        for node in self.cfg.get("mesh_nodes") or []:
            cands = [ip for ip, mac in table.items() if mesh_match(node["mac"], mac)]
            if len(cands) > 1:  # extenders can answer for devices behind them; their own IP has a web page
                web = [ip for ip in cands if netprobe.port_open(ip)]
                cands = web or cands
            if cands:
                found[node["mac"]] = {"ip": sorted(cands, key=lambda x: int(x.rsplit(".", 1)[1]))[0],
                                      "ts": now(), "others": len(cands) - 1}
        self.mesh_scan = found
        log(f"LAN scan: {len(table)} addresses, extenders found: " +
            (", ".join(f"{k}={v['ip']}" for k, v in found.items()) or "none"))

    def live_points(self, since=0):
        with self.live_lock:
            return [p for p in self.live if p["ts"] > since]

    def _handle_pc(self):
        cur = self.pc.read()
        if cur is None:
            return None
        prev, self.last_pc = self.last_pc, cur
        if prev is None:
            return None
        return (counter_delta(cur[0], prev[0]) or 0) + (counter_delta(cur[1], prev[1]) or 0)

    def _handle_router_state(self, ok):
        if ok is False and not self.router_down:
            self.router_down = True
            self.db.event("router_down", self.status["router_error"] or "Router not readable")
        elif ok and self.router_down:
            self.router_down = False
            self.db.event("router_up", "Router readable again")

    def _handle_mesh(self, devices, t):
        """Work out which extenders are connected; returns the device list without extender radios."""
        nodes = self.cfg.get("mesh_nodes") or []
        state = self.db.kv_get("mesh_state", {})
        mesh_macs = set()
        for node in nodes:
            links = [d for d in devices if mesh_match(node["mac"], d["mac"])]
            pinned = lan_ip(node.get("ip") or "")
            # Hide only what is certainly the extender: its own MAC, radios with no IP, and its confirmed address.
            # Lookalike MACs with a real IP stay visible (anyone can pick such a MAC to hide from the list).
            mesh_macs.update(d["mac"] for d in devices
                             if d["mac"] == norm_mac(node["mac"]) or (pinned and d["ip"] == pinned)
                             or (mesh_match(node["mac"], d["mac"]) and d["ip"] in ("", "0.0.0.0")))
            on = bool(links)
            prev = state.get(node["mac"], {})
            ip = next((d["ip"] for d in links if d["ip"] not in ("", "0.0.0.0")), None)
            # Offered as "Use this address" only from the entry with exactly the extender's MAC: loosely matched
            # radios can be lookalikes anyone could set up.
            router_addr = next((d["ip"] for d in devices if d["mac"] == norm_mac(node["mac"])
                                and lan_ip(d["ip"])), None)
            if on and not prev.get("online"):
                self.session_open(node["mac"], t)
            elif not on and prev.get("online"):
                self.session_close(node["mac"], prev.get("last_seen") or t, "offline")
            if prev.get("online") is not None and prev["online"] != on and not self.quiet_next:
                msg = f"Extender {node.get('name') or node['mac']} " + ("reconnected" if on else "disconnected from the router")
                self.db.event("mesh", msg, node["mac"])
                if self.cfg.get("notify_mesh", True) and not self.ext_muted(node["mac"], t):
                    self.notify("Mesh extender " + ("back online" if on else "offline"), msg)
            state[node["mac"]] = {"online": on, "ip": ip or prev.get("ip"), "router_ip": router_addr,
                                  "links": sorted({d["conn"] for d in links}),
                                  "last_seen": t if on else prev.get("last_seen")}
        self.db.kv_set("mesh_state", state)
        for mac in mesh_macs:  # these were extender radios, not real devices
            self.db.x("DELETE FROM devices WHERE mac=?", (mac,))
        return [d for d in devices if d["mac"] not in mesh_macs]

    def offline_after(self):
        """Seconds a device may be missing from router readings before it counts as offline (3.9.1): routers
        sometimes leave a device out of a few readings. 90 s until 3.16.2, but real gaps of 150 s were measured."""
        return max(OFFLINE_AFTER, 2 * (self.cfg.get("poll_seconds") or 30) + 5)

    def _fold_standins(self, devices, known):
        """Replace extender stand-in MACs (see ext_standin_of) with the real MAC of the device behind them, so
        each device appears once. Needs a unique match on the last three bytes; the same IP wins a tie."""
        nodes = [n.get("mac") for n in (self.cfg.get("mesh_nodes") or []) if n.get("mac")]
        if not nodes:
            return devices
        standin = lambda m: any(ext_standin_of(n, m) for n in nodes)
        cands = {m: (r.get("ip") or "") for m, r in known.items() if not standin(m)}
        for d in devices:
            if not standin(d["mac"]):
                cands[d["mac"]] = d["ip"] or cands.get(d["mac"], "")
        out = {}
        for d in devices:
            if standin(d["mac"]):
                tail = d["mac"][9:]
                match = [m for m in cands if m[9:] == tail and m != d["mac"]]
                if len(match) > 1:
                    match = [m for m in match if d["ip"] and cands[m] == d["ip"]]
                if len(match) == 1:
                    if d["mac"] in known:     # a stale entry for the stand-in from before 3.9.1
                        self.db.x("DELETE FROM devices WHERE mac=?", (d["mac"],))
                    d = dict(d, mac=match[0], conn="")     # keep the real device's own Wi-Fi/cable type
            prev = out.get(d["mac"])
            if prev is None:
                out[d["mac"]] = dict(d)
            else:
                if d.get("scan") and (not prev["active"] or prev["ip"] in ("", "0.0.0.0")):
                    prev["scan"] = True        # listed by the router, but not usable: online thanks to the ARP check
                prev["active"] = bool(prev["active"] or d["active"])
                prev["ip"] = prev["ip"] if prev["ip"] not in ("", "0.0.0.0") else d["ip"]
                prev["hostname"] = prev["hostname"] or d["hostname"]
                prev["conn"] = prev["conn"] or d["conn"]
        return list(out.values())

    def _radio_of(self, mac):
        """The configured extender whose radio this MAC is, or None. Stricter than mesh_match: a locally
        administered MAC with exactly the extender's last four bytes (how TP-Link derives radio MACs), so the
        looser lookalikes still raise a new-device alert."""
        m = norm_mac(mac)
        try:
            local = bool(int(m[:2], 16) & 0x02)
        except ValueError:
            return None
        return next((n for n in (self.cfg.get("mesh_nodes") or []) if n.get("mac") and local
                     and norm_mac(n["mac"])[6:] == m[6:] and norm_mac(n["mac"]) != m), None)

    def _read_extenders(self, t):
        """Read each extender's client list (3.10.0): only when turned on, only with the extender password, only at
        confirmed addresses, at most every EXT_READ_EVERY seconds per extender; reads run in parallel."""
        if self.cfg.get("ext_read") is not True:
            return
        nodes = [n for n in self.cfg.get("mesh_nodes") or [] if n.get("mac")]
        reader = FakeExtenderReader() if self.demo else EXT_READER
        jobs = []
        for n in nodes:
            mac, ip = norm_mac(n["mac"]), lan_ip(n.get("ip") or "")
            e = self.ext_clients.setdefault(mac, {})
            pw = "demo" if self.demo else netstore.ext_password(mac)     # each extender's own password, else the shared one
            if not pw:
                e.update(error=f"Save the extender password for {n.get('name') or n.get('model') or mac} in Settings "
                               "to read its devices", kind="nopass")
                continue
            if e.get("kind") == "nopass":
                e.update(error=None, kind=None)
            if not ip or e.get("kind") == "auth" or t < (e.get("retry_at") or 0):
                continue
            jobs.append((n, mac, ip, pw))
        if not jobs:
            return

        def one(job):
            n, mac, ip, pw = job
            try:
                return job[:3], reader(ip, pw), None
            except Exception as ex:
                return job[:3], None, ex
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(jobs))) as pool:
            results = list(pool.map(one, jobs))
        for (n, mac, ip), devs, err in results:
            e = self.ext_clients[mac]
            name = n.get("name") or n.get("model") or mac
            if err is None:
                e.update(at=t, devices=list(devs or []), error=None, kind=None, retry_at=t + EXT_READ_EVERY)
                continue
            kind, msg, _ = friendly_error(err, self.cfg)
            msg = str(msg).replace(pw, "***")
            log(f"Extender read failed ({name}): {type(err).__name__}: {str(err).replace(pw, '***')}")
            if kind == "auth":
                e.update(kind="auth", error=f"{name} rejected the extender password. NetMon stopped reading its "
                                            "devices until you save Settings.")
                self.db.event("mesh", f"{name} rejected the extender password; NetMon stopped reading its devices. "
                                      "Check Settings → Extender password.", mac)
            else:
                e.update(kind="other", error=f"Couldn't read {name}'s devices: {msg}", retry_at=t + EXT_READ_EVERY)

    def _ext_fresh_lists(self, t):
        for n in self.cfg.get("mesh_nodes") or []:
            e = self.ext_clients.get(norm_mac(n.get("mac") or ""), {})
            if e.get("at") is not None and t - e["at"] <= 2 * EXT_READ_EVERY + 5:
                yield n, e.get("devices") or []

    def _merge_ext_devices(self, devices, t):
        """Add devices an extender listed and the router didn't (fresh readings only; never extender MACs)."""
        nodes = {norm_mac(n.get("mac") or "") for n in self.cfg.get("mesh_nodes") or []}
        seen = {norm_mac(d.get("mac")) for d in devices}
        out = list(devices)
        for _, lst in self._ext_fresh_lists(t):
            for d in lst:
                mac = valid_mac(d.get("mac"))
                if not mac or mac in seen or mac in nodes:
                    continue
                seen.add(mac)
                out.append({"mac": mac, "ip": str(d.get("ip") or ""), "hostname": str(d.get("hostname") or ""),
                            "conn": str(d.get("conn") or ""), "active": bool(d.get("active", True))})
        return out

    def ext_hosts(self, node_mac, t, known):
        """Hosts an extender listed in its fresh reading (3.10.2): None when not fresh. known = {mac: devices row}."""
        e = self.ext_clients.get(norm_mac(node_mac or ""), {})
        if e.get("at") is None or t - e["at"] > 2 * EXT_READ_EVERY + 5:
            return None
        nodes = {norm_mac(n.get("mac") or "") for n in self.cfg.get("mesh_nodes") or []}
        out, seen = [], set()
        for d in e.get("devices") or []:
            mac = valid_mac(d.get("mac"))
            if not mac or mac in seen or mac in nodes:
                continue
            seen.add(mac)
            row = known.get(mac)
            name = (label_of(row) if row else None) or d.get("hostname") or vendor_of(mac) or mac
            name = re.sub(r"[\x00-\x1f\x7f]", " ", str(name)).strip()[:64].strip() or mac
            out.append({"mac": mac, "ip": lan_ip(d.get("ip")) or "", "name": name,
                        "conn": str(d.get("conn") or ""), "known": row is not None})
        out.sort(key=lambda h: h["name"].casefold())
        return out[:200]

    def ext_via(self, mac, t):
        m = norm_mac(mac)
        for n, lst in self._ext_fresh_lists(t):
            if any(norm_mac(d.get("mac")) == m for d in lst):
                return n.get("name") or n.get("model")
        return None

    def _handle_devices(self, devices, stats, pc_delta, t):
        devices = self._merge_scan_devices(self._merge_ext_devices(devices, t), t)
        known = {d["mac"]: d for d in self.db.q("SELECT * FROM devices")}
        devices = self._fold_standins(devices, known)
        devices = self._handle_mesh(devices, t)
        scan_only = {d["mac"] for d in devices if d.get("scan")}
        for mac in scan_only - self.scan_only:
            log(f"Device {mac} answers on the network but the router doesn't list it: counted as online")
        self.scan_only = scan_only
        known = {d["mac"]: d for d in self.db.q("SELECT * FROM devices")}
        first_run = not known and not self.db.kv_get("baseline_done", False)
        online, ip_to_mac = set(), {}
        my_ip = netprobe.local_ip_towards(router_ip(self.cfg)) if not self.demo else "192.168.0.113"
        for d in devices:
            if not d["active"] or d["ip"] in ("", "0.0.0.0"):
                continue  # Wi-Fi associations without an address (probes / stale entries)
            mac = d["mac"]
            online.add(mac)
            ip_to_mac[d["ip"]] = mac
            if d["ip"] == my_ip:
                self.pc_mac = mac
            node = self._radio_of(mac)
            if node and not d["hostname"]:
                d = dict(d, hostname=f"{node.get('name') or node['mac']} radio")
            if mac not in known:
                self.db.x("INSERT INTO devices(mac,name,hostname,ip,conn,first_seen,last_seen,online) "
                          "VALUES(?,?,?,?,?,?,?,1)", (mac, "", d["hostname"], d["ip"], d["conn"], t, t))
                self.session_open(mac, t)
                if node:     # an extender's own radio with its own address: visible, but not a "new device"
                    seen = self.db.kv_get("radios_seen", {}) or {}
                    if d["ip"] not in (seen.get(mac) or []):   # once per radio and address (3.14.0)
                        seen[mac] = (seen.get(mac) or [])[-9:] + [d["ip"]]
                        self.db.kv_set("radios_seen", dict(list(seen.items())[-200:]))
                        self.db.event("mesh", f"Radio of {node.get('name') or node['mac']} seen (IP {d['ip']}, MAC {mac})", mac)
                    continue
                label = d["hostname"] or "a device with no name"
                msg = f"New device joined: {label} (IP {d['ip']}, MAC {mac})"
                self.db.event("new_device", msg, mac)
                if not first_run and self.cfg["notify_new_device"]:
                    self.notify("New device on your network", f"{label} - IP {d['ip']}")
            else:
                if not known[mac]["online"]:
                    self.session_open(mac, t)
                    if not self.quiet_next:
                        self.db.event("online", f"{self.label(known[mac], d)} came online", mac)
                self.db.x("UPDATE devices SET hostname=?, ip=?, conn=?, last_seen=?, online=1, offline_alerted=0 "
                          "WHERE mac=?", (d["hostname"] or known[mac]["hostname"], d["ip"], d["conn"] or known[mac]["conn"],
                                          t, mac))
        for mac, row in known.items():
            if row["online"] and mac not in online and t - (row["last_seen"] or 0) >= self.offline_after():
                self.db.x("UPDATE devices SET online=0 WHERE mac=?", (mac,))
                self.session_close(mac, row["last_seen"] or t, "offline")
                self.db.event("offline", f"{self.label(row)} went offline", mac)
        lim = self.cfg.get("watched_offline_minutes") or 0
        if lim:
            for row in self.db.q("SELECT * FROM devices WHERE watch=1 AND online=0 AND offline_alerted=0"):
                if row["last_seen"] and t - row["last_seen"] > lim * 60:
                    self.db.x("UPDATE devices SET offline_alerted=1 WHERE mac=?", (row["mac"],))
                    msg = f"{self.label(row)} has been offline for more than {lim} minutes"
                    self.db.event("watch_offline", msg, row["mac"])
                    self.notify("Watched device offline", msg)
        self.db.kv_set("baseline_done", True)
        self.quiet_next = False

        for d in devices:  # 3.15.1: packets per second per device, where the router reports packet counters
            p = d.get("packets")
            if p is None or not d.get("mac"):
                continue
            prev = self.last_packets.get(d["mac"])
            self.last_packets[d["mac"]] = (p, t)
            if prev and p > prev[0]:                  # 3.16.0: packets per visit (stored per poll)
                self.db.x("INSERT INTO packets VALUES(?,?,?)", (t, d["mac"], p - prev[0]))
            if prev and 0 < t - prev[1] < 3600 and p >= prev[0]:
                self.dev_pps[d["mac"]] = ((p - prev[0]) / (t - prev[1]), t)
            elif prev and p < prev[0]:
                self.dev_pps.pop(d["mac"], None)      # counter went down (device reconnected): wait for the next poll

        if stats:  # per-device byte counters from the router
            new = {}
            prev_t = self.counters_at
            secs = t - prev_t if prev_t and 0 < t - prev_t < 3600 else None
            for key, s in stats.items():
                mac = key if key.count("-") == 5 else ip_to_mac.get(key) or ip_to_mac.get(s.get("ip"))
                if not mac:
                    continue
                new[mac] = s["bytes"]
                delta = counter_delta(s["bytes"], self.last_counters.get(mac))
                if delta:
                    self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t, mac, delta, None))
                if secs and delta is not None:
                    self.dev_rate[mac] = (delta / secs, t)
            self.last_counters.update(new)
            self.counters_at = t
            self.db.kv_set("last_counters", self.last_counters)
        elif pc_delta and self.pc_mac:  # at least this PC's own usage
            self.db.x("INSERT INTO traffic VALUES(?,?,?,?)", (t, self.pc_mac, pc_delta, None))
            prev_t = self.counters_at
            if prev_t and 0 < t - prev_t < 3600:
                self.dev_rate[self.pc_mac] = (pc_delta / (t - prev_t), t)
            self.counters_at = t

    def device_rate(self, mac, t=None):
        """Bytes per second over the device's last poll, or None when unknown or older than 3 polls (3.15.0)."""
        r = self.dev_rate.get(mac)
        if not r:
            return None
        limit = 3 * max(20, self.cfg.get("poll_seconds") or 60)
        return r[0] if (t or now()) - r[1] <= limit else None

    def device_pps(self, mac, t=None):
        """Packets per second over the device's last poll, or None when unknown or older than 3 polls (3.15.1)."""
        r = self.dev_pps.get(mac)
        if not r:
            return None
        limit = 3 * max(20, self.cfg.get("poll_seconds") or 60)
        return r[0] if (t or now()) - r[1] <= limit else None

    @staticmethod
    def label(row, live=None):
        return (row.get("name") or (live or {}).get("hostname") or row.get("hostname")
                or row.get("mac") or "device")

# ------------------------------------------------------------------ security
# Local access control for the dashboard (see SECURITY.md).
#  * Every /api request needs the per-run session token (256-bit, only given to NetMon's own window).
#  * Optional PIN (PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt) with lockout after failed tries.
#  * Optional app lock (PIN required to view) with idle auto-lock; sensitive actions need a recent PIN entry.

MAC_RE = re.compile(r"^[0-9A-F]{2}(-[0-9A-F]{2}){5}$")


# --- Start with Windows (3.7.1): the per-user Run entry the Setup also writes ---
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


class WinRunKey:
    """HKEY_CURRENT_USER\\...\\Run value "NetMon" (this user only, no administrator rights)."""
    name = "NetMon"

    def get(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
                return winreg.QueryValueEx(k, self.name)[0] or None
        except OSError:
            return None

    def set(self, command):
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.SetValueEx(k, self.name, 0, winreg.REG_SZ, command)

    def delete(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, self.name)
        except FileNotFoundError:
            pass


class FakeRunKey:
    """Demo and tests: a pretend Run entry in memory."""

    def __init__(self):
        self.value = None

    def get(self):
        return self.value

    def set(self, command):
        self.value = command

    def delete(self):
        self.value = None


AUTOSTART = WinRunKey() if getattr(sys, "frozen", False) else None   # None: running from Python source


def startup_lnk():
    """The Startup-folder shortcut older installs (Install.bat, 3.7.0 Setup) made."""
    base = os.environ.get("APPDATA")
    return os.path.join(base, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "NetMon.lnk") if base else None


def autostart_state():
    if AUTOSTART is None:
        return {"available": False, "on": False}
    lnk = startup_lnk()
    return {"available": True, "on": bool(AUTOSTART.get()) or bool(lnk and os.path.isfile(lnk))}


def autostart_set(on):
    if AUTOSTART is None:
        return {"ok": False, "message": "Start with Windows can be changed in the installed NetMon.exe only."}
    try:
        if on:
            AUTOSTART.set(f'"{sys.executable}"')
        else:
            AUTOSTART.delete()
        lnk = startup_lnk()
        if lnk and os.path.isfile(lnk):
            os.remove(lnk)                     # one entry only, so NetMon doesn't start twice
    except OSError as e:
        return {"ok": False, "message": f"Windows didn't allow the change ({e.__class__.__name__})."}
    return {"ok": True, "message": "NetMon will start when you sign in to Windows." if on
            else "NetMon won't start with Windows."}


def valid_mac(value):
    m = norm_mac(value)
    return m if MAC_RE.match(m) else None


def clean_text(value, limit=60):
    text = "".join(ch for ch in str(value or "") if ch.isprintable())
    return text.strip()[:limit]


def save_security(monitor, guard, data):
    c = monitor.cfg
    action = data.get("action")
    if action in ("set_pin", "change_pin"):
        new = str(data.get("new_pin") or "")
        if len(new) < webapi.PIN_MIN_LEN or len(new) > 64:
            return {"ok": False, "message": f"The PIN must be at least {webapi.PIN_MIN_LEN} characters."}
        if new != str(data.get("confirm_pin") or ""):
            return {"ok": False, "message": "The two PINs don't match."}
        netstore.set_secret("pin", webapi.hash_pin(new))
        guard.elevated_until = now() + webapi.SENSITIVE_WINDOW
        guard.unlocked_until = now() + guard.idle_seconds()
        webapi.security_event(monitor.db, "PIN " + ("changed" if action == "change_pin" else "set up"))
        return {"ok": True, "message": "PIN saved."}
    if action == "remove_pin":
        netstore.delete_secret("pin")
        c["lock_on_open"] = False
        if not monitor.demo:
            netstore.save_config(c)
        webapi.security_event(monitor.db, "PIN removed")
        return {"ok": True, "message": "PIN removed."}
    if action == "options":
        if "lock_on_open" in data:
            if data["lock_on_open"] is True and not guard.pin_set():
                return {"ok": False, "message": "Set a PIN first."}
            c["lock_on_open"] = data["lock_on_open"] is True
        if "lock_minutes" in data:
            c["lock_minutes"] = min(240, max(1, to_int(data["lock_minutes"]) or 15))
        if not monitor.demo:
            netstore.save_config(c)
        webapi.security_event(monitor.db, f"App lock {'on' if c.get('lock_on_open') else 'off'}, auto-lock after "
                                   f"{c.get('lock_minutes', 15)} min")
        return {"ok": True, "message": "Saved."}
    return {"ok": False, "message": "Unknown action."}


def whole_number(v, lo, hi):
    """v as an int when it is a whole number lo..hi (int or digit string; not bool/float), else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v.strip())
    return v if isinstance(v, int) and lo <= v <= hi else None


def valid_hhmm(v):
    """"HH:MM" (24-hour) or "" (off); anything else None."""
    if v == "":
        return ""
    return v if isinstance(v, str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v) else None


def in_quiet_hours(start, end, t):
    """True when local time t is in [start, end); the range may cross midnight. Off when either is unset or equal."""
    s, e = valid_hhmm(start or ""), valid_hhmm(end or "")
    if not s or not e or s == e:
        return False
    lt = datetime.fromtimestamp(t)
    m = lt.hour * 60 + lt.minute
    sm, em = int(s[:2]) * 60 + int(s[3:]), int(e[:2]) * 60 + int(e[3:])
    return sm <= m < em if sm < em else (m >= sm or m < em)


def save_settings(monitor, data, test_lock):
    c = monitor.cfg
    drop_alert = None
    # Checked before anything is changed: a bad value saves nothing.
    if "mesh_drop_alert" in data:
        drop_alert = whole_number(data["mesh_drop_alert"], 2, 20)
        if drop_alert is None:
            return {"ok": False, "status": 400,
                    "message": "Extender drop warning must be a whole number from 2 to 20."}
    limits = {}
    for k in ("alert_router_cpu", "alert_router_mem"):
        if k in data:
            v = whole_number(data[k], 0, 100)
            if v is None or 0 < v < 50:
                return {"ok": False, "status": 400,
                        "message": "Router CPU and memory limits must be 0 (off) or a whole number from 50 to 100."}
            limits[k] = v
    quiet = {}
    for k in ("mesh_quiet_start", "mesh_quiet_end"):
        if k in data:
            v = valid_hhmm(data[k])
            if v is None:
                return {"ok": False, "status": 400,
                        "message": "Quiet hours must be times like 22:00 and 07:00 (leave both empty for off)."}
            quiet[k] = v
    host = clean_text(data.get("router_host", c["router_host"]), 200) or c["router_host"]
    if "://" not in host:
        host = "http://" + host
    if not is_private_host(host):
        return {"ok": False, "message": "The router address must be on your home network (for example 192.168.0.1). "
                                        "NetMon never sends your router password to an internet address."}
    user = clean_text(data.get("router_username") or "admin", 64) or "admin"
    changed_login = host.rstrip("/") != c["router_host"].rstrip("/") or user != c["router_username"]
    if changed_login and not data.get("password") and netstore.get_secret("router"):
        return {"ok": False, "message": "You changed the router address or username. Enter the router password "
                                        "again to confirm."}
    rtype = data.get("router_type", c.get("router_type", "auto"))
    if rtype != "auto" and rtype not in drivers.DRIVER_INFO:
        return {"ok": False, "message": "Unknown router type."}
    if rtype != c.get("router_type", "auto") or bool(data.get("router_ssl")) != bool(c.get("router_ssl")):
        c["router_type"], c["router_ssl"] = rtype, data.get("router_ssl") is True
        monitor.detected = None if rtype == "auto" else monitor.detected
        if rtype == "auto":
            monitor.db.kv_set("detected_router", None)
        c["router_client"] = "auto" if rtype not in ("tplink",) else c.get("router_client", "auto")
        monitor.router = None
    c["router_host"] = host.rstrip("/")
    c["router_host_auto"] = False        # the user has confirmed the address (3.14.1)
    c["router_username"] = user
    if changed_login:
        c["router_client"] = "auto"
    for k in ("notify_new_device", "notify_internet", "notify_mesh", "notify_mesh_health", "wifi_auto_scan",
              "ext_read", "notify_dsl", "notify_upnp", "mini_on_top", "mini_open_at_start", "notify_ports",
              "router_guard"):
        if k in data:
            c[k] = data[k] is True
    if drop_alert is not None:
        c["mesh_drop_alert"] = drop_alert
    if "watched_offline_minutes" in data:
        c["watched_offline_minutes"] = min(1440, max(0, to_int(data["watched_offline_minutes"]) or 0))
    if "poll_seconds" in data:
        c["poll_seconds"] = min(600, max(20, to_int(data["poll_seconds"]) or 60))
    c.update(limits)
    c.update(quiet)
    if not monitor.demo:
        netstore.save_config(c)
    monitor.ext_clients = {}     # a saved extender password lifts a stop after a rejected login
    changes = []
    epw = data.get("extender_password")
    if epw:
        netstore.set_secret("extender", str(epw)[:128])
        changes.append("extender password")
    nodes = {norm_mac(n["mac"]): (n.get("name") or n.get("model") or norm_mac(n["mac"]))
             for n in c.get("mesh_nodes") or [] if valid_mac(n.get("mac"))}
    own = data.get("extender_passwords")
    if isinstance(own, dict):
        for m, v in own.items():
            m = valid_mac(m)
            if m in nodes and isinstance(v, str) and v:
                netstore.set_secret(netstore.ext_secret_name(m), v[:128])
                changes.append(f"password for {nodes[m]}")
    clear = data.get("extender_passwords_clear")
    removed = []
    if isinstance(clear, list):
        for m in clear:
            m = valid_mac(m) if isinstance(m, str) else None
            if m in nodes:
                netstore.delete_secret(netstore.ext_secret_name(m))
                removed.append(nodes[m])
    pw = data.get("password")
    if pw:
        monitor.db.kv_set("home_router", None)    # 3.15.0: learn the (new) router again on the next good read
        stored = netstore.set_secret("router", str(pw)[:128])
        changes.append("router password")
        if not stored and not monitor.demo:
            log("Password kept in memory only (Credential Manager unavailable)")
    webapi.security_event(monitor.db, "Settings changed" + (f" (new {', '.join(changes)})" if changes else "")
                   + (f" (password removed for {', '.join(removed)})" if removed else ""))
    if not data.get("test"):
        monitor.reset_router()
        return {"ok": True, "message": "Saved."}
    if monitor.demo:
        return {"ok": True, "message": "Demo mode: settings saved (no real router)."}
    if not test_lock.acquire(blocking=False):
        return {"ok": False, "message": "A test is already running."}
    try:
        return monitor.test_router()
    finally:
        test_lock.release()


def presence(db, start, end, macs=None):
    """{mac: [(s, e, reason)]} - sessions clipped to [start, end]. Open sessions run until `end`."""
    rows = db.q("SELECT mac, start, end, reason FROM sessions WHERE start <= ? AND (end IS NULL OR end >= ?) "
                "ORDER BY start", (end, start))
    out = {}
    for r in rows:
        if macs is not None and r["mac"] not in macs:
            continue
        s_, e_ = max(start, r["start"]), min(end, r["end"] if r["end"] is not None else end)
        if e_ > s_ or r["end"] is None:
            out.setdefault(r["mac"], []).append((s_, max(s_, e_), r["reason"] if r["end"] is not None else None))
    return out


def monitored_secs(db, t0, t1, poll):
    """How long NetMon was actually running in [t0, t1] (sum of gaps between checks, capped)."""
    cap = max(180, 3 * poll)
    ts = [r["ts"] for r in db.q("SELECT ts FROM checks WHERE ts>=? AND ts<=? ORDER BY ts", (t0, t1))]
    total = sum(min(b - a, cap) for a, b in zip(ts, ts[1:]))
    if ts:
        total += min(t1 - ts[-1], cap)
    return max(total, 1)


def label_of(d):
    return d.get("name") or d.get("hostname") or d.get("mac")


# ------------------------------------------------------------------ device categories (3.14.0)
CATEGORIES = ["pc", "console", "tv", "extender", "router", "iphone", "android_phone", "tablet", "apple_watch",
              "android_watch", "washer", "air_purifier", "fridge", "smart_camera", "smart_device", "other"]
CATEGORY_GROUPS = {"Computers": ["pc"], "Gaming": ["console"], "TV": ["tv"], "Network": ["extender", "router"],
                   "Phones": ["iphone", "android_phone"], "Tablets": ["tablet"],
                   "Watches": ["apple_watch", "android_watch"],
                   "Cameras": ["smart_camera"],
                   "Smart home": ["washer", "air_purifier", "fridge", "smart_device"], "Other": ["other"]}
_SMART_MAKERS = ("espressif", "tuya", "lg innotek", "midea", "broadlink", "shelly", "sonoff", "itead",
                 "xiaomi iot", "beijing xiaomi mobile software", "chuango", "hui zhou gaoshengda", "realtek iot")
_PC_MAKERS = ("intel", "dell", "lenovo", "hewlett", "hp inc", "asustek", "micro-star", "gigabyte", "acer",
              "liteon", "azurewave", "rivet", "framework")
_CAT_RULES = [   # (category, regex on "name hostname vendor", lower-cased); first match wins
    ("apple_watch", r"apple[\s_-]*watch|\bwatch\b.*\bapple\b|\bapple\b.*\bwatch\b"),
    ("android_watch", r"galaxy[\s_-]*watch|\bwear\s?os\b|\bwatch\d*\b|smartwatch|\bmi[\s_-]*band\b|amazfit"),
    ("iphone", r"iphone"),
    ("tablet", r"\bipad|galaxy[\s_-]*tab|\btab[\s_-]?[a-z]?\d|\btablet|kindle|fire[\s_-]*hd|mediapad|matepad"),
    ("console", r"playstation|\bps[345]\b|ps[345][\s_-]|\bxbox|nintendo|\bswitch\b|steam[\s_-]*deck"),
    ("smart_camera", r"\bcamera|webcam|cctv|doorbell|ip[\s_-]?cam(?![a-z])|[\s_-]cam(?![a-z])|hikvision|dahua|reolink|"
                     r"ezviz|\bimou\b|\barlo\b|amcrest|foscam|"      # and TP-Link's Tapo C/TC/D models, never an Archer
                     r"^(?=.*(?:tp-?link|tapo))(?!.*archer).*(?<![a-z0-9])(?:t?c\d{2,3}|d\d{3})[a-z]{0,2}(?![a-z0-9])"),
    ("tv", r"\btv\b|[\s_-]tv\b|tv[\s_-]|webos|bravia|roku|chromecast|fire[\s_-]*tv|firestick|android[\s_-]*tv|"
           r"tizen|shield|apple[\s_-]*tv|smart[\s_-]*tv|\blgwebos|\bvizio|hisense|tcl"),
    ("washer", r"washer|washing|\bdryer\b|laundry"),
    ("fridge", r"fridge|refrigerator|freezer"),
    ("air_purifier", r"purifier|air[\s_-]*(cleaner|pur)|\bdyson\b"),
    ("smart_device", r"speaker|\becho\b|alexa|google[\s_-]*home|\bnest\b|sonos|homepod|\biot\b|\bplug\b|"
                     r"\bbulb\b|\blamp\b|vacuum|roborock|thermostat|\bsensor\b"),
    ("android_phone", r"android|galaxy|\bpixel|redmi|xiaomi|\bpoco|oneplus|\boppo|\bvivo|realme|huawei|honor|"
                      r"motorola|\bmoto[\s_-]|nokia|samsung[\s_-]*(phone|sm-)|\bsm-[a-z]\d"),
    ("pc", r"desktop|laptop|notebook|\bpc\b|[\s_-]pc\b|^pc[\s_-]|macbook|\bimac|mac[\s_-]*mini|windows|"
           r"workstation|thinkpad|surface|ideapad|zenbook|vivobook"),
]


def guess_category(mac, hostname, vendor, name="", is_router=False, is_extender=False):
    """A device category key from what NetMon knows (3.14.0). Deterministic; "other" when nothing fits."""
    if is_router:
        return "router"
    if is_extender:
        return "extender"
    text = " ".join(str(x or "") for x in (name, hostname, vendor)).lower()
    for cat, rx in _CAT_RULES:
        if re.search(rx, text):
            return cat
    v = str(vendor or "").lower()
    if any(k in v for k in _SMART_MAKERS):
        return "smart_device"
    if any(k in v for k in _PC_MAKERS):
        return "pc"
    if "apple" in v:
        return "iphone" if not is_random_mac(mac) else "other"
    return "other"


def device_category(d, monitor, vendor=None):
    """(effective category, automatic?) for a device row: the user's choice, else configured extenders and the
    router address, else guess_category."""
    chosen = (d.get("category") or "").strip()
    if chosen in CATEGORIES:
        return chosen, False
    mac = norm_mac(d.get("mac"))
    is_ext = (any(norm_mac(n.get("mac")) == mac for n in monitor.cfg.get("mesh_nodes") or [])
              or (hasattr(monitor, "_radio_of") and monitor._radio_of(mac) is not None))
    is_router = bool(d.get("ip")) and d.get("ip") == router_ip(monitor.cfg)
    return guess_category(mac, d.get("hostname"), vendor if vendor is not None else vendor_of(mac),
                          d.get("name") or "", is_router=is_router, is_extender=is_ext), True


# ------------------------------------------------------------------ family view (3.14.0)
FAMILY_MAX = 12


def _family(monitor):
    out = []
    for m in monitor.cfg.get("family") or []:
        if isinstance(m, dict) and re.fullmatch(r"f\d{1,6}", str(m.get("id") or "")) and clean_text(m.get("name"), 40):
            out.append({"id": m["id"], "name": clean_text(m["name"], 40)})
    return out[:FAMILY_MAX]


def family_action(db, monitor, data):
    """POST /api/family: add, rename, remove a family member, or assign a device to one ("" = nobody)."""
    act = data.get("action")
    members = _family(monitor)
    ids = {m["id"] for m in members}

    def name_ok(raw, skip=None):
        if not isinstance(raw, str):
            return None, "Enter a name."
        n = clean_text(raw, 40)
        if not n:
            return None, "Enter a name."
        if len(raw.strip()) > 40:
            return None, "A name can be at most 40 characters."
        if any(m["name"].lower() == n.lower() and m["id"] != skip for m in members):
            return None, f"{n} is already in your family list."
        return n, None

    if act == "add":
        if len(members) >= FAMILY_MAX:
            return {"ok": False, "status": 400, "message": f"At most {FAMILY_MAX} family members."}
        n, err = name_ok(data.get("name"))
        if err:
            return {"ok": False, "status": 400, "message": err}
        num = max([int(m["id"][1:]) for m in members] + [0]) + 1
        members.append({"id": f"f{num}", "name": n})
        result = {"ok": True, "id": f"f{num}"}
    elif act == "rename":
        mid = data.get("id") if isinstance(data.get("id"), str) else None
        if mid not in ids:
            return {"ok": False, "status": 400, "message": "Unknown family member."}
        n, err = name_ok(data.get("name"), skip=mid)
        if err:
            return {"ok": False, "status": 400, "message": err}
        for m in members:
            if m["id"] == mid:
                m["name"] = n
        result = {"ok": True}
    elif act == "remove":
        mid = data.get("id") if isinstance(data.get("id"), str) else None
        if mid not in ids:
            return {"ok": False, "status": 400, "message": "Unknown family member."}
        members = [m for m in members if m["id"] != mid]
        db.x("UPDATE devices SET owner='' WHERE owner=?", (mid,))
        result = {"ok": True}
    elif act == "assign":
        mac = valid_mac(data.get("mac"))
        mid = data.get("id") if isinstance(data.get("id"), str) else None
        if not mac or not db.q("SELECT mac FROM devices WHERE mac=?", (mac,)):
            return {"ok": False, "status": 400, "message": "Unknown device."}
        if mid not in ids and mid != "":
            return {"ok": False, "status": 400, "message": "Unknown family member."}
        db.x("UPDATE devices SET owner=? WHERE mac=?", (mid, mac))
        return {"ok": True}
    else:
        return {"ok": False, "status": 400, "message": "Unknown action."}
    monitor.cfg["family"] = members
    if not monitor.demo:
        netstore.save_config(monitor.cfg)
    return result


def family_view(db, monitor):
    """GET /api/family: each member's devices, whether they're online, today's data and when last seen."""
    m0 = midnight_ts()
    today = {r["mac"]: r["b"] for r in db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac", (m0,))}
    week = {r["mac"]: r["b"] for r in db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac",
                                           (now() - 7 * 86400,))}
    month = {r["mac"]: r["b"] for r in db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac",
                                            (month_start_ts(),))}
    total = lambda tbl, mine: (sum(tbl[d["mac"]] for d in mine if tbl.get(d["mac"]) is not None)
                               if any(tbl.get(d["mac"]) is not None for d in mine) else None)
    devs = db.q("SELECT * FROM devices")
    out = []
    for m in _family(monitor):
        mine = [d for d in devs if (d.get("owner") or "") == m["id"]]
        known = [today[d["mac"]] for d in mine if today.get(d["mac"]) is not None]
        out.append({"id": m["id"], "name": m["name"],
                    "devices": [{"mac": d["mac"], "label": label_of(d), "category": device_category(d, monitor)[0],
                                 "online": bool(d["online"])} for d in
                                sorted(mine, key=lambda d: (not d["online"], str(label_of(d)).lower()))],
                    "online": any(d["online"] for d in mine), "online_count": sum(1 for d in mine if d["online"]),
                    "today_bytes": sum(known) if known else None,
                    "week_bytes": total(week, mine), "month_bytes": total(month, mine),
                    "last_seen": max((d["last_seen"] or 0 for d in mine), default=None) or None})
    ids = {m["id"] for m in out}
    return {"members": out, "unassigned": sum(1 for d in devs if (d.get("owner") or "") not in ids)}


# ------------------------------------------------------------------ network map (3.14.0)
MAP_MAX_DEVICES = 250


def network_map(db, monitor):
    """GET /api/map: internet → router → extenders → devices, from everything NetMon has seen."""
    t = now()
    st = monitor.status or {}
    nodes = [{"id": "internet", "kind": "internet", "label": "Internet", "online": st.get("internet_ok") is not False},
             {"id": "router", "kind": "router", "label": router_label(monitor), "ip": router_ip(monitor.cfg),
              "online": True, "category": "router"}]
    links = [{"from": "internet", "to": "router", "conn": "WIRED"}]
    mstate = db.kv_get("mesh_state", {}) or {}
    ext_ids = {}
    for n in monitor.cfg.get("mesh_nodes") or []:
        mac = norm_mac(n.get("mac"))
        if not mac:
            continue
        nid = "ext:" + mac
        ext_ids[mac] = nid
        s = mstate.get(n.get("mac"), {}) or mstate.get(mac, {})
        nodes.append({"id": nid, "kind": "extender", "label": n.get("name") or n.get("model") or mac, "mac": mac,
                      "ip": lan_ip(n.get("ip") or "") or s.get("ip") or "", "online": bool(s.get("online")),
                      "category": "extender"})
        links.append({"from": "router", "to": nid, "conn": _map_conn(" ".join(str(x) for x in s.get("links") or []))})
    behind = {}
    for n, lst in monitor._ext_fresh_lists(t):
        for d in lst:
            m = norm_mac(d.get("mac"))
            if m and norm_mac(n.get("mac")) in ext_ids:
                behind.setdefault(m, ext_ids[norm_mac(n.get("mac"))])
    rows = db.q("SELECT * FROM devices WHERE last_seen>=? ORDER BY online DESC, last_seen DESC", (t - 86400,))
    for d in rows:
        if len([x for x in nodes if x["kind"] == "device"]) >= MAP_MAX_DEVICES:
            break
        if d["mac"] in ext_ids:
            continue
        cat, _ = device_category(d, monitor)
        nodes.append({"id": d["mac"], "kind": "device", "label": label_of(d), "mac": d["mac"], "ip": d["ip"] or "",
                      "online": bool(d["online"]), "category": cat, "this_pc": d["mac"] == monitor.pc_mac})
        links.append({"from": behind.get(d["mac"], "router"), "to": d["mac"], "conn": _map_conn(d["conn"] or "")})
    return {"nodes": nodes, "links": links, "at": t}


def _map_conn(text):
    """A link type for the map: WIRED, HOST_2G, HOST_5G or "" (unknown)."""
    t = str(text or "").upper()
    if "WIRE" in t or "ETH" in t or "LAN" in t:
        return "WIRED"
    if "5G" in t or "5 G" in t or "6G" in t:
        return "HOST_5G"
    if "2G" in t or "2.4" in t:
        return "HOST_2G"
    return ""


def router_label(monitor):
    """The router's name for the map and the router card: the detected model, else the driver's label (3.14.0)."""
    det = monitor.detected or {}
    model = clean_text(det.get("model") or "", 60)
    if model:
        return model
    info = drivers.DRIVER_INFO.get(monitor.router_type()) or {}
    return "Router" if monitor.router_type() == "universal" else (info.get("label") or "Router")


# ------------------------------------------------------------------ translations for notifications (3.14.0)
NOTIFY_AR = {
    "Router changed?": "هل تغيّر الراوتر؟",
    "Port opened to the internet": "فُتح منفذ على الإنترنت",
    "New device on your network": "جهاز جديد على شبكتك",
    "Internet is down": "الإنترنت منقطع",
    "Internet is back": "عاد الإنترنت",
    "Watched device offline": "جهاز مراقَب غير متصل",
    "Mesh extender offline": "موسّع الشبكة غير متصل",
    "Mesh extender back online": "عاد موسّع الشبكة للاتصال",
    "Mesh extender unstable": "موسّع الشبكة غير مستقر",
    "Mesh extender not answering": "موسّع الشبكة لا يستجيب",
    "Mesh extender not linked": "موسّع الشبكة غير مرتبط بالراوتر",
    "Router CPU high": "حمل معالج الراوتر مرتفع",
    "Router memory high": "استهلاك ذاكرة الراوتر مرتفع",
    "DSL line down": "خط DSL منقطع",
    "DSL line back up": "عاد خط DSL",
    "DSL noise margin low": "هامش الضوضاء في خط DSL منخفض",
    "Turn on UPnP in your router": "شغّل UPnP في الراوتر",
    "TP-Link: open the router's page, go to Advanced → NAT Forwarding → UPnP and turn it on. If Windows asked, allow NetMon on Private networks.": "TP-Link: افتح صفحة الراوتر، ثم Advanced ← NAT Forwarding ← UPnP وشغّله. إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "ASUS: open the router's page, go to WAN → Internet Connection, set Enable UPnP to Yes and press Apply. If Windows asked, allow NetMon on Private networks.": "ASUS: افتح صفحة الراوتر، ثم WAN ← Internet Connection، واضبط Enable UPnP على Yes واضغط Apply. إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "MikroTik: in IP → UPnP tick Enabled, then add the LAN interface as internal and the WAN interface as external. If Windows asked, allow NetMon on Private networks.": "MikroTik: في IP ← UPnP فعّل Enabled، ثم أضف واجهة الشبكة المحلية كداخلية وواجهة WAN كخارجية. إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "Huawei: open the router's page and turn on UPnP (usually under Advanced or Forward Rules). If Windows asked, allow NetMon on Private networks.": "Huawei: افتح صفحة الراوتر وشغّل UPnP (عادةً ضمن Advanced أو Forward Rules). إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "4G/5G router: open the router's page and turn on UPnP (usually under Advanced or Security settings). If Windows asked, allow NetMon on Private networks.": "راوتر 4G/5G: افتح صفحة الراوتر وشغّل UPnP (عادةً ضمن الإعدادات المتقدمة أو الأمان). إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "Open your router's page and turn on UPnP (usually under Advanced, NAT or Network settings). If Windows asked, allow NetMon on Private networks.": "افتح صفحة الراوتر وشغّل UPnP (عادةً ضمن Advanced أو NAT أو إعدادات الشبكة). إذا سألك Windows، اسمح لـ NetMon على الشبكات الخاصة.",
    "NetMon": "NetMon",
}


# 3.14.2: how to turn on UPnP, by router brand (menu paths only where known)
UPNP_HELP = {
    "tplink": "TP-Link: open the router's page, go to Advanced → NAT Forwarding → UPnP and turn it on. If Windows asked, allow NetMon on Private networks.",
    "asus": "ASUS: open the router's page, go to WAN → Internet Connection, set Enable UPnP to Yes and press Apply. If Windows asked, allow NetMon on Private networks.",
    "mikrotik": "MikroTik: in IP → UPnP tick Enabled, then add the LAN interface as internal and the WAN interface as external. If Windows asked, allow NetMon on Private networks.",
    "huawei_hg": "Huawei: open the router's page and turn on UPnP (usually under Advanced or Forward Rules). If Windows asked, allow NetMon on Private networks.",
    "mobile": "4G/5G router: open the router's page and turn on UPnP (usually under Advanced or Security settings). If Windows asked, allow NetMon on Private networks.",
    "other": "Open your router's page and turn on UPnP (usually under Advanced, NAT or Network settings). If Windows asked, allow NetMon on Private networks.",
}
UPNP_NOTICE_AFTER = 300            # seconds of failing UPnP before telling the user
UPNP_RENOTIFY = 7 * 86400          # at most one UPnP notification a week (kv upnp_notified)


def upnp_help(router_type):
    """Steps to turn on UPnP for this kind of router (3.14.2)."""
    if router_type in ("tplink", "asus", "mikrotik", "huawei_hg"):
        return UPNP_HELP[router_type]
    if router_type in ("huawei", "zte"):
        return UPNP_HELP["mobile"]
    return UPNP_HELP["other"]


def t(lang, english):
    """Notification text in the user's language (3.14.0): Arabic when lang is "ar" and a translation exists."""
    if lang == "ar":
        return NOTIFY_AR.get(english, english)
    return english


def csv_safe(value):
    """Text for a CSV cell that a spreadsheet won't run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_log(db, monitor, fmt, days):
    """Write the Activity log (newest first) to EXPORT_DIR as CSV or JSON (3.10.0)."""
    if fmt not in ("csv", "json"):
        return {"ok": False, "message": "Choose CSV or JSON."}
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 365:
        return {"ok": False, "message": "Choose a range of 0 (all) to 365 days."}
    since = now() - days * 86400 if days else 0
    rows = db.q("SELECT * FROM events WHERE ts>=? ORDER BY ts DESC", (since,))
    names = {d["mac"]: label_of(d) for d in db.q("SELECT * FROM devices")}
    stamp = lambda ts: datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    events = [{"time": stamp(r["ts"]), "ts": r["ts"], "kind": r["kind"] or "", "device": names.get(r["mac"], "") if r["mac"] else "",
               "mac": r["mac"] or "", "message": r["message"] or ""} for r in rows]
    folder = Path(EXPORT_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"NetMon-activity-{datetime.now().strftime('%Y%m%d-%H%M%S')}.{fmt}"
    if fmt == "csv":
        import csv
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Time", "Kind", "Device", "MAC", "Message"])
            for e in events:
                w.writerow([csv_safe(e[k]) for k in ("time", "kind", "device", "mac", "message")])
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"exported_at": stamp(now()), "version": VERSION, "days": days, "events": events,
                       "extenders": ext_summary(db, monitor, since)}, f, ensure_ascii=False, indent=1)
    return {"ok": True, "path": str(path), "rows": len(events),
            "message": f"Saved {len(events)} entries to {path}"}


def ext_summary(db, monitor, since):
    """Per configured extender over [since, now]: uptime %, drops and average response (3.15.0)."""
    out = []
    for n in monitor.cfg.get("mesh_nodes") or []:
        mac = norm_mac(n.get("mac"))
        r = db.q("SELECT COUNT(*) c, SUM(ok) ok, SUM(drop_start) drops, AVG(ms) ms FROM mesh_checks "
                 "WHERE mac=? AND ts>=?", (mac, since))[0]
        out.append({"mac": mac, "name": n.get("name") or n.get("model") or mac, "checks": r["c"],
                    "uptime_pct": round(100 * (r["ok"] or 0) / r["c"], 1) if r["c"] else None,
                    "drops": r["drops"] or 0, "ms_avg": round(r["ms"], 1) if r["ms"] is not None else None})
    return out


def export_mesh(db, monitor, fmt, days):
    """Write the extender health history (mesh_checks) to EXPORT_DIR as CSV or JSON (3.15.0)."""
    if fmt not in ("csv", "json"):
        return {"ok": False, "message": "Choose CSV or JSON."}
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 365:
        return {"ok": False, "message": "Choose a range of 0 (all) to 365 days."}
    since = now() - days * 86400 if days else 0
    names = {norm_mac(n.get("mac")): n.get("name") or n.get("model") or "" for n in monitor.cfg.get("mesh_nodes") or []}
    stamp = lambda ts: datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    yn = lambda v: None if v is None else bool(v)
    checks = [{"time": stamp(r["ts"]), "ts": r["ts"], "extender": names.get(r["mac"], r["mac"]), "mac": r["mac"],
               "answering": yn(r["ok"]), "ms": r["ms"], "listed": yn(r["listed"]), "signal": r["signal"],
               "drop": bool(r["drop_start"])}
              for r in db.q("SELECT * FROM mesh_checks WHERE ts>=? ORDER BY ts", (since,))]
    folder = Path(EXPORT_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"NetMon-extenders-{datetime.now().strftime('%Y%m%d-%H%M%S')}.{fmt}"
    if fmt == "csv":
        import csv
        word = lambda v: "" if v is None else ("yes" if v else "no")
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Time", "Extender", "MAC", "Answering", "Response ms", "Listed by router", "Signal dBm", "Drop"])
            for c in checks:
                w.writerow([c["time"], csv_safe(c["extender"]), c["mac"], word(c["answering"]),
                            "" if c["ms"] is None else c["ms"], word(c["listed"]),
                            "" if c["signal"] is None else c["signal"], "yes" if c["drop"] else ""])
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"exported_at": stamp(now()), "version": VERSION, "days": days,
                       "summary": ext_summary(db, monitor, since), "checks": checks}, f, ensure_ascii=False, indent=1)
    return {"ok": True, "path": str(path), "rows": len(checks), "message": f"Saved {len(checks)} checks to {path}"}


def analytics(db, monitor, days):
    t1 = now()
    t0 = t1 - days * 86400
    devs = {d["mac"]: d for d in db.q("SELECT * FROM devices")}
    nodes = {n["mac"]: n for n in monitor.cfg.get("mesh_nodes") or []}
    pres = presence(db, t0, t1)
    per = []
    for mac, d in devs.items():
        ss = pres.get(mac, [])
        secs = sum(e - s for s, e, _ in ss)
        per.append({"mac": mac, "label": label_of(d), "vendor": vendor_of(mac), "online_secs": secs,
                    "sessions": len(ss), "disconnects": sum(1 for *_, r in ss if r == "offline"),
                    "longest": max((e - s for s, e, _ in ss), default=0), "online": d["online"],
                    "trusted": d["trusted"], "first_seen": d["first_seen"],
                    "spans": [[round(s), round(e)] for s, e, _ in ss] if days <= 7 else None})
    per.sort(key=lambda x: -x["online_secs"])
    mesh = []
    for mac, n in nodes.items():
        ss = pres.get(mac, [])
        mesh.append({"mac": mac, "name": n.get("name") or n.get("model"),
                     "online_secs": sum(e - s for s, e, _ in ss),
                     "disconnects": sum(1 for *_, r in ss if r == "offline"),
                     "spans": [[round(s), round(e)] for s, e, _ in ss] if days <= 7 else None})
    # internet: uptime, outages, latency
    chk = db.q("SELECT ts, internet_ok, latency_ms, router_ok, clients FROM checks WHERE ts>=? ORDER BY ts", (t0,))
    outages, cur, gap = [], None, max(180, 3 * monitor.cfg["poll_seconds"])
    prev_ts = None
    for c in chk:
        if prev_ts and c["ts"] - prev_ts > gap and cur:   # monitoring gap ends an outage record
            outages.append(cur); cur = None
        if not c["internet_ok"]:
            cur = cur or {"start": c["ts"], "end": c["ts"]}
            cur["end"] = c["ts"]
        elif cur:
            cur["end"] = c["ts"]; outages.append(cur); cur = None
        prev_ts = c["ts"]
    if cur:
        outages.append(cur)
    outages = [o for o in outages if o["end"] - o["start"] >= 0]
    lats = sorted(c["latency_ms"] for c in chk if c["latency_ms"] is not None)
    uptime = (sum(1 for c in chk if c["internet_ok"]) / len(chk)) if chk else None
    # devices online over time
    bucket = 3600 if days <= 2 else (3 * 3600 if days <= 7 else 86400)
    series = {}
    for c in chk:
        if c["router_ok"]:
            b = int(c["ts"] // bucket * bucket)
            series.setdefault(b, []).append(c["clients"] or 0)
    clients_series = [{"b": b, "avg": sum(v) / len(v), "max": max(v)} for b, v in sorted(series.items())]
    # usage by hour of day (internet)
    hours = [0] * 24
    for r in db.q("SELECT ts, rx, tx FROM wan WHERE ts>=?", (t0,)):
        hours[datetime.fromtimestamp(r["ts"]).hour] += (r["rx"] or 0) + (r["tx"] or 0)
    tot = db.q("SELECT SUM(rx) rx, SUM(tx) tx FROM wan WHERE ts>=?", (t0,))[0]
    new_devs = [{"mac": d["mac"], "label": label_of(d), "first_seen": d["first_seen"], "vendor": vendor_of(d["mac"])}
                for d in devs.values() if (d["first_seen"] or 0) >= t0]
    return {"days": days, "t0": t0, "t1": t1, "devices": per, "mesh": mesh,
            "monitored": monitored_secs(db, t0, t1, monitor.cfg["poll_seconds"]),
            "internet": {"uptime": uptime, "outages": outages[-50:], "outage_count": len(outages),
                         "downtime": sum(o["end"] - o["start"] for o in outages),
                         "lat_avg": sum(lats) / len(lats) if lats else None,
                         "lat_p95": lats[int(len(lats) * 0.95) - 1] if len(lats) >= 20 else None,
                         "rx": tot["rx"] or 0, "tx": tot["tx"] or 0},
            "clients_series": clients_series, "clients_bucket": bucket,
            "usage_by_hour": hours, "new_devices": sorted(new_devs, key=lambda x: -x["first_seen"]),
            "health": db.q("SELECT AVG(cpu) cpu_avg, MAX(cpu) cpu_max, AVG(mem) mem_avg, MAX(mem) mem_max "
                           "FROM router_health WHERE ts>=?", (t0,))[0],
            "mesh_health": mesh_health_summary(db, monitor, t0, days * 24)}


def device_detail(db, monitor, mac, days=7):
    mac = norm_mac(mac)
    rows = db.q("SELECT * FROM devices WHERE mac=?", (mac,))
    if not rows:
        return {"error": "not found"}
    d = rows[0]
    t1 = now()
    t0 = t1 - days * 86400
    ss = presence(db, t0, t1).get(mac, [])
    # typical hours: share of days the device was online during each hour of the day
    hour_secs = [0.0] * 24
    for s_, e_, _ in ss:
        x = s_
        while x < e_:
            dt = datetime.fromtimestamp(x)
            nxt = min(e_, dt.replace(minute=0, second=0, microsecond=0).timestamp() + 3600)
            hour_secs[dt.hour] += nxt - x
            x = nxt
    m0 = midnight_ts()
    today = sum(min(e, t1) - max(s, m0) for s, e, _ in ss if e > m0)
    traffic_today = db.q("SELECT SUM(bytes) b FROM traffic WHERE mac=? AND ts>=?", (mac, m0))[0]["b"]
    ev = db.q("SELECT * FROM events WHERE mac=? ORDER BY ts DESC LIMIT 40", (mac,))
    return {"device": dict(d, vendor=vendor_of(mac), random_mac=is_random_mac(mac), this_pc=mac == monitor.pc_mac),
            "days": days, "t0": t0, "t1": t1, "spans": [[s, e] for s, e, _ in ss],
            "online_secs": sum(e - s for s, e, _ in ss), "today_secs": max(0, today),
            "monitored": monitored_secs(db, t0, t1, monitor.cfg["poll_seconds"]),
            "sessions": len(ss), "disconnects": sum(1 for *_, r in ss if r == "offline"),
            "longest": max((e - s for s, e, _ in ss), default=0),
            "hour_share": [min(1, h / (days * 3600)) for h in hour_secs],
            "traffic_today": traffic_today, "events": ev, "visits": device_visits(db, monitor, mac),
            **activity_timeline(db, [mac], days)}


def _visit_usage(db, mac, start, end):
    """Data and packets a device used in (start, end], from the per-poll rows (3.16.0)."""
    b = db.q("SELECT SUM(bytes) b, COUNT(bytes) n FROM traffic WHERE mac=? AND ts>? AND ts<=?", (mac, start, end))[0]
    p = db.q("SELECT SUM(packets) p, COUNT(*) n FROM packets WHERE mac=? AND ts>? AND ts<=?", (mac, start, end))[0]
    by = b["b"] if b["n"] else None
    pk = p["p"] if p["n"] else None
    return by, pk, ("bytes" if by is not None else "packets" if pk is not None else "none")


def device_visits(db, monitor, mac, limit=20):
    """A device's visits (connections), newest first, with how long each lasted and what it used (3.16.0).
    Usage is "bytes" when the router (or this PC) reported data, "packets" when it only counts packets,
    else "none". A visit still going has end None and runs until now."""
    mac = norm_mac(mac)
    t = now()
    limit = max(1, min(100, int(limit)))
    rows = db.q("SELECT start, end, reason FROM sessions WHERE mac=? ORDER BY start DESC LIMIT ?", (mac, limit))
    out = []
    for r in rows:
        end = r["end"] if r["end"] is not None else t
        by, pk, kind = _visit_usage(db, mac, r["start"], end)
        out.append({"start": r["start"], "end": r["end"], "secs": max(0, end - r["start"]),
                    "reason": r["reason"] if r["end"] is not None else None,
                    "bytes": by, "packets": pk, "usage": kind})
    return out


def live_usage(db, monitor):
    """GET /api/live_usage: every device online now, with how long it has been connected this visit and what it
    has used since joining, busiest first (3.16.0). Read-only."""
    t = now()
    open_s = {r["mac"]: r["start"] for r in db.q("SELECT mac, MAX(start) start FROM sessions WHERE end IS NULL GROUP BY mac")}
    out = []
    for d in db.q("SELECT * FROM devices WHERE online=1"):
        mac = d["mac"]
        since = open_s.get(mac) or d.get("last_seen") or t
        by, pk, kind = _visit_usage(db, mac, since, t)
        out.append({"mac": mac, "name": Monitor.label(d), "category": d.get("category"), "this_pc": mac == monitor.pc_mac,
                    "since": since, "secs": max(0, t - since), "bytes": by, "packets": pk, "usage": kind,
                    "rate": monitor.device_rate(mac, t), "pps": monitor.device_pps(mac, t),
                    "activity": activity_level(monitor.device_pps(mac, t))})
    out.sort(key=lambda x: (-(x["rate"] or 0), -(x["pps"] or 0), -(x["bytes"] or 0), -(x["packets"] or 0), x["name"].lower()))
    return out


def _union(spans):
    """Merge overlapping (start, end) spans so time online is never counted twice."""
    out = []
    for s_, e_ in sorted(spans):
        if out and s_ <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e_)
        else:
            out.append([s_, e_])
    return out


def activity_timeline(db, macs, days):
    """Day by day for the last `days` calendar days: time online (sessions of all `macs` merged) and data used, plus
    data by hour of day. Device details and family members use it (3.15.0)."""
    days = max(1, min(30, int(days)))
    t1 = now()
    start = midnight_ts() - (days - 1) * 86400
    starts = [start + i * 86400 for i in range(days)]
    starts = [datetime.fromtimestamp(x).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
              for x in starts]                                        # exact local midnights across DST changes
    pres = presence(db, starts[0], t1, set(macs))
    spans = _union([(s_, e_) for m in macs for s_, e_, _ in pres.get(m, [])])
    q = ",".join("?" * len(macs))
    rows = (db.q(f"SELECT ts, bytes FROM traffic WHERE ts>=? AND mac IN ({q})", (starts[0], *macs))  # nosec B608 - only ? placeholders
            if macs else [])
    daily = []
    for i, d0 in enumerate(starts):
        d1 = starts[i + 1] if i + 1 < len(starts) else t1
        on = sum(max(0, min(e_, d1) - max(s_, d0)) for s_, e_ in spans)
        daily.append({"day": d0, "online_secs": on, "bytes": 0})
    hour_bytes = [0] * 24
    for r in rows:
        i = min(len(starts) - 1, max(0, sum(1 for x in starts if x <= r["ts"]) - 1))
        daily[i]["bytes"] += r["bytes"] or 0
        hour_bytes[datetime.fromtimestamp(r["ts"]).hour] += r["bytes"] or 0
    return {"daily": daily, "hour_bytes": hour_bytes, "has_bytes": bool(rows)}


def family_timeline(db, monitor, member, days=7):
    """GET /api/family_timeline: a family member's days online (devices merged) and data used (3.15.0)."""
    m = next((x for x in _family(monitor) if x["id"] == member), None)
    if m is None:
        return None
    macs = [d["mac"] for d in db.q("SELECT mac FROM devices WHERE owner=?", (member,))]
    return {"id": m["id"], "name": m["name"], "devices": len(macs), **activity_timeline(db, macs, days)}


DSL_LOW_SNR = 6.0      # dB: below this downstream noise margin a VDSL line often drops or retrains
DSL_UP_WORDS = {"up", "showtime", "connected"}


def dsl_is_up(line):
    if not line:
        return False
    status = str(line.get("status") or "").strip().lower()
    if status:
        return status in DSL_UP_WORDS
    return (line.get("down_kbps") or 0) > 0


def dsl_view(db, monitor, hours):
    """GET /api/dsl: the current line, its history and counts of drops and resyncs (3.12.0)."""
    try:
        hours = min(720, max(1, float(hours)))
    except (TypeError, ValueError):
        hours = 24
    start = now() - hours * 3600
    rows = db.q("SELECT * FROM dsl WHERE ts >= ? ORDER BY ts", (start,))
    msgs = [r["message"] for r in db.q("SELECT message FROM events WHERE kind='dsl' AND ts >= ?", (start,))]
    st = db.kv_get("dsl_state", None) or {}
    return {"current": monitor.status.get("dsl"), "rows": rows, "hours": hours,
            "uptime_pct": (sum(1 for r in rows if r["up"]) / len(rows)) if rows else None,
            "drops": sum(1 for m in msgs if m.startswith("DSL line dropped")),
            "resyncs": sum(1 for m in msgs if m.startswith("DSL line resynced")),
            "since": st.get("since") if st.get("up") else None}


def router_health(db, hours):
    start = now() - hours * 3600
    if hours <= 24:
        rows = db.q("SELECT ts, cpu, mem, cpu AS cpu_max, mem AS mem_max FROM router_health WHERE ts>=? ORDER BY ts", (start,))
        bucket = None
    else:
        bucket = 900 if hours <= 168 else 3600
        rows = db.q(f"SELECT CAST(ts/{bucket} AS INTEGER)*{bucket}+{bucket // 2} AS ts, AVG(cpu) cpu, AVG(mem) mem, "
                    f"MAX(cpu) cpu_max, MAX(mem) mem_max FROM router_health WHERE ts>=? GROUP BY CAST(ts/{bucket} AS INTEGER) "
                    f"ORDER BY ts", (start,))
    agg = db.q("SELECT AVG(cpu) cpu_avg, MAX(cpu) cpu_max, AVG(mem) mem_avg, MAX(mem) mem_max FROM router_health WHERE ts>=?",
               (start,))[0]
    return {"hours": hours, "bucket": bucket, "rows": rows, "t0": start, "t1": now(), **agg}


def ext_period(db, mac, t0, hours):
    """Uptime %, drops and response time for one extender since t0 (None when there are no checks)."""
    r = db.q("SELECT COUNT(*) n, AVG(ok) up, SUM(drop_start) d, AVG(ms) a, MAX(ms) m FROM mesh_checks "
             "WHERE mac=? AND ts>=?", (norm_mac(mac), t0))[0]
    if not r["n"]:
        return None
    drops = int(r["d"] or 0)
    return {"checks": r["n"], "uptime_pct": round(r["up"] * 100, 1), "drops": drops,
            "drops_per_day": round(drops / max(hours / 24, 1), 2),
            "ms_avg": round(r["a"], 1) if r["a"] is not None else None, "ms_max": r["m"]}


def ext_series(db, mac, t0, hours):
    """Chart points: raw checks up to 24 h, 15-minute buckets up to 7 days, hourly above."""
    if hours <= 24:
        return db.q("SELECT ts, ok*100.0 AS ok_pct, ms, signal FROM mesh_checks WHERE mac=? AND ts>=? ORDER BY ts",
                    (norm_mac(mac), t0))
    b = 900 if hours <= 168 else 3600
    return db.q(f"SELECT CAST(ts/{b} AS INTEGER)*{b}+{b // 2} AS ts, AVG(ok)*100.0 AS ok_pct, AVG(ms) AS ms, "
                f"AVG(signal) AS signal FROM mesh_checks WHERE mac=? AND ts>=? GROUP BY CAST(ts/{b} AS INTEGER) "
                f"ORDER BY ts", (norm_mac(mac), t0))


def mesh_health(db, monitor, hours):
    """Per extender: whether it is checked, its live status, period figures and a chart series."""
    t1 = now()
    t0 = t1 - hours * 3600
    nodes = []
    for n, mac, state, ip in monitor.ext_targets():
        e = {"mac": n["mac"], "name": n.get("name") or n.get("model"), "check_state": state,
             "ip": ip if state == "checked" else None, "live": None, "period": None, "series": []}
        if state == "checked":
            e.update(live=monitor.ext_live(mac), period=ext_period(db, mac, t0, hours),
                     series=ext_series(db, mac, t0, hours))
        nodes.append(e)
    return {"hours": hours, "t0": t0, "t1": t1, "nodes": nodes}


def port_view(db, monitor):
    """GET /api/ports: the router's port mappings with the device behind each and whether it's risky (3.15.0)."""
    st = db.kv_get("open_ports", None) or {}
    labels = monitor._labels_by_ip()
    rip = router_ip(monitor.cfg)
    ports = []
    for m in st.get("list") or []:
        risk = port_risk(m, rip)
        ports.append(dict(m, device=labels.get(m["int_client"]) or ("Router" if m["int_client"] == rip else ""),
                          risky=bool(risk), risk=risk))
    ports.sort(key=lambda p: (not p["risky"], p["ext_port"]))
    return {"at": st.get("at"), "error": st.get("error"), "ports": ports, "checked": bool(st)}


def mesh_health_summary(db, monitor, t0, hours):
    """One line per extender for the Analytics tab; the same figures as mesh_health's period."""
    out = []
    for n, mac, st, _ in monitor.ext_targets():
        p = ext_period(db, mac, t0, hours) if st == "checked" else None
        out.append({"mac": n["mac"], "name": n.get("name") or n.get("model"), "check_state": st,
                    "uptime_pct": p["uptime_pct"] if p else None, "drops": p["drops"] if p else None})
    return out


def wan_totals(db, monitor):
    """Today's and this month's internet usage, including the last minute not yet written to history."""
    prx, ptx = monitor.pending
    t = db.q("SELECT SUM(rx) rx, SUM(tx) tx FROM wan WHERE ts>=?", (midnight_ts(),))[0]
    m = db.q("SELECT SUM(rx) rx, SUM(tx) tx FROM wan WHERE ts>=?", (month_start_ts(),))[0]
    return ({"rx": (t["rx"] or 0) + prx, "tx": (t["tx"] or 0) + ptx},
            {"rx": (m["rx"] or 0) + prx, "tx": (m["tx"] or 0) + ptx})


def wifi_view(db, monitor):
    """The latest scan's access points (own or neighbour) and the recommendation over the last 24 hours."""
    last = db.kv_get("wifi_last", None) or {}
    top = db.q("SELECT MAX(ts) t FROM wifi_aps")[0]["t"]
    rows = db.q("SELECT * FROM wifi_aps WHERE ts >= ? ORDER BY ts", (min(top, now() - WIFI_WINDOW),)) if top else []
    scans = {}
    for r in rows:
        scans.setdefault(r["ts"], []).append({"ssid": r["ssid"] or "", "bssid": r["bssid"], "band": r["band"],
                                              "channel": r["channel"], "signal": r["signal"], "util": r["util"]})
    own = monitor.wifi_is_own()
    ordered = [scans[k] for k in sorted(scans)]
    latest = ordered[-1] if ordered else []
    window = [scans[k] for k in sorted(scans) if k >= now() - WIFI_WINDOW] or ([latest] if latest else [])
    bands = wifiscan.recommend(window, own) if latest else {}
    aps = sorted(({**a, "own": own(a)} for a in latest), key=lambda a: (a["band"], a["channel"], -a["signal"]))
    return {"last": last, "scan_ts": top, "aps": aps, "bands": bands,
            "auto": monitor.cfg.get("wifi_auto_scan") is True, "own_ssids": list(monitor.cfg.get("wifi_own_ssids") or []),
            "scanning": monitor.wifi_lock.locked()}


def summary(db, monitor):
    m0, mo = midnight_ts(), month_start_ts()
    today = {r["mac"]: r["b"] for r in db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac", (m0,))}
    week = {r["mac"]: r["b"] for r in
            db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac", (now() - 7 * 86400,))}
    month = {r["mac"]: r["b"] for r in db.q("SELECT mac, SUM(bytes) b FROM traffic WHERE ts>=? GROUP BY mac", (mo,))}
    devs = db.q("SELECT * FROM devices ORDER BY online DESC, last_seen DESC")
    blocked = db.kv_get("blocked", {}) or {}
    pres_today = presence(db, m0, now())
    for d in devs:
        d["today"] = today.get(d["mac"])
        d["week"] = week.get(d["mac"])
        d["month"] = month.get(d["mac"])
        d["rate"] = monitor.device_rate(d["mac"])
        d["pps"] = monitor.device_pps(d["mac"]) if d.get("online") else None
        d["activity"] = activity_level(d["pps"])
        d["random_mac"] = is_random_mac(d["mac"])
        d["this_pc"] = d["mac"] == monitor.pc_mac
        d["vendor"] = vendor_of(d["mac"])
        d["online_today"] = sum(e - s_ for s_, e, _ in pres_today.get(d["mac"], []))
        d["via"] = monitor.ext_via(d["mac"], now())
        d["blocked"] = d["mac"] in blocked
        d["category"], d["category_auto"] = device_category(d, monitor, d["vendor"])
        d["owner"] = d.get("owner") or ""
    w_today, w_month = wan_totals(db, monitor)
    up = db.q("SELECT AVG(internet_ok) u FROM checks WHERE ts>=?", (now() - 86400,))[0]["u"]
    lat = db.q("SELECT ts, latency_ms, internet_ok FROM checks WHERE ts>=? ORDER BY ts", (now() - 6 * 3600,))
    ev = db.q("SELECT * FROM events ORDER BY ts DESC LIMIT 300")
    mstate = db.kv_get("mesh_state", {})
    targets = {mac: (st, ip) for _, mac, st, ip in monitor.ext_targets()}
    snooze = db.kv_get("mesh_snooze", {}) or {}
    mesh = []
    known = {d["mac"]: d for d in devs}
    for n in monitor.cfg.get("mesh_nodes") or []:
        m = dict(n, **mstate.get(n["mac"], {}))
        sc = monitor.mesh_scan.get(n["mac"])
        if not m.get("ip") and sc:
            m["ip"], m["ip_source"] = sc["ip"], "scan"
        m["confirmed_ip"] = lan_ip(n.get("ip") or "")
        if m["confirmed_ip"]:
            m["ip"], m["ip_source"] = m["confirmed_ip"], "confirmed"
        st, hip = targets.get(norm_mac(n["mac"]), ("no_address", None))
        m["health"] = dict(monitor.ext_live(n["mac"]), check_state=st, ip=hip if st == "checked" else None)
        m["router_ip"] = mstate.get(n["mac"], {}).get("router_ip")
        until = snooze.get(norm_mac(n["mac"]))
        m["snoozed_until"] = until if until and until > now() else None
        rd = monitor.ext_clients.get(norm_mac(n["mac"]), {})
        m["hosts"] = monitor.ext_hosts(n["mac"], now(), known)
        m["clients"] = len(m["hosts"]) if m["hosts"] is not None else None
        m["read_error"], m["read_at"] = rd.get("error"), rd.get("at")
        mesh.append(m)
    return {"status": monitor.status, "devices": devs, "mesh": mesh, "wan_today": w_today, "wan_month": w_month,
            "device_today_total": sum(v for v in today.values() if v), "uptime_24h": up, "latency": lat,
            "events": ev, "now": now(), "router_host": router_ip(monitor.cfg),
            "ext_read": monitor.cfg.get("ext_read") is True, "developer": DEVELOPER,
            "router_label": router_label(monitor), "lang": monitor.cfg.get("lang", "en"),
            "family": _family(monitor), "traffic": traffic_source(monitor)}


def traffic_hint(rtype):
    """How to turn on per-device data counting on the router (3.15.0)."""
    if rtype == "tplink":
        where = "On TP-Link routers turn on Traffic Statistics (Advanced → System Tools → Statistics)."
    elif rtype == "asus":
        where = "On ASUS routers turn on Traffic Analyzer (Traffic Analyzer → Statistic)."
    else:
        where = "Look for traffic statistics on your router's own page."
    return ("Your router isn't reporting how much data each device uses, so only this PC is counted. " + where +
            " NetMon picks the numbers up by itself once the router reports them.")


PC_WIFI_TTL = 30            # seconds this PC's Wi-Fi reading is reused (3.15.1)
PC_WIFI_HINTS = {
    "weak": "Weak Wi-Fi signal: move this PC closer to the router or an extender, or use a cable. Speeds will be lower "
            "and the connection may drop.",
    "fair": "Fair Wi-Fi signal: fine for browsing; video calls and large downloads may slow down.",
    "good": None,
}
BUSY_PPS, ACTIVE_PPS = 100, 5    # packets per second for "busy" and "active" (3.15.1)


def wifi_quality(signal):
    """good (70 % and up), fair (40-69 %) or weak (below 40 %); None when unknown."""
    if signal is None:
        return None
    return "good" if signal >= 70 else ("fair" if signal >= 40 else "weak")


def activity_level(pps):
    """busy, active or quiet from packets per second; None when unknown (3.15.1)."""
    if pps is None:
        return None
    return "busy" if pps >= BUSY_PPS else ("active" if pps >= ACTIVE_PPS else "quiet")


def traffic_source(monitor):
    """Where per-device data comes from: the router's counters, this PC only, or nothing (3.15.0)."""
    act = any(monitor.device_pps(m) is not None for m in list(monitor.dev_pps))   # 3.15.1
    if monitor.status.get("per_device_stats"):
        return {"source": "router", "hint": None, "activity": act}
    return {"source": "pc_only" if monitor.pc_mac else "none", "hint": traffic_hint(monitor.router_type()),
            "activity": act}


def usage(db, hours, mode):
    bucket = 3600 if hours <= 48 else 86400
    start = now() - hours * 3600
    if mode == "devices":
        rows = db.q(f"SELECT CAST(ts/{bucket} AS INTEGER)*{bucket} AS b, mac, SUM(bytes) bytes FROM traffic "
                    f"WHERE ts>=? GROUP BY b, mac ORDER BY b", (start,))
    else:
        rows = db.q(f"SELECT CAST(ts/{bucket} AS INTEGER)*{bucket} AS b, SUM(rx) rx, SUM(tx) tx FROM wan "
                    f"WHERE ts>=? GROUP BY b ORDER BY b", (start,))
    return {"bucket": bucket, "mode": mode, "rows": rows}


def already_running(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def start_core(demo=False):
    """Start monitor + dashboard server. Returns (url, monitor, already_running).
    The URL handed to NetMon's window carries the session token in its #fragment (never sent over the network
    or written to disk)."""
    cfg = netstore.load_config()
    port = int(cfg["dashboard_port"])
    base = f"http://127.0.0.1:{port}"
    if already_running(port):
        return base, None, True
    if demo:
        global _oui
        _oui = {"7C-E9-13": "Demo Maker (speakers)", "F4-14-BF": "Demo Maker (appliances)",
                "A8-51-AB": "Demo Maker (TV)", "2C-2B-F9": "Demo Maker (IoT)"}
        cfg["poll_seconds"] = 5
        global AUTOSTART
        AUTOSTART = FakeRunKey()             # demo never touches the real Start with Windows entry
        cfg["mesh_nodes"] = [{"mac": "34-60-F9-5E-71-0A", "model": "RE450", "name": "RE450 (71:0A)"},
                             {"mac": "D8-07-B6-33-4C-6B", "model": "RE200", "name": "RE200"},
                             {"mac": "34-60-F9-5E-C4-82", "model": "RE450", "name": "RE450 (C4:82)"}]
        path = os.path.join(DATA_DIR, "netmon-demo.db")
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(path + ext):
                os.remove(path + ext)
        db = DB(path)
    else:
        db = DB(DB_PATH)
        if apply_auto_router(cfg):
            try:
                netstore.save_config(cfg)
            except OSError as e:
                log(f"Could not save the router address: {e}")
    mon = Monitor(cfg, db, demo=demo)
    guard = webapi.Guard(mon)
    mon.guard = guard
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", port), webapi.make_handler(db, mon, guard, sys.modules[__name__]))
    except OSError:
        return base, None, True
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=mon.loop, daemon=True).start()
    threading.Thread(target=mon.live_loop, daemon=True).start()
    threading.Thread(target=mon.scan_loop, daemon=True).start()
    threading.Thread(target=mon.wifi_loop, daemon=True).start()
    threading.Thread(target=mon.presence_loop, daemon=True).start()
    if not demo:
        threading.Thread(target=refresh_oui, daemon=True).start()
    log(f"NetMon {VERSION} started - dashboard {base} (data in {DATA_DIR})")
    return f"{base}/#t={guard.token}", mon, False


def ask_running_instance_to_show(port):
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/show", data=b"", method="POST")
        urllib.request.urlopen(req, timeout=3).read()
        return True
    except Exception:
        return False


def migrate_from(old_dir):
    """Move data from an older NetMon folder (e.g. Downloads) into the private data folder."""
    moved = []
    for name in ("config.json", "netmon.db", "netmon.db-wal", "netmon.db-shm", "oui.txt"):
        src = os.path.join(old_dir, name)
        dst = os.path.join(DATA_DIR, name)
        if os.path.exists(src) and os.path.abspath(src) != os.path.abspath(dst):
            if not os.path.exists(dst):
                shutil.copy2(src, dst)
                moved.append(name)
            try:
                os.remove(src)   # don't leave a copy of the history in the old folder
            except OSError:
                pass
    for name in ("netmon.log", "netmon.log.old", "netmon-demo.db"):
        try:
            os.remove(os.path.join(old_dir, name))
        except OSError:
            pass
    return moved


def forget_secrets():
    for name in ("router", "extender", "pin"):
        netstore.delete_secret(name)
    try:
        nodes = netstore.load_config().get("mesh_nodes") or []
    except Exception:
        nodes = []
    for n in nodes:
        if valid_mac(n.get("mac")):
            netstore.delete_secret(netstore.ext_secret_name(n["mac"]))

# ------------------------------------------------------------------ commands


def probe_to_file():
    """NetMon.exe --probe: the .exe has no console, so write the check results to a text file and open it."""
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            cmd_probe()
        except Exception:
            print("Probe failed:\n" + traceback.format_exc())
    path = os.path.join(DATA_DIR, "probe.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(redact(buf.getvalue()))
    if os.name == "nt":
        os.startfile(path)  # noqa: S606 - opens our own text file in Notepad
    return path


def cmd_probe():
    cfg = netstore.load_config()
    apply_auto_router(cfg)      # same address the app would use (not saved here)
    print(f"NetMon {VERSION}")
    print(f"Router: {cfg['router_host']}  user: {cfg['router_username']}")
    ok, ms = netprobe.internet_check()
    print(f"\nInternet: {'up' if ok else 'DOWN'}" + (f" ({ms:.0f} ms)" if ms else ""))
    w = UPnPWan(router_ip(cfg))
    r1 = w.read()
    if r1:
        time.sleep(3)
        r2 = w.read() or r1
        print(f"UPnP internet counters: OK  ({w.control_url})\n  received {fmt_bytes(r2[0])}, sent {fmt_bytes(r2[1])}"
              f"  -> now ~{fmt_bytes(counter_delta(r2[0], r1[0]) / 3)}/s down")
    else:
        print(f"UPnP internet counters: NOT available ({w.last_error}).\n"
              "  Check the router: Advanced > NAT Forwarding > UPnP is ON, and allow Python on Private networks "
              "if Windows Firewall asked.")
    print(f"This PC's counters: {'OK' if PCCounter().read() else 'NOT available (psutil missing)'}")
    t = cfg.get("router_type", "auto")
    if t not in drivers.DRIVER_INFO:
        det = detect_router(cfg)
        print(f"\nRouter detection: {det.get('vendor') or 'unknown vendor'} {det.get('model', '')} -> {det['label']}")
        for w in det.get("warnings", []):
            print("  WARNING: " + w)
        t = "tplink" if cfg.get("router_client", "auto") != "auto" else det["type"]
    if t == "universal":
        r = drivers.UniversalDriver(cfg, local_ip_fn=lambda: netprobe.local_ip_towards(router_ip(cfg)))
    else:
        pw = netstore.get_secret("router")
        if not pw:
            print(f"\nRouter login ({drivers.DRIVER_INFO[t]['label']}): not set up (enter it in the app's Settings).")
            return
        if not is_private_host(cfg["router_host"]):
            print("\nRouter login skipped: the router address must be its IP address on your home network "
                  "(for example http://192.168.0.1). Change it in the app's Settings.")
            return
        r = DRIVER_CLASSES[t](cfg, pw)
    try:
        devices, stats = r.read()
    except Exception as e:
        print(f"\nRouter read FAILED ({drivers.DRIVER_INFO[t]['label']}): {friendly_error(e, cfg)[1]}\n  ({type(e).__name__}: {e})")
        return
    print(f"\nDevices via {drivers.DRIVER_INFO[t]['label']} ({r.client_cls_name}): {len(devices)} entries")
    for d in devices:
        print(f"  {d['mac']}  {d['ip']:<15} {d['conn'] or '-':<10} {'online ' if d['active'] else 'offline'} {d['hostname']}")
    print(f"Per-device statistics: {'available' if stats else 'not available - ' + str(r.stats_note)}")


def cmd_demo():
    import webbrowser
    url, mon, running = start_core(demo=True)
    if running:
        print("NetMon is already running.")
        return
    webbrowser.open(url)
    print(f"Demo running at {url} - Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "probe":
        cmd_probe()
    elif cmd == "demo":
        cmd_demo()
    else:
        print(__doc__)
