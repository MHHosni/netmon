"""
NetMon router drivers.

Every driver returns the same thing from read():  (devices, stats)
    devices: [{"mac": "AA-BB-..", "ip": "192.168.x.y", "hostname": str, "conn": str, "active": bool}]
    stats:   per-device byte counters or None
conn values: "HOST_2G", "HOST_5G", "GUEST_2G", "GUEST_5G", "WIRED", "WIFI", or "" (unknown)

  UniversalDriver  - any router: scans the home network from this PC (ARP), names from DNS/NetBIOS. No login.
  AsusDriver       - ASUS (AsusWRT / Merlin), via the asusrouter library
  MikroTikDriver   - MikroTik RouterOS, via the official API (librouteros); API-SSL supported
  HuaweiDriver     - Huawei 4G/5G routers (HiLink API), via huawei-lte-api
  ZteDriver        - ZTE 4G/5G routers and MiFi (goform web API)
  HuaweiHgDriver   - Huawei DSL routers with the HG/DG web interface (EchoLife DG8045, HG630 V2, HG633, HG659)
The TP-Link driver lives in netmon.py (RouterReader).

Router libraries are imported only when that driver is used.
"""
import base64
import concurrent.futures
import hashlib
import ipaddress
import os
import re
import socket
import struct
import subprocess
import threading
import time

PRIVATE_NOTE = "NetMon only talks to addresses on your home network."


def norm_mac(mac):
    m = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()
    return "-".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def first_ipv4(value):
    for part in re.split(r"[;,\s]+", str(value or "")):
        try:
            if isinstance(ipaddress.ip_address(part), ipaddress.IPv4Address):
                return part
        except ValueError:
            continue
    return ""


def band_from_text(text):
    """Map a router's connection description to NetMon's connection types (Wi-Fi checked before 'lan',
    because 'wlan' contains 'lan')."""
    t = str(text or "").lower().replace(" ", "").replace("_", "").replace("-", "")
    if not t:
        return ""
    if "2.4" in t or "24g" in t or "2g" in t or "wl0" in t:
        return "HOST_2G"
    if "5g" in t or "5.0" in t or "6g" in t or "wl1" in t:
        return "HOST_5G"
    if any(k in t for k in ("wlan", "wireless", "wifi", "wl")):
        return "WIFI"
    if any(k in t for k in ("wired", "ethernet", "cable", "eth", "lan")):
        return "WIRED"
    return ""


class AuthError(Exception):
    """Raised when the router rejects the username/password (NetMon then stops retrying)."""


def to_pct(value, fraction=False):
    """A percentage 0-100 from a router value (number, '23%', or a 0-1 fraction when fraction=True)."""
    try:
        v = float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return None
    if fraction:
        v *= 100
    return round(v, 1) if 0 <= v <= 100 else None


def _attr(obj, *names, default=None):
    for n in names:
        if obj is None:
            return default
        if isinstance(obj, dict):
            obj = obj.get(n)
        else:
            obj = getattr(obj, n, None)
    return default if obj is None else obj

# =============================================================== UNIVERSAL

_NBNS_QUERY = (b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
               b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00" + b"\x00\x21\x00\x01")


def netbios_name(ip, timeout=0.4):
    """Ask a device for its NetBIOS name (Windows PCs, NAS boxes, printers answer this)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(_NBNS_QUERY, (ip, 137))
            data, _ = s.recvfrom(1024)
        count = data[56]
        for i in range(count):
            off = 57 + i * 18
            name = data[off:off + 15].decode("ascii", "ignore").strip()
            suffix, flags = data[off + 15], struct.unpack(">H", data[off + 16:off + 18])[0]
            if suffix == 0x00 and not flags & 0x8000 and name:
                return name
    except (OSError, IndexError, struct.error):
        pass
    return ""


def reverse_dns(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""
    if not name or name == ip or re.match(r"^\d+[-.]\d+[-.]\d+[-.]\d+", name):
        return ""
    short = name.split(".")[0]
    return short if short.lower() not in ("localhost", "router") else name


def _sendarp(ip):
    """Windows: ask one address for its MAC with an ARP request (no admin rights needed)."""
    import ctypes
    from ctypes import wintypes
    iphlp = ctypes.windll.iphlpapi
    iphlp.SendARP.argtypes = [wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    dest = struct.unpack("<I", socket.inet_aton(ip))[0]
    buf = (ctypes.c_ubyte * 8)()
    ln = wintypes.ULONG(6)
    if iphlp.SendARP(dest, 0, ctypes.byref(buf), ctypes.byref(ln)) == 0 and ln.value == 6:
        mac = "-".join(f"{b:02X}" for b in buf[:6])
        return None if mac in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF") else mac
    return None


def _neigh_linux():
    out = {}
    try:
        r = subprocess.run(["ip", "-4", "neigh"], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            m = re.match(r"(\S+) dev \S+ lladdr (\S+) (\S+)", line)
            if m and m.group(3) in ("REACHABLE", "DELAY", "PROBE", "STALE"):
                out[m.group(1)] = norm_mac(m.group(2))
    except (OSError, subprocess.SubprocessError):
        pass
    return out


class UniversalDriver:
    """Works with any router: finds devices by asking every address on the home network for its MAC (ARP)."""
    key, label = "universal", "Universal (any router)"
    needs_login, can_reboot = False, False
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)
    GRACE = 180          # phones sleep and skip ARP replies; keep them 'online' this long after last seen

    health = None          # {'cpu': %, 'mem': %} when the router reports it

    def __init__(self, cfg, password=None, local_ip_fn=None):
        self.cfg = cfg
        self.client_cls_name = "Universal network scan"
        self.stats_note = "network scan"
        self.local_ip_fn = local_ip_fn
        self.seen = {}           # mac -> (last_seen, ip)
        self.names = {}          # ip -> (name, time)
        self.lock = threading.Lock()

    def _targets(self, local_ip):
        prefix = 24
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family == socket.AF_INET and a.address == local_ip and a.netmask:
                        prefix = ipaddress.IPv4Network(f"0.0.0.0/{a.netmask}").prefixlen
        except Exception:
            pass
        prefix = max(prefix, 22)    # never scan more than 1,022 addresses
        net = ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False)
        if not net.is_private:
            return []
        return [str(h) for h in net.hosts()]

    def _own_mac(self, local_ip):
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                if any(a.family == socket.AF_INET and a.address == local_ip for a in addrs):
                    for a in addrs:
                        mac = norm_mac(a.address)
                        if mac and a.family != socket.AF_INET:
                            return mac
        except Exception:
            pass
        return ""

    def scan(self, local_ip):
        found = {}
        if os.name == "nt":
            with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
                targets = [ip for ip in self._targets(local_ip) if ip != local_ip]
                for ip, mac in zip(targets, pool.map(_sendarp, targets)):
                    if mac:
                        found[ip] = mac
        else:
            base = self._targets(local_ip)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for ip in base:
                    try:
                        s.sendto(b"", (ip, 9))
                    except OSError:
                        pass
            time.sleep(2)
            found = {ip: mac for ip, mac in _neigh_linux().items() if ip in set(base)}
        own = self._own_mac(local_ip)
        if own:
            found[local_ip] = own
        return found

    def _name(self, ip):
        now = time.time()
        with self.lock:
            cached = self.names.get(ip)
        if cached and now - cached[1] < 3600:
            return cached[0]
        name = reverse_dns(ip) or netbios_name(ip)
        with self.lock:
            self.names[ip] = (name, now)
        return name

    def read(self):
        local_ip = self.local_ip_fn() if self.local_ip_fn else None
        if not local_ip:
            raise ConnectionError("This PC isn't connected to a network")
        found = self.scan(local_ip)
        now = time.time()
        for ip, mac in found.items():
            self.seen[mac] = (now, ip)
        ips = [ip for _, ip in self.seen.values()]
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            names = dict(zip(ips, pool.map(self._name, ips)))
        devices = []
        for mac, (t, ip) in list(self.seen.items()):
            if now - t > 24 * 3600:
                del self.seen[mac]
                continue
            devices.append({"mac": mac, "ip": ip, "hostname": names.get(ip, ""), "conn": "",
                            "active": now - t <= self.GRACE})
        return devices, None

    def reboot(self):
        raise RuntimeError("Restarting needs a router-specific driver")

# ==================================================================== ASUS

class AsusDriver:
    key, label = "asus", "ASUS (AsusWRT)"
    needs_login, can_reboot = True, True
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)

    health = None          # {'cpu': %, 'mem': %} when the router reports it

    def __init__(self, cfg, password):
        self.cfg, self.password = cfg, password
        self.client_cls_name = "AsusRouter"
        self.stats_note = None

    def _host(self):
        return re.sub(r"^https?://", "", self.cfg["router_host"]).strip("/")

    async def _session(self, fn):
        import aiohttp
        from asusrouter import AsusRouter
        async with aiohttp.ClientSession() as session:
            router = AsusRouter(hostname=self._host(), username=self.cfg.get("router_username") or "admin",
                                password=self.password, use_ssl=bool(self.cfg.get("router_ssl")), session=session)
            try:
                ok = await router.async_connect()
            except Exception as e:
                if "auth" in str(e).lower() or "credential" in str(e).lower() or "login" in str(e).lower():
                    raise AuthError("ASUS router rejected the password") from e
                raise
            if ok is False:
                raise AuthError("ASUS router rejected the password")
            try:
                return await fn(router)
            finally:
                try:
                    await router.async_disconnect()
                except Exception:
                    pass

    def read(self):
        import asyncio

        async def fetch(router):
            from asusrouter import AsusData
            clients = await router.async_get_data(AsusData.CLIENTS)
            extra = {}
            for name in ("CPU", "RAM"):
                member = getattr(AsusData, name, None)
                if member is not None:
                    try:
                        extra[name] = await router.async_get_data(member)
                    except Exception:
                        pass
            return clients, extra
        data, extra = asyncio.run(self._session(fetch))
        data = data or {}
        self.health = {"cpu": self._asus_cpu(extra.get("CPU")), "mem": self._asus_ram(extra.get("RAM"))}
        devices = []
        for key, c in (data.items() if isinstance(data, dict) else []):
            desc, conn = _attr(c, "description"), _attr(c, "connection")
            mac = norm_mac(_attr(desc, "mac") or key)
            if not mac:
                continue
            ip = first_ipv4(_attr(conn, "ip_address", default=""))
            ctype = _attr(conn, "type")
            ctype = getattr(ctype, "name", ctype)
            online = _attr(c, "state")
            online = getattr(online, "name", online)
            active = _attr(conn, "online")
            if active is None:
                active = str(online).lower() in ("connected", "online", "true", "1")
            devices.append({"mac": mac, "ip": ip, "hostname": str(_attr(desc, "name", default="") or ""),
                            "conn": band_from_text(ctype), "active": bool(active)})
        return devices, None

    @staticmethod
    def _asus_cpu(d):
        if not isinstance(d, dict):
            return None
        total = d.get("total")
        if isinstance(total, dict) and total.get("usage") is not None:
            return to_pct(total["usage"])
        vals = [to_pct(v.get("usage")) for v in d.values() if isinstance(v, dict)]
        vals = [v for v in vals if v is not None]
        return round(sum(vals) / len(vals), 1) if vals else None

    @staticmethod
    def _asus_ram(d):
        if not isinstance(d, dict):
            return None
        if d.get("usage") is not None:
            return to_pct(d["usage"])
        try:
            total = float(d.get("total"))
            used = float(d["used"]) if d.get("used") is not None else total - float(d.get("free"))
            return to_pct(used / total * 100)
        except (TypeError, ValueError, ZeroDivisionError):
            return None

    def reboot(self):
        import asyncio

        async def do(router):
            try:
                from asusrouter.modules.system import AsusSystem
                return await router.async_set_state(AsusSystem.REBOOT)
            except ImportError:
                return await router.async_command(commands={"rc_service": "reboot"}, action_mode="apply")
        asyncio.run(self._session(do))

# ================================================================ MIKROTIK

class MikroTikDriver:
    key, label = "mikrotik", "MikroTik (RouterOS API)"
    needs_login, can_reboot = True, True
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)

    health = None          # {'cpu': %, 'mem': %} when the router reports it

    def __init__(self, cfg, password):
        self.cfg, self.password = cfg, password
        self.client_cls_name = "RouterOS API"
        self.stats_note = None

    def _connect(self):
        from librouteros import connect
        from librouteros.exceptions import TrapError
        host = re.sub(r"^https?://", "", self.cfg["router_host"]).strip("/").split(":")[0]
        kw = {"username": self.cfg.get("router_username") or "admin", "password": self.password,
              "host": host, "timeout": 10}
        if self.cfg.get("router_ssl"):
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False          # RouterOS uses a self-signed certificate on the home network
            ctx.verify_mode = ssl.CERT_NONE
            kw.update(port=8729, ssl_wrapper=ctx.wrap_socket)
            self.client_cls_name = "RouterOS API-SSL"
        else:
            kw.update(port=8728)
        try:
            return connect(**kw)
        except TrapError as e:
            if "invalid user" in str(e).lower() or "password" in str(e).lower() or "login" in str(e).lower():
                raise AuthError("MikroTik rejected the username or password") from e
            raise

    def read(self):
        api = self._connect()
        try:
            def rows(*path):
                try:
                    return list(api.path(*path))
                except Exception:
                    return []
            res = (rows("system", "resource") or [{}])[0]
            self.health = {"cpu": to_pct(res.get("cpu-load")), "mem": None}
            try:
                total, free = float(res.get("total-memory")), float(res.get("free-memory"))
                self.health["mem"] = to_pct((total - free) / total * 100)
            except (TypeError, ValueError, ZeroDivisionError):
                pass
            leases = rows("ip", "dhcp-server", "lease")
            arp = rows("ip", "arp")
            wifi = {}
            for p in (("interface", "wireless", "registration-table"), ("interface", "wifi", "registration-table"),
                      ("interface", "wifiwave2", "registration-table"), ("caps-man", "registration-table")):
                for r in rows(*p):
                    wifi[norm_mac(r.get("mac-address"))] = band_from_text(r.get("band") or r.get("interface")) or "WIFI"
        finally:
            try:
                api.close()
            except Exception:
                pass
        devs = {}
        for l in leases:
            mac = norm_mac(l.get("active-mac-address") or l.get("mac-address"))
            if not mac:
                continue
            devs[mac] = {"mac": mac, "ip": l.get("active-address") or l.get("address") or "",
                         "hostname": l.get("comment") or l.get("host-name") or "",
                         "conn": wifi.get(mac, ""), "active": l.get("status") == "bound"}
        for a in arp:
            mac = norm_mac(a.get("mac-address"))
            if not mac or a.get("invalid") or a.get("complete") is False:
                continue
            d = devs.setdefault(mac, {"mac": mac, "ip": a.get("address", ""), "hostname": "", "conn": wifi.get(mac, ""),
                                      "active": True})
            d["active"] = True
            d["ip"] = d["ip"] or a.get("address", "")
        for mac, band in wifi.items():
            if mac in devs:
                devs[mac]["active"] = True
        for d in devs.values():
            if not d["conn"] and d["active"]:
                d["conn"] = "WIRED" if d["mac"] not in wifi else d["conn"]
        return list(devs.values()), None

    def reboot(self):
        api = self._connect()
        try:
            tuple(api("/system/reboot"))
        except Exception:
            pass   # the connection drops as the router restarts
        finally:
            try:
                api.close()
            except Exception:
                pass

# ================================================================== HUAWEI

class HuaweiDriver:
    key, label = "huawei", "Huawei 4G/5G router (HiLink)"
    needs_login, can_reboot = True, True
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)
    experimental = True

    health = None          # {'cpu': %, 'mem': %} when the router reports it

    def __init__(self, cfg, password):
        self.cfg, self.password = cfg, password
        self.client_cls_name = "Huawei HiLink API"
        self.stats_note = None

    def _run(self, fn):
        from huawei_lte_api.Client import Client
        from huawei_lte_api.Connection import Connection
        url = self.cfg["router_host"].rstrip("/") + "/"
        try:
            conn = Connection(url, username=self.cfg.get("router_username") or "admin", password=self.password,
                              timeout=15)
        except Exception as e:
            if "password" in str(e).lower() or "login" in str(e).lower() or "108006" in str(e) or "108007" in str(e):
                raise AuthError("The Huawei router rejected the username or password") from e
            raise
        try:
            return fn(Client(conn))
        finally:
            try:
                Client(conn).user.logout()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

    @staticmethod
    def _hosts(resp):
        hosts = _attr(resp, "Hosts", "Host", default=[])
        return hosts if isinstance(hosts, list) else [hosts]

    def read(self):
        def fetch(client):
            out = {}
            for getter, wired_default in ((lambda: client.lan.host_info(), True), (lambda: client.wlan.host_list(), False)):
                try:
                    for h in self._hosts(getter()):
                        mac = norm_mac(h.get("MacAddress"))
                        if not mac:
                            continue
                        itype = str(h.get("InterfaceType") or h.get("Frequency") or "")
                        conn = band_from_text(h.get("Frequency") or itype) or ("WIRED" if wired_default and "wire" in itype.lower() else "WIFI")
                        d = out.setdefault(mac, {"mac": mac, "ip": "", "hostname": "", "conn": conn, "active": True})
                        d["ip"] = d["ip"] or first_ipv4(h.get("IpAddress"))
                        d["hostname"] = d["hostname"] or h.get("ActualName") or h.get("HostName") or ""
                        if h.get("Active") in ("0", 0, False):
                            d["active"] = False
                except Exception:
                    continue
            return list(out.values())
        return self._run(fetch), None

    def reboot(self):
        def do(client):
            from huawei_lte_api.enums.device import ControlModeEnum
            client.device.set_control(ControlModeEnum.REBOOT)
        self._run(do)

# ===================================================================== ZTE

class ZteDriver:
    """ZTE 4G/5G CPE and MiFi routers using the 'goform' web API (many carrier-branded models)."""
    key, label = "zte", "ZTE 4G/5G router (goform)"
    needs_login, can_reboot = True, False
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)
    experimental = True

    health = None          # {'cpu': %, 'mem': %} when the router reports it

    def __init__(self, cfg, password):
        self.cfg, self.password = cfg, password
        self.client_cls_name = "ZTE goform API"
        self.stats_note = None

    def read(self):
        import requests
        base = self.cfg["router_host"].rstrip("/")
        s = requests.Session()
        h = {"Referer": base + "/index.html", "X-Requested-With": "XMLHttpRequest"}

        def get(cmd, multi=False):
            p = {"isTest": "false", "cmd": cmd, "_": int(time.time() * 1000)}
            if multi:
                p["multi_data"] = "1"
            r = s.get(base + "/goform/goform_get_cmd_process", params=p, headers=h, timeout=10)
            try:
                return r.json()
            except ValueError:
                return {}
        try:
            ld = get("LD").get("LD")
            if ld:
                inner = hashlib.sha256(self.password.encode()).hexdigest().upper()
                pw = hashlib.sha256((inner + ld).encode()).hexdigest().upper()
            else:
                pw = base64.b64encode(self.password.encode()).decode()
            r = s.post(base + "/goform/goform_set_cmd_process", headers=h, timeout=10,
                       data={"isTest": "false", "goformId": "LOGIN", "password": pw}).json()
            result = str(r.get("result"))
            if result in ("3", "1", "failure"):
                raise AuthError("The ZTE router rejected the password")
            if result not in ("0", "4"):
                raise RuntimeError(f"ZTE login failed (result {result})")
            out = {}
            for cmd, conn in (("station_list", "WIFI"), ("lan_station_list", "WIRED")):
                data = get(cmd).get(cmd) or []
                for st in data if isinstance(data, list) else []:
                    mac = norm_mac(st.get("mac_addr") or st.get("mac"))
                    if mac:
                        out[mac] = {"mac": mac, "ip": first_ipv4(st.get("ip_addr") or st.get("ip")),
                                    "hostname": st.get("hostname") or st.get("host_name") or "", "conn": conn,
                                    "active": True}
            return list(out.values()), None
        finally:
            try:
                s.post(base + "/goform/goform_set_cmd_process", headers=h, timeout=5,
                       data={"isTest": "false", "goformId": "LOGOUT"})
            except Exception:
                pass
            s.close()

    def reboot(self):
        raise RuntimeError("Restarting isn't supported for ZTE routers yet")

# ============================================================ HUAWEI HG/DG

def _requests_session():
    import requests
    return requests.Session()


HG_SESSION_FACTORY = _requests_session     # tests replace this so no real router is ever contacted

_HG_WRAP = re.compile(r"^\s*while\s*\(\s*1\s*\)\s*;\s*/\*(.*)\*/\s*$", re.S)


def hg_unwrap(text):
    """JSON from a Huawei HG/DG answer, which may be wrapped as 'while(1); /*{...}*/'. ValueError if not JSON."""
    import json
    s = str(text or "")
    m = _HG_WRAP.match(s)
    return json.loads(m.group(1) if m else s)


def _hg_meta(html, name):
    for rx in (rf'<meta[^>]*name=["\']{name}["\'][^>]*content=["\']([^"\']*)["\']',
               rf'<meta[^>]*content=["\']([^"\']*)["\'][^>]*name=["\']{name}["\']'):
        m = re.search(rx, html or "", re.I)
        if m:
            return m.group(1)
    return None


def hg_csrf(html):
    """(csrf_param, csrf_token) from the router's start page, or None when it isn't the HG/DG web interface."""
    param, token = _hg_meta(html, "csrf_param"), _hg_meta(html, "csrf_token")
    return (param, token) if param and token else None


def hg_password(username, password, param, token):
    """The login hash the HG/DG web page sends: sha256hex(user + base64(sha256hex(password)) + param + token)."""
    inner = base64.b64encode(hashlib.sha256(password.encode("utf-8")).hexdigest().encode("ascii")).decode("ascii")
    return hashlib.sha256((username + inner + param + token).encode("utf-8")).hexdigest()


def _truthy(v):
    return v is True or str(v).strip().lower() in ("1", "true", "yes", "on")


def _hg_conn(h):
    band = band_from_text(h.get("Frequency") or h.get("Band") or "")
    if band:
        return band
    l2 = str(h.get("Layer2Interface") or "")
    m = re.search(r"(?:SSID|WLANConfiguration\.)(\d+)", l2, re.I)
    if m:
        n = int(m.group(1))
        return "HOST_2G" if 1 <= n <= 4 else "HOST_5G" if 5 <= n <= 8 else "WIFI"
    if re.search(r"LAN|ETH", l2, re.I) and not re.search(r"WLAN", l2, re.I):
        return "WIRED"
    itype = str(h.get("InterfaceType") or "").lower()
    if "ethernet" in itype or itype in ("lan", "wired"):
        return "WIRED"
    if "802.11" in itype or "wireless" in itype or "wlan" in itype or "wifi" in itype:
        return "WIFI"
    return ""


def hg_hosts(items):
    """NetMon devices from /api/system/HostInfo."""
    out = {}
    for h in items if isinstance(items, list) else []:
        if not isinstance(h, dict):
            continue
        mac = norm_mac(h.get("MACAddress") or h.get("MacAddress"))
        if not mac:
            continue
        active = _truthy(h.get("Active", True))
        name = str(h.get("ActualName") or h.get("HostName") or "").strip()
        d = out.get(mac)
        if d is None:
            out[mac] = {"mac": mac, "ip": first_ipv4(h.get("IPAddress")), "hostname": name, "conn": _hg_conn(h),
                        "active": active}
        else:
            d["ip"] = d["ip"] or first_ipv4(h.get("IPAddress"))
            d["hostname"] = d["hostname"] or name
            d["conn"] = d["conn"] or _hg_conn(h)
            d["active"] = d["active"] or active
    return list(out.values())


def _num(v):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def hg_dsl(obj):
    """The DSL line from /api/ntwk/dslinfo (rates in kbit/s, noise margin in dB), or None."""
    if isinstance(obj, list):
        obj = obj[0] if obj else None
    if not isinstance(obj, dict):
        return None

    def rate(*keys):
        for k in keys:
            v = _num(obj.get(k))
            if v is not None:
                return int(v) if 0 <= v <= 10_000_000 else None
        return None

    def margin(*keys):
        for k in keys:
            v = _num(obj.get(k))
            if v is not None:
                if v > 63:
                    v /= 10                          # tenths of a dB (TR-098 style)
                return round(v, 1) if -10 <= v <= 70 else None
        return None
    line = {"status": re.sub(r"[\x00-\x1f]", "", str(obj.get("Status") or ""))[:40],
            "down_kbps": rate("DownCurrRate", "DownstreamCurrRate"),
            "up_kbps": rate("UpCurrRate", "UpstreamCurrRate"),
            "down_max_kbps": rate("DownstreamMaxBitRate", "DownstreamMaxRate", "DownMaxRate"),
            "up_max_kbps": rate("UpstreamMaxBitRate", "UpstreamMaxRate", "UpMaxRate"),
            "down_snr_db": margin("DownMargin", "DownstreamNoiseMargin", "DownNoiseMargin"),
            "up_snr_db": margin("UpMargin", "UpstreamNoiseMargin", "UpNoiseMargin")}
    return line if any(v not in (None, "") for v in line.values()) else None


def hg_login_check(answer):
    """Raise unless the login answer says 'ok'. Wrong password and lock-outs raise AuthError (NetMon then stops
    or waits); someone else signed in raises a 'busy' error."""
    if not isinstance(answer, dict):
        raise RuntimeError("Got an unexpected answer from the router (not the Huawei HG/DG web interface?)")
    cat = str(answer.get("errorCategory") or answer.get("errcategory") or "").strip()
    low = cat.lower()
    if low == "ok":
        return
    if "time_err" in low or "too_many" in low or "toomany" in low or "lock" in low:
        wait = 0
        for k in ("waitTime", "waittime", "WaitTime", "lockTime", "locktime", "remainTime"):
            v = _num(answer.get(k))
            if v and v > 0:
                wait = int(v)
                break
        raise AuthError(f"The Huawei router blocked logins after too many tries (forbid time: {wait or 60})")
    if "pass" in low or "user_err" in low or "username" in low:
        raise AuthError("The Huawei router rejected the username or password")
    if "duplicate" in low or "logged" in low:
        raise RuntimeError("Another admin is already signed in to the router's web page (one session at a time)")
    raise RuntimeError(f"Huawei router sign-in failed ({_hg_category(cat)})")


def _hg_category(cat):
    return re.sub(r"[^\w .-]", "", cat)[:40] or "no answer"


class HuaweiHgDriver:
    """Huawei DSL/fibre routers with the HG/DG web interface (EchoLife DG8045, HG630 V2, HG633, HG659).
    Signs in with the hashed password, reads the device list and DSL line, and signs out every poll."""
    key, label = "huawei_hg", "Huawei DSL router (HG/DG web interface)"
    needs_login, can_reboot = True, True
    can_block = False                 # block/unblock from NetMon: TP-Link only (3.10.0)
    experimental = True
    TIMEOUT = 10

    health = None          # this web interface doesn't report CPU/memory

    def __init__(self, cfg, password, session_factory=None):
        self.cfg, self.password = cfg, password
        self.session_factory = session_factory
        self.client_cls_name = "Huawei HG/DG web API"
        self.stats_note = None
        self.line = None

    def _base(self):
        return self.cfg["router_host"].rstrip("/")

    def _headers(self, base, json_body=False):
        h = {"X-Requested-With": "XMLHttpRequest", "Referer": base + "/"}
        if json_body:
            h["Content-Type"] = "application/json;charset=UTF-8"
        return h

    def _get(self, s, path):
        base = self._base()
        r = s.get(base + path, headers=self._headers(base), timeout=self.TIMEOUT)
        return r.text

    def _post(self, s, path, body):
        import json
        base = self._base()
        r = s.post(base + path, data=json.dumps(body), headers=self._headers(base, True), timeout=self.TIMEOUT)
        return r.text

    def _session(self, fn):
        """Sign in, run fn(session, csrf) and always try to sign out. Returns fn's result."""
        factory = self.session_factory or HG_SESSION_FACTORY
        s = factory()
        csrf, tried_login = None, False
        try:
            base = self._base()
            page = s.get(base + "/", headers={"Referer": base + "/"}, timeout=self.TIMEOUT).text
            csrf = hg_csrf(page)
            if not csrf:
                raise RuntimeError("The router's web interface wasn't recognised as a Huawei HG/DG router "
                                   "(no sign-in tokens on its start page)")
            user = self.cfg.get("router_username") or "admin"
            tried_login = True
            text = self._post(s, "/api/system/user_login",
                              {"csrf": {"csrf_param": csrf[0], "csrf_token": csrf[1]},
                               "data": {"UserName": user, "Password": hg_password(user, self.password, *csrf)}})
            try:
                answer = hg_unwrap(text)
            except ValueError:
                raise RuntimeError("Got an unexpected answer from the router (not the Huawei HG/DG web interface?)") from None
            hg_login_check(answer)
            if answer.get("csrf_param") and answer.get("csrf_token"):
                csrf = (str(answer["csrf_param"]), str(answer["csrf_token"]))
            return fn(s, csrf)
        finally:
            if tried_login and csrf:
                try:
                    self._post(s, "/api/system/user_logout", {"csrf": {"csrf_param": csrf[0], "csrf_token": csrf[1]}})
                except Exception:
                    pass
            try:
                s.close()
            except Exception:
                pass

    def read(self):
        def fetch(s, csrf):
            try:
                hosts = hg_unwrap(self._get(s, "/api/system/HostInfo"))
            except ValueError:
                raise RuntimeError("Got an unexpected device list from the router") from None
            devices = hg_hosts(hosts)
            try:
                self.line = hg_dsl(hg_unwrap(self._get(s, "/api/ntwk/dslinfo")))
            except Exception:
                self.line = None                  # line info is optional; the device list still counts
            return devices
        self.line = None
        return self._session(fetch), None

    def reboot(self):
        def do(s, csrf):
            try:
                self._post(s, "/api/service/reboot.cgi", {"csrf": {"csrf_param": csrf[0], "csrf_token": csrf[1]}})
            except (ConnectionError, OSError):
                pass                              # the router drops the connection as it restarts
            except Exception as e:
                if "connection" not in type(e).__name__.lower() and "connection" not in str(e).lower():
                    raise
        self._session(do)

# ================================================================ DETECTION

DRIVER_INFO = {
    "universal": {"label": "Universal (any router)", "login": False,
                  "hint": "Finds devices by scanning your home network from this PC. No router password needed. "
                          "Device names come from your network where available; Wi-Fi/cable type isn't known."},
    "tplink": {"label": "TP-Link / Mercusys", "login": True,
               "hint": "Uses the router's local admin password (not your TP-Link ID)."},
    "asus": {"label": "ASUS (AsusWRT / Merlin)", "login": True,
             "hint": "Uses the router's admin username and password. Tick 'Encrypted connection' if you use the router's HTTPS login."},
    "mikrotik": {"label": "MikroTik (RouterOS)", "login": True,
                 "hint": "Needs the RouterOS API service (IP → Services → api, or api-ssl for an encrypted connection). "
                         "Best practice: create a separate read-only user for NetMon."},
    "huawei": {"label": "Huawei 4G/5G router", "login": True, "experimental": True,
               "hint": "For Huawei 4G/5G routers and 5G CPE (HiLink web interface, usually 192.168.8.1). Huawei fibre/DSL "
                       "boxes from ISPs with the HG/DG web interface (such as the DG8045) use 'Huawei DSL router'."},
    "huawei_hg": {"label": "Huawei DSL router (HG/DG web interface)", "login": True, "experimental": True,
                  "hint": "For Huawei DSL routers from ISPs with the HG/DG web interface, such as the EchoLife DG8045 "
                          "(WE / TE Data; usually 192.168.1.1), HG630 V2, HG633 and HG659. Uses the router's admin "
                          "username and password. Also shows the DSL line speed and noise margin."},
    "zte": {"label": "ZTE 4G/5G router", "login": True, "experimental": True,
            "hint": "For ZTE 4G/5G routers and MiFi with the 'goform' web interface. ZTE fibre/DSL boxes from ISPs (ZXHN) "
                    "aren't supported - use Universal for those."},
}

# Firmware with publicly known, serious vulnerabilities; NetMon shows a warning if it detects one.
KNOWN_VULNERABLE = [
    (re.compile(r"H188A", re.I), "ZTE ZXHN H188A: CVE-2026-34472 lets anyone on the network read the Wi-Fi password "
                                 "(which can also be the admin password) without logging in. Ask your ISP for "
                                 "updated firmware, and change the admin password to one that differs from the Wi-Fi password."),
    (re.compile(r"H168N", re.I), "ZTE ZXHN H168N: a public exploit allows taking over the router without a password "
                                 "(authentication bypass). Ask your ISP for updated firmware or a replacement router."),
    (re.compile(r"DG8045", re.I), "Huawei DG8045: the default admin password is derived from the router's serial "
                                  "number, which the router reveals to anyone on the network without logging in "
                                  "(Exploit-DB 50701). Change the admin password to your own if you haven't already."),
]


def classify(info):
    """Pick a driver from what the router reveals without logging in. `info` keys: upnp, vendor, title, server,
    goform, hilink, hg, api8728."""
    text = " ".join(str(info.get(k) or "") for k in ("upnp", "vendor", "title", "server")).lower()
    warnings = [msg for rx, msg in KNOWN_VULNERABLE if rx.search(text)]
    if info.get("hilink"):
        t = "huawei"
    elif info.get("goform"):
        t = "zte"
    elif info.get("hg"):
        t = "huawei_hg"
    elif "mikrotik" in text or "routeros" in text or "routerboard" in text or info.get("api8728"):
        t = "mikrotik"
    elif "asus" in text or re.search(r"\b(?:tuf|rt|gt)-ax\w*|\bzenwifi\b", text):   # model names (3.14.2)
        t = "asus"
    elif "tp-link" in text or "tplink" in text or "mercusys" in text or "archer" in text:
        t = "tplink"
    else:
        t = "universal"
    vendor = next((v for v in ("TP-Link", "ASUS", "MikroTik", "Huawei", "ZTE", "Mercusys") if v.lower() in text), "")
    if t == "asus" and not vendor:
        vendor = "ASUS"
    if t == "huawei_hg" and not vendor:
        vendor = "Huawei"
    return {"type": t, "vendor": vendor, "warnings": warnings}


# ---------------------------------------------------------------- TP-Link MR/VR Access Control (3.10.0, experimental)
# The Archer VR/MR web interface keeps its Access Control switch in FIREWALL (enable, defaultAction: 1 = devices not on
# the list are allowed, i.e. blacklist mode) and its list in INTERNAL_HOST entries. NetMon only adds or removes its own
# list entries; it never turns Access Control on or changes its mode (that could cut off every device).
MR_ACL = {"fw": "FIREWALL", "host": "INTERNAL_HOST"}
_MR_ENTRY = re.compile(r"^\[(\d+(?:,\d+){5})\](\d+)$")


def mr_parse(text):
    """Entries of a raw MR response, keeping each entry's stack (needed to delete it)."""
    out, cur = [], None
    for line in str(text or "").splitlines():
        line = line.strip()
        if line.startswith("[error]"):
            break
        m = _MR_ENTRY.match(line)
        if m:
            cur = {"__stack": m.group(1), "__index": int(m.group(2))}
            out.append(cur)
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k] = v
    return out


def _mr_act(client, kind, oid, stack="0,0,0,0,0,0", attrs=None):
    A = getattr(client, "ActItem", None) or type(client).ActItem
    res = client.req_act([A(getattr(A, kind), oid, stack=stack, attrs=list(attrs or []))])
    return mr_parse(res[0] if isinstance(res, tuple) else res)


def mr_acl_state(client):
    row = (_mr_act(client, "GET", MR_ACL["fw"], attrs=["enable", "defaultAction"]) or [{}])[0]
    return {"enable": row.get("enable") == "1", "blacklist": row.get("defaultAction") == "1"}


def mr_blocked(client):
    out = []
    for r in _mr_act(client, "GL", MR_ACL["host"], attrs=["type", "entryName", "isParentCtrl", "mac"]):
        mac = norm_mac(r.get("mac"))
        if r.get("isParentCtrl", "") in ("0", "") and mac and re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", mac):
            out.append({"mac": mac, "name": r.get("entryName", ""), "stack": r["__stack"]})
    return out


def _mr_name(name, mac):
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(name or "")).strip() or mac
    return text[:31]


def mr_block(client, mac, name=""):
    mac = norm_mac(mac)
    st = mr_acl_state(client)
    if not (st["enable"] and st["blacklist"]):
        raise RuntimeError("Access Control is off or in whitelist mode on the router. Turn on Access Control in "
                           "Blacklist mode once on the router's page (Advanced → Security → Access Control).")
    if any(r["mac"] == mac for r in mr_blocked(client)):
        return
    _mr_act(client, "ADD", MR_ACL["host"], attrs=["type=1", f"entryName={_mr_name(name, mac)}", "isParentCtrl=0",
                                                 "mac=" + mac.replace("-", ":")])
    if not any(r["mac"] == mac for r in mr_blocked(client)):
        raise RuntimeError("The router accepted the block request but did not store it.")


def mr_unblock(client, mac):
    mac = norm_mac(mac)
    row = next((r for r in mr_blocked(client) if r["mac"] == mac), None)
    if row is None:
        return
    _mr_act(client, "DEL", MR_ACL["host"], stack=row["stack"])
    if any(r["mac"] == mac for r in mr_blocked(client)):
        raise RuntimeError("The router accepted the unblock request but the device is still on its list.")


# ------------------------------------------------- TP-Link MR/VR DSL line (3.12.0)
# Read-only GET requests to the VR/MR web interface's DSL objects. Field names come from TP-Link's MR/VR web pages;
# they are unverified on a real VR600 until one approved read-only check.

MR_DSL = {"cfg": "WAN_DSL_INTF_CFG", "stats": "WAN_DSL_INTF_STATS_TOTAL"}
MR_DSL_ATTRS = ["status", "modulationType", "upstreamCurrRate", "downstreamCurrRate", "upstreamMaxRate",
                "downstreamMaxRate", "upstreamNoiseMargin", "downstreamNoiseMargin", "upstreamAttenuation",
                "downstreamAttenuation"]
MR_DSL_STATS_ATTRS = ["CRCErrors", "ATUCCRCErrors", "FECErrors", "ATUCFECErrors"]


def _ci(obj, key):
    """Case-insensitive lookup in a dict."""
    low = key.lower()
    for k, v in obj.items():
        if str(k).lower() == low:
            return v
    return None


def _clean(value, limit):
    return re.sub(r"[\x00-\x1f\x7f]", "", str(value or "")).strip()[:limit]


def tp_dsl(obj):
    """The DSL line from a TP-Link MR/VR WAN_DSL_INTF_CFG entry (rates in kbit/s, margins/attenuation in tenths of
    a dB), or None."""
    if not isinstance(obj, dict):
        return None

    def rate(key):
        v = _num(_ci(obj, key))
        return int(v) if v is not None and 0 <= v <= 10_000_000 else None

    def tenths(key, lo, hi):
        v = _num(_ci(obj, key))
        if v is None:
            return None
        v = round(v / 10, 1)
        return v if lo <= v <= hi else None
    line = {"status": _clean(_ci(obj, "status"), 40),
            "down_kbps": rate("downstreamCurrRate"), "up_kbps": rate("upstreamCurrRate"),
            "down_max_kbps": rate("downstreamMaxRate"), "up_max_kbps": rate("upstreamMaxRate"),
            "down_snr_db": tenths("downstreamNoiseMargin", -10, 70), "up_snr_db": tenths("upstreamNoiseMargin", -10, 70),
            "down_atten_db": tenths("downstreamAttenuation", 0, 120), "up_atten_db": tenths("upstreamAttenuation", 0, 120),
            "modulation": _clean(_ci(obj, "modulationType"), 20)}
    return line if any(v not in (None, "") for v in line.values()) else None


def tp_dsl_stats(obj):
    """CRC/FEC error counters from WAN_DSL_INTF_STATS_TOTAL: down = this end, up = the exchange (ATU-C) end."""
    if not isinstance(obj, dict):
        return None

    def count(key):
        v = _num(_ci(obj, key))
        return int(v) if v is not None and v >= 0 else None
    return {"crc_down": count("CRCErrors"), "crc_up": count("ATUCCRCErrors"),
            "fec_down": count("FECErrors"), "fec_up": count("ATUCFECErrors")}


class StatOnce:
    """Keeps the router's STAT_ENTRY reply (3.17.0). tplinkrouterc6u's get_status() already asks for this list, which
    takes a VR600 3 to 6 seconds, so NetMon reuses that reply and asks itself only when the library didn't."""

    def __init__(self, client):
        self.got = None                              # (reply, error, when it was asked for)
        self.client = client
        ask = getattr(client, "req_act", None)
        if ask is None:
            return

        def req_act(acts, *a, **k):
            if [getattr(x, "oid", None) for x in acts] != ["STAT_ENTRY"]:
                return ask(acts, *a, **k)
            at = time.time()
            try:
                res = ask(acts, *a, **k)
            except Exception as e:
                self.got = (None, e, at)
                raise
            self.got = (res, None, at)
            return res
        client.req_act = req_act

    def get(self, ActItem):
        if self.got is None:
            self.client.req_act([ActItem(ActItem.GL, "STAT_ENTRY")])
        res, err, at = self.got
        if err is not None:
            raise err
        return res, at


def _count(v):
    s = str(v if v is not None else "").strip()
    return int(s) if s.isascii() and s.isdigit() and len(s) < 20 else None


def tp_stats(rows, at):
    """{"MAC@IP": {"bytes", "ip", "mac", "at", "wide"}} from STAT_ENTRY rows: received + sent since the router started.
    Clients behind an extender carry the extender's MAC, so every address keeps its own row."""
    out = {}
    for r in rows:
        if "totalBytes" in r:
            n, wide = _count(r["totalBytes"]), False
        else:
            rx, tx = _count(r.get("totalBytesRx")), _count(r.get("totalBytesTx"))
            n, wide = None if rx is None or tx is None else rx + tx, True      # 64-bit counters: never wrap at 4 GB
        try:
            ip = str(r.get("ipAddress") or "")
            ip = str(ipaddress.IPv4Address(int(ip) if ip.isdigit() else ip))
        except ValueError:
            continue
        mac = str(r.get("macAddress") or "").upper().replace(":", "-")
        if n is not None and re.fullmatch(r"[0-9A-F]{2}(-[0-9A-F]{2}){5}", mac):
            out[f"{mac}@{ip}"] = {"bytes": n, "ip": ip, "mac": mac, "at": at, "wide": wide}
    return out


def mr_dsl(client):
    """Read the DSL line from an MR/VR router (GET only, never a change). None when it isn't reported."""
    try:
        rows = _mr_act(client, "GET", MR_DSL["cfg"], stack="1,0,0,0,0,0", attrs=MR_DSL_ATTRS)
    except Exception:
        return None
    line = tp_dsl(rows[0]) if rows else None
    if line is None:
        return None
    try:
        srows = _mr_act(client, "GET", MR_DSL["stats"], stack="1,0,0,0,0,0", attrs=MR_DSL_STATS_ATTRS)
        stats = tp_dsl_stats(srows[0]) if srows else None
    except Exception:
        stats = None
    line.update(stats or {"crc_down": None, "crc_up": None, "fec_down": None, "fec_up": None})
    return line


# ------------------------------------------------------------------ TP-Link "su" extenders (RE450), 3.13.0
# The RE450 runs TP-Link's "su" web interface (js/su/frame.js): requests are POST /?code=N&asyn=0[&id=token], replies
# are text whose first line is a 5-digit error code, and reads are encrypted (AES-128-CBC, key sent with RSA). This
# client follows the RE450's own page scripts and sends only these requests: sign-in info (code 7, asyn 1), key
# exchange (code 16), sign in (code 7), the connected-clients read (code 2, block 13|1,0,0) and sign out (code 11).
# It never writes the extender's settings.
SU_DICT = ("yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0Hu"
           "rW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko"
           "7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW")
SU_DEFAULT_KEY = "RDpbLfCPsJZ7fiv"
SU_READ, SU_AUTH, SU_LOGOUT, SU_GDPR = 2, 7, 11, 16
SU_CLIENTS_BLOCK = "13|1,0,0"
SU_MAX_CLIENTS = 256
_SU_CODE = re.compile(r"^\d{5}(\r\n|$)")


class SuError(Exception):
    """The extender's web interface answered something NetMon can't use."""


class SuAuthError(SuError):
    """The extender rejected the sign-in (wrong password, or locked after wrong passwords)."""


def _su_session():
    import requests
    return requests.Session()


SU_HTTP = _su_session     # factory for the HTTP session; tests replace this hook


def _utf16_units(s):
    b = (s or "").encode("utf-16-le", "surrogatepass")
    return [b[i] | (b[i + 1] << 8) for i in range(0, len(b), 2)]


def su_encrypt(a, b, dct):
    """TP-Link's $.su.encrypt: scrambles b (the password) with a (sign-in info) into characters of dct."""
    a = _utf16_units(a or "")
    b = _utf16_units(b or SU_DEFAULT_KEY)
    dct = dct or SU_DICT
    out = []
    for d in range(max(len(a), len(b))):
        s = k = 187
        if d >= len(a):
            k = b[d]
        elif d >= len(b):
            s = a[d]
        else:
            s, k = a[d], b[d]
        out.append(dct[(s ^ k) % len(dct)])
    return "".join(out)


def su_split(text):
    """A reply's error code and the lines after it (a trailing CRLF dropped)."""
    t = text or ""
    if t.endswith("\r\n"):
        t = t[:-2]
    lines = t.split("\r\n")
    head = lines[0].strip()
    if not head.isdigit():
        raise SuError("The extender sent an unexpected reply")
    return int(head), lines[1:]


def is_su_page(html):
    """True when the extender's home page is TP-Link's "su" web interface (RE450 and similar)."""
    return "js/su/frame.js" in (html or "")


def su_clients(text):
    """The connected-clients table (block 13) of a decrypted read reply."""
    from urllib.parse import unquote
    code, lines = su_split(text)
    if code != 0:
        raise SuError(f"The extender refused the device list (error {code})")
    rows = {}
    for line in lines:
        line = line.strip("\r\n")
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[ \t]", line, maxsplit=2)
        if parts[0] == "id" or len(parts) < 2 or not parts[1].isdigit():
            continue
        idx = int(parts[1])
        if idx >= SU_MAX_CLIENTS:
            continue
        value = parts[2].lstrip(" \t") if len(parts) > 2 else ""
        rows.setdefault(idx, {})[parts[0]] = unquote(value, errors="replace")
    out = []
    for idx in sorted(rows):
        r = rows[idx]
        mac = (r.get("mac") or "").strip()
        if not mac or mac == "00-00-00-00-00-00":
            break
        out.append({"mac": mac, "ip": r.get("ip", ""), "name": r.get("name", ""), "type": r.get("type", ""),
                    "online": r.get("online", ""), "DevType": r.get("DevType", "")})
    return out


class SuEncryptor:
    """The RE450 page's encryptor: AES-128-CBC with a random 16-digit key and IV, sent to the extender with RSA."""

    def __init__(self):
        import secrets
        self.key = "".join(secrets.choice("0123456789") for _ in range(16))
        self.iv = "".join(secrets.choice("0123456789") for _ in range(16))
        self.nn = self.ee = None
        self.seq = 0

    def set_rsa(self, nn, ee, seq=None):
        self.nn, self.ee = (nn or "").strip(), (ee or "").strip()
        if seq is not None:
            self.seq = int(str(seq).strip())

    def key_string(self):
        return f"k={self.key}&i={self.iv}"

    def rsa_hex(self, text):
        from Crypto.Cipher import PKCS1_v1_5
        from Crypto.PublicKey import RSA
        if not self.nn or not self.ee:
            raise SuError("The extender sent no encryption key")
        key = RSA.construct((int(self.nn, 16), int(self.ee, 16)))
        return PKCS1_v1_5.new(key).encrypt(text.encode("utf-8")).hex().rjust(len(self.nn) or 256, "0")

    def key_hex(self):
        return self.rsa_hex(self.key_string())

    def sign(self, data_len):
        s = f"{self.key_string()}&s={self.seq + data_len}"
        return "".join(self.rsa_hex(s[i:i + 53]) for i in range(0, len(s), 53))

    def _aes(self):
        from Crypto.Cipher import AES
        return AES.new(self.key.encode(), AES.MODE_CBC, self.iv.encode())

    def encrypt(self, text):
        raw = text.encode("utf-8")
        pad = 16 - len(raw) % 16
        data = base64.b64encode(self._aes().encrypt(raw + bytes([pad]) * pad)).decode("ascii")
        return self.sign(len(data)), data

    def decrypt(self, data):
        raw = self._aes().decrypt(base64.b64decode((data or "").strip()))
        pad = raw[-1] if raw else 0
        if not 1 <= pad <= 16 or raw[-pad:] != bytes([pad]) * pad:
            raise SuError("The extender's reply could not be decrypted")
        return raw[:-pad].decode("utf-8", "replace")


class SuExtender:
    """Signs in to a TP-Link "su" extender (RE450), reads its connected clients and signs out."""

    def __init__(self, host, password, timeout=10, http=None):
        self.host = host
        self.password = password or ""
        self.timeout = timeout
        self.http = http if http is not None else SU_HTTP()
        self.base = f"http://{host}/"
        self.token = None
        self.enc = None

    def _post(self, query, body=""):
        r = self.http.post(self.base + query, data=body, timeout=self.timeout,
                           headers={"Referer": self.base,
                                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"})
        if getattr(r, "status_code", 200) >= 500:
            raise SuError(f"The extender answered HTTP {r.status_code}")
        return r.text or ""

    def _q(self, code, asyn=0):
        q = f"?code={code}&asyn={asyn}"
        if self.token:
            from urllib.parse import quote
            q += "&id=" + quote(self.token, safe="!~*'()")
        return q

    def login(self):
        from urllib.parse import quote
        self.token = None
        code, lines = su_split(self._post(self._q(SU_AUTH, 1)))
        a3 = lines[2] if len(lines) > 2 else ""
        a4 = lines[3] if len(lines) > 3 else ""
        if not a3 or not a4:
            raise SuError("The extender sent no sign-in information")
        code, lines = su_split(self._post(self._q(SU_GDPR), "get"))
        if code != 0 or len(lines) < 3:
            raise SuError("The extender refused the key exchange")
        self.enc = SuEncryptor()
        self.enc.set_rsa(lines[1], lines[0], lines[2])
        for attempt in (0, 1):
            token = su_encrypt(a3, su_encrypt(self.password, "", ""), a4)   # the page's field scrambles it first
            code, lines = su_split(self._post(f"?code={SU_AUTH}&asyn=0&id=" + quote(token, safe="!~*'()")))
            if code == 0:
                self.token = token
                break
            reason = lines[0].strip() if lines else ""
            if reason == "1":
                raise SuAuthError("The extender locked sign-in after wrong passwords; check the extender password")
            if reason == "0":
                raise SuError("Someone is already using the extender's login page; NetMon will retry")
            n3 = lines[2] if len(lines) > 2 else ""
            n4 = lines[3] if len(lines) > 3 else ""
            if attempt == 0 and n3 and n4:
                a3, a4 = n3, n4
                continue
            raise SuAuthError(f"The extender rejected the password (login failed, reason {reason or '?'})")
        code, _ = su_split(self._post(self._q(SU_GDPR), "set " + self.enc.key_hex()))
        if code != 0:
            raise SuError("The extender refused the encryption key")

    def clients(self):
        if not self.token or not self.enc:
            raise SuError("Not signed in to the extender")
        sign, data = self.enc.encrypt(SU_CLIENTS_BLOCK)
        text = self._post(self._q(SU_READ), f"sign={sign}\r\ndata={data}")
        if _SU_CODE.match(text):
            code, _ = su_split(text)
            raise SuError(f"The extender refused the device list (error {code})")
        try:
            plain = self.enc.decrypt(text)
        except SuError:
            raise
        except Exception as e:
            raise SuError("The extender's reply could not be decrypted") from e
        return su_clients(plain)

    def logout(self):
        if not self.token:
            return
        try:
            self._post(self._q(SU_LOGOUT))
        except Exception:
            pass
        self.token = None

    def read(self):
        try:
            self.login()
            return self.clients()
        finally:
            self.logout()
