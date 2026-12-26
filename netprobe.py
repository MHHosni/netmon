"""NetMon's read-only network checks: default gateway, ARP table and LAN sweep, open ports, extender ping
and probe, the internet check, the Wi-Fi scan runner and home-network address checks (split from netmon.py in
3.14.3). Tests replace GATEWAY_FINDER, arp_table, lan_sweep, port_open, PING_RUNNER, WIFI_RUNNER,
local_ip_towards and probe_extender here, so callers always use netprobe.<name>. Never imports netmon.
"""
import concurrent.futures
import ipaddress
import os
import re
import socket
import subprocess
import time

import wifiscan
from urllib.parse import urlparse
from netstore import norm_mac


def default_gateway():
    """This PC's default gateway (normally the home router), read from the Windows route table with GetBestRoute:
    no packet is sent and the answer doesn't depend on the Windows language. None if unknown (3.14.1)."""
    if os.name != "nt":
        return None
    import ctypes
    import ctypes.wintypes as wt
    import struct

    class _Row(ctypes.Structure):   # MIB_IPFORWARDROW: 14 DWORDs
        _fields_ = [(n, wt.DWORD) for n in ("dest", "mask", "policy", "next_hop", "if_index", "type", "proto",
                                            "age", "next_hop_as", "m1", "m2", "m3", "m4", "m5")]
    row = _Row()
    dest = struct.unpack("<I", socket.inet_aton("8.8.8.8"))[0]     # any internet address: asks "which way out?"
    if ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row)) != 0:
        return None
    return socket.inet_ntoa(struct.pack("<I", row.next_hop))


GATEWAY_FINDER = default_gateway    # replaced in tests: the real route table is never read by the test suite


def local_ip_towards(host):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 80))
            return s.getsockname()[0]
    except OSError:
        return None


ARP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+(?:dev\s+\S+\s+lladdr\s+)?([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})")


def parse_arp(text):
    """Parse `arp -a` (Windows) or `ip neigh` (Linux) output into {ip: MAC}."""
    out = {}
    for ip, mac in ARP_RE.findall(text):
        mac = norm_mac(mac)
        if mac not in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00") and not ip.endswith(".255"):
            out[ip] = mac
    return out


# 3.15.1 hardening: Windows tools run by their full path in the Windows system folder, never by a short name that
# Windows would first look for in NetMon's own folder or the current folder. The folder comes from
# GetSystemDirectoryW, not from the SystemRoot variable. Only these tools may be run.
SYS_TOOLS = {"ping": ("ping.exe",), "arp": ("arp.exe",), "netsh": ("netsh.exe",),
             "powershell": ("WindowsPowerShell", "v1.0", "powershell.exe")}


def _system_dir():
    import ctypes
    buf = ctypes.create_unicode_buffer(520)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, 520)
    if not 0 < n < 520:
        raise OSError("system folder not found")
    return buf.value


def sys_exe(name):
    """Full path of an allowed Windows tool (see SYS_TOOLS). Other systems keep the plain name."""
    if name not in SYS_TOOLS:
        raise ValueError(f"tool not allowed: {name!r}")
    if os.name != "nt":
        return name
    return os.path.join(_system_dir(), *SYS_TOOLS[name])


def arp_table():
    import subprocess
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console flash on Windows
    cmds = [[sys_exe("arp"), "-a"]] if os.name == "nt" else [[sys_exe("arp"), "-a"], ["ip", "neigh"]]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=flags)
            if r.returncode == 0 and r.stdout:
                return parse_arp(r.stdout)
        except (OSError, subprocess.SubprocessError):
            continue
    return {}


def lan_sweep(local_ip):
    """Nudge every address in the /24 so Windows learns their MACs (fills the ARP table). No admin needed."""
    if not local_ip:
        return
    base = local_ip.rsplit(".", 1)[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(1, 255):
            try:
                s.sendto(b"", (f"{base}.{i}", 9))  # discard port; we only want the ARP lookup
            except OSError:
                pass
    time.sleep(3)


def arp_probe(ips):
    """Ask each home-network address for its MAC with one ARP request (Windows SendARP): {ip: mac} for those that
    answered just now, unlike arp_table(), which also lists addresses that left (3.16.1). Empty off Windows."""
    ips = [ip for ip in ips if lan_ip(ip)]
    if os.name != "nt" or not ips:
        return {}
    from drivers import _sendarp
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, len(ips))) as pool:
        return {ip: mac for ip, mac in zip(ips, pool.map(_sendarp, ips)) if mac}


def port_open(ip, port=80, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


TCP_CONNECT = socket.create_connection      # replaced in tests
WIFI_RUNNER = subprocess.run                # replaced in tests: netsh is never run by the test suite
DEMO_NETSH = """
Interface name : Wi-Fi
There are 6 networks currently visible.

SSID 1 : HomeNet
    BSSID 1                 : 50:c7:bf:12:34:57
         Signal             : 88%
         Band               : 2.4 GHz
         Channel            : 6
             Channel Utilization:        60 (23 %)
    BSSID 2                 : 50:c7:bf:12:34:58
         Signal             : 74%
         Band               : 5 GHz
         Channel            : 36
    BSSID 3                 : 36:60:f9:5e:c4:83
         Signal             : 62%
         Band               : 2.4 GHz
         Channel            : 6
SSID 2 : Flat-12
    BSSID 1                 : 00:1a:2b:3c:4d:01
         Signal             : 81%
         Band               : 2.4 GHz
         Channel            : 6
             Channel Utilization:        150 (58 %)
    BSSID 2                 : 00:1a:2b:3c:4d:02
         Signal             : 66%
         Band               : 5 GHz
         Channel            : 36
SSID 3 : CoffeeShop
    BSSID 1                 : 00:1a:2b:3c:5d:01
         Signal             : 58%
         Band               : 2.4 GHz
         Channel            : 11
SSID 4 : TP-Link_7A2C
    BSSID 1                 : 00:1a:2b:3c:6d:01
         Signal             : 35%
         Band               : 2.4 GHz
         Channel            : 1
    BSSID 2                 : 00:1a:2b:3c:6d:02
         Signal             : 40%
         Band               : 5 GHz
         Channel            : 44
SSID 5 :
    BSSID 1                 : 00:1a:2b:3c:7d:01
         Signal             : 52%
         Band               : 2.4 GHz
         Channel            : 9
SSID 6 : Neighbour-5G
    BSSID 1                 : 00:1a:2b:3c:8d:01
         Signal             : 71%
         Band               : 5 GHz
         Channel            : 60
"""


def run_wifi_scan(demo=False):
    """(status, access points). Runs Windows' own list of nearby Wi-Fi networks: a fixed command, no shell, no
    window, stopped after 15 seconds. Nothing is sent to the router, the extenders or the internet."""
    if demo:
        return wifiscan.read_scan(0, DEMO_NETSH)
    try:
        r = WIFI_RUNNER([sys_exe("netsh")] + list(wifiscan.WIFI_CMD[1:]), capture_output=True, timeout=wifiscan.WIFI_TIMEOUT,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    except subprocess.TimeoutExpired:
        return "timeout", []
    except (OSError, subprocess.SubprocessError, ValueError):
        return "error", []
    out = wifiscan.decode(r.stdout) + "\n" + wifiscan.decode(r.stderr)
    return wifiscan.read_scan(r.returncode, out)


DEMO_NETSH_IF = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Demo Wireless Adapter
    Physical address       : 02:00:00:00:00:01
    State                  : connected
    SSID                   : DemoHome
    AP BSSID               : 50:c7:bf:00:00:01
    Band                   : 5 GHz
    Channel                : 44
    Radio type             : 802.11ac
    Receive rate (Mbps)    : 585
    Transmit rate (Mbps)   : 526.5
    Signal                 : 68%
    Rssi                   : -61
"""


def run_pc_wifi(demo=False):
    """(status, info) for this PC's own Wi-Fi connection (3.15.1). Runs the fixed command `netsh wlan show
    interfaces`: no shell, no window, stopped after 15 seconds. It only reads what Windows already knows."""
    if demo:
        return wifiscan.read_interface(0, DEMO_NETSH_IF)
    try:
        r = WIFI_RUNNER([sys_exe("netsh")] + list(wifiscan.WIFI_IF_CMD[1:]), capture_output=True, timeout=wifiscan.WIFI_TIMEOUT,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    except subprocess.TimeoutExpired:
        return "timeout", None
    except (OSError, subprocess.SubprocessError, ValueError):
        return "error", None
    return wifiscan.read_interface(r.returncode, wifiscan.decode(r.stdout) + "\n" + wifiscan.decode(r.stderr))


PING_RUNNER = subprocess.run                # replaced in tests: extenders are never pinged by the test suite
_PING_TIME = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)


def ping_extender(ip, timeout=1.0):
    """One ICMP echo (Windows ping.exe) to a home-network address; returns the reply time in ms, or None.
    No shell and no window; the address is validated and passed as its own argument. A reply counts only when
    it carries a TTL (so "Destination host unreachable" from the router doesn't), whatever the Windows language."""
    ip = lan_ip(ip)
    if not ip:
        return None
    t = time.perf_counter()
    try:
        r = PING_RUNNER([sys_exe("ping"), "-n", "1", "-w", str(max(200, int(timeout * 1000))), ip],
                        capture_output=True, text=True, errors="replace", timeout=timeout + 1.0,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    wall = (time.perf_counter() - t) * 1000
    for line in (r.stdout or "").splitlines():
        if "TTL=" in line.upper():
            m = _PING_TIME.search(line)
            return float(m.group(1).replace(",", ".")) if m else round(wall, 1)
    return None


def probe_extender(ip, timeout=2.0, ports=(80, 443)):
    """Extender health check: can we open a connection to its web page? Returns the time to connect in ms,
    or None. Nothing is sent (no request, no login, no password); the connection is closed at once. A refused
    connection also counts (the extender replied). If neither port answers, one ping is tried (3.7.1), for
    extenders without a web page on these ports. Only home-network (RFC 1918) addresses are ever tried."""
    ip = lan_ip(ip)
    if not ip:
        return None
    start = time.perf_counter()
    end = start + timeout / 2                  # the other half of the time is for the ping
    for port in ports:
        left = end - time.perf_counter()
        if left <= 0.05:
            break
        t = time.perf_counter()
        try:
            s = TCP_CONNECT((ip, port), timeout=left)
        except ConnectionRefusedError:
            return round((time.perf_counter() - t) * 1000, 1)
        except OSError:
            continue
        ms = (time.perf_counter() - t) * 1000
        s.close()
        return round(ms, 1)
    return ping_extender(ip, max(0.5, start + timeout - time.perf_counter()))


def internet_check():
    best = None
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443)):
        t = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=3):
                ms = (time.perf_counter() - t) * 1000
                best = ms if best is None else min(best, ms)
        except OSError:
            continue
    return best is not None, best

# ------------------------------------------------------------------- monitor

HOME_NETS = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def lan_ip(value):
    """A home-network (RFC 1918) IPv4 host address, written as a literal; anything else returns None."""
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        return None
    if not any(ip in n for n in HOME_NETS) or str(ip).endswith((".0", ".255")):
        return None
    return str(ip)


def is_private_host(host_url):
    """Router address must be a home-network IP literal: never send the router password to the internet,
    and never rely on DNS (a name can be re-pointed later)."""
    try:
        u = urlparse(host_url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            return False
        if u.path not in ("", "/") or u.query or u.fragment:
            return False
        return lan_ip(u.hostname) is not None
    except ValueError:
        return False


# ------------------------------------------------------------------ this PC's sites (3.15.0)
# Read on demand only and never stored: the internet addresses this PC is talking to now, with the program and, when
# Windows' DNS cache knows it, the site name. Only this PC: other devices' traffic never passes through it.
SITES_MAX = 200


def read_connections():
    """This PC's established connections to other hosts: [{"ip", "port", "process"}] (psutil)."""
    import psutil
    names, out = {}, []
    for c in psutil.net_connections(kind="inet"):
        if c.status != "ESTABLISHED" or not c.raddr:
            continue
        pid = c.pid
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name() if pid else ""
            except Exception:
                names[pid] = ""
        out.append({"ip": c.raddr.ip, "port": c.raddr.port, "process": names[pid]})
    return out


def read_dns_cache():
    """Windows' DNS client cache as [{"name", "ip"}] (A and AAAA records), via Get-DnsClientCache (structured, so
    it doesn't depend on the Windows language)."""
    if os.name != "nt":
        return []
    import json
    cmd = [sys_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
           "Get-DnsClientCache | Where-Object { $_.Type -in 1,28 } | Select-Object Entry,Data | ConvertTo-Json -Compress"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode or not r.stdout.strip():
        return []
    data = json.loads(r.stdout)
    rows = data if isinstance(data, list) else [data]
    return [{"name": str(x.get("Entry") or ""), "ip": str(x.get("Data") or "")} for x in rows if isinstance(x, dict)]


def read_local_connections():
    """This PC's established TCP connections with ports and process id, for the Local traffic view (3.17.0)."""
    import psutil
    return [{"ip": c.raddr.ip, "port": c.raddr.port, "lport": c.laddr.port, "pid": c.pid}
            for c in psutil.net_connections(kind="tcp") if c.status == "ESTABLISHED" and c.raddr]


LOCAL_READER = read_local_connections   # replaced in tests
CONN_READER = read_connections      # replaced in tests: psutil is never asked by the test suite
DNS_CACHE_RUNNER = read_dns_cache   # replaced in tests: PowerShell is never run by the test suite


def _public(ip):
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global


def pc_sites():
    """[{"ip", "name", "process", "port", "connections"}], busiest first; private and loopback addresses left out."""
    try:
        cache = {str(r["ip"]): r["name"] for r in DNS_CACHE_RUNNER() or [] if r.get("ip") and r.get("name")}
    except Exception:
        cache = {}
    groups = {}
    for c in CONN_READER() or []:
        ip = str(c.get("ip") or "").split("%")[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        if not _public(ip):
            continue
        key = (ip, c.get("process") or "")
        g = groups.setdefault(key, {"ip": ip, "name": cache.get(ip), "process": key[1], "port": c.get("port"),
                                    "connections": 0})
        g["connections"] += 1
    out = sorted(groups.values(), key=lambda g: (-g["connections"], g["name"] or "~", g["ip"]))
    return out[:SITES_MAX]
