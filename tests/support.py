"""Shared test setup for NetMon (standard library only).

Import order matters: NETMON_DATA must point at a fresh temp folder holding a config.json with a test
dashboard_port BEFORE `netmon` is imported, because netmon reads DATA_DIR at import time.

Environment variables:
  NETMON_CODE_DIR   folder that holds the netmon.py / dashboard.html under test (default: project root)
  NETMON_TEST_PORT  dashboard port for the shared demo instance (default 8799; never 8765)

Safety (see .claude/agents/qa-tester.md):
  * netstore.KEYRING_SERVICE is set to "netmon-selftest" right after import; test secrets are deleted at exit.
  * Only demo mode is started. As belt and braces the real-router entry points (every DRIVER_CLASSES driver,
    detect_router, lan_sweep, arp_table, restart_extender, port_open) are replaced with stubs that never touch the network, so no test can
    reach the real router or an extender even if the code under test tries to.
  * drivers.HG_SESSION_FACTORY (Huawei HG/DG driver's HTTP session) raises; tests inject a fake session instead.
    no_network() refuses and records outgoing connections from the calling thread.
  * netmon.EXT_READER (3.10.0 extender client reading) records every call and answers only from EXT_READ_RESULTS;
    netmon.read_extender_clients refuses. drivers.SU_HTTP (3.13.0 RE450 su sessions) records and refuses.
    netmon.EXPORT_DIR points at a temp "Downloads" folder, never the real one.
"""
import atexit
import contextlib
import copy
import http.client
import json
import os
import pathlib
import shutil
import socket
import sys
import tempfile
import threading
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_DIR = os.path.abspath(os.environ.get("NETMON_CODE_DIR") or PROJECT_ROOT)
TEST_PORT = int(os.environ.get("NETMON_TEST_PORT") or 8799)
if TEST_PORT == 8765:
    raise RuntimeError("Tests must not use port 8765 (the real app may be running there).")

DEFAULT_MESH_NODES = [
    {"mac": "34-60-F9-5E-71-0A", "model": "RE450", "name": "RE450 (71:0A)"},
    {"mac": "D8-07-B6-33-4C-6B", "model": "RE200", "name": "RE200"},
    {"mac": "34-60-F9-5E-C4-82", "model": "RE450", "name": "RE450 (C4:82)"},
]

for _old in os.listdir(tempfile.gettempdir()):      # leftovers from earlier runs (Windows keeps open DBs locked)
    if _old.startswith("netmon-test-"):
        shutil.rmtree(os.path.join(tempfile.gettempdir(), _old), ignore_errors=True)
TMP_DIR = tempfile.mkdtemp(prefix="netmon-test-")
os.environ["NETMON_DATA"] = TMP_DIR
with open(os.path.join(TMP_DIR, "config.json"), "w", encoding="utf-8") as _f:
    json.dump({"dashboard_port": TEST_PORT, "router_host": "http://192.168.0.1", "router_username": "admin",
               "mesh_nodes": DEFAULT_MESH_NODES}, _f)

sys.dont_write_bytecode = True           # don't leave __pycache__ in the code folder under test
if CODE_DIR not in sys.path:
    sys.path.insert(0, CODE_DIR)
import netmon  # noqa: E402
import webapi  # noqa: E402
import netstore  # noqa: E402
import netprobe  # noqa: E402

if os.path.dirname(os.path.abspath(netmon.__file__)) != CODE_DIR:
    raise RuntimeError(f"Imported netmon from {netmon.__file__}, expected {CODE_DIR}")

netstore.KEYRING_SERVICE = "netmon-selftest"
TEST_SECRETS = ("router", "extender", "pin")
for _n in TEST_SECRETS:                  # start clean (leftovers from an interrupted run)
    netstore.delete_secret(_n)


def _cleanup():
    for n in TEST_SECRETS:
        try:
            netstore.delete_secret(n)
        except Exception:
            pass
    d = _demo.get("d")
    if d:
        d.monitor.stop.set()
    shutil.rmtree(TMP_DIR, ignore_errors=True)


atexit.register(_cleanup)

# ------------------------------------------------------------- network stubs
# Record every attempt to reach an extender; never open a real connection.
EXTENDER_CALLS = []      # [(ip, password-was-given)]
PORT_CHECKS = []         # [ip]


class _NoRouter:
    def __init__(self, *a, **k):
        raise RuntimeError("tests must never contact the real router")


def _fake_restart_extender(ip, password, username="admin"):
    EXTENDER_CALLS.append(ip)
    return "FakeExtenderClient"


def _fake_port_open(ip, port=80, timeout=0.6):
    PORT_CHECKS.append(ip)
    return True


PROBE_CALLS = []         # [ip] every extender health check attempted
PROBE_RESULTS = {}       # ip -> response ms, or None for "no answer"; default 3.0
PROBE_DELAY = [0.0]      # seconds each fake check takes (for timing tests)


def _fake_probe_extender(ip, timeout=2.0, *extra, **kw):
    PROBE_CALLS.append(ip)
    if extra or kw:
        raise AssertionError(f"probe_extender got unexpected arguments: {extra} {kw}")
    if PROBE_DELAY[0]:
        time.sleep(PROBE_DELAY[0])
    return PROBE_RESULTS.get(ip, 3.0)


def _quiet_log(msg):
    """App log lines go to the temp log file only, so they don't interleave with unittest output."""
    try:
        with open(netstore.LOG_PATH, "a", encoding="utf-8") as f:
            f.write(netmon.redact(msg) + "\n")
    except OSError:
        pass


PING_CALLS = []          # [argument list] every ping the code under test tried (never run for real)


def _fake_ping_runner(args, **kw):
    PING_CALLS.append(list(args))
    return type("R", (), {"returncode": 1, "stdout": "Request timed out.", "stderr": ""})()


WIFI_CALLS = []          # [argument list] every Wi-Fi scan the code under test tried (netsh is never run)


def _fake_wifi_runner(args, **kw):
    WIFI_CALLS.append(list(args))
    return type("R", (), {"returncode": 1, "stdout": b"There is no wireless interface on the system.\r\n",
                          "stderr": b""})()


REAL = {"probe_extender": netprobe.probe_extender,   # the real check, for tests that drive it with fake sockets
        "arp_table": netprobe.arp_table,
        "log": netstore.log,                       # the real log writer (3.15.1 log-forging tests)           # the real ARP read (3.15.1 hardening tests stub subprocess.run)
        "detect_router": netmon.detect_router,     # the real detection, for tests that stub urlopen/UPnP/ARP
        "RouterReader": netmon.RouterReader,       # the real TP-Link driver class (tests give it a fake client)
        "read_extender_clients": getattr(netmon, "read_extender_clients", None)}   # 3.10.0, never called by tests

netmon.log = _quiet_log
for _m in (netstore, netprobe, webapi, netmon.sys.modules["presence"], netmon.sys.modules["insights"], netmon.sys.modules["localnet"]):          # 3.14.3: modules split out of netmon.py log too
    if hasattr(_m, "log"):
        _m.log = _quiet_log
netmon.RouterReader = _NoRouter
for _t in list(netmon.DRIVER_CLASSES):          # every router driver (TP-Link, ASUS, MikroTik, ...)
    netmon.DRIVER_CLASSES[_t] = _NoRouter
# Huawei HG/DG driver (3.9.0): its HTTP session comes from drivers.HG_SESSION_FACTORY unless a test injects a fake
# with session_factory=. Set it whether or not the attribute exists yet, so the driver can never reach a router.
drivers = netmon.drivers                        # the same module object netmon uses
if drivers is not sys.modules.get("drivers"):
    raise RuntimeError("netmon.drivers is not the imported 'drivers' module")


class _NoHgSession:
    def __init__(self, *a, **k):
        raise RuntimeError("tests must never contact the real router")


drivers.HG_SESSION_FACTORY = _NoHgSession

# The universal scan's own network calls (3.17.0): no ARP request, reverse DNS or NetBIOS query leaves a test.
drivers._sendarp = lambda ip: None
drivers.reverse_dns = lambda ip: ""
drivers.netbios_name = lambda ip: ""
netmon.detect_router = lambda cfg: {"type": "tplink", "label": "TP-Link (test)", "vendor": "TP-Link",
                                    "model": "Test", "warnings": []}
netprobe.lan_sweep = lambda local_ip: None
netprobe.arp_table = lambda: {}
netprobe.arp_probe = lambda ips: {}               # 3.16.1: no ARP requests from tests
netmon.restart_extender = _fake_restart_extender
netprobe.port_open = _fake_port_open
netprobe.probe_extender = _fake_probe_extender
netprobe.PING_RUNNER = _fake_ping_runner          # extenders are never pinged
netprobe.WIFI_RUNNER = _fake_wifi_runner          # no real Wi-Fi scan (netsh) in tests
GATEWAY_ANSWER = [None]                          # what the fake gateway lookup returns (3.14.1); tests set [0]
netprobe.GATEWAY_FINDER = lambda: GATEWAY_ANSWER[0]  # the real Windows route-table lookup is never used in tests
CONN_ANSWER, DNS_ANSWER = [[]], [[]]           # 3.15.0 "This PC's sites": tests set [0]; psutil and the DNS cache are never read
netprobe.CONN_READER = lambda: list(CONN_ANSWER[0])
netprobe.DNS_CACHE_RUNNER = lambda: list(DNS_ANSWER[0])
insights = netmon.sys.modules["insights"]        # 3.17.0: GitHub and the real network adapter are never asked by tests
UPDATE_ANSWER, UPDATE_CALLS, LINK_ANSWER = [{}], [], [None]
insights.UPDATE_READER = lambda: UPDATE_CALLS.append(1) or UPDATE_ANSWER[0]
insights.LINK_READER = lambda ip: LINK_ANSWER[0]
netprobe.LOCAL_READER = lambda: []               # 3.17.0 local traffic: this PC's connections and adapter are never read
netmon.sys.modules["localnet"].NIC_READER = lambda ip: None
netmon.sys.modules["localnet"].OFFER_FINDER = lambda ip: []   # no discovery questions on the real network

# Extender client reading (3.10.0): EXT_READER(ip, password) is the hook NetMon calls to sign in to an extender
# and list its clients. Stubbed whether or not netmon defines it yet: it records every call and answers only for
# addresses a test put in EXT_READ_RESULTS (a device list, or an exception to raise); anything else is recorded
# and refused, so no test can sign in to a real extender.
EXT_READ_CALLS = []      # [(ip, password)] every extender read attempted
EXT_READ_RESULTS = {}    # ip -> [device dicts] | Exception instance


class UnexpectedExtenderRead(RuntimeError):
    pass


def _fake_ext_reader(ip, password, *extra, **kw):
    EXT_READ_CALLS.append((ip, password))
    res = EXT_READ_RESULTS.get(ip)
    if res is None:
        raise UnexpectedExtenderRead(f"tests must never read a real extender ({ip})")
    if isinstance(res, BaseException):
        raise res
    return copy.deepcopy(res)


def _no_real_ext_read(*a, **k):
    EXT_READ_CALLS.append(("read_extender_clients", None))
    raise UnexpectedExtenderRead("tests must never call the real read_extender_clients")


netmon.EXT_READER = _fake_ext_reader
netmon.read_extender_clients = _no_real_ext_read

# RE450 "su" sign-in (3.13.0): drivers.SU_HTTP() is the hook that makes the requests.Session used to talk to an
# extender's su web interface. Replaced whether or not drivers defines it yet: the stub session records every
# get/post in SU_HTTP_CALLS and refuses, so no test can reach a real extender. Tests patch drivers.SU_HTTP with a
# fake RE450 (tests/test_re450_signin.py). REAL["SU_HTTP"] is kept for reference only and never called.
SU_HTTP_CALLS = []       # [(method, url)] every su request the code under test tried


class _RefusingSuSession:
    def __init__(self):
        self.headers = {}

    def _refuse(self, method, url):
        SU_HTTP_CALLS.append((method, url))
        raise UnexpectedExtenderRead(f"tests must never reach a real extender ({method} {url})")

    def get(self, url, *a, **k):
        return self._refuse("GET", url)

    def post(self, url, *a, **k):
        return self._refuse("POST", url)

    def request(self, method, url, *a, **k):
        return self._refuse(str(method).upper(), url)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _refusing_su_http(*a, **k):
    return _RefusingSuSession()


REAL["SU_HTTP"] = getattr(drivers, "SU_HTTP", None)
drivers.SU_HTTP = _refusing_su_http

# Activity log export (3.10.0): never the real Downloads folder. Set whether or not netmon defines it yet.
EXPORT_DIR = pathlib.Path(TMP_DIR) / "Downloads"
netmon.EXPORT_DIR = EXPORT_DIR
# Start with Windows: never the real registry or Startup folder.
STARTUP_LNK = os.path.join(TMP_DIR, "Startup", "NetMon.lnk")
netmon.startup_lnk = lambda: STARTUP_LNK
netmon.AUTOSTART = netmon.FakeRunKey() if hasattr(netmon, "FakeRunKey") else None

# The demo instance's PC address (FakeRouter's "Study-PC" entry); the code uses 192.168.0.113 as "this PC"
# in demo mode. local_ip_towards is pinned to it so "this PC's IP" is the same everywhere in the tests.
DEMO_PC_IP = "192.168.0.113"
netprobe.local_ip_towards = lambda host: DEMO_PC_IP

# --------------------------------------------------------- shared demo server
_lock = threading.Lock()
_demo = {}


class Demo:
    def __init__(self, url, monitor):
        self.url = url
        self.monitor = monitor
        self.token = url.split("#t=", 1)[1]
        self.port = TEST_PORT


def demo():
    """Start the shared demo instance once per test process and return it."""
    with _lock:
        if "d" not in _demo:
            url, mon, running = netmon.start_core(demo=True)
            if running or mon is None:
                raise RuntimeError(f"Port {TEST_PORT} is already in use; set NETMON_TEST_PORT to a free port.")
            _demo["d"] = Demo(url, mon)
            wait_for(lambda: mon.status.get("last_poll") is not None, 60, "first demo poll")
        return _demo["d"]


def wait_for(cond, timeout=30, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)   # short poll: most conditions come true within a few ms
    raise AssertionError(f"timed out waiting for {what}")


def wait_next_poll(mon, timeout=40):
    """Wake the poll loop and wait until a poll that started after now has finished."""
    t = time.time()
    mon.wake.set()
    wait_for(lambda: (mon.last_poll_ts or 0) >= t, timeout, "next demo poll")


# ----------------------------------------------------------------- HTTP calls
def request(method, path, body=None, token=True, headers=None, port=None):
    """Call the demo API like the dashboard does. Returns (status, parsed JSON or raw text)."""
    d = demo()
    h = {"Host": f"127.0.0.1:{d.port}"}
    if token is True:
        h["X-Token"] = d.token
    elif token:
        h["X-Token"] = token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    conn = http.client.HTTPConnection("127.0.0.1", port or d.port, timeout=30)
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = r.read().decode("utf-8", "replace")
    finally:
        conn.close()
    try:
        return r.status, json.loads(raw)
    except ValueError:
        return r.status, raw


def get(path, **kw):
    return request("GET", path, **kw)


def post(path, body=None, **kw):
    return request("POST", path, body if body is not None else {}, **kw)


# ------------------------------------------------------------- state helpers
class DemoStateMixin:
    """Snapshot and restore the shared state a test may change (config, PIN, guard, secrets)."""

    def setUp(self):
        self.d = demo()
        self.mon = self.d.monitor
        self.guard = self.mon.guard
        self._cfg = copy.deepcopy(self.mon.cfg)
        self._guard = (self.guard.unlocked_until, self.guard.elevated_until, self.guard.failures,
                       self.guard.lockout_until)
        self._scan = copy.deepcopy(self.mon.mesh_scan)
        self._blocked_kv = self.mon.db.kv_get("blocked")
        self._ext_clients = copy.deepcopy(getattr(self.mon, "ext_clients", None))
        EXTENDER_CALLS.clear()
        PORT_CHECKS.clear()
        EXT_READ_CALLS.clear()
        EXT_READ_RESULTS.clear()

    def tearDown(self):
        for n in TEST_SECRETS:
            netstore.delete_secret(n)
        nodes = self.mon.cfg.get("mesh_nodes")
        for k in list(self.mon.cfg):
            if k not in self._cfg:
                del self.mon.cfg[k]
        for k, v in self._cfg.items():
            if k == "mesh_nodes" and isinstance(nodes, list):
                nodes[:] = v                    # keep the same list object the app may hold
            else:
                self.mon.cfg[k] = v
        (self.guard.unlocked_until, self.guard.elevated_until, self.guard.failures,
         self.guard.lockout_until) = self._guard
        self.mon.mesh_scan = self._scan
        if self._blocked_kv is not None:
            self.mon.db.kv_set("blocked", self._blocked_kv)
        else:
            self.mon.db.x("DELETE FROM kv WHERE k='blocked'")
        if self._ext_clients is not None:
            self.mon.ext_clients = self._ext_clients
        netmon.EXT_READER = _fake_ext_reader
        netmon.EXPORT_DIR = EXPORT_DIR
        EXT_READ_CALLS.clear()
        EXT_READ_RESULTS.clear()

    # helpers
    def set_pin(self, pin="123456"):
        netstore.set_secret("pin", webapi.hash_pin(pin, iterations=1000))   # low iterations: fast tests

    def node(self, mac):
        return next(n for n in self.mon.cfg["mesh_nodes"] if netmon.norm_mac(n["mac"]) == netmon.norm_mac(mac))

    def security_events(self):
        return self.mon.db.q("SELECT * FROM events WHERE kind='security'")

    def assertRefused(self, status, body, msg=None):
        self.assertIn(status, (200, 400, 403, 404, 409), msg)
        self.assertIsInstance(body, dict, msg)
        self.assertIsNot(body.get("ok"), True, msg or body)
        self.assertNotEqual(status, 404, f"endpoint missing: {body}")


# -------------------------------------------------------- isolated monitors
_iso_n = [0]


def make_monitor(mesh_nodes=None, demo=True, **cfg_over):
    """A Monitor with its own database and config and no threads (for direct unit tests). demo=False gives the
    production code paths (no FakeRouter / demo stand-ins); the router stays None until a test sets one."""
    _iso_n[0] += 1
    db = netmon.DB(":memory:")   # private in-memory database: no disk schema creation per test
    cfg = copy.deepcopy(netstore.DEFAULT_CONFIG)
    cfg["dashboard_port"] = TEST_PORT
    cfg["mesh_nodes"] = copy.deepcopy(mesh_nodes if mesh_nodes is not None else DEFAULT_MESH_NODES)
    cfg.update(cfg_over)
    mon = netmon.Monitor(cfg, db, demo=demo)
    mon.quiet_next = False
    mon.ext_probe = None         # use the module-level (stubbed) probe_extender, not the demo probe
    return mon


def run_health(mon, listed=None, router_ok=True, signals=None, t=None):
    """One extender health cycle: listed = {mac: True/False} as the router saw it this poll."""
    listed = {netmon.norm_mac(k): v for k, v in (listed or {}).items()}
    signals = {netmon.norm_mac(k): v for k, v in (signals or {}).items()}
    return mon._handle_ext_health(listed, router_ok, signals, t if t is not None else time.time())


def close_monitor(mon):
    try:
        mon.db.conn.close()
    except Exception:
        pass


def dev(mac, ip, hostname="", conn="WIFI", active=True):
    return {"mac": mac, "ip": ip, "hostname": hostname, "conn": conn, "active": active}


# ------------------------------------------------------------ socket guard
@contextlib.contextmanager
def no_network():
    """Refuse (OSError) and record every outgoing connection made by the calling thread. Other threads (the
    shared demo instance) are left alone. Yields the list of attempted addresses."""
    attempts = []
    me = threading.current_thread()
    saved = (socket.socket.connect, socket.socket.connect_ex, socket.create_connection)

    def _refuse(address):
        attempts.append(address)
        raise OSError("network blocked by the test")

    def connect(self, address):
        return _refuse(address) if threading.current_thread() is me else saved[0](self, address)

    def connect_ex(self, address):
        return _refuse(address) if threading.current_thread() is me else saved[1](self, address)

    def create_connection(address, *a, **k):
        return _refuse(address) if threading.current_thread() is me else saved[2](address, *a, **k)

    socket.socket.connect, socket.socket.connect_ex, socket.create_connection = connect, connect_ex, create_connection
    try:
        yield attempts
    finally:
        socket.socket.connect, socket.socket.connect_ex, socket.create_connection = saved
