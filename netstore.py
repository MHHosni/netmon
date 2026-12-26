"""NetMon storage: data folder and paths, settings file, log, Windows Credential Manager secrets and the
SQLite database (split from netmon.py in 3.14.3). Standard library only; never imports netmon.
"""
import json
import os
import re
import sqlite3
import sys
import threading
import time

from datetime import datetime


FROZEN = bool(getattr(sys, "frozen", False))          # running as NetMon.exe (PyInstaller build)
APP_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def _data_dir():
    """Data lives in the user's private app-data folder (%LOCALAPPDATA%\\NetMon\\data on Windows),
    not next to the program files, and never in Downloads."""
    if os.environ.get("NETMON_DATA"):
        return os.environ["NETMON_DATA"]
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return os.path.join(os.environ["LOCALAPPDATA"], "NetMon", "data")
    return os.path.join(APP_DIR, "data")


DATA_DIR = _data_dir()
os.makedirs(DATA_DIR, exist_ok=True)
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
DB_PATH = os.path.join(DATA_DIR, "netmon.db")
LOG_PATH = os.path.join(DATA_DIR, "netmon.log")
KEYRING_SERVICE = "netmon-home"
DEFAULT_CONFIG = {
    "router_host": "http://192.168.0.1",   # only a fallback: a new install uses the PC's default gateway (3.14.1)
    "router_host_auto": True,         # find the router address automatically until Settings are saved (3.14.1)
    "router_username": "admin",
    "router_type": "auto",           # auto, universal, tplink, asus, mikrotik, huawei, huawei_hg, zte
    "router_ssl": False,              # encrypted connection to the router (ASUS HTTPS, MikroTik API-SSL)
    "router_client": "auto",
    "poll_seconds": 30,
    "dashboard_port": 8765,
    "history_days": 90,
    "notify_new_device": True,
    "notify_internet": True,
    "watched_offline_minutes": 10,
    "notify_mesh": True,
    "notify_mesh_health": True,       # notify when an extender keeps dropping or stops answering
    "notify_dsl": True,
    "router_guard": True,             # only log in to the router whose MAC NetMon has seen at its address (3.15.0)
    "notify_ports": True,             # notify when a new port is opened to the internet (UPnP) (3.15.0)
    "notify_upnp": True,              # notify once (at most weekly) when the router's UPnP stays off (3.14.2)               # notify when the DSL line drops, comes back or its noise margin is low (3.12.0)
    "mesh_drop_alert": 3,
    "mesh_quiet_start": "",          # extender notifications off between these local times ("HH:MM"; "" = off)
    "mesh_quiet_end": "",             # "keeps dropping" = this many drops within an hour (2-20)
    "wifi_auto_scan": False,          # scan nearby Wi-Fi channels every 30 minutes (3.8.0)
    "wifi_own_ssids": [],
    "ext_read": False,                # read connected devices from the extenders (3.10.0; extender password only)             # network names the user marked as their own (at most 20)
    "alert_router_cpu": 90,           # notify when router CPU stays at/above this % (0 = off)
    "alert_router_mem": 95,           # notify when router memory stays at/above this % (0 = off)
    "theme": "system",                # "system" (follow Windows), "light" or "dark"
    "lock_on_open": False,
    "lock_minutes": 15,
    # OneMesh extenders (from the router's OneMesh page). Their radios show up in the router's client list
    # under related MAC addresses, which is how NetMon tells whether each one is connected.
    "mesh_nodes": [],                 # extenders / access points: [{"mac", "model", "name"}]
    "lang": "en",                     # dashboard and notification language: "en" or "ar" (3.14.0)
    "mini_on_top": True,              # the mini window stays above other windows (3.14.0)
    "mini_open_at_start": False,      # open the mini window when NetMon starts (3.14.0)
    "data_limit_gb": 0,               # monthly internet data limit in GB (0 = off) (3.17.0)
    "data_month_day": 1,              # day the provider's month starts (1-28)
    "notify_weekly": True,            # one weekly summary notification
    "weekly_day": 6,                  # 0 = Monday ... 6 = Sunday
    "weekly_time": "18:00",
    "check_updates": True,            # look for a newer NetMon release on GitHub once a day
    "family": [],                     # family members: [{"id": "f1", "name"}] (3.14.0, at most 12)
}
LANGS = ("en", "ar")

# ----------------------------------------------------------------- utilities


def now():
    return time.time()


_MAC_IN_TEXT = re.compile(r"\b([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:][0-9A-Fa-f]{2}[-:]([0-9A-Fa-f]{2})\b")


def redact(text):
    """Logs keep only the first two and last byte of MAC addresses (enough to troubleshoot)."""
    return _MAC_IN_TEXT.sub(lambda m: f"{m.group(1)}-{m.group(2)}-xx-xx-xx-{m.group(3)}", str(text))


def log_safe(text):
    """3.15.1: text from devices can't forge a log entry. Control characters become spaces; a second or later line
    (a traceback) is marked "    | ", so only the real first line starts with "[date time]"."""
    parts = str(text).split("\n")
    parts = ["".join(ch if ch.isprintable() else " " for ch in p) for p in parts]
    return parts[0] + "".join("\n    | " + p for p in parts[1:])


def log(msg):
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {log_safe(redact(msg))}"
    if sys.stdout is not None:
        try:
            print(line, flush=True)
        except Exception:
            pass
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 2_000_000:
            os.replace(LOG_PATH, LOG_PATH + ".old")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def norm_mac(mac):
    if not mac:
        return ""
    m = re.sub(r"[^0-9A-Fa-f]", "", str(mac)).upper()
    if len(m) != 12:
        return str(mac).upper()
    return "-".join(m[i:i + 2] for i in range(0, 12, 2))


def _config_value_ok(key, value):
    """A hand-edited or damaged config.json value of the wrong type falls back to the default (3.14.0)."""
    d = DEFAULT_CONFIG[key]
    if d is None or value is None:
        return value is None or d is None
    if isinstance(d, bool):
        return isinstance(value, bool)
    if isinstance(d, (int, float)):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, type(d))


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                raise ValueError("not a JSON object")
            bad = [k for k, v in raw.items() if k in DEFAULT_CONFIG and not _config_value_ok(k, v)]
            cfg.update({k: v for k, v in raw.items() if k in DEFAULT_CONFIG and k not in bad})
            if "router_host_auto" not in raw:
                cfg["router_host_auto"] = False   # set up before 3.14.1: keep the address the user already has
            if bad:
                log("config.json: ignored values of the wrong type for " + ", ".join(sorted(bad)))
        except Exception as e:
            log(f"config.json unreadable, using defaults: {e}")
    try:
        cfg["poll_seconds"] = min(600, max(10, int(cfg["poll_seconds"])))
    except Exception:
        cfg["poll_seconds"] = DEFAULT_CONFIG["poll_seconds"]
    return cfg


def save_config(cfg):
    """Written to a temporary file first and then swapped in, so a crash or power cut never leaves half a file."""
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({k: cfg[k] for k in DEFAULT_CONFIG}, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, CONFIG_PATH)

# ------------------------------------------------------------------- secrets

_mem_secrets = {}


def _keyring():
    try:
        import keyring
        return keyring
    except Exception:
        return None


def get_secret(name):
    kr = _keyring()
    if kr:
        try:
            v = kr.get_password(KEYRING_SERVICE, name)
            if v:
                return v
        except Exception:
            pass
    return _mem_secrets.get(name)


def delete_secret(name):
    _mem_secrets.pop(name, None)
    kr = _keyring()
    if kr:
        try:
            kr.delete_password(KEYRING_SERVICE, name)
        except Exception:
            pass


def set_secret(name, value):
    _mem_secrets[name] = value
    kr = _keyring()
    if kr:
        try:
            kr.set_password(KEYRING_SERVICE, name, value)
            return True
        except Exception as e:
            log(f"Could not save to Windows Credential Manager: {e}")
    return False


def ext_secret_name(mac):
    """Credential Manager name of one extender's own password (3.11.0)."""
    return "extender:" + norm_mac(mac)


def ext_password(mac):
    """An extender's own password, else the shared extender password, else None (never the router's)."""
    return get_secret(ext_secret_name(mac)) or get_secret("extender") or None

# ------------------------------------------------------------ device makers
# The IEEE publishes which company owns each MAC prefix. NetMon downloads that list once
# (about 5 MB, refreshed every few months) and uses it to show each device's maker.

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  mac TEXT PRIMARY KEY, name TEXT, hostname TEXT, ip TEXT, conn TEXT,
  first_seen REAL, last_seen REAL, online INTEGER DEFAULT 0,
  trusted INTEGER DEFAULT 0, watch INTEGER DEFAULT 0, offline_alerted INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS traffic (ts REAL, mac TEXT, bytes INTEGER, packets INTEGER);
CREATE INDEX IF NOT EXISTS ix_traffic_ts ON traffic(ts);
CREATE TABLE IF NOT EXISTS packets (ts REAL, mac TEXT, packets INTEGER);
CREATE INDEX IF NOT EXISTS ix_packets_ts ON packets(ts);
CREATE TABLE IF NOT EXISTS wan (ts REAL, rx INTEGER, tx INTEGER, secs REAL);
CREATE INDEX IF NOT EXISTS ix_wan_ts ON wan(ts);
CREATE TABLE IF NOT EXISTS checks (ts REAL, internet_ok INTEGER, latency_ms REAL, router_ok INTEGER, clients INTEGER);
CREATE INDEX IF NOT EXISTS ix_checks_ts ON checks(ts);
CREATE TABLE IF NOT EXISTS events (ts REAL, kind TEXT, mac TEXT, message TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS router_health (ts REAL, cpu REAL, mem REAL);
CREATE INDEX IF NOT EXISTS ix_health_ts ON router_health(ts);
CREATE TABLE IF NOT EXISTS dsl (ts REAL, up INTEGER, down_kbps INTEGER, up_kbps INTEGER, down_snr REAL, up_snr REAL,
                                down_atten REAL, up_atten REAL, crc_down INTEGER, crc_up INTEGER);
CREATE INDEX IF NOT EXISTS ix_dsl_ts ON dsl(ts);
CREATE TABLE IF NOT EXISTS mesh_checks (ts REAL, mac TEXT, ok INTEGER, ms REAL, listed INTEGER, signal REAL,
                                        drop_start INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_mesh_checks ON mesh_checks(mac, ts);
CREATE TABLE IF NOT EXISTS wifi_aps (ts REAL, ssid TEXT, bssid TEXT, band TEXT, channel INTEGER, signal INTEGER,
                                     util INTEGER);
CREATE INDEX IF NOT EXISTS ix_wifi_aps ON wifi_aps(ts);
CREATE TABLE IF NOT EXISTS local_conns (mac TEXT, ip TEXT, services TEXT, start REAL, last REAL, end REAL, bytes INTEGER);
CREATE INDEX IF NOT EXISTS ix_local_conns ON local_conns(last);
CREATE TABLE IF NOT EXISTS sessions (mac TEXT, start REAL, end REAL, reason TEXT);
CREATE INDEX IF NOT EXISTS ix_sessions_mac ON sessions(mac, start);
CREATE INDEX IF NOT EXISTS ix_sessions_end ON sessions(end);
"""


class DB:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")  # survives crashes/power loss better
            self.conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.DatabaseError:
            pass
        self.conn.executescript(SCHEMA)
        self._add_columns("devices", {"category": "TEXT DEFAULT ''", "owner": "TEXT DEFAULT ''"})   # 3.14.0
        self._add_columns("local_conns", {"partial": "INTEGER DEFAULT 0"})   # 3.17.0: bytes is "at least"
        self.conn.commit()

    def _add_columns(self, table, cols):
        """Add columns a newer NetMon needs to a database made by an older one (keeps every row)."""
        have = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})").fetchall()}
        for name, decl in cols.items():
            if name not in have:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            self.conn.execute(sql, args)
            self.conn.commit()

    def kv_get(self, k, default=None):
        r = self.q("SELECT v FROM kv WHERE k=?", (k,))
        return json.loads(r[0]["v"]) if r else default

    def kv_set(self, k, v):
        self.x("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (k, json.dumps(v)))

    def event(self, kind, message, mac=None):
        self.x("INSERT INTO events VALUES(?,?,?,?)", (now(), kind, mac, message))
        log(f"EVENT {kind}: {message}")

    def prune(self, days):
        cutoff = now() - days * 86400
        for t in ("traffic", "packets", "wan", "checks", "events", "router_health", "mesh_checks", "wifi_aps", "dsl"):
            self.x(f"DELETE FROM {t} WHERE ts < ?", (cutoff,))
        self.x("DELETE FROM local_conns WHERE last < ?", (cutoff,))
        self.x("DELETE FROM sessions WHERE end IS NOT NULL AND end < ?", (cutoff,))

# ------------------------------------------------------- UPnP WAN counters
# Most home routers (TP-Link included) publish total internet bytes sent/received over UPnP.
# This needs no login and works even without the router's Traffic Statistics feature.
