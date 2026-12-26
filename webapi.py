"""NetMon's HTTP layer: PIN hashing, the lock Guard, security headers and the request handler (split from
netmon.py in 3.14.3). It never imports netmon: make_handler receives the netmon module as `core`, so
`py netmon.py demo` (where netmon is __main__) doesn't load a second copy.
"""
import base64
import hashlib
import hmac
import http.client
import importlib
import json
import os
import secrets
import socket
import sys
import threading
import traceback

import drivers
import insights
import localnet
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import netstore
from netstore import LANGS, log, norm_mac, now
import netprobe
from netprobe import is_private_host


PIN_ITERATIONS = 600_000
PIN_MIN_LEN = 6
SENSITIVE_WINDOW = 5 * 60          # a PIN entry allows sensitive actions for 5 minutes
MAX_BODY = 64 * 1024
THEMES = ("system", "light", "dark")


def hash_pin(pin, salt=None, iterations=PIN_ITERATIONS):
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_pin(pin, stored):
    try:
        algo, it, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), base64.b64decode(salt), int(it))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except Exception:
        return False


class Guard:
    def __init__(self, monitor):
        self.monitor = monitor
        self.token = secrets.token_urlsafe(32)
        self.unlocked_until = 0.0
        self.elevated_until = 0.0
        self.failures = 0
        self.lockout_until = 0.0
        self.lock = threading.Lock()

    # --- state ---
    def pin_hash(self):
        return netstore.get_secret("pin")

    def pin_set(self):
        return bool(self.pin_hash())

    def lock_enabled(self):
        return self.pin_set() and bool(self.monitor.cfg.get("lock_on_open"))

    def view_ok(self):
        return not self.lock_enabled() or now() < self.unlocked_until

    def elevated(self):
        return not self.pin_set() or now() < self.elevated_until

    def idle_seconds(self):
        return max(60, int(self.monitor.cfg.get("lock_minutes") or 15) * 60)

    def token_ok(self, value):
        return bool(value) and hmac.compare_digest(str(value), self.token)

    # --- actions ---
    def verify(self, pin):
        with self.lock:
            t = now()
            if t < self.lockout_until:
                return False, f"Too many wrong PINs. Try again in {int(self.lockout_until - t) + 1} seconds."
            stored = self.pin_hash()
            if stored and check_pin(str(pin or ""), stored):
                self.failures = 0
                self.unlocked_until = t + self.idle_seconds()
                self.elevated_until = t + SENSITIVE_WINDOW
                return True, "Unlocked."
            self.failures += 1
            msg = "Wrong PIN."
            if self.failures >= 5:
                wait = min(3600, 300 * 2 ** (self.failures - 5))   # 5 min, 10 min ... max 1 h
                self.lockout_until = t + wait
                msg = f"Wrong PIN. Too many attempts - PIN entry is blocked for {wait // 60} minutes."
            security_event(self.monitor.db, f"Wrong PIN entered ({self.failures} in a row)")
            return False, msg

    def touch(self):
        if now() < self.unlocked_until:
            self.unlocked_until = now() + self.idle_seconds()

    def lock_now(self):
        self.unlocked_until = 0
        self.elevated_until = 0


def security_event(db, message):
    db.event("security", message)


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
    "Cache-Control": "no-store",
}

# ---------------------------------------------------------------------- port (3.17.0)

PORT_TRIES = 10      # the port in Settings and the nine after it
PORT_ANSWER = 1.5    # seconds a program on a taken port gets to show it's NetMon


class LocalServer(ThreadingHTTPServer):
    """On Windows, "reuse address" would let two programs share one port, so it stays off."""
    allow_reuse_address = False
    daemon_threads = True


def _is_netmon(port):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=PORT_ANSWER)
    try:
        c.request("GET", "/")
        return (c.getresponse().getheader("Server") or "").strip() == "NetMon"
    except (OSError, http.client.HTTPException):
        return False
    finally:
        c.close()


def _owner_is_me(port):
    """False when the program on this port belongs to another Windows user (fast user switching)."""
    try:
        import psutil
        me = psutil.Process().username()
        for c in psutil.net_connections("tcp"):
            if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port and c.pid:
                try:
                    return psutil.Process(c.pid).username() == me
                except psutil.AccessDenied:
                    return False
    except Exception:
        pass
    return True


def _port_free(port):
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.1", port))
    except OSError:
        return False
    try:                                     # a program listening on every address doesn't stop the bind above
        socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
        return False
    except OSError:
        return True


def pick_port(port):
    """(port, running): this user's running NetMon, or else the first free port from `port` on. Another program,
    another Windows user's NetMon or a port Windows reserves must not stop NetMon from starting."""
    free = None
    for p in range(port, min(port + PORT_TRIES, 65536)):
        try:
            with socket.socket() as s:
                s.bind(("127.0.0.1", p))
            if free is None and _port_free(p):
                free = p
        except OSError:
            if _is_netmon(p) and _owner_is_me(p):
                return p, True
    if free is None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            free = s.getsockname()[1]
    return free, False


# ----------------------------------------------------------------- dashboard


def make_handler(db, monitor, guard, core=None):
    # core: the netmon module (passed by start_core, so `py netmon.py demo` uses __main__)
    core = core or sys.modules.get("netmon") or importlib.import_module("netmon")
    with open(core.DASHBOARD_PATH, encoding="utf-8") as f:
        page_tpl = f.read()
    port = int(monitor.cfg["dashboard_port"])
    allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
    test_lock = threading.Lock()
    action_lock = threading.Lock()
    OPEN_GET = {"/api/lockstate"}                       # allowed while locked (token still required)
    OPEN_POST = {"/api/unlock", "/api/touch", "/api/lock"}
    SENSITIVE = {"/api/settings", "/api/restart_router", "/api/restart_extender", "/api/forget", "/api/security",
                 "/api/mesh_ip", "/api/mesh_node", "/api/autostart", "/api/export_log", "/api/block", "/api/export_mesh",
                 "/api/export_outages"}   # /api/mesh_snooze is regular: it only holds back notifications

    class H(BaseHTTPRequestHandler):
        server_version = "NetMon"
        sys_version = ""
        timeout = 15                       # drop slow / stuck connections
        protocol_version = "HTTP/1.0"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

        def _request_ok(self):
            """Reject anything not coming from NetMon's own page on this PC."""
            if self.headers.get("Host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
                return False                                   # DNS rebinding
            origin = self.headers.get("Origin")
            if origin and origin not in allowed_origins:
                return False                                   # cross-site request
            site = self.headers.get("Sec-Fetch-Site")
            if site and site not in ("same-origin", "none"):
                return False
            return True

        def _qs_num(self, qs, key, default, lo, hi, cast=float):
            try:
                v = cast(qs.get(key, [default])[0])
            except (TypeError, ValueError):
                v = cast(default)
            return max(lo, min(hi, v))

        def do_GET(self):
            try:
                self._get()
            except Exception:
                log("Request error:\n" + traceback.format_exc())
                try:
                    self._json({"error": "internal error"}, 500)
                except Exception:
                    pass

        def do_POST(self):
            try:
                self._post()
            except Exception:
                log("Request error:\n" + traceback.format_exc())
                try:
                    self._json({"error": "internal error"}, 500)
                except Exception:
                    pass

        def _get(self):
            if not self._request_ok():
                return self._json({"error": "forbidden"}, 403)
            u = urlparse(self.path)
            if u.path == "/":
                nonce = secrets.token_urlsafe(16)
                theme = monitor.cfg.get("theme") if monitor.cfg.get("theme") in THEMES else "system"
                lang = monitor.cfg.get("lang") if monitor.cfg.get("lang") in LANGS else "en"
                body = (page_tpl.replace("__NONCE__", nonce).replace("__THEME__", theme)
                        .replace("__LANG__", lang).encode())
                csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
                       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
                       "frame-ancestors 'none'")
                return self._send(200, body, "text/html; charset=utf-8", {"Content-Security-Policy": csp})
            if not u.path.startswith("/api/"):
                return self._json({"error": "not found"}, 404)
            if not guard.token_ok(self.headers.get("X-Token")):
                return self._json({"error": "forbidden", "need_token": True}, 403)
            if u.path == "/api/lockstate":
                return self._json({"locked": not guard.view_ok(), "pin_set": guard.pin_set(),
                                   "lockout": max(0, int(guard.lockout_until - now())), "version": core.VERSION})
            if not guard.view_ok():
                return self._json({"locked": True}, 423)
            qs = parse_qs(u.query)
            if u.path == "/api/summary":
                self._json(core.summary(db, monitor))
            elif u.path == "/api/usage":
                mode = "devices" if qs.get("mode", ["internet"])[0] == "devices" else "internet"
                self._json(core.usage(db, int(self._qs_num(qs, "hours", 24, 1, 24 * 31)), mode))
            elif u.path == "/api/analytics":
                self._json(core.analytics(db, monitor, self._qs_num(qs, "days", 1, 0.04, 90)))
            elif u.path == "/api/device_detail":
                mac = core.valid_mac(qs.get("mac", [""])[0])
                if not mac:
                    return self._json({"error": "bad mac"}, 400)
                self._json(core.device_detail(db, monitor, mac, int(self._qs_num(qs, "days", 7, 1, 30))))
            elif u.path == "/api/mesh_health":       # read-only; regular class (token + unlocked app)
                self._json(core.mesh_health(db, monitor, int(self._qs_num(qs, "hours", 24, 1, 24 * 31))))
            elif u.path == "/api/blocked":           # read-only; regular class (token + unlocked app)
                r = monitor.router
                self._json({"can_block": bool(monitor.status.get("can_block") or getattr(r, "can_block", False)),
                            "experimental": bool(getattr(r, "block_experimental", False)),
                            "devices": [dict(v, mac=k) for k, v in (db.kv_get("blocked", {}) or {}).items()]})
            elif u.path == "/api/wifi":              # read-only; regular class (token + unlocked app)
                self._json(core.wifi_view(db, monitor))
            elif u.path == "/api/family":           # read-only; regular class (3.14.0)
                self._json(core.family_view(db, monitor))
            elif u.path == "/api/ports":            # read-only; regular class (3.15.0)
                if not (db.kv_get("open_ports", None) or {}):
                    monitor.ports_tick(force=True)
                self._json(core.port_view(db, monitor))
            elif u.path == "/api/live_usage":        # read-only: devices online now, usage this visit (3.16.0)
                self._json(core.live_usage(db, monitor))
            elif u.path == "/api/insights":         # read-only: data limit, week, new version, held-back devices (3.17.0)
                self._json(insights.overview(db, monitor, core.VERSION))
            elif u.path == "/api/outage_report":    # read-only; regular class (3.17.0)
                self._json(insights.outage_report(db, monitor, int(self._qs_num(qs, "days", 30, 1, 90))))
            elif u.path == "/api/local_speed":      # read-only: speeds inside the home; regular class (3.17.0)
                self._json(insights.local_speed(db, monitor, core))
            elif u.path == "/api/local_traffic":    # read-only: traffic inside the home; regular class (3.17.0)
                self._json(localnet.local_view(db, monitor, core, looking=not qs.get("brief")))
            elif u.path == "/api/pc_wifi":          # read-only, this PC's own Wi-Fi from Windows; regular class (3.15.1)
                self._json(monitor.pc_wifi())
            elif u.path == "/api/pc_sites":         # read-only, this PC only, on demand, not stored (3.15.0)
                try:
                    sites, err = netprobe.pc_sites(), None
                except Exception as e:
                    sites, err = [], f"Couldn't list this PC's connections: {type(e).__name__}"
                self._json({"sites": sites, "error": err, "now": now()})
            elif u.path == "/api/family_timeline":  # read-only; regular class (3.15.0)
                v = core.family_timeline(db, monitor, qs.get("id", [""])[0], int(self._qs_num(qs, "days", 7, 1, 30)))
                self._json(v if v is not None else {"error": "unknown family member"}, 200 if v is not None else 404)
            elif u.path == "/api/map":              # read-only; regular class (3.14.0)
                self._json(core.network_map(db, monitor))
            elif u.path == "/api/dsl":               # read-only; regular class (token + unlocked app)
                self._json(core.dsl_view(db, monitor, self._qs_num(qs, "hours", 24, 1, 720)))
            elif u.path == "/api/router_health":
                hours = self._qs_num(qs, "hours", 24, 1, 24 * 31)
                self._json(core.router_health(db, hours))
            elif u.path == "/api/live":
                since = self._qs_num(qs, "since", 0, 0, 1e11)
                st = monitor.status
                today, month = core.wan_totals(db, monitor)
                self._json({"points": monitor.live_points(since), "speed_rx": st["speed_rx"], "speed_tx": st["speed_tx"],
                            "pc_rx": st["pc_rx"], "pc_tx": st["pc_tx"], "wan_ok": st["wan_ok"], "now": now(),
                            "upnp_help": monitor.upnp_help_text(),
                            "wan_today": today, "wan_month": month})
            elif u.path == "/api/settings":
                c = monitor.cfg
                self._json({"version": core.VERSION, "router_host": c["router_host"], "router_username": c["router_username"],
                            "has_password": monitor.has_password(), "poll_seconds": c["poll_seconds"],
                            "notify_new_device": c["notify_new_device"], "notify_internet": c["notify_internet"],
                            "notify_mesh": c.get("notify_mesh", True),
                            "notify_mesh_health": c.get("notify_mesh_health", True),
                            "notify_dsl": c.get("notify_dsl", True) is not False,
                            "mesh_drop_alert": c.get("mesh_drop_alert", 3),
                            "mesh_quiet_start": c.get("mesh_quiet_start", ""),
                            "mesh_quiet_end": c.get("mesh_quiet_end", ""),
                            "autostart": core.autostart_state(),
                            "wifi_auto_scan": c.get("wifi_auto_scan") is True,
                            "ext_read": c.get("ext_read") is True,
                            "has_extender_password": bool(netstore.get_secret("extender")),
                            "extender_passwords": {norm_mac(n["mac"]): bool(netstore.get_secret(netstore.ext_secret_name(n["mac"])))
                                                   for n in c.get("mesh_nodes") or [] if n.get("mac")},
                            "watched_offline_minutes": c["watched_offline_minutes"],
                            "theme": c.get("theme", "system"),
                            "alert_router_cpu": c.get("alert_router_cpu", 90), "alert_router_mem": c.get("alert_router_mem", 95),
                            "router_type": c.get("router_type", "auto"), "router_type_used": monitor.router_type(),
                            "notify_upnp": c.get("notify_upnp", True) is not False,
                            "notify_ports": c.get("notify_ports", True) is not False,
                            "notify_weekly": c.get("notify_weekly", True) is not False,
                            "weekly_day": c.get("weekly_day", 6), "weekly_time": c.get("weekly_time", "18:00"),
                            "check_updates": c.get("check_updates", True) is not False,
                            "router_guard": c.get("router_guard", True) is not False,
                            "router_ssl": bool(c.get("router_ssl")), "drivers": drivers.DRIVER_INFO,
                            "detected": monitor.detected,
                            "pin_set": guard.pin_set(), "lock_on_open": bool(c.get("lock_on_open")),
                            "lock_minutes": c.get("lock_minutes", 15),
                            "lang": c.get("lang", "en") if c.get("lang") in LANGS else "en",
                            "mini_on_top": c.get("mini_on_top", True) is not False,
                            "mini_open_at_start": c.get("mini_open_at_start") is True,
                            "developer": core.DEVELOPER})
            else:
                self._json({"error": "not found"}, 404)

        def _post(self):
            if not self._request_ok():
                return self._json({"error": "forbidden"}, 403)
            u = urlparse(self.path)
            if u.path == "/api/show":   # second NetMon start asks this one to show its window; carries no data
                threading.Thread(target=monitor.on_show, daemon=True).start()
                return self._json({"ok": True})
            if not guard.token_ok(self.headers.get("X-Token")):
                return self._json({"error": "forbidden", "need_token": True}, 403)
            ctype = self.headers.get("Content-Type", "")
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
            except ValueError:
                return self._json({"error": "bad request"}, 400)
            if n > MAX_BODY:
                return self._json({"error": "request too large"}, 413)
            if n and not ctype.startswith("application/json"):
                return self._json({"error": "unsupported content type"}, 415)
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json({"error": "bad json"}, 400)
            if not isinstance(data, dict):
                return self._json({"error": "bad json"}, 400)

            if u.path == "/api/unlock":
                ok, msg = guard.verify(data.get("pin"))
                if ok:
                    security_event(db, "NetMon unlocked with the PIN")
                return self._json({"ok": ok, "message": msg})
            if u.path == "/api/touch":
                guard.touch()
                return self._json({"ok": True})
            if u.path == "/api/lock":
                guard.lock_now()
                return self._json({"ok": True})
            if not guard.view_ok():
                return self._json({"locked": True}, 423)
            if u.path in SENSITIVE and not guard.elevated():
                return self._json({"ok": False, "need_pin": True, "message": "Enter your PIN to continue."}, 403)

            if u.path == "/api/prefs":   # display preferences only - not security-relevant, so no PIN needed
                if "theme" not in data and "lang" not in data:
                    return self._json({"error": "nothing to change"}, 400)
                if "theme" in data and data.get("theme") not in THEMES:
                    return self._json({"error": "bad theme"}, 400)
                if "lang" in data and (not isinstance(data["lang"], str) or data["lang"] not in LANGS):
                    return self._json({"error": "bad language"}, 400)
                if "theme" in data:
                    monitor.cfg["theme"] = data["theme"]
                if "lang" in data:
                    monitor.cfg["lang"] = data["lang"]
                if not monitor.demo:
                    netstore.save_config(monitor.cfg)
                return self._json({"ok": True})
            if u.path == "/api/detect":   # look at the router without logging in; suggests a driver
                if monitor.demo:
                    return self._json({"ok": True, "type": "tplink", "label": "TP-Link / Mercusys", "vendor": "TP-Link",
                                       "model": "Demo", "warnings": []})
                res = core.detect_router(monitor.cfg)
                monitor.detected = res
                db.kv_set("detected_router", res)
                return self._json(dict(res, ok=True))
            if u.path == "/api/mesh_node":   # mark / unmark a device as a mesh extender or access point
                mac = core.valid_mac(data.get("mac"))
                if not mac:
                    return self._json({"error": "bad mac"}, 400)
                nodes = [n for n in monitor.cfg.get("mesh_nodes") or [] if norm_mac(n["mac"]) != mac]
                if data.get("on") is not True:
                    netstore.delete_secret(netstore.ext_secret_name(mac))      # an unmarked extender's own password goes with it
                if data.get("on") is True:
                    row = (db.q("SELECT * FROM devices WHERE mac=?", (mac,)) or [{}])[0]
                    nodes.append({"mac": mac, "model": core.clean_text(core.vendor_of(mac).split(" ")[0] or "Access point", 30),
                                  "name": core.clean_text(core.label_of(row) if row else mac)})
                monitor.cfg["mesh_nodes"] = nodes
                if not monitor.demo:
                    netstore.save_config(monitor.cfg)
                return self._json({"ok": True})
            if u.path == "/api/mesh_ip":   # confirm the address that may receive the password
                mac = core.valid_mac(data.get("mac"))
                if not mac:
                    return self._json({"error": "bad mac"}, 400)
                return self._json(monitor.set_mesh_ip(mac, core.clean_text(data.get("ip"), 15)))
            if u.path == "/api/wifi_scan":   # regular: reads nearby networks, changes nothing; rate-limited
                res = monitor.wifi_scan(manual=True)
                return self._json(res, 429 if res["status"] in ("wait", "busy") else 200)
            if u.path == "/api/refresh_devices":   # regular: checks the network and reads the router now; rate-limited (3.16.2)
                res = monitor.refresh_devices()
                return self._json(res, 429 if res["status"] == "wait" else 200)
            if u.path == "/api/ports_check":   # regular: reads the router's port mappings now; rate-limited (3.15.0)
                if now() - monitor.ports_last_manual < core.PORTS_MANUAL_GAP:
                    return self._json({"ok": False, "message": "Checked a moment ago; try again in a few seconds."}, 429)
                monitor.ports_last_manual = now()
                monitor.ports_tick(force=True)
                return self._json(dict(core.port_view(db, monitor), ok=True))
            if u.path == "/api/wifi_mine":   # mark / unmark a network name as the user's own
                res = monitor.set_wifi_mine(data.get("ssid"), data.get("on"))
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/mesh_snooze":
                res = monitor.set_mesh_snooze(data.get("mac"), data.get("hours"))
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/autostart":   # what runs when you sign in to Windows: PIN when one is set
                on = data.get("on")
                if not isinstance(on, bool):
                    return self._json({"ok": False, "message": "on must be true or false"}, 400)
                res = core.autostart_set(on)
                if res["ok"]:
                    security_event(db, "Start with Windows turned " + ("on" if on else "off"))
                return self._json(res)
            if u.path == "/api/device":
                mac = core.valid_mac(data.get("mac"))
                if not mac:
                    return self._json({"error": "bad mac"}, 400)
                if "name" in data:
                    db.x("UPDATE devices SET name=? WHERE mac=?", (core.clean_text(data["name"]), mac))
                if "category" in data:
                    cat = data["category"]
                    if not isinstance(cat, str) or (cat != "" and cat not in core.CATEGORIES):
                        return self._json({"error": "bad category"}, 400)
                for f in ("trusted", "watch"):
                    if f in data:
                        db.x(f"UPDATE devices SET {f}=? WHERE mac=?", (1 if data[f] is True else 0, mac))
                if "category" in data:
                    db.x("UPDATE devices SET category=? WHERE mac=?", (data["category"], mac))
                return self._json({"ok": True})
            if u.path == "/api/data_limit":   # regular: only changes a number shown and one notification (3.17.0)
                res = insights.set_data_limit(monitor, data)
                if res["ok"] and not monitor.demo:
                    netstore.save_config(monitor.cfg)
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/update":   # regular: open the new version's page, or hide the notice for a week (3.17.0)
                new = insights.update_view(db, monitor, core.VERSION)
                if not new or data.get("action") not in ("open", "later"):
                    return self._json({"ok": False, "message": "There is no newer version to show."}, 400)
                if data["action"] == "later":
                    db.kv_set("update_later", {"version": new["version"], "until": now() + insights.UPDATE_LATER})
                elif not monitor.demo:
                    import webbrowser
                    webbrowser.open(new["url"])
                return self._json({"ok": True})
            if u.path == "/api/export_outages":   # writes a file with outage history: PIN when one is set (3.17.0)
                res = insights.export_outages(db, monitor, core.EXPORT_DIR, data.get("format"), data.get("days"))
                if res["ok"]:
                    security_event(db, f"Outage report exported ({res['rows']} outages)")
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/family":   # family members and who owns which device (3.14.0); regular class
                r = core.family_action(db, monitor, data)
                return self._json(r, r.pop("status", 200) if not r.get("ok") else 200)
            if u.path == "/api/block":   # router Access Control: PIN when one is set; one action at a time
                mac = core.valid_mac(data.get("mac")) if isinstance(data.get("mac"), str) else None
                if not mac or not isinstance(data.get("block"), bool):
                    return self._json({"ok": False, "message": "mac and block (true or false) are needed"}, 400)
                if not action_lock.acquire(blocking=False):
                    return self._json({"ok": False, "message": "Another router action is in progress. Please wait."})
                try:
                    res = monitor.action_block(mac, data["block"])
                finally:
                    action_lock.release()
                return self._json(res)
            if u.path == "/api/export_log":   # writes a file with device history: PIN when one is set
                res = core.export_log(db, monitor, data.get("format"), data.get("days"))
                if res["ok"]:
                    security_event(db, f"Activity log exported ({res['rows']} entries)")
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/export_mesh":   # writes a file with extender history: PIN when one is set (3.15.0)
                res = core.export_mesh(db, monitor, data.get("format"), data.get("days"))
                if res["ok"]:
                    security_event(db, f"Extender history exported ({res['rows']} checks)")
                return self._json(res, 200 if res["ok"] else 400)
            if u.path == "/api/forget":
                m = core.valid_mac(data.get("mac"))
                if m and db.q("SELECT 1 FROM devices WHERE mac=? AND online=0", (m,)):
                    db.x("DELETE FROM devices WHERE mac=?", (m,))
                    db.x("DELETE FROM sessions WHERE mac=?", (m,))
                    db.x("DELETE FROM traffic WHERE mac=?", (m,))
                    security_event(db, f"Device {m} and its history were deleted")
                return self._json({"ok": True})
            if u.path == "/api/settings":
                res = core.save_settings(monitor, data, test_lock)
                return self._json(res, res.pop("status", 200))
            if u.path == "/api/security":
                return self._json(core.save_security(monitor, guard, data))
            if u.path in ("/api/restart_router", "/api/restart_extender"):
                if not action_lock.acquire(blocking=False):
                    return self._json({"ok": False, "message": "Another restart is in progress. Please wait."})
                try:
                    if u.path == "/api/restart_router":
                        res = monitor.action_restart_router()
                    else:
                        mac = core.valid_mac(data.get("mac"))
                        res = monitor.action_restart_extender(mac) if mac else {"ok": False, "message": "Unknown extender."}
                finally:
                    action_lock.release()
                return self._json(res)
            if u.path == "/api/open_admin":
                mac = core.valid_mac(data.get("mac")) if data.get("mac") else None
                url = monitor.admin_url(mac)
                if not url or not is_private_host(url):
                    return self._json({"ok": False, "message": "Its IP address isn't known yet."})
                if not monitor.demo:
                    import webbrowser
                    webbrowser.open(url)
                return self._json({"ok": True, "url": url})
            self._json({"error": "not found"}, 404)

    return H
