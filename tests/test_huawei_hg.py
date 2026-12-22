"""Huawei HG/DG (DG8045) router driver, 3.9.0 (specs/006-huawei-dg8045-driver).

Every router conversation goes through FakeHgSession (injected with session_factory=); no test opens a socket.
Requirement / scenario IDs from spec.md are in each test's docstring or comment.
"""
import base64
import copy
import hashlib
import json
import os
import re
import sys
import unittest
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
import netprobe  # noqa: E402
drivers = support.drivers

try:
    import requests
    REQ_CONN_ERROR = requests.ConnectionError
except ImportError:          # pragma: no cover - requests is a NetMon dependency
    REQ_CONN_ERROR = ConnectionError

# ------------------------------------------------------------------ fixtures
PASSWORD = "s3cret-Pa55!"
COOKIE = "sess-XYZ987"                       # value of the SessionID_R3 cookie
HOST = "http://192.168.1.1"
# SC-003: fixed vector for user "admin", PASSWORD, csrf Prm123/Tok456 (also recomputed by expected_hash below)
FIXED_HASH = "cae27e423b073a550e2ee55ad82faa608b9c771359dc622a6997127478884525"

START_PAGE = ('<!DOCTYPE html><html><head><title>DG8045</title>'
              '<meta name="csrf_param" content="Prm123"/><meta name="csrf_token" content="Tok456"/>'
              '</head><body></body></html>')
LOGIN_OK = 'while(1); /*{"errorCategory":"ok","csrf_param":"P2","csrf_token":"T2","level":2}*/'
OK = 'while(1); /*{"errorCategory":"ok"}*/'

L = "/api/system/user_login"
LOGOUT = "/api/system/user_logout"
HOSTS = "/api/system/HostInfo"
DSL = "/api/ntwk/dslinfo"
REBOOT = "/api/service/reboot.cgi"

HOST_LIST = [
    {"MACAddress": "aa:bb:cc:00:00:01", "IPAddress": "192.168.1.5", "HostName": "phone",
     "ActualName": "", "Layer2Interface": "SSID1", "Active": True},
    {"MACAddress": "aa:bb:cc:00:00:02", "IPAddress": "192.168.1.6", "HostName": "laptop",
     "ActualName": "Work laptop", "Layer2Interface": "SSID5", "Active": "1"},
    {"MACAddress": "AA-BB-CC-00-00-03", "IPAddress": "192.168.1.7", "HostName": "nas",
     "Layer2Interface": "LAN2", "Active": False},
]
DSL_INFO = {"Status": "Up", "DownCurrRate": "45200", "UpCurrRate": 12100, "DownstreamMaxBitRate": 60000,
            "UpstreamMaxBitRate": "15000", "DownMargin": 95, "UpMargin": "7.0"}
DSL_LINE = {"status": "Up", "down_kbps": 45200, "up_kbps": 12100, "down_max_kbps": 60000, "up_max_kbps": 15000,
            "down_snr_db": 9.5, "up_snr_db": 7.0}


def wrap(obj):
    return "while(1); /*" + json.dumps(obj) + "*/"


def expected_hash(user, pw, param, token):
    inner = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    b64 = base64.b64encode(inner.encode("ascii")).decode("ascii")
    return hashlib.sha256((user + b64 + param + token).encode("utf-8")).hexdigest()


def make_cfg(**over):
    cfg = copy.deepcopy(netstore.DEFAULT_CONFIG)
    cfg.update(router_host=HOST, router_username="admin", router_type="huawei_hg")
    cfg.update(over)
    return cfg


class FakeResponse:
    def __init__(self, text, status_code=200):
        self.text = text
        self.content = text.encode("utf-8")
        self.status_code = status_code
        self.ok = status_code < 400
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeHgSession:
    """Stands in for requests.Session. Answers are scripted per path: a string (response text), an Exception
    instance (raised) or a list of those (used in turn). Every call is recorded."""

    def __init__(self, answers=None):
        self.answers = {"/": START_PAGE, L: LOGIN_OK, HOSTS: wrap(HOST_LIST), DSL: wrap(DSL_INFO),
                        LOGOUT: OK, REBOOT: OK}
        self.answers.update(answers or {})
        self.calls = []          # dicts: method, url, path, body (parsed), raw (body text), headers, params
        self.cookies = {"SessionID_R3": COOKIE}
        self.headers = {}
        self.closed = False

    def _answer(self, method, url, headers, params=None, data=None, json_body=None):
        raw = ""
        body = None
        if json_body is not None:
            raw, body = json.dumps(json_body), json_body
        elif data is not None:
            raw = data.decode("utf-8") if isinstance(data, bytes) else data if isinstance(data, str) else json.dumps(data)
            try:
                body = json.loads(raw)
            except ValueError:
                body = data if isinstance(data, dict) else None
        path = urlparse(url).path or "/"
        self.calls.append({"method": method, "url": url, "path": path, "body": body, "raw": raw,
                           "headers": {**self.headers, **(headers or {})}, "params": params})
        a = self.answers.get(path, "")
        if isinstance(a, list):
            a = a.pop(0) if len(a) > 1 else a[0]
        if isinstance(a, BaseException):
            raise a
        return FakeResponse(a)

    def get(self, url, headers=None, timeout=None, params=None, **kw):
        return self._answer("GET", url, headers, params=params)

    def post(self, url, data=None, json=None, headers=None, timeout=None, params=None, **kw):
        return self._answer("POST", url, headers, params=params, data=data, json_body=json)

    def request(self, method, url, **kw):
        return getattr(self, method.lower())(url, **kw)

    def close(self):
        self.closed = True

    # views
    def route(self):
        return [(c["method"], c["path"]) for c in self.calls]

    def posts(self, path):
        return [c for c in self.calls if c["method"] == "POST" and c["path"] == path]

    def everything_sent(self):
        return "\n".join(f"{c['url']} {c['raw']} {c['params']} {c['headers']}" for c in self.calls)


DRIVER_API = ("HuaweiHgDriver", "hg_unwrap", "hg_csrf", "hg_password", "hg_hosts", "hg_dsl", "hg_login_check")


class HgCase(unittest.TestCase):
    """Fails (not errors) while the driver is missing from drivers.py."""
    NEEDS = DRIVER_API

    def setUp(self):
        missing = [n for n in self.NEEDS if not hasattr(drivers, n)]
        self.assertEqual(missing, [], "not implemented in drivers.py yet")

    def driver(self, answers=None, password=PASSWORD, **cfg_over):
        self.fake = FakeHgSession(answers)
        self.cfg = make_cfg(**cfg_over)
        return drivers.HuaweiHgDriver(self.cfg, password, session_factory=lambda *a, **k: self.fake)

    def read_fails(self, answers):
        """Run a read that must fail; return the exception."""
        d = self.driver(answers)
        with support.no_network() as attempts:
            with self.assertRaises(Exception) as cm:
                d.read()
        self.assertEqual(attempts, [])
        return cm.exception

    def assertNoSecrets(self, e):
        """FR-009: the poll loop logs f'{type(e).__name__}: {e}'; no secret may be in it."""
        text = f"{type(e).__name__}: {e} {e!r}"
        for secret in (PASSWORD, FIXED_HASH, expected_hash("admin", PASSWORD, "P2", "T2"), COOKIE):
            self.assertNotIn(secret, text)


# ===================================================== T003: helpers (FR-001, SC-003)
class UnwrapTest(HgCase):
    def test_wrapped_and_plain(self):
        self.assertEqual(drivers.hg_unwrap('while(1); /*{"a": 1}*/'), {"a": 1})
        self.assertEqual(drivers.hg_unwrap('{"a": 1}'), {"a": 1})
        self.assertEqual(drivers.hg_unwrap('  while(1); /*\r\n[{"b": 2}]\r\n*/ \n'), [{"b": 2}])

    def test_non_json_raises_value_error(self):
        for text in ("<html><body>Error 404</body></html>", "", "while(1); /*not json*/"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                drivers.hg_unwrap(text)


class CsrfTest(HgCase):
    def test_reads_meta_tags(self):
        self.assertEqual(drivers.hg_csrf(START_PAGE), ("Prm123", "Tok456"))

    def test_either_attribute_order(self):
        html = '<meta content="Tok9" name="csrf_token"><meta content="Prm9" name="csrf_param">'
        self.assertEqual(drivers.hg_csrf(html), ("Prm9", "Tok9"))

    def test_missing_tags(self):
        self.assertIsNone(drivers.hg_csrf("<html><title>Some router</title></html>"))
        self.assertIsNone(drivers.hg_csrf('<meta name="csrf_param" content="Prm123"/>'))   # token missing


class PasswordHashTest(HgCase):
    def test_fixed_vector(self):
        """SC-003: matches an independently computed value."""
        self.assertEqual(expected_hash("admin", PASSWORD, "Prm123", "Tok456"), FIXED_HASH)   # guards the test itself
        self.assertEqual(drivers.hg_password("admin", PASSWORD, "Prm123", "Tok456"), FIXED_HASH)

    def test_depends_on_every_input(self):
        h = drivers.hg_password("user2", "other", "p", "t")
        self.assertEqual(h, expected_hash("user2", "other", "p", "t"))
        self.assertRegex(h, r"^[0-9a-f]{64}$")


class RegistrationTest(HgCase):
    NEEDS = ()

    def test_driver_info(self):
        """FR-001: selectable, labelled, experimental, needs a login, hint names DG8045 and 192.168.1.1."""
        info = drivers.DRIVER_INFO.get("huawei_hg")
        self.assertIsNotNone(info, "DRIVER_INFO has no 'huawei_hg'")
        self.assertEqual(info["label"], "Huawei DSL router (HG/DG web interface)")
        self.assertIs(info["login"], True)
        self.assertIs(info.get("experimental"), True)
        self.assertIn("DG8045", info["hint"])
        self.assertIn("192.168.1.1", info["hint"])

    def test_registered_and_stubbed_by_support(self):
        """FR-010: netmon knows the driver, and support keeps it stubbed."""
        self.assertIn("huawei_hg", netmon.DRIVER_CLASSES)
        with self.assertRaises(RuntimeError):
            netmon.DRIVER_CLASSES["huawei_hg"](make_cfg(), PASSWORD)

    def test_session_factory_is_blocked(self):
        """FR-010: support replaces the real HTTP session."""
        with self.assertRaisesRegex(RuntimeError, "never contact"):
            drivers.HG_SESSION_FACTORY()

    def test_driver_without_injected_session_never_connects(self):
        """FR-010: the default session comes from HG_SESSION_FACTORY at read time (so the guard applies)."""
        self.assertTrue(hasattr(drivers, "HuaweiHgDriver"), "drivers.HuaweiHgDriver is missing")
        with support.no_network() as attempts:
            with self.assertRaisesRegex(RuntimeError, "never contact"):
                drivers.HuaweiHgDriver(make_cfg(), PASSWORD).read()
        self.assertEqual(attempts, [])

    def test_driver_attributes(self):
        """FR-006, FR-007: reboot supported, no CPU/memory, experimental, login needed."""
        self.assertTrue(hasattr(drivers, "HuaweiHgDriver"), "drivers.HuaweiHgDriver is missing")
        d = drivers.HuaweiHgDriver(make_cfg(), PASSWORD, session_factory=FakeHgSession)
        self.assertEqual(d.key, "huawei_hg")
        self.assertIs(d.needs_login, True)
        self.assertIs(d.can_reboot, True)
        self.assertIs(d.experimental, True)
        self.assertIsNone(d.health)
        self.assertIsNone(d.line)
        self.assertIsNone(d.stats_note)
        self.assertTrue(d.client_cls_name)


# ===================================================== T004: read() (US1, FR-002, FR-003, FR-009, SC-001)
class ReadFlowTest(HgCase):
    def read(self, answers=None, **cfg_over):
        d = self.driver(answers, **cfg_over)
        with support.no_network() as attempts:
            out = d.read()
        self.assertEqual(attempts, [])
        return d, out

    def test_request_order_one_login_one_logout(self):
        """FR-002, SC-001, US1-2."""
        self.read()
        self.assertEqual(self.fake.route(), [("GET", "/"), ("POST", L), ("GET", HOSTS), ("GET", DSL), ("POST", LOGOUT)])
        for c in self.fake.calls:
            self.assertTrue(c["url"].startswith(HOST + "/"), c["url"])

    def test_login_body(self):
        """FR-002 / research R1: csrf from the start page and the hashed password."""
        self.read()
        (login,) = self.fake.posts(L)
        self.assertEqual(login["body"], {"csrf": {"csrf_param": "Prm123", "csrf_token": "Tok456"},
                                         "data": {"UserName": "admin", "Password": FIXED_HASH}})

    def test_empty_username_means_admin(self):
        self.read(router_username="")
        (login,) = self.fake.posts(L)
        self.assertEqual(login["body"]["data"]["UserName"], "admin")
        self.assertEqual(login["body"]["data"]["Password"], FIXED_HASH)

    def test_logout_uses_csrf_from_login_answer(self):
        self.read()
        (logout,) = self.fake.posts(LOGOUT)
        self.assertEqual(logout["body"]["csrf"], {"csrf_param": "P2", "csrf_token": "T2"})

    def test_logout_keeps_start_page_csrf_when_login_has_none(self):
        self.read({L: OK})
        (logout,) = self.fake.posts(LOGOUT)
        self.assertEqual(logout["body"]["csrf"], {"csrf_param": "Prm123", "csrf_token": "Tok456"})

    def test_password_never_sent(self):
        """FR-002, FR-009: neither the password nor its unsalted SHA-256 (password-equivalent) is sent."""
        self.read()
        sent = self.fake.everything_sent()
        inner = hashlib.sha256(PASSWORD.encode()).hexdigest()
        for secret in (PASSWORD, inner, base64.b64encode(inner.encode()).decode()):
            self.assertNotIn(secret, sent)

    def test_never_asks_for_serial(self):
        """FR-009: /api/system/deviceinfo returns the serial number."""
        self.read()
        for c in self.fake.calls:
            self.assertNotIn("deviceinfo", c["url"].lower())

    def test_result_shape_and_session_closed(self):
        """FR-003, FR-007: devices, no byte counters, no CPU/memory."""
        d, (devices, stats) = self.read()
        self.assertIsNone(stats)
        self.assertIsNone(d.health)
        self.assertEqual(len(devices), 3)
        for dev in devices:
            self.assertEqual(set(dev), {"mac", "ip", "hostname", "conn", "active"})
        self.assertTrue(self.fake.closed, "session not closed")

    def test_devices_and_line(self):
        """US1-1, US1-3 (wrapped answers), US3-1."""
        d, (devices, _) = self.read()
        by = {x["mac"]: x for x in devices}
        self.assertEqual(by["AA-BB-CC-00-00-01"], {"mac": "AA-BB-CC-00-00-01", "ip": "192.168.1.5",
                                                  "hostname": "phone", "conn": "HOST_2G", "active": True})
        self.assertEqual(by["AA-BB-CC-00-00-02"]["hostname"], "Work laptop")
        self.assertEqual(by["AA-BB-CC-00-00-02"]["conn"], "HOST_5G")
        self.assertEqual(by["AA-BB-CC-00-00-03"]["conn"], "WIRED")
        self.assertIs(by["AA-BB-CC-00-00-03"]["active"], False)
        self.assertEqual(d.line, DSL_LINE)

    def test_unwrapped_answers_also_work(self):
        _, (devices, _) = self.read({L: LOGIN_OK[len("while(1); /*"):-2], HOSTS: json.dumps(HOST_LIST)})
        self.assertEqual(len(devices), 3)


class HostMappingTest(HgCase):
    """FR-003, research R3, data-model Device."""

    def one(self, **fields):
        item = {"MACAddress": "00:11:22:33:44:55", "IPAddress": "192.168.1.20", "HostName": "h", "Active": True}
        item.update(fields)
        out = drivers.hg_hosts([item])
        self.assertEqual(len(out), 1, out)
        return out[0]

    def test_connection_type_from_layer2_interface(self):
        cases = {"SSID1": "HOST_2G", "SSID4": "HOST_2G", "SSID5": "HOST_5G", "SSID8": "HOST_5G",
                 "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1": "HOST_2G",
                 "InternetGatewayDevice.LANDevice.1.WLANConfiguration.5": "HOST_5G",
                 "LAN2": "WIRED", "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.2": "WIRED"}
        for l2, conn in cases.items():
            with self.subTest(l2=l2):
                self.assertEqual(self.one(Layer2Interface=l2)["conn"], conn)

    def test_connection_type_from_interface_type(self):
        self.assertEqual(self.one(InterfaceType="Ethernet")["conn"], "WIRED")
        self.assertEqual(self.one(InterfaceType="802.11")["conn"], "WIFI")
        self.assertEqual(self.one()["conn"], "")

    def test_frequency_wins(self):
        self.assertEqual(self.one(Frequency="5GHz", InterfaceType="802.11")["conn"], "HOST_5G")
        self.assertEqual(self.one(Frequency="2.4GHz", Layer2Interface="SSID5")["conn"], "HOST_2G")

    def test_active_values(self):
        for v, want in ((True, True), ("1", True), ("true", True), (False, False), ("0", False), ("false", False)):
            with self.subTest(active=v):
                self.assertIs(self.one(Active=v)["active"], want)

    def test_name_prefers_actual_name(self):
        self.assertEqual(self.one(ActualName="Living room TV", HostName="android-1")["hostname"], "Living room TV")
        self.assertEqual(self.one(ActualName="", HostName="android-1")["hostname"], "android-1")

    def test_mac_normalised(self):
        self.assertEqual(self.one(MACAddress="aa:bb:cc:dd:ee:ff")["mac"], "AA-BB-CC-DD-EE-FF")

    def test_ip_ipv4_only(self):
        """Edge: IPv6-only or empty IP gives '' and never crashes."""
        self.assertEqual(self.one(IPAddress="fe80::1")["ip"], "")
        self.assertEqual(self.one(IPAddress="")["ip"], "")
        item = {"MACAddress": "00:11:22:33:44:55", "Active": True}
        self.assertEqual(drivers.hg_hosts([item])[0]["ip"], "")

    def test_invalid_mac_skipped(self):
        items = [{"MACAddress": "zz:zz", "IPAddress": "192.168.1.2"}, {"MACAddress": "", "IPAddress": "192.168.1.3"},
                 {"IPAddress": "192.168.1.4"}, {"MACAddress": "00:11:22:33:44:66", "IPAddress": "192.168.1.5"}]
        self.assertEqual([d["mac"] for d in drivers.hg_hosts(items)], ["00-11-22-33-44-66"])

    def test_duplicate_mac_merged(self):
        """data-model: first IP/name kept; active if any entry is."""
        items = [{"MACAddress": "00:11:22:33:44:77", "IPAddress": "192.168.1.5", "HostName": "A", "Active": False},
                 {"MACAddress": "00-11-22-33-44-77", "IPAddress": "192.168.1.6", "HostName": "B", "Active": True}]
        out = drivers.hg_hosts(items)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["ip"], out[0]["hostname"], out[0]["active"]), ("192.168.1.5", "A", True))


# ===================================================== T007: sign-in errors (US2, FR-004, FR-009)
class LoginErrorTest(HgCase):
    def kind(self, e):
        return netmon.friendly_error(e, self.cfg)

    def test_wrong_password(self):
        """US2-1: AuthError, 'rejected the username or password', no lock-out wait."""
        e = self.read_fails({L: wrap({"errorCategory": "user_pass_err", "count": 1})})
        self.assertIsInstance(e, drivers.AuthError)
        kind, msg, forbid = self.kind(e)
        self.assertEqual((kind, forbid), ("auth", 0))
        self.assertIn("rejected the username or password", msg)
        self.assertNotIn(("GET", HOSTS), self.fake.route())
        self.assertNoSecrets(e)

    def test_lockout_with_wait_time(self):
        """US2-2: the router's wait time is honoured."""
        e = self.read_fails({L: wrap({"errorCategory": "Three_time_err", "waitTime": 120})})
        self.assertIsInstance(e, drivers.AuthError)
        self.assertEqual(self.kind(e)[0::2], ("auth", 120))
        self.assertNoSecrets(e)

    def test_lockout_default_wait(self):
        e = self.read_fails({L: wrap({"errorCategory": "Five_time_err"})})
        self.assertEqual(self.kind(e)[0::2], ("auth", 60))

    def test_duplicate_login_is_busy(self):
        """US2-3."""
        e = self.read_fails({L: wrap({"errorCategory": "Duplicate_login"})})
        self.assertNotIsInstance(e, drivers.AuthError)
        self.assertEqual(self.kind(e)[0], "busy")

    def test_unknown_category_reported_as_is(self):
        e = self.read_fails({L: wrap({"errorCategory": "weird_err"})})
        self.assertNotIsInstance(e, drivers.AuthError)
        self.assertEqual(self.kind(e)[0], "other")
        self.assertIn("weird_err", str(e))

    def test_login_check_directly(self):
        self.assertIsNone(drivers.hg_login_check({"errorCategory": "ok"}))
        with self.assertRaises(drivers.AuthError):
            drivers.hg_login_check({"errorCategory": "user_pass_err"})
        with self.assertRaisesRegex(drivers.AuthError, r"forbid time:\s*45"):
            drivers.hg_login_check({"errorCategory": "Three_time_err", "waittime": 45})
        with self.assertRaises(Exception):
            drivers.hg_login_check({"errorCategory": "Duplicate_login"})

    def test_start_page_without_tokens(self):
        """US2-4: not recognised; nothing (and no password) is POSTed."""
        e = self.read_fails({"/": "<html><title>Some router</title></html>"})
        self.assertEqual([c for c in self.fake.calls if c["method"] == "POST"], [])
        kind, msg, _ = self.kind(e)
        self.assertEqual(kind, "other")
        self.assertIn("HG/DG", msg)

    def test_non_json_login_answer(self):
        """Edge: HTML error page -> clear error, not an auth stop; the answer text is not echoed; logged out."""
        e = self.read_fails({L: f"<html>SessionID_R3={COOKIE} {PASSWORD}</html>"})
        self.assertNotEqual(self.kind(e)[0], "auth")
        self.assertIn("unexpected answer", str(e))
        self.assertEqual(len(self.fake.posts(LOGOUT)), 1)
        self.assertNoSecrets(e)

    def test_logout_after_failed_login(self):
        """US2/FR-002: sign-out attempted whenever sign-in was attempted."""
        self.read_fails({L: wrap({"errorCategory": "user_pass_err"})})
        self.assertEqual(self.fake.route()[-1], ("POST", LOGOUT))
        self.assertEqual(len(self.fake.posts(L)), 1, "SC-002: one sign-in only")

    def test_logout_after_host_list_failure(self):
        e = self.read_fails({HOSTS: RuntimeError("host list boom")})
        self.assertIn("host list boom", str(e))
        self.assertEqual(self.fake.route()[-1], ("POST", LOGOUT))

    def test_failing_logout_never_replaces_error(self):
        e = self.read_fails({HOSTS: RuntimeError("host list boom"), LOGOUT: OSError("logout boom")})
        self.assertIn("host list boom", str(e))
        e = self.read_fails({L: wrap({"errorCategory": "user_pass_err"}), LOGOUT: OSError("logout boom")})
        self.assertIsInstance(e, drivers.AuthError)

    def test_failing_logout_alone_never_raises(self):
        d = self.driver({LOGOUT: OSError("logout boom")})
        devices, _ = d.read()
        self.assertEqual(len(devices), 3)

    def test_no_secrets_on_failure_paths(self):
        """FR-009: password, hash and cookie are never in error text (which the poll loop logs)."""
        for answers in ({HOSTS: RuntimeError("boom")}, {L: "garbage"}, {L: wrap({"errorCategory": "weird_err"})},
                        {L: wrap({"errorCategory": "Duplicate_login"})}, {DSL: RuntimeError("x"), LOGOUT: OSError("y")}):
            with self.subTest(answers=answers):
                d = self.driver(answers)
                try:
                    d.read()
                except Exception as e:
                    self.assertNoSecrets(e)


# ===================================================== T009: DSL line (US3, FR-005, SC-005)
class DslTest(HgCase):
    def test_full_line(self):
        """US3-1: strings and numbers, margins in tenths above 63."""
        self.assertEqual(drivers.hg_dsl(DSL_INFO), DSL_LINE)

    def test_list_uses_first_item(self):
        self.assertEqual(drivers.hg_dsl([DSL_INFO, {"Status": "Down"}]), DSL_LINE)

    def test_noise_margin_aliases(self):
        line = drivers.hg_dsl({"Status": "Up", "DownstreamNoiseMargin": 120, "UpstreamNoiseMargin": "5.5"})
        self.assertEqual((line["down_snr_db"], line["up_snr_db"]), (12.0, 5.5))
        self.assertIsNone(line["down_kbps"])

    def test_nonsense_dropped(self):
        """Edge: nonsense values are dropped, not shown."""
        line = drivers.hg_dsl({"Status": "Up", "DownCurrRate": "abc", "UpCurrRate": -5,
                               "DownstreamMaxBitRate": 20000000, "UpstreamMaxBitRate": 15000,
                               "DownMargin": 900, "UpMargin": "x"})
        self.assertEqual(line["up_max_kbps"], 15000)
        for k in ("down_kbps", "up_kbps", "down_max_kbps", "down_snr_db", "up_snr_db"):
            self.assertIsNone(line[k], k)

    def test_zero_rate_kept(self):
        self.assertEqual(drivers.hg_dsl({"Status": "Down", "DownCurrRate": 0})["down_kbps"], 0)

    def test_status_cleaned_and_short(self):
        line = drivers.hg_dsl({"Status": "Up" + "x" * 60, "DownCurrRate": 1000})
        self.assertLessEqual(len(line["status"]), 40)
        self.assertTrue(line["status"].startswith("Upxx"))
        self.assertEqual(drivers.hg_dsl({"DownCurrRate": 1000})["status"], "")

    def test_nothing_readable(self):
        for obj in ({}, [], None, "x", [{}]):
            with self.subTest(obj=obj):
                self.assertIsNone(drivers.hg_dsl(obj))

    def test_failing_dsl_request_keeps_devices(self):
        """US3-2: the device list still works and there is no line."""
        for bad in (RuntimeError("dsl boom"), "<html>no</html>"):
            with self.subTest(bad=bad):
                d = self.driver({DSL: [wrap(DSL_INFO), bad]})
                d.read()
                self.assertEqual(d.line, DSL_LINE)
                devices, _ = d.read()             # second read: dslinfo now fails
                self.assertEqual(len(devices), 3)
                self.assertIsNone(d.line)
                self.assertEqual(self.fake.route()[-1], ("POST", LOGOUT))


class DslStatusTest(unittest.TestCase):
    """FR-005, SC-005, US3-3: the status always has 'dsl'. Since 3.12.0 the demo router reports a VDSL2 line;
    drivers without a DSL line still give None (RouterReader.line defaults to None, see test_vdsl_line)."""

    def test_demo_status_has_dsl_line(self):
        mon = support.demo().monitor
        support.wait_next_poll(mon)
        self.assertIn("dsl", mon.status)
        self.assertIsInstance(mon.status["dsl"], dict)
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        self.assertIn("dsl", s["status"])
        self.assertIsInstance(s["status"]["dsl"], dict)

    def test_driver_without_line_gives_none(self):
        class NoLine:
            pass
        self.assertIsNone(getattr(NoLine(), "line", None))
        self.assertIsNone(support.REAL["RouterReader"].line)   # the real TP-Link driver (tests stub it)


class DashboardDslTest(unittest.TestCase):
    """T011 (test part): the router card renders st.dsl as text."""

    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def test_router_card_renders_dsl(self):
        i = self.html.find("st.dsl")
        self.assertNotEqual(i, -1, "dashboard doesn't read status.dsl")
        near = self.html[max(0, i - 600): i + 1500]
        for text in ("DSL", "Mbps", "SNR", "dB", "max"):
            self.assertIn(text, near, text)
        self.assertRegex(near, r"/\s*1000|1e3", "kbit/s not converted to Mbps")

    def test_dsl_rendered_as_text(self):
        i = self.html.find("st.dsl")
        self.assertNotEqual(i, -1, "dashboard doesn't read status.dsl")
        near = self.html[max(0, i - 600): i + 1500]
        self.assertNotRegex(near, r"innerHTML\s*\+?=\s*[^\"';\s]", "DSL data must go through textContent")
        self.assertNotIn("insertAdjacentHTML", near)


# ===================================================== T012: detection (US5, FR-008)
class ClassifyTest(unittest.TestCase):
    def test_dg8045_detected_with_warning(self):
        """US5-1, US5-2."""
        r = drivers.classify({"hg": True, "title": "DG8045 "})
        self.assertEqual(r["type"], "huawei_hg")
        self.assertEqual(r["vendor"], "Huawei")
        dg = [w for w in r["warnings"] if "DG8045" in w]
        self.assertEqual(len(dg), 1, r["warnings"])
        self.assertIn("password", dg[0].lower())
        self.assertEqual(len(r["warnings"]), 1)

    def test_other_hg_model_no_dg8045_warning(self):
        r = drivers.classify({"hg": True, "title": "HG633"})
        self.assertEqual((r["type"], r["vendor"]), ("huawei_hg", "Huawei"))
        self.assertFalse([w for w in r["warnings"] if "DG8045" in w])
        self.assertEqual(drivers.classify({"hg": True})["warnings"], [])

    def test_hilink_and_goform_still_win(self):
        """US5-3."""
        self.assertEqual(drivers.classify({"hilink": True, "hg": True})["type"], "huawei")
        self.assertEqual(drivers.classify({"goform": True, "hg": True})["type"], "zte")
        self.assertEqual(drivers.classify({"goform": True})["type"], "zte")

    def test_tplink_unchanged(self):
        """SC-005."""
        r = drivers.classify({"title": "Archer VR600"})
        self.assertEqual(r["type"], "tplink")
        self.assertEqual(r["warnings"], [])


# ===================================================== T018: real detect_router (US5, FR-008)
class _FakeUrlResponse:
    def __init__(self, body):
        self.body = body.encode("utf-8")
        self.headers = {"Server": ""}

    def read(self, limit=-1):
        return self.body if limit is None or limit < 0 else self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _NoUpnp:
    def __init__(self, *a, **k):
        pass

    def _ssdp(self, *a, **k):
        return []


class DetectRouterTest(unittest.TestCase):
    """T018 / FR-008, US5-1, US5-2, SC-005: the REAL netmon.detect_router, with urlopen, UPnP, ARP, port and
    vendor look-ups stubbed. Nothing leaves the process."""

    ROOT = "http://192.168.1.1/"
    PLAIN = "<html><head><title>Archer VR600</title></head><body>Archer VR600</body></html>"

    def detect(self, start_page):
        from unittest import mock
        import urllib.error
        urls = []

        def fake_urlopen(req, *a, **k):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            urls.append(url)
            if url == self.ROOT:
                return _FakeUrlResponse(start_page)
            raise urllib.error.URLError("no")

        real_classify = drivers.classify
        self.infos = []

        def spy_classify(info):
            self.infos.append(dict(info))
            return real_classify(info)

        real = support.REAL["detect_router"]
        self.assertIsNot(real, netmon.detect_router, "support must keep detect_router stubbed for other tests")
        cfg = make_cfg(router_type="auto", router_host="http://192.168.1.1")
        with mock.patch.object(netmon.urllib.request, "urlopen", fake_urlopen), \
                mock.patch.object(netmon, "UPnPWan", _NoUpnp), \
                mock.patch.object(netprobe, "port_open", lambda *a, **k: False), \
                mock.patch.object(netmon.drivers, "_sendarp", lambda *a, **k: None), \
                mock.patch.object(netprobe, "arp_table", lambda: {}), \
                mock.patch.object(netmon, "vendor_of", lambda *a, **k: ""), \
                mock.patch.object(netmon.drivers, "classify", spy_classify), \
                support.no_network() as attempts:
            res = real(cfg)
        self.assertEqual(attempts, [])
        self.assertIn(self.ROOT, urls)
        for u in urls:                                  # only the configured router, never another host
            self.assertEqual(urlparse(u).hostname, "192.168.1.1", u)
        return res

    def test_dg8045_start_page_detected_as_huawei_hg(self):
        """US5-1, US5-2: csrf meta tags -> info['hg'] -> huawei_hg, vendor Huawei, DG8045 warning."""
        r = self.detect(START_PAGE)
        self.assertIs(self.infos[-1].get("hg"), True, self.infos)
        self.assertEqual(r["type"], "huawei_hg")
        self.assertEqual(r["vendor"], "Huawei")
        self.assertEqual(r["label"], drivers.DRIVER_INFO["huawei_hg"]["label"])
        self.assertIn("DG8045", r["model"])
        dg = [w for w in r["warnings"] if "DG8045" in w]
        self.assertEqual(len(dg), 1, r["warnings"])

    def test_plain_tplink_page_not_hg(self):
        """SC-005: a page without csrf tags is not taken for an HG/DG router."""
        r = self.detect(self.PLAIN)
        self.assertIs(self.infos[-1].get("hg"), False, self.infos)
        self.assertEqual(r["type"], "tplink")
        self.assertEqual(r["warnings"], [])
        self.assertNotEqual(r["vendor"], "Huawei")

    def test_support_restores_stub(self):
        """The stub stays in place outside these tests."""
        self.assertEqual(netmon.detect_router({})["label"], "TP-Link (test)")


# ===================================================== T014: restart (US4, FR-006)
class RebootTest(HgCase):
    def reboot(self, answers=None):
        d = self.driver(answers)
        with support.no_network() as attempts:
            d.reboot()
        self.assertEqual(attempts, [])

    def test_signs_in_and_posts_reboot_with_current_csrf(self):
        """US4-1."""
        self.reboot()
        route = self.fake.route()
        self.assertEqual(route[:2], [("GET", "/"), ("POST", L)])
        self.assertIn(("POST", REBOOT), route)
        self.assertEqual(self.fake.posts(L)[0]["body"]["data"]["Password"], FIXED_HASH)
        (rb,) = self.fake.posts(REBOOT)
        self.assertEqual(rb["body"]["csrf"], {"csrf_param": "P2", "csrf_token": "T2"})
        self.assertNotIn(PASSWORD, self.fake.everything_sent())

    def test_dropped_connection_counts_as_success(self):
        """US4-1: the router may cut the connection while restarting."""
        for exc in (REQ_CONN_ERROR("Connection aborted."), ConnectionError("Connection reset by peer")):
            with self.subTest(exc=type(exc)):
                self.reboot({REBOOT: exc})
                self.assertEqual(len(self.fake.posts(REBOOT)), 1)

    def test_wrong_password_no_reboot(self):
        d = self.driver({L: wrap({"errorCategory": "user_pass_err"})})
        with self.assertRaises(drivers.AuthError):
            d.reboot()
        self.assertEqual(self.fake.posts(REBOOT), [])


if __name__ == "__main__":
    unittest.main()
