"""3.13.0 RE450 sign-in for reading devices (specs/012-re450-signin/spec.md).

The RE450 runs TP-Link's "su" web interface. These tests check NetMon's own client for it (drivers.su_encrypt,
su_split, su_clients, SuEncryptor, SuExtender, is_su_page) and netmon.read_extender_clients' choice between it and
the tplinkrouterc6u library, against FakeRE450: a requests.Session-like fake that implements the server side of the
spec's protocol steps 1-6 with real RSA/AES (pycryptodome) and checks every request. No test reaches a real
extender: support.py replaces drivers.SU_HTTP with a refusing stub, and tests patch it with a FakeRE450.
"""
import base64
import copy
import importlib
import os
import random
import sys
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
drivers = support.drivers

EXT_IP = "192.168.0.201"
PASSWORD = "Ext-Pass-9047"
RSA_KEY = RSA.generate(1024)          # once per module: generating a key is slow
MOD_HEX_LEN = len(format(RSA_KEY.n, "x"))

# ------------------------------------------------------------- reference su_encrypt (port of $.su.encrypt)
SU_DICT = ("yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJy"
           "AUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZ"
           "LEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW")
SU_DEFAULT_B = "RDpbLfCPsJZ7fiv"


# 3.13.0 real-device finding: the RE450's password field first scrambles the password with the defaults
# (its fields default to encrypt: $.su.encrypt), then sign-in scrambles that again with a3/a4.
def ref_su_encrypt(a, b="", dct=""):
    b = b or SU_DEFAULT_B
    dct = dct or SU_DICT
    out = ""
    for d in range(max(len(a), len(b))):
        s = k = 187
        if d >= len(a):
            k = ord(b[d])
        elif d >= len(b):
            s = ord(a[d])
        else:
            s, k = ord(a[d]), ord(b[d])
        out += dct[(s ^ k) % len(dct)]
    return out


# Computed with the RE450's real JavaScript.
VECTORS = [
    (("abc", "secret-pw", "XyZ0123456789abcdefghijKLMNOPqrstuvw"), "f4Xi3O3KL"),
    (("longer-than-password-1234", "pw", ""), "q0AYUYM7m4AMW4990CYyM5Vkc"),
    (("", "", ""), "tyWcQbhc9TefbwK"),
    (("k", "", ""), "dyWcQbhc9TefbwK"),
    (("Q9", "pässwörd", "0123456789"), "31004713"),
]

# ------------------------------------------------------------- the extender's client table (step 5 reply)
CLIENT_ROWS = [
    # (mac, ip, URI-encoded name, DevType, online, type)
    ("AA-BB-CC-00-11-22", "192.168.0.150", "Kids%20Tablet", "Phone", "1", "2"),     # 5 GHz
    ("AA-BB-CC-00-11-33", "192.168.0.151", "Desk%20PC", "PC", "1", "0"),            # cable
    ("AA-BB-CC-00-11-44", "192.168.0.152", "Mum%27s%20Phone", "Phone", "1", "1"),   # 2.4 GHz
    ("AA-BB-CC-00-11-55", "192.168.0.153", "Old%20Laptop", "PC", "0", "2"),         # offline
    ("not-a-mac", "192.168.0.154", "Broken", "Other", "1", "1"),                    # invalid MAC
    ("00-00-00-00-00-00", "0.0.0.0", "", "", "0", "0"),                             # end of the list
    ("AA-BB-CC-00-11-66", "192.168.0.155", "Ghost", "Phone", "1", "1"),             # after the end: ignored
]


def table_text(rows=CLIENT_ROWS):
    lines = ["00000", "id 13|1,0,0"]
    for i, (mac, ip, name, devtype, online, typ) in enumerate(rows):
        lines += [f"ip {i} {ip}", f"mac {i} {mac}", f"name {i} {name}", f"DevType {i} {devtype}",
                  f"online {i} {online}", f"type {i} {typ}"]
    return "\r\n".join(lines) + "\r\n"


SU_PAGE = ('<!DOCTYPE html><html><head><meta charset="utf-8"><title>RE450</title>'
           '<script src="js/su/frame.js"></script></head><body></body></html>')
LUCI_PAGE = ('<!DOCTYPE html><html><head><title>Opening...</title>'
             '<script src="/webpages/js/libs/jquery.min.js"></script></head>'
             '<body><a href="/cgi-bin/luci">Login</a></body></html>')


# ------------------------------------------------------------- the fake RE450
class FakeResponse:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.content = text.encode("utf-8")
        self.ok = status < 400
        self.headers = {"Content-Type": "text/plain"}
        self.encoding = "utf-8"

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Error")


class FakeRE450:
    """Server side of the spec's protocol steps 1-6, as a requests.Session-like object.

    Every request is recorded in .requests as dicts (method, url, query, headers, body, step). Anything that breaks
    the protocol (wrong host/path/params/Referer/Content-Type, out of order, wrong token, bad crypto, unknown code)
    is recorded in .violations and answered with 500.
    """

    def __init__(self, ip=EXT_IP, password=PASSWORD, su_page=True, fail_reason=6, reject_first=False,
                 fail_step=None):
        self.ip = ip
        self.password = password
        self.su_page = su_page
        self.fail_reason = fail_reason          # reason sent when a sign-in is refused: 6 wrong password, 1 locked
        self.reject_first = reject_first        # refuse the first sign-in even with the right password
        self.fail_step = fail_step              # "key_get" or "read": answer that step with garbage
        self.headers = {}                       # like requests.Session.headers
        self.requests = []
        self.violations = []
        self.state = "start"
        self.a3, self.a4 = self._new_a3a4()
        self.issued = [(self.a3, self.a4)]     # every (a3, a4) pair handed out, in order
        self.seq = random.randint(100000, 900000000)
        self.token = None
        self.key = self.iv = None
        self.read_plain = None
        self.closed = False

    # -- helpers
    @staticmethod
    def _new_a3a4():
        alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        return ("".join(random.choice(alnum) for _ in range(16)),
                "".join(random.choice(alnum) for _ in range(32)))

    def _bad(self, why):
        self.violations.append(why)
        return FakeResponse(500, "error")

    def _rsa_decrypt_hex(self, hexstr):
        cipher = PKCS1_v1_5.new(RSA_KEY)
        sentinel = object()
        plain = cipher.decrypt(int(hexstr, 16).to_bytes(RSA_KEY.size_in_bytes(), "big"), sentinel)
        if plain is sentinel:
            raise ValueError("RSA decryption failed")
        return plain.decode("utf-8")

    def _aes(self):
        return AES.new(self.key.encode("utf-8"), AES.MODE_CBC, self.iv.encode("utf-8"))

    def steps(self):
        return [r["step"] for r in self.requests]

    def logins(self):
        return [r for r in self.requests if r["step"] == "login"]

    # -- requests.Session-like API
    def get(self, url, params=None, headers=None, timeout=None, **kw):
        parts = urlsplit(url)
        self.requests.append({"method": "GET", "url": url, "query": {}, "headers": dict(headers or {}),
                              "body": "", "step": "page"})
        if params or parts.hostname != self.ip or parts.path not in ("", "/") or parts.query:
            return self._bad(f"unexpected GET {url} params={params}")
        return FakeResponse(200, SU_PAGE if self.su_page else LUCI_PAGE)

    def post(self, url, data=None, headers=None, timeout=None, **kw):
        body = data if data is not None else ""
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body).decode("utf-8")
        if not isinstance(body, str):
            body = repr(body)
            self.violations.append(f"body is not text: {body}")
        parts = urlsplit(url)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        merged = {k.lower(): str(v) for k, v in self.headers.items()}
        merged.update({k.lower(): str(v) for k, v in (headers or {}).items()})
        rec = {"method": "POST", "url": url, "query": query, "headers": merged, "body": body, "step": "?"}
        self.requests.append(rec)
        if kw.get("json") is not None or kw.get("params"):
            return self._bad(f"unexpected json/params in {url}")
        if parts.scheme != "http" or parts.hostname != self.ip or parts.path != "/":
            return self._bad(f"wrong URL {url}")
        if merged.get("referer") != f"http://{self.ip}/":
            return self._bad(f"wrong Referer {merged.get('referer')!r} in {url}")
        if "application/x-www-form-urlencoded" not in merged.get("content-type", ""):
            return self._bad(f"wrong Content-Type {merged.get('content-type')!r} in {url}")
        if set(query) - {"code", "asyn", "id"}:
            return self._bad(f"unexpected query parameters in {url}")
        code, asyn, tok = query.get("code"), query.get("asyn"), query.get("id")

        if code == "7" and asyn == "1":
            rec["step"] = "auth_info"
            if self.state != "start" or tok is not None or body:
                return self._bad(f"auth info out of order or malformed ({self.state})")
            self.state = "info"
            return FakeResponse(401, f"00007\r\n2\r\n1\r\n{self.a3}\r\n{self.a4}\r\n")

        if code == "16" and asyn == "0" and body == "get":
            rec["step"] = "key_get"
            if self.state != "info" or tok is not None:
                return self._bad(f"key exchange out of order ({self.state})")
            if self.fail_step == "key_get":
                return FakeResponse(500, "<html>Internal error</html>")
            self.state = "keys"
            return FakeResponse(200, f"00000\r\n{RSA_KEY.e:x}\r\n{RSA_KEY.n:x}\r\n{self.seq}\r\n")

        if code == "7" and asyn == "0":
            rec["step"] = "login"
            if self.state != "keys" or body:
                return self._bad(f"sign-in out of order or with a body ({self.state})")
            if len(self.logins()) > 2:
                return self._bad("a third sign-in attempt")
            expected = ref_su_encrypt(self.a3, ref_su_encrypt(self.password), self.a4)
            refuse = self.reject_first and len(self.logins()) == 1
            if tok == expected and not refuse:
                self.token = tok
                self.state = "logged"
                return FakeResponse(200, "00000")
            reason = 2 if refuse else self.fail_reason
            self.a3, self.a4 = self._new_a3a4()
            self.issued.append((self.a3, self.a4))
            return FakeResponse(401, f"00007\r\n{reason}\r\n1\r\n{self.a3}\r\n{self.a4}\r\n")

        if code == "16" and asyn == "0" and body.startswith("set "):
            rec["step"] = "key_set"
            if self.state != "logged" or tok != self.token:
                return self._bad(f"key registration out of order or wrong token ({self.state})")
            hexstr = body[4:]
            if len(hexstr) != MOD_HEX_LEN:
                return self._bad(f"key hex is {len(hexstr)} chars, modulus hex is {MOD_HEX_LEN}")
            try:
                plain = self._rsa_decrypt_hex(hexstr)
                kv = dict(p.split("=", 1) for p in plain.split("&"))
            except Exception as e:
                return self._bad(f"key registration did not decrypt: {e}")
            if set(kv) != {"k", "i"} or not all(len(v) == 16 and v.isdigit() for v in kv.values()):
                return self._bad(f"key registration plaintext is not k=<16 digits>&i=<16 digits>: {plain!r}")
            self.key, self.iv = kv["k"], kv["i"]
            self.state = "keyset"
            return FakeResponse(200, "00000")

        if code == "2" and asyn == "0":
            rec["step"] = "read"
            if self.state != "keyset" or tok != self.token:
                return self._bad(f"read out of order or wrong token ({self.state})")
            fields = dict(line.split("=", 1) for line in body.split("\r\n") if "=" in line)
            if set(fields) != {"sign", "data"} or not body.startswith("sign="):
                return self._bad(f"read body is not sign=..\\r\\ndata=..: {body!r}")
            sign, data = fields["sign"], fields["data"]
            try:
                plain = unpad(self._aes().decrypt(base64.b64decode(data)), 16).decode("utf-8")
            except Exception as e:
                return self._bad(f"read data did not decrypt: {e}")
            self.read_plain = plain
            if plain != "13|1,0,0":
                return self._bad(f"read plaintext is {plain!r}, expected 13|1,0,0")
            if not sign or len(sign) % MOD_HEX_LEN:
                return self._bad(f"sign length {len(sign)} is not a multiple of {MOD_HEX_LEN}")
            try:
                pieces = [self._rsa_decrypt_hex(sign[i:i + MOD_HEX_LEN]) for i in range(0, len(sign), MOD_HEX_LEN)]
            except Exception as e:
                return self._bad(f"sign did not decrypt: {e}")
            if any(len(p) != 53 for p in pieces[:-1]) or len(pieces[-1]) > 53:
                return self._bad(f"sign pieces are not 53 characters: {[len(p) for p in pieces]}")
            want = f"k={self.key}&i={self.iv}&s={self.seq + len(data)}"
            if "".join(pieces) != want:
                return self._bad(f"sign is {''.join(pieces)!r}, expected {want!r}")
            self.state = "read"
            if self.fail_step == "read":
                return FakeResponse(500, "not base64 at all !!")
            reply = base64.b64encode(self._aes().encrypt(pad(table_text().encode("utf-8"), 16))).decode("ascii")
            return FakeResponse(200, reply)

        if code == "11" and asyn == "0":
            rec["step"] = "logout"
            if self.token is None:
                return FakeResponse(401, "00007")      # not signed in: harmless, nothing to sign out of
            if tok != self.token or body:
                return self._bad("logout with a wrong token or a body")
            self.state = "out"
            return FakeResponse(200, "00000")

        rec["step"] = f"code={code}"
        return self._bad(f"request outside the protocol: {url} body={body!r}")

    def request(self, method, url, **kw):
        if str(method).upper() == "GET":
            return self.get(url, **kw)
        if str(method).upper() == "POST":
            return self.post(url, **kw)
        return self._bad(f"unexpected method {method}")

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def aes_encrypt(key, iv, text):
    c = AES.new(key.encode("utf-8"), AES.MODE_CBC, iv.encode("utf-8"))
    return base64.b64encode(c.encrypt(pad(text.encode("utf-8"), 16))).decode("ascii")


def rsa_decrypt_hex(hexstr):
    plain = PKCS1_v1_5.new(RSA_KEY).decrypt(int(hexstr, 16).to_bytes(RSA_KEY.size_in_bytes(), "big"), None)
    if plain is None:
        raise AssertionError("RSA decryption failed")
    return plain.decode("utf-8")


def reference_client_read(fake, password=PASSWORD):
    """The spec's client side written out in the test, to prove FakeRE450 itself follows the protocol."""
    base = f"http://{fake.ip}/"
    hdr = {"Referer": base, "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    lines = fake.post(base + "?code=7&asyn=1", data="", headers=hdr).text.split("\r\n")
    a3, a4 = lines[3], lines[4]
    ee, nn, seq = fake.post(base + "?code=16&asyn=0", data="get", headers=hdr).text.split("\r\n")[1:4]
    pub = PKCS1_v1_5.new(RSA.construct((int(nn, 16), int(ee, 16))))

    def rsa_hex(text):
        return format(int.from_bytes(pub.encrypt(text.encode()), "big"), "x").rjust(len(nn), "0")

    token = ref_su_encrypt(a3, ref_su_encrypt(password), a4)
    assert fake.post(base + "?code=7&asyn=0&id=" + quote(token, safe=""), data="", headers=hdr).text == "00000"
    key, iv = "1234567890123456", "6543210987654321"
    kstr = f"k={key}&i={iv}"
    fake.post(base + "?code=16&asyn=0&id=" + token, data="set " + rsa_hex(kstr), headers=hdr)
    data = aes_encrypt(key, iv, "13|1,0,0")
    s = f"{kstr}&s={int(seq) + len(data)}"
    sign = "".join(rsa_hex(s[i:i + 53]) for i in range(0, len(s), 53))
    reply = fake.post(base + "?code=2&asyn=0&id=" + token, data=f"sign={sign}\r\ndata={data}", headers=hdr).text
    fake.post(base + "?code=11&asyn=0&id=" + token, data="", headers=hdr)
    c = AES.new(key.encode(), AES.MODE_CBC, iv.encode())
    return unpad(c.decrypt(base64.b64decode(reply)), 16).decode()


class SuBase(unittest.TestCase):
    def need(self, name):
        """The 3.13.0 function or class, or a clean failure saying it is missing."""
        self.assertTrue(hasattr(drivers, name), f"drivers.{name} is missing (3.13.0, spec 012)")
        return getattr(drivers, name)

    def assertNoViolations(self, fake):
        self.assertEqual(fake.violations, [], "the fake RE450 saw requests outside the protocol")

    def assertNoPasswordSent(self, fake, password=PASSWORD):
        for r in fake.requests:
            blob = r["url"] + "\n" + r["body"] + "\n" + repr(r["headers"])
            for form in (password, quote(password), quote(password, safe="")):
                self.assertNotIn(form, blob, f"the plain password was sent in {r['step']} ({r['url']})")


# ============================================================ FR-001 su_encrypt
class TestSuEncrypt(SuBase):
    def test_reference_matches_vectors(self):
        """Sanity check of the fake's own reference implementation (passes today)."""
        for args, want in VECTORS:
            self.assertEqual(ref_su_encrypt(*args), want, args)
        self.assertEqual(len(SU_DICT), 255)

    def test_fake_re450_accepts_reference_client(self):
        """Sanity check of FakeRE450 with the test's own client (passes today)."""
        fake = FakeRE450()
        self.assertEqual(reference_client_read(fake), table_text())
        self.assertEqual(fake.violations, [])
        self.assertEqual(fake.steps(), ["auth_info", "key_get", "login", "key_set", "read", "logout"])

    def test_fr001_vectors_from_real_javascript(self):
        su_encrypt = self.need("su_encrypt")
        for args, want in VECTORS:
            with self.subTest(args=args):
                self.assertEqual(su_encrypt(*args), want)

    def test_fr001_defaults_when_empty(self):
        su_encrypt = self.need("su_encrypt")
        self.assertEqual(su_encrypt("a3value", "", ""), ref_su_encrypt("a3value", SU_DEFAULT_B, SU_DICT))
        self.assertEqual(su_encrypt("a3value", "pw", ""), su_encrypt("a3value", "pw", SU_DICT))


# ============================================================ FR-002 su_split / su_clients
class TestSuParse(SuBase):
    def test_fr002_split_failure_reply(self):
        su_split = self.need("su_split")
        self.assertEqual(su_split("00007\r\n2\r\n1\r\nA\r\nB\r\n"), (7, ["2", "1", "A", "B"]))

    def test_fr002_split_ok_alone(self):
        su_split = self.need("su_split")
        self.assertEqual(su_split("00000"), (0, []))
        self.assertEqual(su_split("00000\r\n"), (0, []))

    def test_fr002_split_key_reply(self):
        su_split = self.need("su_split")
        code, lines = su_split("00000\r\nee01\r\nabcdef\r\n12345\r\n")
        self.assertEqual(code, 0)
        self.assertIsInstance(code, int)
        self.assertEqual(lines, ["ee01", "abcdef", "12345"])

    def test_fr002_clients_fields_decoded_and_stop_at_zero_mac(self):
        su_clients = self.need("su_clients")
        got = su_clients(table_text())
        self.assertIsInstance(got, list)
        self.assertEqual([netmon.norm_mac(c["mac"]) for c in got],
                         [netmon.norm_mac(r[0]) for r in CLIENT_ROWS[:5]],
                         "the list must hold every entry before the 00-00-00-00-00-00 MAC, and nothing after it")
        first = got[0]
        for key in ("mac", "ip", "name", "type", "online", "DevType"):
            self.assertIn(key, first)
        self.assertEqual(first["ip"], "192.168.0.150")
        self.assertEqual(first["name"], "Kids Tablet")
        self.assertEqual(got[2]["name"], "Mum's Phone")
        self.assertEqual(first["DevType"], "Phone")
        self.assertEqual([str(c["type"]) for c in got[:4]], ["2", "0", "1", "2"])
        self.assertEqual([str(c["online"]) for c in got[:4]], ["1", "1", "1", "0"])
        self.assertNotIn("Ghost", [c["name"] for c in got])

    def test_fr002_clients_stop_at_empty_mac(self):
        su_clients = self.need("su_clients")
        text = ("00000\r\nid 13|1,0,0\r\n"
                "ip 0 192.168.0.150\r\nmac 0 AA-BB-CC-00-11-22\r\nname 0 One\r\nonline 0 1\r\ntype 0 1\r\n"
                "ip 1 192.168.0.151\r\nname 1 NoMac\r\nonline 1 1\r\ntype 1 1\r\n"
                "ip 2 192.168.0.152\r\nmac 2 AA-BB-CC-00-11-33\r\nname 2 After\r\nonline 2 1\r\ntype 2 1\r\n")
        got = su_clients(text)
        self.assertEqual([c["name"] for c in got], ["One"])


# ============================================================ FR-003 SuEncryptor
class TestSuEncryptor(SuBase):
    def make(self, seq=4321):
        cls = self.need("SuEncryptor")
        enc = cls()
        enc.set_rsa(f"{RSA_KEY.n:x}", f"{RSA_KEY.e:x}")
        enc.seq = seq
        return enc

    def key_iv(self, enc):
        plain = rsa_decrypt_hex(enc.key_hex())
        kv = dict(p.split("=", 1) for p in plain.split("&"))
        self.assertEqual(set(kv), {"k", "i"}, plain)
        return kv["k"], kv["i"]

    def test_fr003_key_hex_is_padded_rsa_of_key_and_iv(self):
        enc = self.make()
        hx = enc.key_hex()
        self.assertEqual(len(hx), MOD_HEX_LEN, "key_hex must be left-padded to the modulus hex length")
        int(hx, 16)
        key, iv = self.key_iv(enc)
        for v in (key, iv):
            self.assertEqual(len(v), 16)
            self.assertTrue(v.isdigit(), v)

    def test_fr003_keys_are_random(self):
        a, b = self.make(), self.make()
        self.assertNotEqual(self.key_iv(a), self.key_iv(b))

    def test_fr003_encrypt_data_and_sign(self):
        enc = self.make(seq=777)
        key, iv = self.key_iv(enc)
        sign, data = enc.encrypt("13|1,0,0")
        plain = unpad(AES.new(key.encode(), AES.MODE_CBC, iv.encode()).decrypt(base64.b64decode(data)), 16)
        self.assertEqual(plain.decode(), "13|1,0,0")
        self.assertEqual(len(sign) % MOD_HEX_LEN, 0)
        pieces = [rsa_decrypt_hex(sign[i:i + MOD_HEX_LEN]) for i in range(0, len(sign), MOD_HEX_LEN)]
        self.assertEqual("".join(pieces), f"k={key}&i={iv}&s={777 + len(data)}")

    def test_fr003_decrypt_and_round_trip(self):
        enc = self.make()
        key, iv = self.key_iv(enc)
        text = table_text()
        self.assertEqual(enc.decrypt(aes_encrypt(key, iv, text)), text)
        self.assertEqual(enc.decrypt(enc.encrypt("hello | wörld")[1]), "hello | wörld")


# ============================================================ FR-004 SuExtender
class TestSuExtender(SuBase):
    def ext(self, fake, password=PASSWORD):
        cls = self.need("SuExtender")
        return cls(EXT_IP, password, http=fake)

    def test_fr004_read_returns_clients_with_exact_request_sequence(self):
        fake = FakeRE450()
        got = self.ext(fake).read()
        self.assertNoViolations(fake)
        self.assertEqual(fake.steps(), ["auth_info", "key_get", "login", "key_set", "read", "logout"])
        self.assertEqual(fake.requests[2]["query"].get("id"), ref_su_encrypt(fake.issued[0][0], ref_su_encrypt(PASSWORD),
                                                                             fake.issued[0][1]))
        self.assertEqual([netmon.norm_mac(c["mac"]) for c in got],
                         [netmon.norm_mac(r[0]) for r in CLIENT_ROWS[:5]])
        self.assertEqual(got[0]["name"], "Kids Tablet")

    def test_fr004_logout_sent_even_when_read_fails(self):
        fake = FakeRE450(fail_step="read")
        with self.assertRaises(self.need("SuError")):
            self.ext(fake).read()
        self.assertNoViolations(fake)
        self.assertEqual(fake.steps()[-2:], ["read", "logout"])
        self.assertEqual(fake.requests[-1]["query"].get("id"), fake.token)

    def test_fr004_wrong_password_two_attempts_then_auth_error(self):
        fake = FakeRE450(password="the-real-one", fail_reason=6)
        with self.assertRaises(self.need("SuAuthError")) as cm:
            self.ext(fake, password=PASSWORD).read()
        self.assertNoViolations(fake)
        self.assertIn("password", str(cm.exception).lower())
        self.assertEqual(len(fake.logins()), 2, "one retry with the new a3/a4, never a third")
        second = fake.logins()[1]["query"].get("id")
        self.assertEqual(second, ref_su_encrypt(fake.issued[1][0], ref_su_encrypt(PASSWORD), fake.issued[1][1]),
                         "the retry must use the a3/a4 from the failure reply")
        self.assertNotIn("key_set", fake.steps())
        self.assertNotIn("read", fake.steps())
        self.assertEqual(friendly_kind(cm.exception), "auth")

    def test_fr004_locked_one_attempt_then_auth_error(self):
        fake = FakeRE450(password="the-real-one", fail_reason=1)
        with self.assertRaises(self.need("SuAuthError")) as cm:
            self.ext(fake, password=PASSWORD).read()
        self.assertNoViolations(fake)
        msg = str(cm.exception).lower()
        self.assertIn("password", msg)
        self.assertIn("locked", msg)
        self.assertEqual(len(fake.logins()), 1, "a locked extender must not be tried again")
        self.assertNotIn("read", fake.steps())
        self.assertEqual(friendly_kind(cm.exception), "auth")

    def test_fr004_retry_with_new_a3_a4_succeeds(self):
        fake = FakeRE450(reject_first=True)       # first refusal: reason 2 (timed out), new a3/a4
        got = self.ext(fake).read()
        self.assertNoViolations(fake)
        self.assertEqual(len(fake.logins()), 2)
        self.assertEqual(fake.steps(), ["auth_info", "key_get", "login", "login", "key_set", "read", "logout"])
        self.assertEqual(len(got), 5)

    def test_fr004_garbage_reply_raises_su_error(self):
        fake = FakeRE450(fail_step="key_get")
        with self.assertRaises(self.need("SuError")):
            self.ext(fake).read()
        self.assertNotIn("login", fake.steps(), "nothing is signed in after a broken key exchange")

    def test_fr004_auth_error_is_su_error(self):
        self.assertTrue(issubclass(self.need("SuAuthError"), self.need("SuError")))

    def test_fr004_default_http_is_the_su_http_hook(self):
        """Without http=, SuExtender uses drivers.SU_HTTP() at call time (here support's refusing stub)."""
        cls = self.need("SuExtender")
        support.SU_HTTP_CALLS.clear()
        with self.assertRaises((support.UnexpectedExtenderRead, self.need("SuError"))):
            cls(EXT_IP, PASSWORD).read()
        self.assertTrue(support.SU_HTTP_CALLS, "SuExtender did not use drivers.SU_HTTP")
        support.SU_HTTP_CALLS.clear()

    def test_no_password_in_any_request(self):
        fake = FakeRE450()
        self.ext(fake).read()
        self.assertNoPasswordSent(fake)
        bad = FakeRE450(password="the-real-one")
        with self.assertRaises(self.need("SuAuthError")):
            self.ext(bad).read()
        self.assertNoPasswordSent(bad)


def friendly_kind(err):
    cfg = copy.deepcopy(netstore.DEFAULT_CONFIG)
    cfg["router_host"] = "http://192.168.0.1"
    return netmon.friendly_error(err, cfg)[0]


# ============================================================ FR-005 is_su_page
class TestIsSuPage(SuBase):
    def test_fr005_su_page(self):
        is_su_page = self.need("is_su_page")
        self.assertTrue(is_su_page(SU_PAGE))
        self.assertTrue(is_su_page('<script type="text/javascript" src="js/su/frame.js"></script>'))

    def test_fr005_other_pages(self):
        is_su_page = self.need("is_su_page")
        for page in (LUCI_PAGE, "", "<html><script src=\"js/frame.js\"></script></html>"):
            with self.subTest(page=page[:40]):
                self.assertFalse(is_su_page(page))


# ============================================================ FR-006 read_extender_clients
class FakeLibClient:
    def __init__(self, url, password, timeout):
        self.url, self.password, self.timeout = url, password, timeout
        self.calls = []

    def authorize(self):
        self.calls.append("authorize")

    def get_status(self):
        self.calls.append("get_status")
        conn = type("Conn", (), {"name": "HOST_5G"})()
        dev = type("Dev", (), {"macaddr": "aa:bb:cc:dd:ee:01", "ipaddr": "192.168.0.170", "hostname": "tv",
                               "type": conn, "active": True})()
        return type("Status", (), {"devices": [dev]})()

    def logout(self):
        self.calls.append("logout")


class FakeLibrary:
    def __init__(self):
        self.clients = []
        lib = self

        class Provider:
            @staticmethod
            def get_client(url, password, timeout=10, **kw):
                c = FakeLibClient(url, password, timeout)
                lib.clients.append(c)
                return c

        self.TplinkRouterProvider = Provider


class TestReadExtenderClients(SuBase):
    def setUp(self):
        self.real = support.REAL["read_extender_clients"]
        self.assertIsNotNone(self.real)
        self.lib = FakeLibrary()
        self.lib_imports = []
        real_import = importlib.import_module

        def fake_import(name, *a, **k):
            if name == "tplinkrouterc6u" or name.startswith("tplinkrouterc6u."):
                self.lib_imports.append(name)
                return self.lib
            return real_import(name, *a, **k)

        p = mock.patch.object(netmon.importlib, "import_module", fake_import)
        p.start()
        self.addCleanup(p.stop)

    def run_with(self, fake):
        with mock.patch.object(drivers, "SU_HTTP", lambda *a, **k: fake, create=True):
            return self.real(EXT_IP, PASSWORD)

    def test_fr006_su_page_uses_su_client_and_maps_devices(self):
        fake = FakeRE450()
        got = self.run_with(fake)
        self.assertNoViolations(fake)
        self.assertEqual(fake.steps()[:1], ["page"],"read_extender_clients must first GET http://<ip>/")
        self.assertEqual(fake.steps()[1:], ["auth_info", "key_get", "login", "key_set", "read", "logout"])
        self.assertEqual(got, [
            {"mac": "AA-BB-CC-00-11-22", "ip": "192.168.0.150", "hostname": "Kids Tablet", "conn": "HOST_5G",
             "active": True},
            {"mac": "AA-BB-CC-00-11-33", "ip": "192.168.0.151", "hostname": "Desk PC", "conn": "WIRED",
             "active": True},
            {"mac": "AA-BB-CC-00-11-44", "ip": "192.168.0.152", "hostname": "Mum's Phone", "conn": "HOST_2G",
             "active": True},
        ], "online clients only, valid MACs only, nothing after the zero MAC")
        self.assertEqual(self.lib.clients, [], "the library must not be used for an su extender")
        self.assertNoPasswordSent(fake)

    def test_fr006_su_wrong_password_raises_auth(self):
        fake = FakeRE450(password="the-real-one")
        with self.assertRaises(Exception) as cm:
            self.run_with(fake)
        self.assertEqual(friendly_kind(cm.exception), "auth", repr(cm.exception))
        self.assertLessEqual(len(fake.logins()), 2)
        self.assertNoViolations(fake)

    def test_fr006_other_page_uses_library_as_before(self):
        fake = FakeRE450(su_page=False)
        got = self.run_with(fake)
        self.assertEqual(fake.steps(), ["page"], "read_extender_clients must GET the page through drivers.SU_HTTP "
                                                 "and post nothing to a non-su extender")
        self.assertNoViolations(fake)
        self.assertEqual(len(self.lib.clients), 1)
        c = self.lib.clients[0]
        self.assertEqual((c.url, c.password), (f"http://{EXT_IP}", PASSWORD))
        self.assertEqual(c.calls, ["authorize", "get_status", "logout"])
        self.assertEqual(got, [{"mac": "AA-BB-CC-DD-EE-01", "ip": "192.168.0.170", "hostname": "tv",
                                "conn": "HOST_5G", "active": True}])


# ============================================================ FR-007 safety
class TestSafety(SuBase):
    def test_fr007_su_http_is_refusing_stub(self):
        self.assertIs(drivers.SU_HTTP, support._refusing_su_http)
        support.SU_HTTP_CALLS.clear()
        s = drivers.SU_HTTP()
        with self.assertRaises(support.UnexpectedExtenderRead):
            s.get(f"http://{EXT_IP}/", timeout=1)
        with self.assertRaises(support.UnexpectedExtenderRead):
            s.post(f"http://{EXT_IP}/?code=7&asyn=1", data="", timeout=1)
        self.assertEqual(support.SU_HTTP_CALLS, [("GET", f"http://{EXT_IP}/"),
                                                 ("POST", f"http://{EXT_IP}/?code=7&asyn=1")])
        support.SU_HTTP_CALLS.clear()

    def test_fr007_read_extender_clients_hook_still_refuses(self):
        with self.assertRaises(support.UnexpectedExtenderRead):
            netmon.read_extender_clients(EXT_IP, PASSWORD)


if __name__ == "__main__":
    unittest.main()
