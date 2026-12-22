"""3.14.0 credit, mini window, Arabic, fixes (specs/013-v3140-release, FR-001, FR-002, FR-009, FR-010).

CreditTest       FR-001: netmon.DEVELOPER, "Developed by MHosni" in the dashboard, the tray, README; /api/summary.
MiniWindowTest   FR-002: NetMon.pyw open_mini / "Mini window" / mini=1 in the fragment; the dashboard's mini card;
                 mini_on_top / mini_open_at_start in DEFAULT_CONFIG and Settings GET.
ArabicTest       FR-009: lang config and /api/prefs; I18N with dir="rtl"; every visible static string of
                 dashboard.html has an I18N.ar entry; netmon.t().
RadioNoteTest    FR-010 N26: "Radio of ... seen" once per radio MAC and IP, however often the radio drops out.
ClassificationTest FR-010: /api/family and /api/map are regular (not OPEN_GET / OPEN_POST / SENSITIVE); the router
                 card no longer says a fixed "Archer VR600".
"""
import json
import os
import re
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon
import netstore  # noqa: E402
dev = support.dev
KIT = support.CODE_DIR


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


ARABIC = re.compile(r"[؀-ۿ]")


# ------------------------------------------------------------------ FR-001
class CreditTest(support.DemoStateMixin, unittest.TestCase):
    def test_constant(self):
        self.assertEqual(getattr(netmon, "DEVELOPER", None), "MHosni")

    def test_dashboard(self):
        self.assertIn("Developed by MHosni", read("dashboard.html"))

    def test_tray(self):
        src = read("NetMon.pyw")
        self.assertIn("Developed by MHosni", src)
        self.assertRegex(src, r"MenuItem\([^)\n]*Developed by MHosni[^\n]*enabled\s*=\s*False",
                         "a disabled tray menu line")

    def test_readme(self):
        self.assertIn("Developed by MHosni", read("README.md"))

    def test_summary(self):
        status, s = support.get("/api/summary")
        self.assertEqual(status, 200)
        self.assertEqual(s.get("developer"), "MHosni")


# ------------------------------------------------------------------ FR-002
class MiniWindowTest(support.DemoStateMixin, unittest.TestCase):
    def test_pyw_open_mini(self):
        src = read("NetMon.pyw")
        self.assertRegex(src, r"\bdef open_mini\(")
        self.assertIn("Mini window", src)
        self.assertIn("NetMon mini", src)
        self.assertIn("&mini=1", src, "mini=1 is added to the #t= fragment")
        self.assertRegex(src, r"\b320\b")
        self.assertRegex(src, r"\b190\b")
        self.assertRegex(src, r"on_top\s*=")

    def test_mini_url_keeps_token_in_fragment(self):
        src = read("NetMon.pyw")
        self.assertNotRegex(src, r"\?mini=1|\?t=", "the token and mini flag stay in the fragment")

    def test_dashboard_mini_mode(self):
        html = read("dashboard.html")
        self.assertIn('id="mini"', html)
        self.assertRegex(html, r"""mini=1|\.get\(\s*['"]mini['"]\s*\)|['"]mini['"]\s*\)\s*===?\s*['"]1""",
                         "the dashboard reads mini=1 from the fragment")
        self.assertIn("location.hash", html)
        self.assertIn("Open NetMon", html)
        self.assertIn("/api/show", html, "the mini card's Open NetMon button POSTs /api/show")

    def test_default_config(self):
        self.assertIs(netstore.DEFAULT_CONFIG.get("mini_on_top"), True)
        self.assertIs(netstore.DEFAULT_CONFIG.get("mini_open_at_start"), False)

    def test_settings_get(self):
        status, s = support.get("/api/settings")
        self.assertEqual(status, 200, s)
        self.assertIs(s.get("mini_on_top"), True)
        self.assertIs(s.get("mini_open_at_start"), False)
        self.assertEqual(s.get("lang"), "en")


# ------------------------------------------------------------------ FR-009 helpers
class _Visible(HTMLParser):
    """Visible static strings of the page body: text nodes, placeholder and title values (not script/style)."""
    ATTRS = ("placeholder", "title")

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.body = False
        self.buf = []
        self.out = []

    def _flush(self):
        t = re.sub(r"\s+", " ", "".join(self.buf)).strip()
        self.buf = []
        if t and self.body and not self.skip:
            self.out.append(t)

    def handle_starttag(self, tag, attrs):
        self._flush()
        if tag == "body":
            self.body = True
        if tag in ("script", "style"):
            self.skip += 1
        elif self.body and not self.skip:
            for k, v in attrs:
                if k in self.ATTRS and v:
                    self.out.append(re.sub(r"\s+", " ", v).strip())

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        self._flush()
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if self.body and not self.skip:
            self.buf.append(data)


NOT_TEXT = {"NetMon", "MHosni", "admin"}     # product / developer names and the default router username


def visible_strings(html):
    p = _Visible()
    p.feed(html)
    p._flush()
    out = []
    for s in p.out:
        if not re.search(r"[A-Za-z]{2}", s):                   # symbols, numbers, IP addresses
            continue
        if s in NOT_TEXT or re.fullmatch(r"[A-Z0-9]{2,5}", s):  # acronyms such as IP, CPU, RAM, PIN, JSON
            continue
        if re.fullmatch(r"[\d.:/]+|https?://\S+", s):
            continue
        out.append(s)
    return sorted(set(out))


def _js_string(src, i):
    """Read a JS string literal starting at src[i] (a quote). Returns (value, index after it)."""
    q = src[i]
    j, out = i + 1, []
    while j < len(src):
        c = src[j]
        if c == "\\":
            n = src[j + 1]
            if n == "u":
                if src[j + 2] == "{":
                    k = src.index("}", j)
                    out.append(chr(int(src[j + 3:k], 16)))
                    j = k + 1
                    continue
                out.append(chr(int(src[j + 2:j + 6], 16)))
                j += 6
                continue
            out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(n, n))
            j += 2
            continue
        if c == q:
            return "".join(out), j + 1
        out.append(c)
        j += 1
    raise ValueError("unterminated string")


def i18n_ar_keys(html):
    """Keys of the I18N.ar object literal in the page script (keys are JS string literals)."""
    m = re.search(r"\bI18N\b", html)
    if not m:
        return None
    m2 = re.compile(r"""(?:\bar|["']ar["'])\s*:\s*\{""").search(html, m.end())
    if not m2:
        return None
    i, depth, keys = m2.end(), 1, set()
    while i < len(html) and depth:
        c = html[i]
        if c in "\"'`":
            val, j = _js_string(html, i)
            k = j
            while k < len(html) and html[k] in " \t\r\n":
                k += 1
            if depth == 1 and html[k:k + 1] == ":":
                keys.add(val)
            i = j
            continue
        if c == "/" and html[i + 1:i + 2] == "/":
            i = html.index("\n", i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    return keys


def forms(s):
    """The string as written, and without leading/trailing symbols ("⚙ Settings" -> "Settings", "Starting…")."""
    t = re.sub(r"^[^\w(\"']+|[^\w)\"'.!?%]+$", "", s, flags=re.U).strip()
    return {s, t, s.rstrip(":").strip(), t.rstrip(".").strip()}


# ------------------------------------------------------------------ FR-009
class ArabicTest(support.DemoStateMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read("dashboard.html")

    def test_default_lang(self):
        self.assertEqual(netstore.DEFAULT_CONFIG.get("lang"), "en")

    def test_prefs_lang(self):
        for lang in ("ar", "en"):
            with self.subTest(lang=lang):
                status, res = support.post("/api/prefs", {"lang": lang})
                self.assertEqual(status, 200, res)
                self.assertEqual(self.mon.cfg.get("lang"), lang)
                status, s = support.get("/api/settings")
                self.assertEqual(s.get("lang"), lang)

    def test_prefs_lang_refused(self):
        self.mon.cfg["lang"] = "en"
        for bad in ("fr", "AR", "", None, 1, ["ar"], "ar\n", "<script>"):
            with self.subTest(bad=bad):
                status, res = support.post("/api/prefs", {"lang": bad})
                self.assertEqual(status, 400, res)
                self.assertEqual(self.mon.cfg.get("lang"), "en")

    def test_prefs_theme_still_works(self):                   # regression: theme alone, as the dashboard sends it
        status, res = support.post("/api/prefs", {"theme": "dark"})
        self.assertEqual(status, 200, res)
        self.assertEqual(self.mon.cfg["theme"], "dark")

    def test_dashboard_has_i18n_and_rtl(self):
        self.assertRegex(self.html, r"\bI18N\b")
        self.assertRegex(self.html, r"""\bdir\b.{0,60}?['"]rtl['"]""", 'the page sets dir="rtl" for Arabic')
        self.assertRegex(self.html, r"""\blang\b.{0,60}?['"]ar['"]""")
        self.assertIn("Language / اللغة", self.html, 'Settings label "Language / اللغة"')

    def test_extractor_sanity(self):                          # guard the coverage test itself
        strings = visible_strings(self.html)
        for s in ("Overview", "Devices", "Settings", "Search name, IP, MAC, maker…"):
            self.assertTrue(any(s in forms(x) for x in strings), s)
        self.assertFalse([s for s in strings if "function" in s or "=>" in s], "script text leaked in")
        self.assertGreater(len(strings), 100)

    def test_every_static_string_translated(self):            # FR-009 coverage
        keys = i18n_ar_keys(self.html)
        self.assertIsNotNone(keys, "no I18N.ar object literal in dashboard.html")
        missing = [s for s in visible_strings(self.html) if not (forms(s) & keys)]
        self.assertEqual(missing, [], f"{len(missing)} visible strings have no I18N.ar entry:\n" + "\n".join(missing))

    def test_translations_are_arabic(self):
        keys = i18n_ar_keys(self.html)
        self.assertTrue(keys, "no I18N.ar entries")
        m = re.search(r"""(?:\bar|["']ar["'])\s*:\s*\{""", self.html[self.html.index("I18N"):])
        self.assertTrue(m)
        self.assertTrue(ARABIC.search(self.html[self.html.index("I18N"):][m.end():m.end() + 4000]))

    def test_t_function(self):                                # FR-009 notifications
        self.assertTrue(hasattr(netmon, "t"), "netmon.t is missing (FR-009)")
        ar = netmon.t("ar", "New device on your network")
        self.assertRegex(ar, ARABIC)
        for title in ("New device on your network", "Watched device offline"):
            self.assertEqual(netmon.t("en", title), title)
        self.assertEqual(netmon.t("ar", "Some text NetMon never sends 123"), "Some text NetMon never sends 123")
        self.assertEqual(netmon.t("xx", "New device on your network"), "New device on your network")
        self.assertEqual(netmon.t(None, "New device on your network"), "New device on your network")

    def test_notification_titles_translated(self):
        self.assertTrue(hasattr(netmon, "t"), "netmon.t is missing (FR-009)")
        for title in re.findall(r"self\.notify\(\s*\"([^\"{]+)\"\s*,", read("netmon.py")):
            with self.subTest(title=title):
                self.assertRegex(netmon.t("ar", title), ARABIC, f"no Arabic for the notification title {title!r}")


# ------------------------------------------------------------------ FR-010 N26
RE450 = "34-60-F9-5E-C4-82"
RADIO = "32-60-F9-5E-C4-82"
STEADY = "7C-E9-13-3D-11-A1"


class RadioNoteTest(unittest.TestCase):
    NODES = [{"mac": RE450, "model": "RE450", "name": "RE450 (C4:82)", "ip": "192.168.0.113"}]

    def setUp(self):
        self.mon = support.make_monitor(mesh_nodes=self.NODES)
        self.addCleanup(support.close_monitor, self.mon)
        self.mon.notify = lambda title, msg: None
        self.t0 = netmon.now()
        self.base = [dev(STEADY, "192.168.0.102", "laptop", "LAN"), dev(RE450, "192.168.0.113", conn="LAN")]
        self.poll([], 0)

    def poll(self, extra, k):
        self.mon._handle_devices(self.base + extra, None, None, self.t0 + 30 * k)

    def notes(self):
        return [e for e in self.mon.db.q("SELECT message FROM events WHERE kind='mesh'")
                if (e["message"] or "").startswith("Radio of")]

    def test_once_per_mac_and_ip(self):
        for k in range(1, 9):                                 # with an IP, without, with, without...
            ip = "192.168.0.111" if k % 2 else "0.0.0.0"
            self.poll([dev(RADIO, ip, "", "WIFI")], k)
        notes = self.notes()
        self.assertEqual(len(notes), 1, f"one 'Radio of' note per radio MAC and IP, got {notes}")
        self.assertIn("192.168.0.111", notes[0]["message"])

    def test_new_ip_gives_one_more(self):
        seq = ["192.168.0.111", "0.0.0.0", "192.168.0.111", "0.0.0.0", "192.168.0.141", "0.0.0.0", "192.168.0.141",
               "0.0.0.0", "192.168.0.111"]
        for k, ip in enumerate(seq, 1):
            self.poll([dev(RADIO, ip, "", "WIFI")], k)
        msgs = [n["message"] for n in self.notes()]
        self.assertEqual(len(msgs), 2, msgs)
        self.assertEqual(sum("192.168.0.141" in m for m in msgs), 1)

    def test_remembered_in_kv(self):
        self.poll([dev(RADIO, "192.168.0.111", "", "WIFI")], 1)
        self.assertTrue(self.mon.db.kv_get("radios_seen"), "kv radios_seen holds the radios already noted")


# ------------------------------------------------------------------ FR-010 classification
def _endpoint_sets():
    src = read("webapi.py")   # the handler moved to webapi.py (3.14.3)
    out = {}
    for name in ("OPEN_GET", "OPEN_POST", "SENSITIVE"):
        m = re.search(name + r"\s*=\s*\{([^}]*)\}", src)
        if not m:
            raise AssertionError(f"{name} not found in netmon.py")
        out[name] = set(re.findall(r"""["'](/api/[^"']+)["']""", m.group(1)))
    return out


class ClassificationTest(unittest.TestCase):
    def test_new_endpoints_regular(self):
        sets = _endpoint_sets()
        self.assertIn("/api/settings", sets["SENSITIVE"], "parser sanity")
        for path in ("/api/family", "/api/map"):
            for name, paths in sets.items():
                self.assertNotIn(path, paths, f"{path} must be regular, not {name}")
        src = read("webapi.py")
        for path in ("/api/family", "/api/map"):
            self.assertIn(f'"{path}"', src, f"{path} is not handled")

    def test_router_card_title_not_fixed(self):              # FR-010
        self.assertNotIn("Archer VR600 (main router)", read("dashboard.html"))


if __name__ == "__main__":
    unittest.main()
