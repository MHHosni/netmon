"""NetMon 3.14.2 (spec 014): Arabic right-to-left display fixes.

The dashboard's language core (between the `// i18n-core-start` and `// i18n-core-end` markers in dashboard.html:
the I18N dictionary, T() and the number/time formatters) is run under Node.js when it is installed, to check what
the page really shows in Arabic and that English is unchanged. Everything else is read from the source.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest

import support  # noqa: F401  (stubs: no hardware is reached)
import drivers

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARABIC = re.compile(r"[؀-ۿ]")
LATIN_WORD = re.compile(r"[A-Za-z]")
NODE = shutil.which("node")


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


def core(html):
    m = re.search(r"// i18n-core-start\n(.*?)// i18n-core-end", html, re.S)
    return m.group(1) if m else None


def run_core(html, lang, calls):
    """Evaluate JS expressions with the language core loaded; returns their results in order."""
    src = core(html)
    js = ("globalThis.document={documentElement:{dataset:{langPref:%s}}};\n" % json.dumps(lang) + src +
          "\nconst __out=[];\n" + "".join("try{__out.push(%s)}catch(e){__out.push('ERROR '+e.message)}\n" % c
                                         for c in calls) +
          "process.stdout.write(JSON.stringify(__out));\n")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "core.js")
        with open(p, "w", encoding="utf-8") as f:
            f.write(js)
        r = subprocess.run([NODE, p], capture_output=True, text=True, encoding="utf-8", timeout=60)
    if r.returncode:
        raise AssertionError("node failed: " + r.stderr[-800:])
    return json.loads(r.stdout)


def visible_literals(html):
    """Literal English strings the Analytics cards, empty states and canvas charts can show."""
    out = set()
    a = html.index("async function loadAnalytics")
    b = html.index("\n}\n", a)
    body = html[a:b]
    for m in re.finditer(r'card\("([^"]+)"', html):
        out.add(m.group(1))
    for m in re.finditer(r'card\("[^"]+",[^;]*?:"([a-z][^"]*)"\)', html):       # one-word notes ("average")
        out.add(m.group(1))
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', body):                      # every literal in loadAnalytics
        s = m.group(1)
        if LATIN_WORD.search(s) and " " in s or s in ("average", "now"):
            if not re.search(r"[{}<>=;()]|^[a-z-]+$|^/api", s):
                out.add(s)
    for m in re.finditer(r'class:"empty",text:"([^"]+)"', html):
        out.add(m.group(1))
    for m in re.finditer(r'(?:fillText|canvasMsg)\((?:\w+,)?"([^"]*[A-Za-z][^"]*)"', html):
        out.add(m.group(1))
    for m in re.finditer(r'\?"([^"]*[A-Za-z][^"]*)":"([^"]*[A-Za-z][^"]*)"[,)]', html[html.index("function setupCanvas"):]):
        if "…" in m.group(0) or "h ago" in m.group(0):
            out.update(m.groups())
    return sorted(s for s in out if s.strip() and s == s.strip())          # " ms" etc. are pieces of built text


class SourceChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read("dashboard.html")

    def test_core_markers(self):                                   # the core is one block the tests can run
        self.assertIsNotNone(core(self.html))

    def test_canvas_draws_left_to_right(self):                     # FR-004: axis labels stay inside the chart
        m = re.search(r"function setupCanvas\(c\)\{.*", self.html)
        self.assertIn('direction="ltr"', m.group(0))

    def test_canvas_messages_use_helper(self):                     # FR-004: messages right-aligned in Arabic
        self.assertIn("function canvasMsg(", self.html)
        for m in re.finditer(r'fillText\(([^;]*?)\)', self.html):
            arg = m.group(1)
            for word in ("Collecting", "Measuring", "No data", "Your router", "Router CPU and memory"):
                self.assertNotIn(word, arg, "use canvasMsg for: " + arg[:80])

    def test_banner_translates_warnings(self):                     # FR-005
        line = next(l for l in self.html.splitlines() if "Security warning about your router" in l and "notice(" in l)
        self.assertRegex(line, r"\.map\(\s*T\s*\)|T\(w\)|map\(w=>T\(w\)\)")
        self.assertIn('T("⚠ Security warning about your router:")', line)

    def test_server_text_dir_auto(self):                           # FR-006
        self.assertRegex(self.html, r'id="notice-msg"[^>]*dir="auto"|dir="auto"[^>]*id="notice-msg"')
        ev = re.search(r"function evRow\(e\)\{.*", self.html).group(0)
        self.assertIn('dir:"auto"', ev)

    def test_times_use_language(self):                             # FR-003: no PC-locale times left
        self.assertNotIn("toLocaleTimeString([]", self.html)
        self.assertNotIn("toLocaleDateString([]", self.html)


@unittest.skipUnless(NODE, "Node.js not installed")
class ArabicOutput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read("dashboard.html")
        if core(cls.html) is None:
            raise unittest.SkipTest("no i18n core markers yet (see SourceChecks.test_core_markers)")
        now = int(time.time())
        cls.calls = ["fdur(600)", "fdur(5)", "fdur(3*3600+20*60)", "fdur(3*86400)", "fdur(120)",
                     "fb(0)", "fb(1572864)", "fbps(1.5e6)", "fbps(100)", "ago(%d)" % (now - 600),
                     "fdt(%d)" % now, "fdt(%d)" % (now - 5 * 86400), "ftime(%d)" % now,
                     'T("44 ms")', 'T("95% under 46 ms")', 'T("average · peak 40%")',
                     'T("2 outages · "+fdur(300)+" down")', 'T("1 outage · "+fdur(60)+" down")',
                     'T("in 7 days")', 'T("7 days ago")', 'T("24 h ago")', 'T("12 min ago")',
                     'T("1 drop")', 'T("3 drops")', 'T("lowest · 2 drops in total")',
                     'T("Living room: 99.5% · 2 drops")', 'T("Living room: not checked")',
                     'T("40 dB")', 'T("now")', 'T("3×")', 'T("average")',
                     'T("44 ms · 100.0% up (24 h)")', 'T("upload · this PC "+fbps(30000))',
                     'T("9 known · 9 not trusted")', 'T("unknown maker · 7C-2A-CA-6A-0F-44")',
                     'T("DEMO · Router 192.168.0.1 · via TP-Link / Mercusys · updated "+ago(%d))' % (now - 30),
                     'T("NetMon version 3.14.2")', 'T("52.3 / 9.9 Mbps")', 'T("SNR 8.4 dB · up "+fdur(23))',
                     'T("· up 100.0% · 0 drops · 0 resyncs")', 'T("· CPU avg 15%, peak 19% · memory avg 54%, peak 54%")',
                     'T("CPU · memory · "+ago(%d))' % (now - 30), 'T("Main router")',
                     'T("9 online device(s) not marked trusted")']
        cls.ar = run_core(cls.html, "ar", cls.calls)
        cls.en = run_core(cls.html, "en", cls.calls)

    def test_arabic_has_no_english_units(self):                    # FR-002, FR-003
        for call, out in zip(self.calls, self.ar):
            with self.subTest(call=call):
                self.assertNotIn("ERROR", str(out))
                if call == 'T("3×")':
                    continue
                self.assertNotRegex(str(out), r"\b(?:AM|PM|ms|min|days?|h|s|B|KB|MB|GB|Mbps|kbps|bps|dB|ago|now|under|"
                                              r"peak|average|outages?|drops?|down|lowest|total|in|not checked|known|trusted|upload|this PC|since|"
                                              r"Router|via|updated|version|up|resyncs?|memory|avg|Main|maker|device)\b",
                                    "still English: %r" % out)

    def test_english_unchanged(self):                              # FR-007
        en = dict(zip(self.calls, self.en))
        self.assertEqual(en["fdur(600)"], "10 min")
        self.assertEqual(en["fdur(5)"], "5 s")
        self.assertEqual(en["fdur(3*3600+20*60)"], "3 h 20 min")
        self.assertEqual(en["fdur(3*86400)"], "3 days")
        self.assertEqual(en["fb(0)"], "0 B")
        self.assertEqual(en["fb(1572864)"], "1.5 MB")
        self.assertEqual(en["fbps(1.5e6)"], "12.0 Mbps")
        self.assertEqual(en['T("44 ms")'], "44 ms")
        self.assertEqual(en['T("95% under 46 ms")'], "95% under 46 ms")
        self.assertEqual(en['T("now")'], "now")
        self.assertIn("min ago", en[self.calls[9]])
        self.assertEqual(en['T("average")'], "average")
        self.assertEqual(en['T("44 ms · 100.0% up (24 h)")'], "44 ms · 100.0% up (24 h)")
        self.assertEqual(en['T("9 known · 9 not trusted")'], "9 known · 9 not trusted")
        self.assertEqual(en['T("Main router")'], "Main router")

    def test_non_matching_text_untouched(self):                    # patterns match whole strings only
        keep = ["Magdy_Maher", "B4-F5-8E-CC-70-4E", "5 apples", "Study-PC 2", "192.168.1.1", "Living room"]
        out = run_core(self.html, "ar", ["T(%s)" % json.dumps(k) for k in keep])
        self.assertEqual(out, keep)

    def test_visible_literals_translated(self):                    # FR-001
        lits = visible_literals(self.html)
        self.assertGreater(len(lits), 20)                         # guard the extractor itself
        for want in ("average", "Internet uptime", "Latency", "Internet used", "Busiest hour", "Router memory", "not reported",
                     "no outages", "on average", "most internet traffic", "in 24 h", "No data yet."):
            self.assertIn(want, lits)
        out = run_core(self.html, "ar", ["T(%s)" % json.dumps(s) for s in lits])
        missing = [s for s, t in zip(lits, out) if not ARABIC.search(t)]
        self.assertEqual(missing, [], "not translated to Arabic")

    def test_router_warnings_translated(self):                     # FR-005
        msgs = [m for _, m in drivers.KNOWN_VULNERABLE] + ["⚠ Security warning about your router:"]
        out = run_core(self.html, "ar", ["T(%s)" % json.dumps(m) for m in msgs])
        for m, t in zip(msgs, out):
            with self.subTest(msg=m[:30]):
                self.assertRegex(t, ARABIC)
                self.assertNotIn("Change the admin password", t)


if __name__ == "__main__":
    unittest.main()
