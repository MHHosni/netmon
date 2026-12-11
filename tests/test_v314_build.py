"""3.14.0 build changes (specs/013-v3140-release, FR-003, FR-004, FR-005). Nothing here runs pip, ISCC, PyInstaller
or the app: helpers are called with text and fake folders, the scripts are checked as text.

HashLockTest    FR-003: parse_pins and hash_lines in tools/make_release.py; Build-EXE.bat uses --require-hashes and
                runs hashlock.
FindIsccTest    FR-004: find_iscc looks on PATH, then Inno Setup 7 before 6 under ProgramFiles, ProgramFiles(x86) and
                %LOCALAPPDATA%\\Programs; None when absent; messages say "Inno Setup 6 or 7".
SmallerBuildTest FR-005: NetMon.spec excludes; NetMon.pyw --selftest; the build runs the built exe with --selftest.
"""
import ast
import hashlib
import importlib.util
import os
import re
import tempfile
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_make_release():
    spec = importlib.util.spec_from_file_location("make_release_v314", os.path.join(KIT, "tools", "make_release.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mr = load_make_release()


def need(name):
    if not hasattr(mr, name):
        raise AssertionError(f"make_release.{name} is missing (FR-003)")
    return getattr(mr, name)


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8", errors="replace") as f:
        return f.read()


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


LOCK = """# Pinned by the first build
aiohappyeyeballs==2.7.1

Requests==2.32.3
keyring==25.6.0 --hash=sha256:%s \\
    --hash=sha256:%s
    --hash=sha256:%s
-e git+https://github.com/example/thing.git#egg=thing
https://example.com/pkg-1.0-py3-none-any.whl
pkg2 @ https://example.com/pkg2-2.0.tar.gz
--index-url https://pypi.org/simple
pywebview==5.3.2
  # indented comment
PyInstaller==6.11.1
""" % (h("a"), h("b"), h("c"))
PINS = [("aiohappyeyeballs", "2.7.1"), ("Requests", "2.32.3"), ("keyring", "25.6.0"), ("pywebview", "5.3.2"),
        ("PyInstaller", "6.11.1")]


class HashLockTest(unittest.TestCase):
    def test_parse_pins(self):                                # FR-003
        self.assertTrue(hasattr(mr, "parse_pins"), "make_release.parse_pins is missing (FR-003)")
        self.assertEqual([tuple(p) for p in mr.parse_pins(LOCK)], PINS)

    def test_parse_pins_empty(self):
        self.assertEqual(list(need("parse_pins")("")), [])
        self.assertEqual(list(mr.parse_pins("# only a comment\n\n")), [])

    def test_parse_pins_crlf(self):                            # build.lock is written on Windows
        self.assertEqual([tuple(p) for p in need("parse_pins")(LOCK.replace("\n", "\r\n"))], PINS)

    def files(self, pins):
        """Hashes per pin under every plausible key spelling (the spec says {name_version: [...]})."""
        out, want = {}, {}
        for i, (name, ver) in enumerate(pins):
            hs = [h(f"{name}-{ver}-{j}") for j in range(1 + i % 3)]      # 1, 2 or 3 files per pin
            want[(name, ver)] = hs
            for key in (f"{name}=={ver}", f"{name}_{ver}", f"{name}-{ver}", (name, ver)):
                out[key] = list(hs)
        return out, want

    def logical_lines(self, text):
        text = re.sub(r"\\\r?\n", " ", text)
        return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    def test_hash_lines_format(self):                         # FR-003: name==version --hash=sha256:<hex> ...
        self.assertTrue(hasattr(mr, "hash_lines"), "make_release.hash_lines is missing (FR-003)")
        files, want = self.files(PINS)
        out = mr.hash_lines(PINS, files)
        self.assertIsInstance(out, str)
        lines = self.logical_lines(out)
        self.assertEqual(len(lines), len(PINS), out)
        for (name, ver), line in zip(PINS, lines):
            with self.subTest(pin=name):
                m = re.fullmatch(re.escape(f"{name}=={ver}") + r"((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
                self.assertTrue(m, f"bad line: {line!r}")
                got = re.findall(r"--hash=sha256:([0-9a-f]{64})", m.group(1))
                self.assertEqual(sorted(got), sorted(want[(name, ver)]))

    def test_round_trip(self):                                 # a hashed lock is read back to the same pins
        files, _ = self.files(PINS)
        need("parse_pins"), need("hash_lines")
        self.assertEqual([tuple(p) for p in mr.parse_pins(mr.hash_lines(PINS, files))], PINS)

    def test_build_uses_require_hashes(self):                 # FR-003
        b = read("Build-EXE.bat")
        self.assertIn("--require-hashes", b)
        self.assertIn("--hash=", b, "the build must look for --hash= in build.lock")
        self.assertRegex(b, r"--require-hashes[^\r\n]*--no-deps|--no-deps[^\r\n]*--require-hashes")
        self.assertRegex(b, r'make_release\.py"?\s+hashlock')

    def test_make_release_has_hashlock_command(self):
        src = read(os.path.join("tools", "make_release.py"))
        self.assertIn('"hashlock"', src)
        self.assertIn("--no-deps", src)
        self.assertIn("build", src)
        self.assertRegex(src, r"wheels")


class FindIsccTest(unittest.TestCase):                        # FR-004
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="netmon-iscc-")
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.pf, self.pf86, self.local, self.bin = (os.path.join(d, x) for x in ("pf", "pf86", "local", "bin"))
        for p in (self.pf, self.pf86, self.local, self.bin):
            os.makedirs(p)
        self.env = {"PATH": "", "ProgramFiles": self.pf, "ProgramFiles(x86)": self.pf86, "LOCALAPPDATA": self.local}

    def put(self, base, ver=None):
        folder = os.path.join(base, f"Inno Setup {ver}") if ver else base
        os.makedirs(folder, exist_ok=True)
        p = os.path.join(folder, "ISCC.exe")
        open(p, "w").close()
        return p

    def test_none_when_absent(self):
        self.assertIsNone(mr.find_iscc(self.env))

    def test_inno7_in_each_place(self):
        for base in ("pf", "pf86", "local"):
            with self.subTest(base=base):
                root = {"pf": self.pf, "pf86": self.pf86, "local": os.path.join(self.local, "Programs")}[base]
                p = self.put(root, 7)
                self.assertEqual(mr.find_iscc(self.env), p)
                os.remove(p)

    def test_inno6_in_program_files(self):                    # 64-bit ProgramFiles is new in 3.14.0
        p = self.put(self.pf, 6)
        self.assertEqual(mr.find_iscc(self.env), p)

    def test_7_before_6(self):
        for root in (self.pf, self.pf86, os.path.join(self.local, "Programs")):
            with self.subTest(root=root):
                p6 = self.put(root, 6)
                p7 = self.put(root, 7)
                self.assertEqual(mr.find_iscc(self.env), p7)
                os.remove(p6)
                os.remove(p7)

    def test_path_first(self):
        self.put(self.pf, 7)
        self.put(self.pf86, 6)
        p = self.put(self.bin)
        env = dict(self.env, PATH=self.bin)
        self.assertEqual(mr.find_iscc(env), p)

    def test_messages_mention_6_or_7(self):
        text = read("Build-EXE.bat") + read(os.path.join("tools", "make_release.py"))
        self.assertIn("Inno Setup 6 or 7", text)


def spec_excludes():
    m = re.search(r"excludes\s*=\s*(\[.*?\])", read("NetMon.spec"), re.S)
    if not m:
        raise AssertionError("no excludes=[...] in NetMon.spec")
    return ast.literal_eval(m.group(1))


class SmallerBuildTest(unittest.TestCase):                    # FR-005
    def test_spec_excludes(self):
        ex = set(spec_excludes())
        want = {"tkinter", "unittest", "pydoc", "test", "lib2to3", "idlelib", "chardet",
                "PIL._avif", "PIL._webp", "PIL._imagingft", "PIL._imagingcms", "PIL._imagingmath"}
        self.assertEqual(sorted(want - ex), [], "missing from NetMon.spec excludes")

    def test_spec_keeps_what_the_app_needs(self):
        ex = set(spec_excludes())
        for need in ("PIL", "PIL.Image", "PIL.ImageDraw", "sqlite3", "ssl", "charset_normalizer", "Crypto",
                     "Crypto.Cipher", "keyring", "webview", "pystray", "requests", "json", "email", "http"):
            self.assertNotIn(need, ex, f"{need} is needed at run time")

    def test_pyw_selftest(self):
        src = read("NetMon.pyw")
        self.assertIn('"--selftest"', src)
        self.assertIn("selftest ok", src)
        for mod in ("Crypto", "PKCS1_v1_5", "RSA", "AES", "keyring", "webview", "pystray", "ImageDraw", "sqlite3",
                    "ssl", "tplinkrouterc6u", "asusrouter", "librouteros", "huawei_lte_api"):
            self.assertIn(mod, src, f"--selftest should import {mod}")

    def test_selftest_runs_before_the_app_starts(self):       # must never start the real app or open a port
        src = read("NetMon.pyw")
        i = src.find('"--selftest"')
        j = src.find("start_core(")
        self.assertGreater(i, -1)
        self.assertGreater(j, -1)
        self.assertLess(i, j, "--selftest must be handled before start_core is called")

    def test_build_runs_selftest(self):
        b = read("Build-EXE.bat")
        self.assertRegex(b, r"NetMon\.exe\"?\s+--selftest", "the build must run the built exe with --selftest")
        tail = b[b.index("--selftest"):]
        self.assertRegex(tail[:600], r"(?i)errorlevel|\|\|", "the build must stop when the selftest fails")


if __name__ == "__main__":
    unittest.main()
