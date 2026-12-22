"""3.10.1: the shipped sources and the tests must not contain the owner's personal data.

The removed names and MAC addresses are kept as SHA-256 prefixes in tests/personal_hashes.txt, which stays on this
PC and is never uploaded: short names and MAC addresses can be recovered from unsalted hashes by guessing (3.14.1,
found by detect-secrets). Without that file the test is skipped. Words and MAC addresses in each file are hashed and
compared.
"""
import hashlib
import os
import re
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HASH_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "personal_hashes.txt")


def _load_forbidden():
    if not os.path.exists(HASH_FILE):
        return set()
    with open(HASH_FILE, encoding="ascii") as f:
        return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}


FORBIDDEN = _load_forbidden()

WORD = re.compile(r"[A-Za-z]+")
MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5}\b")


def _h(s):
    return hashlib.sha256(s.encode()).hexdigest()[:24]


def shipped_files():
    out = []
    with open(os.path.join(KIT, "MANIFEST.sha256"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = line.split(None, 1)[1].lstrip("*")
            out.append(os.path.join(KIT, name))
    tests = os.path.join(KIT, "tests")
    out += [os.path.join(tests, n) for n in os.listdir(tests) if n.endswith(".py")]
    return out


@unittest.skipUnless(FORBIDDEN, "tests/personal_hashes.txt is kept only on the owner's PC")
class NoPersonalData(unittest.TestCase):
    def test_no_owner_names_or_macs(self):
        hits = []
        for path in shipped_files():
            if not path.endswith((".py", ".pyw", ".html", ".md", ".txt", ".bat", ".ps1", ".iss", ".spec", ".json")):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            for w in set(WORD.findall(text)):
                if _h(w.upper()) in FORBIDDEN:
                    hits.append((os.path.relpath(path, KIT), "word"))
            for m in set(MAC.findall(text)):
                if _h(m.upper().replace(":", "-")) in FORBIDDEN:
                    hits.append((os.path.relpath(path, KIT), "mac"))
        self.assertEqual(hits, [])

    def test_hashes_not_in_shipped_tests(self):
        for path in shipped_files():
            if path.endswith(".py"):
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
                self.assertFalse([h for h in FORBIDDEN if h in text], path)

    def test_hash_check_works(self):
        self.assertNotIn(_h("STUDY"), FORBIDDEN)
        self.assertGreaterEqual(len(FORBIDDEN), 15)


if __name__ == "__main__":
    unittest.main()
