"""3.14.1: NetMon is published under the MIT licence; the licence ships in the release, the Setup and the
manifest, and SECURITY.md says how to report a security problem privately."""
import os
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


class LicenceTest(unittest.TestCase):
    def test_mit_licence(self):
        text = read("LICENSE")
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("Copyright (c) 2026 MHosni", text)
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', text)

    def test_shipped(self):
        self.assertIn("  LICENSE\n", read("MANIFEST.sha256"))
        self.assertIn('"LICENSE"', read("tools/make_release.py"))
        self.assertIn("LICENSE", read("installer/NetMon.iss"))

    def test_readme_names_it(self):
        self.assertIn("MIT", read("README.md"))

    def test_how_to_report(self):
        sec = read("SECURITY.md")
        self.assertIn("## Reporting a security problem", sec)
        self.assertIn("Private vulnerability reporting", sec)
        self.assertNotIn("@", sec.split("## Reporting a security problem")[1].split("\n## ")[0],
                         "no personal email address")


if __name__ == "__main__":
    unittest.main()
