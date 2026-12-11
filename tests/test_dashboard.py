"""Static checks on dashboard.html for R1/R2 (the UI can confirm an address and shows it) and the
'data as text' rule (constitution IV) the new UI must keep."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

netmon = support.netmon


class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(netmon.DASHBOARD_PATH, encoding="utf-8") as f:
            cls.html = f.read()

    def test_ui_confirms_extender_address(self):
        self.assertIn("/api/mesh_ip", self.html, "R1: no way to confirm an extender address in the UI")
        self.assertIn("confirmed_ip", self.html, "R1: the UI doesn't use the confirmed address")

    def test_extender_health_texts(self):
        for text in ("Set address first to check its health", "not reported by this router",
                     "/api/mesh_health", "s-nmeshh", "s-mdrop", "mesh_health"):
            self.assertIn(text, self.html, text)

    def test_extender_health_per_extender_lines_and_last_answer(self):
        # FR-018: one Analytics line per extender, "not checked" when it has no address; FR-016: last answer shown
        self.assertIn("not checked", self.html)
        self.assertRegex(self.html, r"for\s*\(const m of a\.mesh_health\)")
        self.assertIn("last answer ", self.html)

    def test_no_duplicate_ids_or_top_level_names(self):
        # a repeated element id or top-level let/const/function stops the whole dashboard script from running
        ids = re.findall(r'\bid="([^"]+)"', self.html)
        self.assertEqual(sorted({i for i in ids if ids.count(i) > 1}), [])
        names = re.findall(r"^(?:let|const|async function|function)\s+([A-Za-z_$][\w$]*)", self.html, re.M)
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

    def test_innerhtml_only_cleared(self):
        for m in re.finditer(r"innerHTML\s*(\+?=)\s*([^;,)]*)", self.html):
            self.assertEqual(m.group(1), "=", m.group(0))
            self.assertIn(m.group(2).strip(), ('""', "''"), m.group(0))

    def test_no_inline_handlers_or_eval(self):
        self.assertIsNone(re.search(r"<[^>]+\son[a-z]+\s*=", self.html), "inline event handler")
        self.assertNotRegex(self.html, r"\beval\s*\(|new Function\s*\(")
        for tag in re.findall(r"<script\b[^>]*>", self.html):
            self.assertIn('nonce="__NONCE__"', tag, tag)
            self.assertNotIn("src=", tag, tag)


if __name__ == "__main__":
    unittest.main()
