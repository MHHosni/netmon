"""3.15.0: the GitHub Actions workflow only builds and tests NetMon (SignPath Foundation turned the project down,
so nothing is signed there and no release is made). Read as text (no YAML library in the stdlib)."""
import os
import re
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(KIT, ".github", "workflows", "release.yml")


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(WF, encoding="utf-8") as f:
            cls.wf = f.read()

    def test_triggers(self):
        self.assertRegex(self.wf, r"tags:\s*\[\s*[\"']v\*[\"']\s*\]")
        self.assertIn("workflow_dispatch:", self.wf)
        self.assertNotIn("pull_request_target", self.wf)

    def test_windows_runner(self):
        self.assertRegex(self.wf, r"runs-on:\s*windows-")

    def test_same_safety_steps_as_local_build(self):
        for s in ("tools\\verify_package.py", "-m venv build\\venv", "--require-hashes", "--no-deps", "build.lock",
                  "-m unittest discover -s tests", "-m PyInstaller", "NetMon.spec", "--selftest",
                  "make_release.py prepare", "make_release.py package", "make_release.py setup"):
            self.assertIn(s, self.wf, s)

    def test_no_signpath_and_no_release(self):
        self.assertNotRegex(self.wf.lower(), r"signpath")
        self.assertNotIn("gh release", self.wf)
        self.assertNotIn("secrets.", self.wf)

    def test_read_only(self):
        self.assertRegex(self.wf, r"permissions:\s*\n\s+contents:\s*read")
        self.assertNotIn("contents: write", self.wf)
        self.assertIn("persist-credentials: false", self.wf)

    def test_actions_pinned_to_commits(self):
        uses = re.findall(r"uses:\s*([^\s#]+)", self.wf)
        self.assertGreaterEqual(len(uses), 3)
        for u in uses:
            self.assertRegex(u, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", u)

    def test_files_kept_as_unsigned_artifact(self):
        self.assertIn("UNSIGNED", self.wf)
        self.assertIn("SHA256SUMS.txt", self.wf)


if __name__ == "__main__":
    unittest.main()
