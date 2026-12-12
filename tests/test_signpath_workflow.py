"""Spec 016: GitHub Actions build signed by SignPath Foundation. Read as text (no YAML library in the stdlib)."""
import os
import re
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(KIT, ".github", "workflows", "release.yml")


def read(*parts):
    with open(os.path.join(KIT, *parts), encoding="utf-8") as f:
        return f.read()


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wf = read(".github", "workflows", "release.yml") if os.path.exists(WF) else ""

    def test_exists(self):
        self.assertTrue(os.path.exists(WF))

    def test_triggers(self):                                         # FR-001
        self.assertRegex(self.wf, r"tags:\s*\[\s*[\"']v\*[\"']\s*\]")
        self.assertIn("workflow_dispatch:", self.wf)
        self.assertNotIn("pull_request_target", self.wf)

    def test_windows_runner(self):
        self.assertRegex(self.wf, r"runs-on:\s*windows-")

    def test_same_safety_steps_as_local_build(self):                 # FR-001
        for s in ("tools\\verify_package.py", "-m venv build\\venv", "--require-hashes", "--no-deps", "build.lock",
                  "-m unittest discover -s tests", "-m PyInstaller", "NetMon.spec", "--selftest",
                  "make_release.py prepare", "make_release.py package", "make_release.py setup"):
            self.assertIn(s, self.wf, s)

    def test_order_sign_exe_before_package_and_setup(self):         # FR-002
        i_exe = self.wf.index("artifact-configuration-slug: netmon-exe")
        i_pkg = self.wf.index("make_release.py package")
        i_setup = self.wf.index("make_release.py setup")
        i_sig2 = self.wf.index("artifact-configuration-slug: netmon-setup")
        self.assertLess(self.wf.index("--selftest"), i_exe)
        self.assertLess(i_exe, i_pkg)
        self.assertLess(i_pkg, i_setup)
        self.assertLess(i_setup, i_sig2)

    def test_signatures_checked(self):                               # FR-002
        self.assertGreaterEqual(self.wf.count("Get-AuthenticodeSignature"), 2)
        self.assertIn("'Valid'", self.wf)

    def test_signing_only_when_configured(self):                     # FR-003
        uses = [m.start() for m in re.finditer(r"uses: signpath/github-action-submit-signing-request@", self.wf)]
        self.assertEqual(len(uses), 2)
        for u in uses:
            block = self.wf[self.wf.rfind("- name:", 0, u):u]
            self.assertIn("if: env.SIGN == 'true'", block)
        self.assertIn("SIGN: ${{ vars.SIGNPATH_ORGANIZATION_ID != '' }}", self.wf)

    def test_draft_release_only_when_signed_from_tag(self):         # FR-004
        i = self.wf.index("gh release create")
        block = self.wf[self.wf.rfind("- name:", 0, i):i]
        self.assertIn("env.SIGN == 'true'", block)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", block)
        self.assertIn("--draft", self.wf[i:i + 300])

    def test_least_privilege(self):                                  # FR-005
        top = self.wf.split("jobs:")[0]
        self.assertRegex(top, r"permissions:\s*\n\s+contents:\s*read")
        self.assertIn("contents: write", self.wf.split("jobs:")[1])
        self.assertIn("actions: read", self.wf.split("jobs:")[1])
        self.assertIn("persist-credentials: false", self.wf)

    def test_actions_pinned_to_commits(self):                        # FR-005
        uses = re.findall(r"uses:\s*([^\s#]+)", self.wf)
        self.assertGreaterEqual(len(uses), 5)
        for u in uses:
            self.assertRegex(u, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", u)

    def test_token_only_from_secret(self):                           # FR-005
        self.assertIn("api-token: ${{ secrets.SIGNPATH_API_TOKEN }}", self.wf)
        self.assertEqual(self.wf.count("SIGNPATH_API_TOKEN"), 2)
        self.assertNotRegex(self.wf, r"(?i)echo[^\n]*secrets\.")


class PolicyAndDocs(unittest.TestCase):
    def test_policy(self):                                           # FR-006
        p = read("CODE_SIGNING_POLICY.md")
        plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", p)            # link text only
        self.assertIn("Free code signing provided by SignPath.io, certificate by SignPath Foundation", plain)
        self.assertIn("https://signpath.io", p)
        self.assertIn("https://signpath.org", p)
        for s in ("Committers and reviewers", "Approvers", "Privacy policy", "standards-oui.ieee.org", "1.1.1.1", "telemetry"):
            self.assertIn(s, p, s)

    def test_artifact_configurations(self):                          # FR-007
        exe = read("signpath", "artifact-configuration-exe.xml")
        setup = read("signpath", "artifact-configuration-setup.xml")
        for x in (exe, setup):
            self.assertIn('xmlns="http://signpath.io/artifact-configuration/v1"', x)
            self.assertIn("<authenticode-sign", x)
            self.assertIn("<zip-file>", x)
        self.assertIn('path="NetMon.exe"', exe)
        self.assertIn('path="NetMon-*-Setup.exe"', setup)

    def test_readme_and_security(self):                              # FR-007
        r, s = read("README.md"), read("SECURITY.md")
        self.assertIn("CODE_SIGNING_POLICY.md", r)
        self.assertIn("SignPath", r)
        self.assertIn("SignPath Foundation", s)
        self.assertIn("draft", s)


if __name__ == "__main__":
    unittest.main()
