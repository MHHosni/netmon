"""Spec 017 (3.14.3), updated in 3.15.0: the docs describe signing as it really is, and the repository keeps no binaries.

Text checks only; nothing is built or signed.
"""
import os
import re
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(KIT, name), encoding="utf-8") as f:
        return f.read()


def flat(text):
    """Markdown without link targets, emphasis or line breaks, for phrase checks."""
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = text.replace("**", "").replace("`", "")
    return re.sub(r"\s+", " ", text)


# 3.15.0: SignPath Foundation turned NetMon down, so the docs may not promise SignPath signing any more.
PROMISES = [r"once signpath foundation approves", r"trusted code signing is on its way", r"signpath[^.]*not active yet",
            r"code_signing_policy\.md"]


class SigningWording(unittest.TestCase):
    def test_docs_no_longer_promise_signpath(self):
        for name in ("SECURITY.md", "README.md"):
            text = flat(read(name)).lower()
            for rx in PROMISES:
                self.assertIsNone(re.search(rx, text), f"{name} still says: {rx}")

    def test_signpath_files_removed(self):
        self.assertFalse(os.path.exists(os.path.join(KIT, "CODE_SIGNING_POLICY.md")))
        self.assertFalse(os.path.exists(os.path.join(KIT, "signpath")))

    def test_docs_say_published_files_are_self_signed_and_how_to_check(self):
        for name in ("SECURITY.md", "README.md"):
            text = flat(read(name)).lower()
            self.assertIn("self-signed", text, name)
            self.assertIn("sha256sums.txt", text, name)

    def test_readme_states_signing_at_the_top(self):
        top = flat("\n".join(read("README.md").splitlines()[:15])).lower()
        self.assertIn("self-signed", top)
        self.assertIn("unknown publisher", top)
        self.assertIn("sha256sums.txt", top)

    def test_personal_certificate_described_as_own_pc_only(self):
        text = flat(read("SECURITY.md")).lower()
        self.assertRegex(text, r"personal certificate[^.]*(own pc|this pc)")


class ReadmePicture(unittest.TestCase):
    def test_every_readme_picture_is_shipped(self):
        names = re.findall(r"!\[[^\]]+\]\(([^)]+)\)", read("README.md"))
        self.assertIn("docs/netmon-ad.png", names)
        for n in names:
            self.assertTrue(os.path.isfile(os.path.join(KIT, n)), n)
            self.assertIn("  " + n, read("MANIFEST.sha256"))

    def test_smartscreen_note_is_at_the_top(self):
        top = flat(" ".join(l.lstrip("> ") for l in read("README.md").splitlines()[:15]))
        self.assertIn("More info → Run anyway", top)


class NoBinariesInRepository(unittest.TestCase):
    def test_gitignore_lists_download_folder(self):
        lines = [l.strip() for l in read(".gitignore").splitlines()]
        self.assertIn("download/", lines)
        self.assertIn("tests/personal_hashes.txt", lines)   # still never published

    def test_readme_points_downloads_to_releases(self):
        text = flat(read("README.md"))
        self.assertIn("github.com/MHHosni/netmon/releases", text)
        self.assertNotRegex(text, r"\bdownload/NetMon-")


if __name__ == "__main__":
    unittest.main()
