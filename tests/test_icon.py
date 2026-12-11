"""The app icon (glass radar, chosen 11 Dec): every icon file is present and in step with the others."""
import os
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name, mode="r"):
    with open(os.path.join(KIT, name), mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


class IconTest(unittest.TestCase):
    def test_ico_has_every_windows_size(self):
        from PIL import Image
        sizes = set(Image.open(os.path.join(KIT, "netmon.ico")).info["sizes"])
        self.assertTrue({(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)} <= sizes, sizes)

    def test_pngs(self):
        from PIL import Image
        for name, size in (("logo.png", (256, 256)), ("tray.png", (64, 64))):
            im = Image.open(os.path.join(KIT, name))
            self.assertEqual(im.size, size, name)
            self.assertEqual(im.mode, "RGBA", name)
            self.assertEqual(im.getpixel((0, 0))[3], 0, f"{name} has transparent corners")

    def test_same_design_everywhere(self):
        svg, html = read("logo.svg"), read("dashboard.html")
        for colour in ("#10B981", "#2563EB"):          # the glass radar's green-to-blue background
            self.assertIn(colour, svg)
            self.assertIn(colour, html[html.index('class="logo"'):html.index("</svg>", html.index('class="logo"'))])
        self.assertIn("A88 88", svg, "radar sweep")

    def test_icon_files_shipped(self):
        spec = read("NetMon.spec")
        for name in ("tray.png", "netmon.ico", "logo.png", "logo.svg"):
            self.assertIn(name, spec)
        self.assertIn("netmon.ico", read("installer/NetMon.iss"))


if __name__ == "__main__":
    unittest.main()
