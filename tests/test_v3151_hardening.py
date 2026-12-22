"""NetMon 3.15.1 hardening (SAST follow-up): Windows tools are run by their full System32 path, never by a short
name that Windows would first look for in NetMon's own folder or the current folder. Written before the code.
Nothing here runs ping, arp, netsh or PowerShell: every runner is a fake that only records the command."""
import ntpath
import os
import re
import subprocess
import unittest
from unittest import mock

import support
import drivers
import netprobe

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIN = os.name == "nt"


def system_dir():
    import ctypes
    buf = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    return buf.value


class Recorder:
    def __init__(self, stdout="", returncode=0):
        self.calls, self.stdout, self.returncode = [], stdout, returncode

    def __call__(self, args, **kw):
        self.calls.append((list(args), kw))
        return subprocess.CompletedProcess(args, self.returncode, self.stdout, "" if isinstance(self.stdout, str) else b"")


@unittest.skipUnless(WIN, "Windows tools")
class SysExe(unittest.TestCase):
    def check(self, path, *tail):
        self.assertTrue(ntpath.isabs(path), path)
        self.assertEqual(ntpath.normcase(path), ntpath.normcase(ntpath.join(system_dir(), *tail)))
        self.assertTrue(os.path.isfile(path), path)

    def test_known_tools_are_full_system_paths(self):
        for name in ("ping", "arp", "netsh"):
            self.check(netprobe.sys_exe(name), name + ".exe")
        self.check(netprobe.sys_exe("powershell"), "WindowsPowerShell", "v1.0", "powershell.exe")

    def test_does_not_trust_systemroot_variable(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\Users\Public\evil", "windir": r"C:\Users\Public\evil"}):
            self.check(netprobe.sys_exe("ping"), "ping.exe")

    def test_unknown_tool_refused(self):
        with self.assertRaises(ValueError):
            netprobe.sys_exe("calc")
        with self.assertRaises(ValueError):
            netprobe.sys_exe(r"..\ping")


@unittest.skipUnless(WIN, "Windows tools")
class CallersUseFullPaths(unittest.TestCase):
    def tearDown(self):
        netprobe.PING_RUNNER = support._fake_ping if hasattr(support, "_fake_ping") else netprobe.PING_RUNNER
        netprobe.WIFI_RUNNER = support._fake_wifi_runner

    def test_ping(self):
        saved = netprobe.PING_RUNNER
        rec = Recorder("Reply from 192.168.0.201: bytes=32 time=4ms TTL=64")
        netprobe.PING_RUNNER = rec
        try:
            netprobe.ping_extender("192.168.0.201")
        finally:
            netprobe.PING_RUNNER = saved
        self.assertEqual(rec.calls[0][0][0], netprobe.sys_exe("ping"))
        self.assertEqual(rec.calls[0][0][-1], "192.168.0.201")

    def test_netsh_scan_and_interface(self):
        rec = Recorder(b"")
        netprobe.WIFI_RUNNER = rec
        netprobe.run_wifi_scan()
        netprobe.run_pc_wifi()
        self.assertEqual([c[0] for c in rec.calls],
                         [[netprobe.sys_exe("netsh"), "wlan", "show", "networks", "mode=bssid"],
                          [netprobe.sys_exe("netsh"), "wlan", "show", "interfaces"]])

    def test_arp_uses_full_path_and_never_tries_ip_on_windows(self):
        rec = Recorder("", returncode=1)          # arp "fails": the Linux fallback must not run on Windows
        with mock.patch("subprocess.run", rec):
            support.REAL["arp_table"]()
        self.assertEqual([c[0] for c in rec.calls], [[netprobe.sys_exe("arp"), "-a"]])

    def test_dns_cache_powershell_full_path(self):
        rec = Recorder("[]")
        with mock.patch("subprocess.run", rec):
            netprobe.read_dns_cache()
        args = rec.calls[0][0]
        self.assertEqual(args[0], netprobe.sys_exe("powershell"))
        self.assertIn("-NoProfile", args)


class SourceRule(unittest.TestCase):
    def test_no_short_name_commands_in_shipped_code(self):
        bad = re.compile(r'\[\s*"(ping|arp|netsh|powershell|cmd|ipconfig|route)"')
        for name in ("netprobe.py", "netmon.py", "drivers.py", "wifiscan.py", "webapi.py", "netstore.py", "NetMon.pyw"):
            src = open(os.path.join(KIT, name), encoding="utf-8").read()
            if name == "wifiscan.py":   # the argument lists live here; netprobe adds the full path
                continue
            self.assertIsNone(bad.search(src), f"{name}: {bad.search(src) and bad.search(src).group(0)}")

    def test_security_doc(self):
        s = open(os.path.join(KIT, "SECURITY.md"), encoding="utf-8").read().lower()
        self.assertIn("full path", s)
        self.assertIn("system32", s)


if __name__ == "__main__":
    unittest.main()
