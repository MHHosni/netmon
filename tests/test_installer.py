"""Setup installer and code signing (3.7.0). Nothing here signs a file, runs Inno Setup, installs anything or
touches a certificate store: tool lookups use fake folders and every command goes to a recording runner."""
import importlib.util
import os
import re
import sys
import tempfile
import unittest

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_make_release():
    spec = importlib.util.spec_from_file_location("make_release", os.path.join(KIT, "tools", "make_release.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mr = load_make_release()


def read(rel):
    with open(os.path.join(KIT, rel), encoding="utf-8") as f:
        return f.read()


THUMB = "0123456789ABCDEF0123456789abcdef01234567"


class Runner:
    """Records commands instead of running them; returns the given exit codes in turn."""

    def __init__(self, *codes, out=""):
        self.calls, self.codes, self.out, self.cert_calls = [], list(codes), out, []

    def __call__(self, cmd, **kw):
        if any("Cert:" in str(a) for a in cmd):         # 3.7.1 expiry check: a certificate valid for years
            self.cert_calls.append(cmd)
            return type("R", (), {"returncode": 0, "stdout": "2099-01-01", "stderr": ""})()
        self.calls.append(cmd)
        code = self.codes.pop(0) if self.codes else 0
        return type("R", (), {"returncode": code, "stdout": self.out, "stderr": ""})()


class FindToolsTest(unittest.TestCase):
    def test_signtool_on_path_wins(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "signtool.exe")
            open(p, "w").close()
            self.assertEqual(mr.find_signtool({"PATH": d, "ProgramFiles(x86)": d}), p)

    def test_signtool_newest_sdk_x64(self):
        with tempfile.TemporaryDirectory() as d:
            for ver in ("10.0.19041.0", "10.0.26100.0", "10.0.22621.0"):
                for arch in ("x64", "x86", "arm64"):
                    os.makedirs(os.path.join(d, "Windows Kits", "10", "bin", ver, arch))
                    open(os.path.join(d, "Windows Kits", "10", "bin", ver, arch, "signtool.exe"), "w").close()
            got = mr.find_signtool({"PATH": "", "ProgramFiles(x86)": d})
            self.assertEqual(got, os.path.join(d, "Windows Kits", "10", "bin", "10.0.26100.0", "x64", "signtool.exe"))

    def test_signtool_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(mr.find_signtool({"PATH": "", "ProgramFiles(x86)": d}))

    def test_iscc_locations(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(mr.find_iscc({"PATH": "", "ProgramFiles(x86)": d, "LOCALAPPDATA": d}))
            local = os.path.join(d, "Programs", "Inno Setup 6")
            os.makedirs(local)
            open(os.path.join(local, "ISCC.exe"), "w").close()
            self.assertEqual(mr.find_iscc({"PATH": "", "ProgramFiles(x86)": d, "LOCALAPPDATA": d}),
                             os.path.join(local, "ISCC.exe"))
            pf = os.path.join(d, "Inno Setup 6")
            os.makedirs(pf)
            open(os.path.join(pf, "ISCC.exe"), "w").close()
            self.assertEqual(mr.find_iscc({"PATH": "", "ProgramFiles(x86)": d, "LOCALAPPDATA": d}),
                             os.path.join(pf, "ISCC.exe"))
            onpath = os.path.join(d, "bin")
            os.makedirs(onpath)
            open(os.path.join(onpath, "ISCC.exe"), "w").close()
            self.assertEqual(mr.find_iscc({"PATH": onpath, "ProgramFiles(x86)": d, "LOCALAPPDATA": d}),
                             os.path.join(onpath, "ISCC.exe"))


class SigningModeTest(unittest.TestCase):
    def test_modes(self):
        self.assertEqual(mr.signing_mode({}), None)
        self.assertEqual(mr.signing_mode({"NETMON_SIGN_THUMBPRINT": " " + THUMB + " "}),
                         {"kind": "store", "thumbprint": THUMB.upper()})
        self.assertEqual(mr.signing_mode({"NETMON_SIGN_PFX": "C:\\k.pfx", "NETMON_SIGN_PASSWORD": "pw"}),
                         {"kind": "pfx", "pfx": "C:\\k.pfx", "password": "pw"})

    def test_thumbprint_preferred_over_pfx(self):
        m = mr.signing_mode({"NETMON_SIGN_THUMBPRINT": THUMB, "NETMON_SIGN_PFX": "C:\\k.pfx"})
        self.assertEqual(m["kind"], "store")

    def test_malformed_thumbprint_refused(self):
        for bad in ("abc", THUMB + "0", THUMB[:-1] + "g", THUMB[:20] + " & calc", "x" * 40):
            with self.assertRaises(ValueError, msg=bad):
                mr.signing_mode({"NETMON_SIGN_THUMBPRINT": bad})

    def test_sign_command_store(self):
        cmd = mr.sign_command("C:\\st\\signtool.exe", {"kind": "store", "thumbprint": THUMB.upper()}, "C:\\a b\\NetMon.exe")
        self.assertEqual(cmd[:2], ["C:\\st\\signtool.exe", "sign"])
        for a, b in (("/fd", "SHA256"), ("/td", "SHA256"), ("/sha1", THUMB.upper()), ("/s", "My")):
            self.assertEqual(cmd[cmd.index(a) + 1], b)
        self.assertTrue(cmd[cmd.index("/tr") + 1].startswith("http://timestamp."))
        self.assertEqual(cmd[-1], "C:\\a b\\NetMon.exe")
        self.assertNotIn("/f", cmd)

    def test_sign_command_pfx(self):
        cmd = mr.sign_command("st", {"kind": "pfx", "pfx": "k.pfx", "password": "pw"}, "x.exe")
        self.assertEqual(cmd[cmd.index("/f") + 1], "k.pfx")
        self.assertEqual(cmd[cmd.index("/p") + 1], "pw")
        self.assertIn("/tr", cmd)


class SignCommandTest(unittest.TestCase):
    def test_skipped_without_configuration(self):
        run = Runner()
        self.assertEqual(mr.sign_files(["x.exe"], env={}, run=run, signtool="st"), 0)
        self.assertEqual(run.calls, [])

    def test_signs_then_checks_each_file(self):
        run = Runner(0, 0, 0, 0, out="Valid")
        code = mr.sign_files(["a.exe", "b.exe"], env={"NETMON_SIGN_THUMBPRINT": THUMB}, run=run, signtool="st")
        self.assertEqual(code, 0)
        signs = [c for c in run.calls if c[:2] == ["st", "sign"]]
        self.assertEqual([c[-1] for c in signs], ["a.exe", "b.exe"])
        checks = [c for c in run.calls if "Get-AuthenticodeSignature" in " ".join(c)]
        self.assertEqual(len(checks), 2)

    def test_failure_stops(self):
        run = Runner(1)
        self.assertEqual(mr.sign_files(["a.exe", "b.exe"], env={"NETMON_SIGN_THUMBPRINT": THUMB}, run=run,
                                       signtool="st"), 1)
        self.assertEqual(len(run.calls), 1)

    def test_no_signtool_with_configuration_fails(self):
        self.assertEqual(mr.sign_files(["a.exe"], env={"NETMON_SIGN_THUMBPRINT": THUMB}, run=Runner(),
                                       signtool=None), 1)

    def test_malformed_thumbprint_runs_nothing(self):
        run = Runner()
        self.assertEqual(mr.sign_files(["a.exe"], env={"NETMON_SIGN_THUMBPRINT": "nope"}, run=run, signtool="st"), 1)
        self.assertEqual(run.calls, [])


class SetupCommandTest(unittest.TestCase):
    def test_iscc_command_unsigned(self):
        cmd = mr.iscc_command("C:\\Inno\\ISCC.exe", "3.7.0", None, None)
        self.assertEqual(cmd[0], "C:\\Inno\\ISCC.exe")
        self.assertIn("/DAppVersion=3.7.0", cmd)
        self.assertIn("/DSourceDir=" + os.path.join(mr.ROOT, "dist", "NetMon"), cmd)
        self.assertIn("/O" + os.path.join(mr.ROOT, "release"), cmd)
        self.assertEqual(cmd[-1], os.path.join(mr.ROOT, "installer", "NetMon.iss"))
        self.assertFalse([a for a in cmd if a.startswith(("/S", "/DSIGN"))])

    def test_iscc_command_signed(self):
        cmd = mr.iscc_command("ISCC.exe", "3.7.0", {"kind": "store", "thumbprint": THUMB.upper()}, "C:\\st\\signtool.exe")
        self.assertIn("/DSIGN", cmd)
        s = [a for a in cmd if a.startswith("/Snetmon=")]
        self.assertEqual(len(s), 1)
        self.assertIn("$qC:\\st\\signtool.exe$q sign", s[0])
        self.assertIn("/sha1 " + THUMB.upper(), s[0])
        self.assertTrue(s[0].endswith("$f"))

    def test_setup_without_inno_returns_2(self):
        # 3.7.1: a distinct code so Build-EXE.bat can offer to install Inno Setup (not a build failure)
        run = Runner()
        self.assertEqual(mr.build_setup(env={}, run=run, iscc=None, signtool=None), 2)
        self.assertEqual(run.calls, [])

    def test_setup_runs_iscc_and_reports_failure(self):
        run = Runner(0)
        self.assertEqual(mr.build_setup(env={}, run=run, iscc="ISCC.exe", signtool=None), 0)
        self.assertEqual(run.calls[0][0], "ISCC.exe")
        self.assertEqual(mr.build_setup(env={}, run=Runner(2), iscc="ISCC.exe", signtool=None), 1)

    def test_setup_signing_configured_but_no_signtool_fails(self):
        self.assertEqual(mr.build_setup(env={"NETMON_SIGN_THUMBPRINT": THUMB}, run=Runner(), iscc="ISCC.exe",
                                        signtool=None), 1)


class InnoScriptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iss = read(os.path.join("installer", "NetMon.iss"))

    def setting(self, key):
        m = re.search(rf"^{key}=(.*)$", self.iss, re.M)
        return m and m.group(1).strip()

    def test_per_user_fixed_folder(self):
        self.assertEqual(self.setting("PrivilegesRequired"), "lowest")
        self.assertEqual(self.setting("DefaultDirName"), r"{localappdata}\NetMon\app")
        self.assertEqual(self.setting("DisableDirPage"), "yes")
        self.assertIsNone(self.setting("PrivilegesRequiredOverridesAllowed"))

    def test_apps_entry(self):
        self.assertRegex(self.setting("AppId"), r"^\{\{[0-9A-F-]{36}\}$")
        self.assertEqual(self.setting("AppVersion"), "{#AppVersion}")
        for k in ("AppName", "AppPublisher", "UninstallDisplayIcon", "OutputBaseFilename"):
            self.assertTrue(self.setting(k), k)
        self.assertIn("Setup", self.setting("OutputBaseFilename"))

    def test_signing_only_when_defined(self):
        block = re.search(r"#ifdef SIGN(.*?)#endif", self.iss, re.S)
        self.assertTrue(block)
        self.assertIn("SignTool=netmon", block.group(1))
        self.assertIn("SignedUninstaller=yes", block.group(1))
        self.assertEqual(self.iss.count("SignTool="), 1)

    def test_shortcuts_and_tasks(self):
        self.assertIn("{userprograms}", self.iss)
        self.assertRegex(self.iss, r'Name: "desktopicon";')
        self.assertRegex(self.iss, r'Name: "startup";')
        self.assertIn("{userdesktop}", self.iss)
        self.assertIn("{userstartup}", self.iss)          # only to delete the old shortcut (3.7.1)
        self.assertRegex(self.iss, r"(?m)^Filename: \"\{app\}\\NetMon\.exe\".*postinstall")

    def test_clean_replacement_keeps_data(self):
        sec = re.search(r"\[InstallDelete\](.*?)\n\[", self.iss, re.S).group(1)
        self.assertIn(r"{app}\*", sec)
        self.assertIn("venv", sec)
        self.assertNotRegex(sec, r"(?i)NetMon\\data|\\data\b")

    def test_refuses_while_running(self):
        self.assertIn("InitializeSetup", self.iss)
        self.assertIn("InitializeUninstall", self.iss)
        self.assertIn("8765", self.iss)

    def test_uninstall_forgets_secrets_and_asks_about_history(self):
        self.assertRegex(self.iss, r"\[UninstallRun\][^\[]*--forget-secrets")
        self.assertIn("usPostUninstall", self.iss)
        self.assertIn("UninstallSilent", self.iss)
        self.assertIn("MB_DEFBUTTON2", self.iss)        # "No" (keep history) is the default


class CertScriptsTest(unittest.TestCase):
    def test_make_cert(self):
        s = read(os.path.join("tools", "make_signing_cert.ps1"))
        self.assertIn("CodeSigningCert", s)
        self.assertIn("NonExportable", s)
        self.assertIn(r"Cert:\CurrentUser\My", s)
        self.assertNotIn("LocalMachine", s)
        self.assertNotIn("Export-PfxCertificate", s)
        for store in ("Root", "TrustedPublisher"):
            self.assertIn(store, s)
        self.assertIn("NETMON_SIGN_THUMBPRINT", s)

    def test_remove_cert(self):
        s = read(os.path.join("tools", "remove_signing_cert.ps1"))
        self.assertNotIn("LocalMachine", s)
        for store in ("My", "Root", "TrustedPublisher"):
            self.assertIn(rf"Cert:\CurrentUser\{store}", s)
        self.assertIn("NETMON_SIGN_THUMBPRINT", s)


class PackagingTest(unittest.TestCase):
    def test_new_files_in_manifest(self):
        names = {line.split(None, 1)[1].strip() for line in read("MANIFEST.sha256").splitlines()
                 if line.strip() and not line.startswith("#")}
        for f in ("installer/NetMon.iss", "tools/make_signing_cert.ps1", "tools/remove_signing_cert.ps1"):
            self.assertIn(f, names)

    def test_build_uses_helper(self):
        b = read("Build-EXE.bat")
        self.assertRegex(b, r"make_release\.py\" sign ")
        self.assertRegex(b, r"make_release\.py\" setup")
        self.assertNotIn("NETMON_SIGN_PASSWORD%", b)   # the password is read by the helper, not put on a command line here


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------ 3.7.1
class captured:
    def __enter__(self):
        import io
        self.old, sys.stdout = sys.stdout, io.StringIO()
        return sys.stdout

    def __exit__(self, *a):
        sys.stdout = self.old


class CmdRunner:
    """Answers by command: the certificate date query gets `cert`, everything else exit 0."""

    def __init__(self, cert="", cert_code=0):
        self.calls, self.cert, self.cert_code = [], cert, cert_code

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if any("Cert:" in str(a) for a in cmd):
            return type("R", (), {"returncode": self.cert_code, "stdout": self.cert, "stderr": ""})()
        return type("R", (), {"returncode": 0, "stdout": "Valid", "stderr": ""})()

    def signed(self):
        return [c for c in self.calls if c[0].endswith("signtool.exe")]


class CertExpiryTest(unittest.TestCase):
    TODAY = __import__("datetime").date(2026, 12, 2)
    ENV = {"NETMON_SIGN_THUMBPRINT": THUMB}
    ST = "C:\\st\\signtool.exe"

    def test_days_left(self):
        run = CmdRunner(cert="2027-01-01\n")
        self.assertEqual(mr.cert_days_left(THUMB.upper(), run=run, today=self.TODAY), 30)
        q = " ".join(run.calls[0])
        self.assertIn("Cert:\\CurrentUser\\My\\" + THUMB.upper(), q)
        self.assertNotIn("LocalMachine", q)

    def test_missing_certificate(self):
        self.assertIsNone(mr.cert_days_left(THUMB, run=CmdRunner(cert="", cert_code=1), today=self.TODAY))

    def test_reminder_under_60_days_still_signs(self):
        run = CmdRunner(cert="2027-01-01")
        with captured() as out:
            self.assertEqual(mr.sign_files(["a.exe"], env=self.ENV, run=run, signtool=self.ST, today=self.TODAY), 0)
        self.assertEqual(len(run.signed()), 1)
        self.assertIn("2027-01-01", out.getvalue())
        self.assertIn("make_signing_cert.ps1", out.getvalue())

    def test_no_reminder_when_far_away(self):
        with captured() as out:
            mr.sign_files(["a.exe"], env=self.ENV, run=CmdRunner(cert="2031-01-01"), signtool=self.ST, today=self.TODAY)
        self.assertNotIn("expires", out.getvalue())

    def test_expired_or_missing_stops_before_signing(self):
        for run in (CmdRunner(cert="2026-11-30"), CmdRunner(cert="", cert_code=1)):
            with captured() as out:
                self.assertEqual(mr.sign_files(["a.exe"], env=self.ENV, run=run, signtool=self.ST, today=self.TODAY), 1)
            self.assertEqual(run.signed(), [])
            self.assertIn("make_signing_cert.ps1", out.getvalue())

    def test_setup_checks_too(self):
        run = CmdRunner(cert="2026-11-30")
        with captured():
            self.assertEqual(mr.build_setup(env=self.ENV, run=run, iscc="ISCC.exe", signtool=self.ST,
                                            today=self.TODAY), 1)
        self.assertFalse(any(c[0] == "ISCC.exe" for c in run.calls))

    def test_pfx_has_no_store_check(self):
        run = CmdRunner()
        with captured():
            mr.sign_files(["a.exe"], env={"NETMON_SIGN_PFX": "c.pfx"}, run=run, signtool=self.ST, today=self.TODAY)
        self.assertFalse(any("Cert:" in " ".join(c) for c in run.calls))


class AppManifestTest(unittest.TestCase):
    def test_lists_every_file_with_sha256(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "NetMon")
            os.makedirs(os.path.join(src, "_internal", "x"))
            files = {"NetMon.exe": b"exe", os.path.join("_internal", "x", "a.dll"): b"dll"}
            for rel, data in files.items():
                with open(os.path.join(src, rel), "wb") as f:
                    f.write(data)
            out = os.path.join(d, "out", "app.sha256")
            mr.write_app_manifest(src, out)
            with open(out, encoding="ascii") as f:
                lines = f.read().splitlines()
        want = sorted(f"{hashlib.sha256(v).hexdigest()} *{k}" for k, v in files.items())
        self.assertEqual(sorted(lines), want)
        self.assertTrue(all("/" not in ln for ln in lines))

    def test_iscc_passes_manifest(self):
        cmd = mr.iscc_command("ISCC.exe", "3.7.1", None, None)
        m = [a for a in cmd if a.startswith("/DAppManifest=")]
        self.assertEqual(len(m), 1)
        self.assertTrue(m[0].endswith("app.sha256"))


class InnoScript371Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iss = read(os.path.join("installer", "NetMon.iss"))

    def test_startup_uses_the_run_entry(self):
        reg = re.search(r"\[Registry\](.*?)(\n\[|\Z)", self.iss, re.S)
        self.assertTrue(reg, "no [Registry] section")
        r = reg.group(1)
        self.assertIn("Root: HKCU", r)
        self.assertIn("Software\\Microsoft\\Windows\\CurrentVersion\\Run", r)
        self.assertIn('ValueName: "NetMon"', r)
        self.assertIn('"""{app}\\NetMon.exe"""', r)
        self.assertIn("uninsdeletevalue", r)
        self.assertIn("Tasks: startup", r)
        self.assertNotRegex(self.iss, r'(?m)^Name: "\{userstartup\}')
        self.assertNotIn("HKLM", self.iss)

    def test_post_install_check(self):
        self.assertIn("ssPostInstall", self.iss)
        self.assertIn("GetSHA256OfFile", self.iss)
        self.assertIn("app.sha256", self.iss)
        self.assertRegex(self.iss, r'Source: "\{#AppManifest\}"; DestDir: "\{app\}"')
        sig = re.findall(r"#ifdef SIGN(.*?)#endif", self.iss, re.S)
        self.assertTrue(any("Get-AuthenticodeSignature" in b for b in sig))


class BuildBat371Test(unittest.TestCase):
    def test_offers_winget_when_inno_missing(self):
        with open(os.path.join(KIT, "Build-EXE.bat"), "rb") as f:
            raw = f.read()
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), "Build-EXE.bat must keep CRLF line endings")
        b = raw.decode("ascii")
        self.assertIn("where winget", b)
        self.assertIn("winget install --id JRSoftware.InnoSetup -e", b)
        self.assertRegex(b, r"(?i)choice /c YN /t 30 /d N")
        tail = b[b.index('make_release.py" setup'):]
        self.assertLess(tail.index("errorlevel 2"), tail.index("errorlevel 1"),
                        "errorlevel 2 (no Inno Setup) must be checked before errorlevel 1")
        self.assertGreaterEqual(b.count('make_release.py" setup'), 2, "retries the Setup after installing")
