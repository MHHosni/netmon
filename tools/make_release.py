"""Build helper for NetMon.exe, run by Build-EXE.bat inside the build environment.

  python make_release.py prepare        -> writes build/version_info.txt (Windows file version info)
  python make_release.py package        -> assembles release/NetMon-<ver>/, writes the SHA-256 manifest,
                                           the component list (SBOM) and the release zip + its fingerprint
  python make_release.py sign <file>... -> signs files when a certificate is configured (see signing_mode)
  python make_release.py hashlock       -> pins build.lock with SHA-256 hashes (pip --require-hashes)
  python make_release.py setup          -> builds release/NetMon-<ver>-Setup.exe with Inno Setup 6 or 7, if installed
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def version():
    with open(os.path.join(ROOT, "netmon.py"), encoding="utf-8") as f:
        return re.search(r'^VERSION = "(\d+\.\d+\.\d+)"', f.read(), re.M).group(1)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def prepare():
    v = version()
    nums = tuple(int(x) for x in v.split(".")) + (0,)
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={nums}, prodvers={nums}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'NetMon'),
      StringStruct('FileDescription', 'NetMon - home network monitor'),
      StringStruct('FileVersion', '{v}'),
      StringStruct('InternalName', 'NetMon'),
      StringStruct('LegalCopyright', 'Personal use'),
      StringStruct('OriginalFilename', 'NetMon.exe'),
      StringStruct('ProductName', 'NetMon'),
      StringStruct('ProductVersion', '{v}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    with open(os.path.join(ROOT, "build", "version_info.txt"), "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  Version {v}")


def package():
    v = version()
    dist = os.path.join(ROOT, "dist", "NetMon")
    exe = os.path.join(dist, "NetMon.exe")
    if not os.path.exists(exe):
        sys.exit("  dist\\NetMon\\NetMon.exe was not built.")
    rel_root = os.path.join(ROOT, "release")
    rel = os.path.join(rel_root, f"NetMon-{v}")
    if os.path.exists(rel):
        shutil.rmtree(rel)
    os.makedirs(rel)
    shutil.copytree(dist, os.path.join(rel, "NetMon"))
    tpl = os.path.join(ROOT, "release_files")
    for name in os.listdir(tpl):
        shutil.copy2(os.path.join(tpl, name), rel)
    for name in ("README.md", "SECURITY.md", "LICENSE"):
        shutil.copy2(os.path.join(ROOT, name), rel)

    # Software bill of materials: exactly which third-party components are inside NetMon.exe
    freeze = subprocess.run([sys.executable, "-m", "pip", "freeze", "--disable-pip-version-check"],
                            capture_output=True, text=True).stdout
    comps = [line for line in freeze.splitlines() if line and not line.lower().startswith(("pyinstaller", "cyclonedx"))]
    with open(os.path.join(rel, "components.txt"), "w", encoding="utf-8") as f:
        f.write(f"# Third-party components bundled in NetMon {v} (from the build environment)\n")
        f.write(f"# Python {sys.version.split()[0]}\n" + "\n".join(comps) + "\n")
    try:  # CycloneDX SBOM (industry-standard format), if the tool is available
        subprocess.run([sys.executable, "-m", "cyclonedx_py", "environment", "--of", "JSON",
                        "-o", os.path.join(rel, "sbom.cdx.json"), sys.executable],
                       check=True, capture_output=True, timeout=120)
    except Exception:
        pass

    # Integrity manifest for every file in the release (checked by Install.bat before installing)
    files = []
    for d, _, names in os.walk(rel):
        for n in names:
            p = os.path.join(d, n)
            r = os.path.relpath(p, rel).replace(os.sep, "/")
            if r != "MANIFEST.sha256":
                files.append(r)
    files.sort()
    with open(os.path.join(rel, "MANIFEST.sha256"), "w", encoding="utf-8") as f:
        f.write(f"# SHA-256 fingerprints of NetMon {v} release files\n")
        for r in files:
            f.write(f"{sha256(os.path.join(rel, r))}  {r}\n")

    zpath = os.path.join(rel_root, f"NetMon-{v}-win64.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for d, _, names in os.walk(rel):
            for n in sorted(names):
                p = os.path.join(d, n)
                z.write(p, os.path.join(f"NetMon-{v}", os.path.relpath(p, rel)))
    info = {"version": v, "zip": os.path.basename(zpath), "zip_sha256": sha256(zpath),
            "exe_sha256": sha256(os.path.join(rel, "NetMon", "NetMon.exe")), "files": len(files)}
    with open(os.path.join(rel_root, f"NetMon-{v}-win64.sha256.txt"), "w", encoding="utf-8") as f:
        f.write(f"{info['zip_sha256']}  {info['zip']}\n{info['exe_sha256']}  NetMon-{v}/NetMon/NetMon.exe\n")
    print(json.dumps(info, indent=2))


# ---------------- code signing and the Setup program (3.7.0)
TIMESTAMP_URL = "http://timestamp.digicert.com"   # RFC 3161; only the file's hash is sent


def _on_path(name, env):
    for d in (env.get("PATH") or "").split(os.pathsep):
        if d and os.path.isfile(os.path.join(d, name)):
            return os.path.join(d, name)
    return None


def find_signtool(env=os.environ):
    """signtool.exe on PATH, else the newest x64 one in the Windows SDK."""
    hit = _on_path("signtool.exe", env)
    if hit:
        return hit
    base = os.path.join(env.get("ProgramFiles(x86)") or r"C:\Program Files (x86)", "Windows Kits", "10", "bin")
    try:
        vers = [v for v in os.listdir(base) if re.fullmatch(r"\d+(\.\d+)*", v)]
    except OSError:
        return None
    for v in sorted(vers, key=lambda x: tuple(int(n) for n in x.split(".")), reverse=True):
        p = os.path.join(base, v, "x64", "signtool.exe")
        if os.path.isfile(p):
            return p
    return None


def find_iscc(env=os.environ):
    """Inno Setup 6 or 7's compiler: on PATH, else in Program Files, Program Files (x86) or a per-user install
    (version 7 before 6 in each place)."""
    hit = _on_path("ISCC.exe", env)
    if hit:
        return hit
    for base in (env.get("ProgramFiles"), env.get("ProgramFiles(x86)"),
                 os.path.join(env.get("LOCALAPPDATA") or "", "Programs") if env.get("LOCALAPPDATA") else None):
        if base:
            for ver in ("Inno Setup 7", "Inno Setup 6"):
                p = os.path.join(base, ver, "ISCC.exe")
                if os.path.isfile(p):
                    return p
    return None


def signing_mode(env=os.environ):
    """None (don't sign), a certificate in the user's store by thumbprint, or a PFX file.
    Raises ValueError for a thumbprint that isn't exactly 40 hex characters."""
    thumb = (env.get("NETMON_SIGN_THUMBPRINT") or "").strip()
    if thumb:
        if not re.fullmatch(r"[0-9A-Fa-f]{40}", thumb):
            raise ValueError("NETMON_SIGN_THUMBPRINT must be the certificate's 40-character thumbprint.")
        return {"kind": "store", "thumbprint": thumb.upper()}
    if env.get("NETMON_SIGN_PFX"):
        return {"kind": "pfx", "pfx": env["NETMON_SIGN_PFX"], "password": env.get("NETMON_SIGN_PASSWORD") or ""}
    return None


def _sign_args(mode):
    if mode["kind"] == "store":
        return ["/sha1", mode["thumbprint"], "/s", "My"]
    return ["/f", mode["pfx"], "/p", mode["password"]]


def sign_command(signtool, mode, path):
    return [signtool, "sign", "/fd", "SHA256", "/tr", TIMESTAMP_URL, "/td", "SHA256"] + _sign_args(mode) + [path]


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


CERT_WARN_DAYS = 60
RENEW_HINT = ("Run tools\\make_signing_cert.ps1 again to make a new one, then open a new window so the build sees "
              "the new NETMON_SIGN_THUMBPRINT.")


def _cert_end(thumb, run=_run, today=None):
    """(days left, end date) for the store certificate (days negative when expired), or (None, None) when it isn't in
    Cert:\\CurrentUser\\My. Reads the date only; never changes a certificate store."""
    r = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{thumb}' -ErrorAction Stop).NotAfter.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)"])
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", r.stdout or "")
    if r.returncode != 0 or not m:
        return None, None
    end = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return (end - (today or date.today())).days, end.isoformat()


def cert_days_left(thumb, run=_run, today=None):
    """Days until the store certificate expires (negative when expired), or None when it isn't there."""
    return _cert_end(thumb, run=run, today=today)[0]


def check_cert(mode, run=_run, today=None):
    """0 to go on (with a reminder when it expires within 60 days), 1 to stop. Store certificates only."""
    if not mode or mode["kind"] != "store":
        return 0
    days, end = _cert_end(mode["thumbprint"], run=run, today=today)
    if days is None:
        print(f"  The signing certificate {mode['thumbprint']} isn't in your certificate store. " + RENEW_HINT)
        return 1
    if days < 0:
        print(f"  The signing certificate expired on {end}. " + RENEW_HINT)
        return 1
    if days < CERT_WARN_DAYS:
        print(f"  Reminder: the signing certificate expires on {end} ({days} days). " + RENEW_HINT)
    return 0


def sign_files(paths, env=os.environ, run=_run, signtool="find", today=None):
    try:
        mode = signing_mode(env)
    except ValueError as e:
        print("  " + str(e))
        return 1
    if mode is None:
        print("  Skipped: no code-signing certificate configured (run tools\\make_signing_cert.ps1, see README).")
        return 0
    if check_cert(mode, run=run, today=today):
        return 1
    if signtool == "find":
        signtool = find_signtool(env)
    if not signtool:
        print("  signtool.exe was not found. Install the Windows SDK (Signing Tools), then build again.")
        return 1
    for p in paths:
        r = run(sign_command(signtool, mode, p))
        if r.returncode != 0:
            print(f"  Signing {os.path.basename(p)} failed:\n{r.stdout}{r.stderr}")
            return 1
        chk = run(["powershell", "-NoProfile", "-Command",
                   "(Get-AuthenticodeSignature -LiteralPath $args[0]).Status", p])
        print(f"  Signed {os.path.basename(p)}: signature {(chk.stdout or '').strip() or 'unknown'}")
    return 0


APP_MANIFEST = os.path.join(ROOT, "build", "setup", "app.sha256")


def write_app_manifest(src, out=APP_MANIFEST):
    """`<sha256> *<relative path>` for every file of the built program; the Setup checks the installed files
    against it (3.7.1). Written after signing, so NetMon.exe's line matches the signed file."""
    lines = []
    for base, _, files in os.walk(src):
        for name in files:
            full = os.path.join(base, name)
            h = hashlib.sha256()
            with open(full, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            lines.append(f"{h.hexdigest()} *{os.path.relpath(full, src)}")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="ascii", newline="\r\n") as f:
        f.write("\n".join(sorted(lines)) + "\n")
    return out


def iscc_command(iscc, ver, mode, signtool):
    cmd = [iscc, "/Qp", f"/DAppVersion={ver}", "/DSourceDir=" + os.path.join(ROOT, "dist", "NetMon"),
           "/DKitDir=" + ROOT, "/DAppManifest=" + APP_MANIFEST, "/O" + os.path.join(ROOT, "release")]
    if mode:
        st = " ".join(["$q" + signtool + "$q", "sign", "/fd", "SHA256", "/tr", TIMESTAMP_URL, "/td", "SHA256"]
                      + [("$q" + a + "$q" if " " in a else a) for a in _sign_args(mode)] + ["$f"])
        cmd += ["/DSIGN", "/Snetmon=" + st]
    return cmd + [os.path.join(ROOT, "installer", "NetMon.iss")]


def build_setup(env=os.environ, run=_run, iscc="find", signtool="find", today=None):
    """0 built, 1 failed, 2 Inno Setup isn't installed (Build-EXE.bat then offers to install it)."""
    if iscc == "find":
        iscc = find_iscc(env)
    if not iscc:
        print("  Skipped: Inno Setup 6 or 7 isn't installed (free from https://jrsoftware.org/isdl.php).")
        print("  The release folder with Install.bat still works.")
        return 2
    try:
        mode = signing_mode(env)
    except ValueError as e:
        print("  " + str(e))
        return 1
    if check_cert(mode, run=run, today=today):
        return 1
    if mode and signtool == "find":
        signtool = find_signtool(env)
    if mode and not signtool:
        print("  signtool.exe was not found. Install the Windows SDK (Signing Tools), then build again.")
        return 1
    r = run(iscc_command(iscc, version(), mode, signtool))
    if r.returncode != 0:
        print(f"  Building the setup failed:\n{r.stdout}{r.stderr}")
        return 1
    out = os.path.join(ROOT, "release", f"NetMon-{version()}-Setup.exe")
    print(f"  Setup: {out}" + (" (signed)" if mode else " (not signed)"))
    return 0


# ---------------- hash-checked build components (3.14.0)
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")


def parse_pins(text):
    """The name==version pins of a requirements/lock text; comments, blank lines, --hash options, -e and URL
    lines are ignored. Names keep their case as written."""
    pins = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("-") or "://" in line or " @ " in line:
            continue
        line = line.split()[0].split(";")[0].strip()
        m = _PIN.match(line)
        if m:
            pins.append((m.group(1), m.group(2)))
    return pins


def _norm_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def hash_lines(pins, files):
    """build.lock text: one `name==version --hash=sha256:<hex>` line per pin (every known hash of that pin).
    `files` maps "name==version" (any spelling of the name) to a list of sha256 hex digests."""
    known = {}
    for key, hashes in (files or {}).items():
        if isinstance(key, tuple):
            n, v = key
        elif "==" in key:
            n, _, v = key.partition("==")
        else:
            m = re.match(r"^(.+?)[_-](\d[^_-]*)$", key)
            if not m:
                continue
            n, v = m.group(1), m.group(2)
        known.setdefault((_norm_name(n), v), set()).update(hashes)
    known = {k: sorted(v) for k, v in known.items()}
    out = ["# NetMon build components, pinned with SHA-256 hashes (pip install --require-hashes)"]
    for name, ver in pins:
        hashes = known.get((_norm_name(name), ver)) or []
        if not hashes:
            raise ValueError(f"No downloaded file for {name}=={ver}")
        out.append(f"{name}=={ver} " + " ".join(f"--hash=sha256:{h}" for h in hashes))
    return "\n".join(out) + "\n"


def _dist_key(filename):
    """("name", "version") from a wheel or sdist file name."""
    base = os.path.basename(filename)
    if base.endswith(".whl"):
        parts = base[:-4].split("-")
        return _norm_name(parts[0]), parts[1]
    m = re.match(r"^(.+)-(\d[^-]*)\.(tar\.gz|zip|tar\.bz2)$", base)
    return (_norm_name(m.group(1)), m.group(2)) if m else (None, None)


def hashlock(py=sys.executable, run=None):
    """Pin the build environment's components with hashes: freeze it (pip excluded), download exactly those files
    and rewrite build.lock with their SHA-256 hashes. Build-EXE.bat then installs with --require-hashes."""
    run = run or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True))
    r = run([py, "-m", "pip", "freeze", "--all", "--disable-pip-version-check"])
    if r.returncode != 0:
        print("  Could not list the build components:\n" + r.stdout + r.stderr)
        return 1
    pins = [(n, v) for n, v in parse_pins(r.stdout) if _norm_name(n) != "pip"]
    wheels = os.path.join(ROOT, "build", "wheels")
    os.makedirs(wheels, exist_ok=True)
    req = os.path.join(ROOT, "build", "pins.txt")
    with open(req, "w", encoding="utf-8") as f:
        f.write("\n".join(f"{n}=={v}" for n, v in pins) + "\n")
    r = run([py, "-m", "pip", "download", "--disable-pip-version-check", "-q", "--no-deps", "--prefer-binary",
             "-r", req, "-d", wheels])
    if r.returncode != 0:
        print("  Downloading the components for their hashes failed:\n" + r.stdout + r.stderr)
        return 1
    files = {}
    for name in os.listdir(wheels):
        n, v = _dist_key(name)
        if n:
            files.setdefault(f"{n}=={v}", []).append(sha256(os.path.join(wheels, name)))
    try:
        text = hash_lines(pins, files)
    except ValueError as e:
        print("  " + str(e))
        return 1
    with open(os.path.join(ROOT, "build.lock"), "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  build.lock: {len(pins)} components pinned with SHA-256 hashes")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "sign":
        sys.exit(sign_files(sys.argv[2:]))
    if cmd == "hashlock":
        sys.exit(hashlock())
    if cmd == "setup":
        if find_iscc():
            write_app_manifest(os.path.join(ROOT, "dist", "NetMon"))
        sys.exit(build_setup())
    {"prepare": prepare, "package": package}[cmd]()
