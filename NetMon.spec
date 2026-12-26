# PyInstaller build recipe for NetMon.exe (used by Build-EXE.bat).
# Security-relevant choices:
#   * one-folder build (not one-file): nothing is unpacked to %TEMP% at each start, so there's no temp folder
#     another program could tamper with, and the installed files can be locked down and fingerprinted
#   * no UPX compression (packed executables are harder to inspect and trigger antivirus false positives)
#   * windowed, no console; tracebacks are not shown in pop-ups (no internal details leaked)
#   * Windows version information embedded (file Properties > Details)
# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules, copy_metadata

hidden = []
for pkg in ("tplinkrouterc6u", "asusrouter", "librouteros", "huawei_lte_api", "keyring.backends", "win32ctypes"):
    try:
        hidden += collect_submodules(pkg)      # imported dynamically, so PyInstaller can't see them
    except Exception:
        pass
hidden += ["pystray._win32", "drivers", "wifiscan", "netstore", "netprobe", "presence", "webapi", "insights", "localnet"]

datas = [("dashboard.html", "."), ("tray.png", "."), ("netmon.ico", "."), ("logo.png", "."), ("logo.svg", ".")]
try:
    datas += copy_metadata("keyring")          # keyring finds its Windows backend through package metadata
except Exception:
    pass

a = Analysis(
    ["NetMon.pyw"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    # Smaller build (3.14.0): parts NetMon never uses. Build-EXE.bat runs the built exe with --selftest afterwards.
    excludes=["tkinter", "unittest", "pydoc", "test", "lib2to3", "idlelib", "chardet", "_zstd", "compression.zstd",
              "PIL._avif", "PIL.AvifImagePlugin", "PIL._webp", "PIL.WebPImagePlugin", "PIL._imagingft",
              "PIL._imagingcms", "PIL.ImageCms", "PIL._imagingmath", "PIL.ImageMath",
              "PIL.ImageQt", "PIL.ImageTk", "PIL.SpiderImagePlugin"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetMon",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=True,
    icon="netmon.ico",
    version="build/version_info.txt",
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="NetMon")
