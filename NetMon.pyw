"""
NetMon desktop app: opens the dashboard in its own window, keeps running in the system tray,
and shows Windows notifications for new devices and internet outages.
Closing the window hides it to the tray; use the tray icon > Quit to exit.
"""
import os
import sys
import threading
import traceback
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netmon  # noqa: E402
import netstore  # noqa: E402  (settings and secrets, split from netmon in 3.14.3)

ICON_PATH = os.path.join(netmon.APP_DIR, "netmon.ico")


TRAY_PNG = os.path.join(netmon.APP_DIR, "tray.png")


def make_icon_image():
    from PIL import Image, ImageDraw
    if os.path.exists(TRAY_PNG):
        try:
            return Image.open(TRAY_PNG).convert("RGBA")
        except Exception:
            pass
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))   # glass radar (3.14.x), used only if tray.png is missing
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, 63, 63), radius=14, fill=(24, 132, 190, 255))
    d.ellipse((9, 9, 55, 55), outline=(255, 255, 255, 160), width=4)
    d.line((32, 32, 52, 20), fill=(255, 255, 255, 255), width=6)
    d.ellipse((15, 35, 25, 45), fill=(255, 255, 255, 255))
    d.ellipse((26, 26, 38, 38), fill=(255, 255, 255, 255))
    return img


def ensure_icon_file():
    try:
        if not os.path.exists(ICON_PATH):
            make_icon_image().save(ICON_PATH, sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
    except Exception:
        pass


# Everything the built program loads at run time (3.14.0). Build-EXE.bat starts the built NetMon.exe with --selftest,
# so a part the smaller build left out stops the build instead of failing on the user's PC.
SELFTEST_MODULES = ["netmon", "netstore", "netprobe", "presence", "webapi", "insights", "localnet", "drivers", "wifiscan", "sqlite3", "ssl", "json", "http.server", "urllib.request",
                    "requests", "charset_normalizer", "keyring", "keyring.backends.Windows", "psutil", "webview",
                    "pystray", "PIL.Image", "PIL.ImageDraw", "PIL.PngImagePlugin", "PIL.IcoImagePlugin",
                    "Crypto.Cipher.AES", "Crypto.Cipher.PKCS1_v1_5", "Crypto.PublicKey.RSA", "Crypto.Hash.SHA256",
                    "Cryptodome.Cipher.AES", "tplinkrouterc6u", "asusrouter", "librouteros", "huawei_lte_api"]


def selftest():
    """Import every module NetMon needs; 0 when all load, 1 at the first failure. Starts nothing."""
    import importlib
    for name in SELFTEST_MODULES:
        try:
            importlib.import_module(name)
        except Exception as e:
            _say(f"selftest failed: {name}: {type(e).__name__}: {e}")
            return 1
    _say("selftest ok")
    return 0


def _say(text):
    try:
        print(text, flush=True)
    except Exception:
        pass


def windows_uses_light_theme():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 1
    except Exception:
        return False


def webview2_ready():
    """True when this PC has what NetMon's window needs: .NET Framework 4.6.2 and the WebView2 runtime. Without
    them pywebview falls back to Internet Explorer's engine, which shows an empty window (3.17.0)."""
    try:
        import winreg

        def value(root, path, name):
            try:
                with winreg.OpenKey(root, path) as k:
                    return winreg.QueryValueEx(k, name)[0]
            except OSError:
                return None
        if int(value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release") or 0) < 394802:
            return False
        client = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        for root, path in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node" + "\\" + client),
                           (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + client),
                           (winreg.HKEY_CURRENT_USER, "SOFTWARE\\" + client)):
            if int((str(value(root, path, "pv") or "0").split(".")[0]) or 0) >= 86:
                return True
        return False
    except Exception:
        return True      # can't tell: try the window


def main():
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if "--make-icon" in sys.argv:
        ensure_icon_file()
        return
    if "--migrate-from" in sys.argv:
        src = sys.argv[sys.argv.index("--migrate-from") + 1]
        moved = netmon.migrate_from(src)
        print("Moved your NetMon data: " + (", ".join(moved) if moved else "nothing to move"))
        return
    if "--probe" in sys.argv:
        netmon.probe_to_file()
        return
    if "--version" in sys.argv:
        print(netmon.VERSION)
        return
    if "--forget-secrets" in sys.argv:
        netmon.forget_secrets()
        print("Removed NetMon's saved passwords and PIN from Windows Credential Manager.")
        return
    demo = "--demo" in sys.argv
    url, monitor, already_running = netmon.start_core(demo=demo)

    if already_running:
        # NetMon is already running in the tray: ask it to show its window, then exit.
        # (This second copy never gets the session token.)
        netmon.ask_running_instance_to_show(int(url.rsplit(":", 1)[1]))
        return

    try:
        import webview
    except Exception:
        webview = None
    if webview is not None and not webview2_ready():
        webview = None
        netmon.log("WebView2 is missing on this PC: NetMon opens in the browser")

    ensure_icon_file()
    state = {"window": None, "tray": None, "quitting": False, "mini": None, "started": False}

    def open_mini(icon=None, item=None):
        """The mini window (3.14.0): a small always-on-top NetMon card. The token stays in the URL fragment."""
        if state["mini"] is not None:
            try:
                state["mini"].show()
                state["mini"].restore()
                return
            except Exception:
                state["mini"] = None
        if webview is None or not state["started"]:
            return
        try:
            mini = webview.create_window("NetMon mini", url + "&mini=1", width=320, height=190, resizable=True,
                                         on_top=monitor.cfg.get("mini_on_top", True) is not False,
                                         min_size=(260, 150))

            def gone():
                state["mini"] = None
            mini.events.closed += gone
            state["mini"] = mini
        except Exception:
            netmon.log("Mini window failed:\n" + traceback.format_exc())

    # ---- tray icon + notifications
    try:
        import pystray

        def show(icon=None, item=None):
            w = state["window"]
            if w is not None:
                try:
                    w.show()
                    w.restore()
                except Exception:
                    pass
            else:
                webbrowser.open(url)

        def quit_app(icon=None, item=None):
            state["quitting"] = True
            monitor.stop.set()
            monitor.wake.set()
            try:
                state["tray"].stop()
            except Exception:
                pass
            if state["window"] is not None:
                try:
                    state["window"].destroy()
                except Exception:
                    pass
            else:
                os._exit(0)

        tray = pystray.Icon("NetMon", make_icon_image(), f"NetMon {netmon.VERSION} - Home Network",
                            menu=pystray.Menu(pystray.MenuItem("Open NetMon", show, default=True),
                                              pystray.MenuItem("Mini window", open_mini),
                                              pystray.MenuItem(f"Version {netmon.VERSION}", None, enabled=False),
                                              pystray.MenuItem("Developed by MHosni", None, enabled=False),
                                              pystray.MenuItem("Quit", quit_app)))
        state["tray"] = tray

        def notify(title, msg):
            try:
                tray.notify(netmon.t(monitor.cfg.get("lang", "en"), msg), netmon.t(monitor.cfg.get("lang", "en"), title))
            except Exception:
                pass
        monitor.notify = notify
        tray.run_detached()
    except Exception:
        netmon.log("Tray icon unavailable:\n" + traceback.format_exc())

    def bring_to_front():
        w = state["window"]
        if w is not None:
            try:
                w.show()
                w.restore()
            except Exception:
                pass
        else:
            webbrowser.open(url)
    monitor.on_show = bring_to_front

    # ---- main window
    def use_browser():
        """No window on this PC: the dashboard opens in the browser; tray > Quit exits."""
        state["window"] = None
        webbrowser.open(url)
        monitor.notify("NetMon opened in your browser", "For its own window, install Microsoft Edge WebView2 Runtime.")
        threading.Event().wait()

    if webview is None:
        return use_browser()

    theme = monitor.cfg.get("theme", "system")
    if theme == "system":
        theme = "light" if windows_uses_light_theme() else "dark"
    window = webview.create_window(f"NetMon {netmon.VERSION} - Home Network", url, width=1320, height=880, min_size=(900, 600),
                                   background_color="#F4F6F9" if theme == "light" else "#0F1419")
    state["window"] = window

    def on_closing():
        if state["quitting"] or state["tray"] is None:
            return True
        window.hide()  # keep monitoring in the tray
        try:
            state["tray"].notify("NetMon is still running here. Right-click > Quit to exit.", "NetMon")
        except Exception:
            pass
        return False

    window.events.closing += on_closing
    def on_started():
        state["started"] = True
        if monitor.cfg.get("mini_open_at_start") is True:
            open_mini()
    monitor.open_mini = open_mini
    try:
        webview.start(on_started, private_mode=True, debug=False)  # no cookies/storage kept on disk, no developer tools
    except Exception:
        netmon.log("The window could not open:\n" + traceback.format_exc())
        return use_browser()
    # window closed for good
    monitor.stop.set()
    try:
        if state["tray"]:
            state["tray"].stop()
    except Exception:
        pass
    os._exit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        netmon.log("NetMon crashed:\n" + traceback.format_exc())
        raise
