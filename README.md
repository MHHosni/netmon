# NetMon: home network monitor (version 3.17.0)

![NetMon: see your whole home network on one screen. Free Windows app, works with any home router.](docs/netmon-ad.png)

Developed by MHosni. Free and open source under the MIT licence (see `LICENSE`).

> [!NOTE]
> The installer isn't signed with a certificate that Windows trusts, so Windows SmartScreen may show "Windows protected
> your PC" and "Unknown publisher". Select **More info → Run anyway**. Trusted signing certificates cost a yearly fee
> that this free project can't cover. The files carry only the developer's own self-signed certificate, so check your
> download against the release's `SHA256SUMS.txt` first.

NetMon is a small Windows app that works with **any home router**. It shows:
- every device on your network, and whether it's online
- your internet speed and data usage
- outages

It runs quietly in the system tray and pops up a Windows notification when a new device joins or the internet drops.
Your data stays on your PC: there is no NetMon cloud service or account. A new install starts empty and finds your own
router and devices.

## What's new in 3.17.0
- **Local network speed.** The new **Home speed** tab shows this PC's cable speed and traffic, and how quickly the router and
  each device answer. NetMon warns you if this PC's cable drops from 1 Gbps to 100 Mbps.
- **Speed and data per device, now on the Archer VR600 too.** NetMon reads the router's own data counters, also for devices behind
  an extender. Traffic between two devices at home may not be included. Where a router only counts packets, NetMon shows an
  estimate for Wi-Fi devices, marked "up to about". The real speed can be much lower.
- **Local traffic** on the Map tab, with a small card on the Overview: which devices at home this PC is connected to, what for
  (such as shared folders), how much data moves, a graph, a history, and what each device offers (such as AirPlay or printing). If several devices are connected at once, an amount is shown as "at least". NetMon can't see what two other devices send each other. Where the router counts Wi-Fi packets,
  it can estimate that a device has local traffic, but not with whom.
- **Lighter router checks.** NetMon no longer asks TP-Link MR/VR routers for the same slow list twice in every check.
- **Monthly data limit** with a forecast and one warning at 80% and at 100%, and a **weekly summary**.
- **Outage report** for your internet provider, saved as PDF or CSV without your device names or addresses.
- **New-version notice.** NetMon asks GitHub once a day which version is the latest. It never installs anything by itself,
  and you can turn this off in Settings.
- **Fake-device limit.** One device pretending to be many can no longer flood your device list.
- **Refresh** is now at the top of the Devices tab.
- **Charts on scaled screens.** On a screen set to 125%, 150% or 200%, charts grew with every update until they broke. Fixed.
- **Works on more PCs.** NetMon starts even when another program, or another Windows user's NetMon, already uses its port. It
  opens in your browser if the PC lacks WebView2, and finds the router when the network comes up after NetMon.

## What's new in 3.16.3
- **Smart cameras** have their own device type and their own **Cameras** section in the Devices filter, in English and
  Arabic. NetMon recognises them by name, maker or model (for example TP-Link Tapo). A type you chose yourself stays
  as it is.
- **Two security fixes.** A device on your network can no longer redirect NetMon's internet-counter (UPnP) requests to
  another address, and with a PIN set, adding or removing a mesh extender now asks for it.

This release also brings everything added since the 3.14.1 release:
- **Devices the router leaves out (3.16.1).** Some routers don't list every device connected through an extender, so
  NetMon showed them offline or late. NetMon now also asks the network itself, and a device that answers counts as online.
- **Fewer false "offline" messages (3.16.2).** A device counts as offline after 4 minutes without a sign of it, instead of
  90 seconds.
- **Refresh button (3.16.2)** on the Devices tab: checks the network and reads the router straight away.
- **Device usage while connected (3.16.0):** how long each device has been online, what it used during that visit, and
  its recent connections.
- **This PC's Wi-Fi and activity per device (3.15.1)**, and safer handling of Windows tools and log lines.
- **Router guard, open ports and activity timelines (3.15.0).**

The full list is under **Version** at the end.

## Supported routers
NetMon works with any router. Choose the router type in **Settings → Router type**, or leave it on
**Auto-detect**: NetMon looks at the router without logging in and picks the best driver.

> **Tested on real hardware:** only the TP-Link Archer VR600 router with TP-Link RE450 and RE200 extenders.
> The ASUS, MikroTik, Huawei and ZTE drivers are **experimental**: they follow each router's official
> interface and pass the test suite against simulated routers, but haven't been tried on a real one yet.
> Universal mode works with any router.

| Router type | What you get | Login needed |
|---|---|---|
| **Universal (any router)** | Devices found by scanning your network from this PC, online/offline, names where the network provides them, device makers, internet speed and usage (UPnP), outages | No |
| **TP-Link / Mercusys** | Exact device names, Wi-Fi band or cable, OneMesh extender status and restart, router restart | Yes |
| **ASUS** (AsusWRT / Merlin) (experimental) | Exact device names, Wi-Fi band or cable, router restart. Includes the TUF Gaming routers such as the TUF-AX3000 V2, and RT-AX, GT-AX and ZenWiFi models | Yes |
| **MikroTik** (RouterOS) (experimental) | DHCP names, Wi-Fi or cable, router restart. Needs the API service; a read-only user is recommended | Yes |
| **Huawei 4G/5G routers** (experimental) | Device names, Wi-Fi band or cable, router restart (B-series and 5G CPE with the HiLink web interface) | Yes |
| **ZTE 4G/5G routers** (experimental) | Device names, Wi-Fi or cable (CPE and MiFi with the "goform" web interface) | Yes |
| **Huawei DSL routers** (experimental) | Device names, Wi-Fi band or cable, DSL line speed and noise margin, router restart (EchoLife DG8045, HG630 V2, HG633, HG659 with the HG/DG web interface) | Yes |

- **If a router driver fails** (wrong password, router rebooting, unsupported firmware), NetMon automatically
  falls back to the universal scan, so the device list keeps working.
- **Huawei DSL boxes from ISPs** such as the EchoLife DG8045 (WE / TE Data in Egypt) use the **Huawei DSL router**
  driver (3.9.0). The router card on the Mesh tab then also shows the DSL line: state, current and maximum
  speed, and noise margin (SNR). Other ISP fibre and DSL boxes (other Huawei HG/EchoLife models, ZTE ZXHN) use
  model-specific web pages, so they use **Universal** mode.
- **Known-vulnerable routers:** if NetMon detects a router model with a publicly known serious vulnerability
  (currently the ZTE ZXHN H188A and H168N, and the Huawei DG8045's guessable default password), it shows a
  warning with what to do.
- **Router CPU and memory** are shown on the Overview tab (the **Router load** card and a chart for 1 hour,
  24 hours or 7 days) and on the Analytics tab (average and peak):
  - **ASUS and MikroTik** report them.
  - **TP-Link:** depends on the model and firmware. Many models with the newer web interface report them, older
    ones may not.
  - **Huawei (4G and DSL), ZTE 4G and Universal mode:** not available, and NetMon says so instead of showing blanks.
  - **Alerts:** NetMon notifies you if the CPU stays at or above 90%, or memory at or above 95%, for 5 minutes.
    Change the limits under Settings → Notifications & more. High memory alone is normal for many routers,
    which use free memory as cache.
- **Experimental drivers** follow each router's official interface but haven't been tested on real hardware.
  Please report what works.
- **Universal-mode limits:** connection type (Wi-Fi or cable) isn't known. Devices behind some Wi-Fi
  extenders may appear with the extender's address.
- **Mesh extenders and access points:** for any brand, open the device on the Devices tab and tick
  **"This is a mesh extender / access point"**. It then appears on the Mesh tab with its status and history.

## Download
Get NetMon from the Releases page: https://github.com/MHHosni/netmon/releases. Each release has the Setup, a
portable zip and `SHA256SUMS.txt`. Check a download in PowerShell with `Get-FileHash <file>` and compare it with
the line for that file in `SHA256SUMS.txt`. The repository itself holds only the source, not the downloads.

## What your PC needs
- **Windows 10 or 11, 64-bit.** No Python and no administrator rights are needed. PCs with an ARM processor need Windows 11, and
  NetMon hasn't been tested on one.
- **Microsoft Edge WebView2 Runtime** for NetMon's window. Windows 11 has it, and so do most Windows 10 PCs. Without it, NetMon
  opens in your browser and tells you.
- **A home network.** Any router works for the device list. More detail depends on your router model (see Supported routers).

## Install
1. Quit any running NetMon: right-click its tray icon and choose **Quit**. (The Setup reminds you if you forget.)
2. Run **`NetMon-<version>-Setup.exe`** (from the Releases page, or from the `release` folder if you built it). It:
   - installs for **your account only**, with no administrator prompt, to `%LOCALAPPDATA%\NetMon\app` (the
     same place as before, so an older NetMon is upgraded in place)
   - adds NetMon to the Start menu, and optionally a desktop shortcut and **start with Windows** (you can change
     this later in Settings)
   - checks every installed file against the fingerprints built into the Setup, and (when signed) that
     NetMon.exe is still signed, and warns if anything doesn't match
   - removes the old Python-based NetMon environment, and keeps your settings, PIN and history
   - adds NetMon to **Settings → Apps → Installed apps**, where you can uninstall it
3. Or use the zip: unzip `NetMon-<version>-win64.zip`, open the `NetMon-<version>` folder and double-click
   **Install.bat**. It checks **every file** against the fingerprints, refuses to install if anything was changed
   or added (for example, a planted DLL), and shows whether NetMon.exe is signed.
4. The Setup and the release zip are self-contained: you can copy either to another Windows PC. That PC doesn't
   need Python.

**Windows SmartScreen:** NetMon isn't signed by a public authority, so Windows may show "Windows protected your PC"
the first time. Click **More info → Run anyway** only if you built the file yourself, or downloaded it from the
Releases page and its fingerprint matches `SHA256SUMS.txt`.

**To remove NetMon,** use **Settings → Apps → Installed apps → NetMon → Uninstall** (or
`%LOCALAPPDATA%\NetMon\Uninstall.bat` if you installed with Install.bat). It removes the shortcuts and the saved
passwords and PIN, and asks whether to delete your history (No keeps it).

## Build NetMon yourself (optional)
Most people can use the Setup from the Releases page. To build `NetMon.exe` and the Setup from this source instead:
1. You need **Python 3** for the build only. Download it from **python.org/downloads** (only from there) and tick
   **"Add python.exe to PATH"**. The finished NetMon.exe doesn't need Python.
2. For the Setup program, install **Inno Setup 6 or 7** (free, from **jrsoftware.org/isdl.php**). If it's missing and
   `winget` is available, Build-EXE.bat offers to install it for you (press **Y**; it answers No by itself after
   30 seconds). Without it the build still makes the release folder with Install.bat.
3. Optional, to sign NetMon.exe and the Setup so Windows on **this PC** shows them as signed: see
   **Code signing** below. Do this before building.
4. Put this source in an empty folder and double-click **Build-EXE.bat**. It:
   - checks the kit's files against their fingerprints
   - creates a **clean, isolated build environment** and downloads the components; the exact versions and their
     SHA-256 fingerprints are recorded in `build.lock` on the first build, and later builds install only files
     that match them (`pip --require-hashes`)
   - starts the built NetMon.exe once in self-test mode to check that nothing it needs was left out
   - builds `NetMon.exe` (a few minutes)
   - signs it, if a code-signing certificate is set up
   - packages a release in the `release` folder: `NetMon-<version>\` plus `NetMon-<version>-win64.zip`, with
     `MANIFEST.sha256` (a fingerprint for every file), `components.txt` and `sbom.cdx.json` (the list of everything
     inside the .exe), and `NetMon-<version>-win64.sha256.txt` (the fingerprints of the zip and of NetMon.exe)
   - builds `release\NetMon-<version>-Setup.exe` with Inno Setup, signed too when a certificate is set up
   - reminds you when the signing certificate expires within 60 days, and stops if it has expired or is gone
5. At the end it offers to install straight away.

### Code signing (your PC only)
A certificate from a public authority costs money and needs identity checks. For a build you use yourself,
NetMon can make a **personal certificate** that Windows on this PC, for your account, trusts:
1. You need `signtool.exe`, part of the free **Windows SDK** (the "Signing Tools" component is enough). The build
   finds it in the SDK folder; it doesn't need to be on the PATH.
2. In the kit folder, run once:
   `powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_signing_cert.ps1`
   Windows asks you to confirm adding a root certificate. Check that it is named **NetMon personal code signing**
   and that its thumbprint matches the one the script printed, then click **Yes**.
3. Open a **new** Command Prompt or File Explorer window (so it sees `NETMON_SIGN_THUMBPRINT`) and run
   Build-EXE.bat.
4. To undo: `powershell -NoProfile -ExecutionPolicy Bypass -File tools\remove_signing_cert.ps1`.

What it does and doesn't do:
- NetMon.exe, the Setup and its uninstaller show **"Verified publisher: NetMon personal code signing"** on this PC.
- **Other PCs** don't trust your personal certificate and still show "Unknown publisher" or a SmartScreen
  warning. Only a certificate from a public authority (set `NETMON_SIGN_PFX` instead, see SECURITY.md) fixes that.
- **SmartScreen** only checks files downloaded from the internet; a file you built yourself isn't checked.
- If **Smart App Control** is on (Windows 11), it may still block programs signed only with a personal
  certificate. It can't be told to trust one; it would have to be turned off in Windows Security.

### Signing of published releases
Published files are signed only with the owner's personal, self-signed certificate. Other PCs can't verify it, so
Windows shows "Unknown publisher". Check each download against the release's `SHA256SUMS.txt`. NetMon applied for
free trusted signing from SignPath Foundation in December 2026 and was turned down, so there is no trusted
signature for now.

GitHub Actions (`.github/workflows/release.yml`) builds and tests every `v` tag from this repository with the same
checks as Build-EXE.bat and keeps the unsigned files as a workflow artifact. It signs nothing and makes no release.

## Language
- Settings → **Language / اللغة**: **English** or **العربية** (Arabic). Arabic shows the dashboard right to left and
  translates notification titles. The page reloads to switch.

## Appearance
- Choose **Light**, **Dark** or **System** with the theme button at the top right (🖥 / ☀ / ☾), or under
  Settings → **Appearance**. **System** follows your Windows light/dark setting automatically.
- Your choice is saved and used next time NetMon opens.

## Security
- **Optional PIN:** Settings → Security → **Set a PIN**. NetMon then asks for it before restarts, settings changes
  and deleting devices (once every 5 minutes).
- **App lock:** tick **"Ask for the PIN when opening NetMon"** to lock the whole dashboard. It locks again
  automatically after 15 minutes without use, or straight away with the **🔒 Lock** button.
- **Opening the dashboard:** it only works from NetMon itself. Typing 127.0.0.1:8765 in a browser shows nothing.
- **Details:** see **SECURITY.md** for all security measures and how they map to OWASP ASVS 5.0.

## Using it
- Open NetMon from the **desktop icon**.
- Closing the window keeps NetMon running in the **tray** (bottom-right, near the clock). Right-click the tray icon and choose **Quit** to stop it.
- The tabs:
  - **Overview:** internet status, live speed, data usage, this PC's Wi-Fi signal, mesh status, who's online now, and
    recent activity.
  - **Devices:** every device with its type, maker, IP, connection, time online today, speed and data.
    - Filter (online / not trusted / new, or by device type such as **Cameras**), sort or search.
    - **Refresh** checks the network and reads the router straight away.
    - **Online now: this visit** shows how long each device has been connected and what it has used since it joined.
    - **Open ports on your router** and **This PC's connections** are on this tab too.
    - **Click a device** to open its details: rename it, change its type, mark it Trusted or Watch, and see its recent
      connections, its history for the last 7 days, the hours it's usually online and how often it disconnects.
  - **Analytics:** for 24 h, 7 days or 30 days:
    - internet uptime and outages, and latency
    - the "who was online" timeline
    - the most connected and least stable devices
    - devices online over time, your busiest hours, and new devices
  - **Mesh:** your router and extenders, their IPs, Wi-Fi link, connection history and stability.
  - **Family:** add the people in your home and give each device to its owner. Each person's card shows whether
    they're online now, their devices, today's data and when they were last seen.
  - **Map:** a network map built from everything NetMon has seen: internet → router → extenders → devices, with
    Wi-Fi links dashed and cable links solid. Click a device for its details.
  - **Activity:** everything that happened, with filters and search.
- **Device types:** NetMon guesses each device's type (computer, game console, TV, extender, router, iPhone,
  Android phone, tablet, Apple or Android watch, washer, air purifier, refrigerator, smart camera, other smart device) from its
  name and maker, and shows an icon for it. Change it in the device's details (**Device type**); filter the
  Devices tab by type.
- **Mini window:** tray icon → **Mini window** opens a small card that stays above other windows, with the
  internet, speed, devices, extenders and DSL line. Settings → **Mini window** can open it at start.
- **Trusted** marks devices you recognise. Online devices that aren't trusted show an amber dot, and their
  count appears on the Devices tab, so strangers stand out.
- **Device makers** come from the official IEEE list, which NetMon downloads once (about 5 MB) and refreshes
  every few months. Phones using a private (randomized) address don't reveal their maker.

## Mesh network
The **Mesh network** panel shows the router and each of your extenders: whether it is connected, its IP address, and
whether its Wi-Fi link to the router is 2.4 GHz or 5 GHz. Some routers don't report every extender's IP address, so
NetMon suggests the missing ones from a quick scan of your home network every 5 minutes. Before
Restart or Open page work for an extender, confirm its IP address with **Set address** (check it in the extender's
own settings or the router's client list; a reserved address in the router keeps it from changing). NetMon only
sends a password to an address you confirmed. If an extender drops off, you
get a notification (you can turn this off in Settings). The extenders' own radios are kept out of the device
list, unless they have an IP address of their own, so nothing can hide by imitating an extender. The extender
list, with the confirmed addresses, is in `config.json` under `mesh_nodes`.

**Extender health (3.7.0).** Once an extender's address is confirmed, NetMon checks every poll whether it
answers there (it opens a connection to the extender's web page without logging in or sending anything) and
shows the response time, whether the router lists it, and the Wi-Fi signal where the router reports it. The
**Extender health** card on the Mesh tab shows uptime, drops per day and response time for 24 h, 7 days or 30
days, and the Analytics tab shows the lowest extender uptime. You get a warning when an extender keeps dropping
(3 drops in an hour by default, set from 2 to 20 in Settings), when the router lists it but it doesn't
answer, or when it answers but the router no longer lists it. Turn these notifications off in Settings
under **Notify me when an extender is unstable**. There's a 5-minute quiet period after you restart an
extender from NetMon.

**3.7.1 additions:**
- Extenders that don't answer on their web page ports are tried with **one ping** before they count as not
  answering.
- When the router lists an extender under its own MAC address, the card shows **Router reports <address>** with
  a **Use this address** button: one click (after you confirm) instead of typing it into Set address.
- **Snooze 4 h** on an extender stops its Windows notifications for 4 hours; **Quiet hours** in Settings do the
  same every night (for example 23:00 to 07:00). Warnings still appear on the Activity tab.

## Wi-Fi channels
The **Wi-Fi channels** card at the bottom of the Mesh tab shows which channels the Wi-Fi networks around you use
and suggests the least crowded one for 2.4 GHz and 5 GHz. Press **Scan now**; NetMon asks Windows for the list of
nearby networks this PC's Wi-Fi adapter can hear (the PC can stay connected by cable).
- **2.4 GHz:** only channels 1, 6 and 11 are suggested (they don't overlap), plus 13 when networks nearby already use
  it. Neighbours up to 4 channels away count, stronger and busier ones more.
- **5 GHz:** most routers use 80 MHz, so channels are compared by block: 36-48, 52-64, 100-112, 116-128, 132-144
  and 149-161 (neighbours on the exact same channel count a little extra). Moving within a block, say from 40 to 44,
  isn't suggested, because the same neighbours share it. Blocks 36-48 and 149-161 are preferred; a DFS (radar) block
  (52-144) is suggested only when it's clearly less crowded, and is marked. When the suggestion is in 149-161, the
  card also names the best channel outside it, for routers whose region doesn't offer 149-161. Channel 165 (20 MHz
  only) is never suggested.
- **Your own networks** (the router and the extenders) are recognised by their radio addresses and don't count as
  neighbours. Use **Mine** to mark any other network name as yours.
- **Scan automatically** in Settings (off by default) scans every 30 minutes; the suggestion then uses the last 24
  hours.
- NetMon **only suggests**: change the channel yourself in the router's wireless settings (the extenders follow).
- **If scanning doesn't work:** a PC without a Wi-Fi adapter can't scan. On Windows 11, Wi-Fi scans need Location:
  Settings → Privacy & security → Location, turn it on and allow desktop apps.

## Restarting the router and extenders
On the **Mesh** tab:
- **Restart** next to an extender signs in to that extender and restarts it. Use it when an extender is slow or
  unstable. Devices near it lose Wi-Fi for about 1–2 minutes. OneMesh extenders normally use the router's
  password; if yours is different, enter it in Settings → Mesh extenders.
- **Restart router** restarts the main router. The whole home loses internet for about 1–2 minutes, and all
  extenders reconnect by themselves. Use it when an extender has **dropped off completely**: NetMon can't reach
  an extender that isn't connected, so it can't restart it directly.
- **Open page** opens the router's or extender's own settings page in your browser.
- **Set address / Change address** confirms the IP address NetMon may use for that extender (needs the PIN, if
  you set one).
- Changing the router address or username in Settings asks for the router password again.
- Every restart asks you to confirm first, and is recorded in Activity.
- If an extender model doesn't allow remote restart, NetMon says so and opens its page, where you can choose Reboot.

## How often things update
- **Speed, the live chart, and Used today / This month** update **every 2 seconds**.
- **The device list** (who's online) updates every **30 seconds** by default. Each check needs a router login,
  so you can set it from 10 seconds up to 10 minutes in Settings → Notifications & more. Under 30 seconds, warnings still
  wait as long as before, history is still saved every 30 seconds, and very quick checks can interrupt you on the
  router's own page.
- **Devices the router doesn't list:** NetMon checks the addresses of devices it knows shortly before every router read,
  and the whole home network every 5 minutes. A new device that the router leaves out can take up to about 5 minutes
  to appear, and a sleeping phone may take longer.
- **Going offline:** a device counts as offline after 4 minutes without a sign of it (longer if you set slow updates), so
  one that has just left still shows as online for a few minutes.
- **Refresh** on the Devices tab doesn't wait for the next check. It can be used once every 10 seconds.

## Where the numbers come from
- **Speed now, Used today and This month** show your total internet download and upload. The router reports
  these over **UPnP**, so they need no login.
  If they show "needs router UPnP", turn on UPnP in the router (Advanced → NAT Forwarding → UPnP).
  If Windows Firewall asks about NetMon, click **Allow** for Private networks.
- **Per-device usage** depends on your router:
  - If it reports data per device, NetMon shows each device's speed and data. On some TP-Link routers you first turn on
    Traffic Statistics (Advanced → System Tools → Statistics).
  - If it only counts packets for Wi-Fi devices, NetMon shows **Busy**, **Active** or **Quiet**
    and packets instead of data.
  - This PC's own data is always measured. Anything the router doesn't report shows "—".
- **Devices** come from the router's client list, plus devices that answer NetMon's own network check. Entries
  with no IP address (Wi-Fi "probes", usually from phones nearby) are ignored.

## Reliability
- **After the PC sleeps or NetMon is closed,** NetMon notes the gap in Activity and starts fresh, instead of
  pretending devices were online the whole time.
- **If the router doesn't answer** (rebooting, Wi-Fi dropped, someone logged in), NetMon retries with
  growing pauses, up to 5 minutes, and recovers by itself.
- **If the device list hasn't updated for a while,** a warning appears at the top.

## Good to know
- **The router allows one admin login at a time.** NetMon signs in for about a second at every check.
  If you're logged in to your router's page in a browser at that moment, one of you may get logged out.
- **NetMon stops trying after a wrong password**, so the router doesn't lock you out. Fix the password
  in Settings and it starts again.
- **Your data** is in `%LOCALAPPDATA%\NetMon\data`: history in `netmon.db`, the log in `netmon.log`.
- **Try it with fake data:** run `py netmon.py demo` from the kit folder. This needs Python.
- **Troubleshooting:** run `%LOCALAPPDATA%\NetMon\app\NetMon.exe --probe`. It checks the router, UPnP and
  this PC's counters, and opens the results in Notepad (MAC addresses partly hidden).

## Version
The version number appears next to "Home Network" at the top, at the bottom of the window, in Settings, in
the window title, and in the tray icon's menu.

- **3.17.0:** Local network speeds (Home speed tab), monthly data limit,
  weekly summary, outage report (PDF or CSV), new-version notice, a limit on made-up new devices, and Refresh at the top
  of the Devices tab. English and Arabic.
- **3.16.3:** **Smart camera** device type with its own **Cameras** section in the Devices filter. Cameras are recognised
  by name, maker or model (for example TP-Link Tapo). A type you chose yourself stays as it is: open the device and
  change **Device type** to move it. Also two security fixes: redirects of UPnP requests are checked, and changing the
  mesh list needs the PIN when one is set.
- **3.16.2:** Fewer false "offline" messages. A device now counts as offline after 4 minutes without a sign of it, instead
  of 90 seconds, so short gaps in the router's list or a sleepy device don't matter. The log says when NetMon's own
  check found a device the router didn't list. The Devices tab also has a **Refresh** button that checks the network and
  reads the router straight away.
- **3.16.1:** Devices the router leaves out. Some routers don't list every device connected through an extender, so
  NetMon showed them offline or late. NetMon now also asks the network itself: known addresses shortly before every
  router read, the whole home range every 5 minutes. A device that answers counts as online. A sleeping phone may
  still take longer to appear.
- **3.16.0:** Device usage while connected. Each device's details list its recent connections: when it joined and
  left, how long it stayed and what it used during that visit. The Devices tab has an "Online now: this visit" card
  showing, for every device online now, how long it has been connected and what it has used since joining. Usage is
  data where the router reports it (or for this PC), packets for Wi-Fi devices on routers like the VR600, otherwise
  "—".
- **3.15.1:** This PC's Wi-Fi on the Overview: signal, network, band and channel, link speed and a weak-signal hint,
  straight from Windows (or "Connected by cable"). Activity per Wi-Fi device: on routers that report packets but not
  data per device (like the VR600), the Speed column shows Busy, Active or Quiet with packets per second, and the
  list can be sorted by "Busiest now". Hardening: Windows tools (`ping`, `arp`, `netsh`, PowerShell) run by their full
  System32 path, and log lines are cleaned so a device can't add a fake entry to the log.
- **3.15.0:** Speed and data per device: each device's current speed and its data today and this month, sortable by
  usage, with week and month totals on family cards (needs a router that reports per-device counters; otherwise
  NetMon says how to turn them on). Device activity timeline: data per day and busiest hours in a device's
  details, and a 7-day timeline per family member. "This PC's connections" lists the sites this PC talks to.
  Router guard: NetMon only logs in to the router it knows, warns when a different device answers at the router's
  address, and pauses when the laptop is on another network. Open ports: the router's UPnP port mappings, with
  warnings for new and risky ones. Extender signal where the router reports it, and an extender health history
  export (CSV or JSON). Arabic for the Mesh tab and every Activity message. SignPath Foundation turned the project
  down, so the SignPath signing setup is removed and the GitHub workflow only builds and tests.
- **3.14.3:** Clean-up release, no new features. The docs now say plainly that the files published so far are
  signed only with a personal, self-signed certificate (check downloads against `SHA256SUMS.txt`). The repository no longer stores the Setup and zip
  (they are on the Releases page). `netmon.py` was split: settings, log, secrets and the database moved to
  `netstore.py`, the read-only network checks to `netprobe.py`, and the HTTP layer to `webapi.py`; behaviour is
  unchanged, and a test proves every test stub still reaches the code it guards.
- **3.14.2:** Arabic display fixes. Card titles and notes, durations, sizes, speeds, latency, times (ص/م) and
  chart messages on the Overview, Analytics, Devices and Map tabs are now in Arabic; numbers keep their units next
  to them; chart messages start at the right edge instead of running off the chart; the router security warnings
  are translated. English is unchanged. When the router's UPnP stays off, NetMon now sends one notification (at
  most weekly) with steps for your router brand, and the warning in the window gives the same steps. ASUS
  TUF Gaming routers such as the TUF-AX3000 V2 (and RT-AX, GT-AX, ZenWiFi) are recognised by model name.
- **3.14.1:** a new app icon, the glass radar, in the window, tray, taskbar, Setup and Start menu, with a
  simpler, bolder version at the smallest sizes. The router address is found automatically (the PC's default
  gateway) instead of assuming 192.168.0.1. Security scans (bandit and pip-audit); UPnP now only follows
  home-network http addresses. MIT licence and private security reporting. The README now marks the ASUS and
  MikroTik drivers as experimental, like the Huawei and ZTE ones, since only TP-Link has been tested on real hardware.
- **3.14.0:** Family view, network map, device types (with icons, a filter and a picker), Arabic language
  (right to left), a mini window from the tray (an always-on-top card that works on Windows 11 Home, Pro and
  Enterprise), and "Developed by MHosni" in the app. The build now checks every component against its SHA-256
  fingerprint (`--require-hashes`), finds Inno Setup 7 by itself, leaves out parts NetMon never uses (smaller
  build) and self-tests the built program. Stability: a damaged or hand-edited config.json no longer stops
  NetMon, settings are saved atomically, live speed recovers from errors, and an extender radio that keeps losing
  its address is noted once instead of every few minutes.
- **3.13.0:** the RE450 extenders list their connected devices. The RE450 uses a different TP-Link web page from
  the one NetMon's router library understands, so it never answered. NetMon now has its own sign-in for that page
  ("su" interface with encrypted reads), built from the extender's own page scripts and checked on a real RE450:
  it signs in with the extender password, reads the connected-devices list and signs out, and never changes a
  setting. Other extenders are read as before. The RE200 (TP-Link ID sign-in) still can't be read.
- **3.12.0:** the VDSL line in all monitoring. On the TP-Link Archer VR/MR family (such as the VR600) NetMon reads
  the DSL line during its regular router check: status, sync speed, noise margin (SNR), attenuation, VDSL2 profile and
  error counters. Overview has a DSL line card and a 24 h / 7 day chart (sync speed, noise margin, time the line was
  down, uptime, drops and resyncs); the router card on the Mesh tab shows the details. The Activity tab records the
  line dropping, coming back, resyncing at another speed and a low noise margin (below 6 dB), with notifications for
  drops, returns and low margin (Settings → "Notify me when the DSL line drops…"). Read-only; experimental on the
  VR600 until checked once on the real router. The Huawei DSL driver's line gets the same history and alerts.
- **3.11.0:** a separate password for each extender. Settings → Mesh extenders has one password field per
  extender, plus a password for all extenders that is used when an extender has none of its own. Each extender is
  read and restarted with its own password; one without any password says so on the Mesh tab while the others are
  still read. If an extender signs in with a TP-Link ID (cloud account), enter that TP-Link ID's password; whether
  such an extender (for example an RE200 bound to a TP-Link ID) accepts NetMon's sign-in is not yet confirmed.
- **3.10.3:** the extender options are easy to find: Settings has a "Mesh extenders" group with "Show the devices
  connected to each extender" and the extender password (they were inside "Notifications & more"). When it's off,
  each extender on the Mesh tab has a "Turn on in Settings" button.
- **3.10.2:** the Mesh tab lists the devices connected to each extender (name, IP address and band) when
  "Read connected devices from the extenders" is on. Click the line to hide or show the list; click a device NetMon
  already knows to open its panel.
- **3.10.1:** the demo mode and the tests now use made-up device names and MAC addresses only, so the sources
  can be shared publicly. No change to how NetMon works.
- **3.10.0:** three new features. **Block and unblock devices**: a Block button in each device's panel adds it
  to the router's Access Control block list (PIN when set; this PC, the router and the extenders can't be blocked);
  blocked devices are listed on the Devices tab with an Unblock button. It works with the TP-Link driver; on the
  Archer VR/MR family (such as the VR600) it is experimental and needs Access Control turned on in Blacklist mode
  once on the router's page. **Devices read from the extenders**: with Settings → "Read connected devices from
  the extenders" and the extender password, NetMon signs in to each extender at its confirmed address every
  2 minutes and adds the devices it lists ("via <extender>"; the Mesh tab shows how many are connected).
  **Export the activity log**: the Activity tab saves it as CSV (Excel) or JSON in your Downloads folder.
- **3.9.1:** a more accurate device list with extenders: devices connected through a range extender that hides
  their address (such as the RE200) now appear once instead of twice and no longer flip online and offline;
  extender radios with their own address are named after the extender instead of announced as new devices; and a
  device counts as offline only after it has been missing for 90 seconds (3 readings), not after one reading.
- **3.9.0:** **Huawei DSL router driver** (experimental) for the EchoLife DG8045 and other routers with the
  HG/DG web interface (HG630 V2, HG633, HG659): device list, Wi-Fi band or cable, router restart, and the DSL
  line speed and noise margin on the router card. Auto-detect recognises these routers and warns that the DG8045's
  default admin password can be worked out by anyone on your network.
- **3.8.1:** the 5 GHz channel suggestion compares whole 80 MHz blocks (36-48, 149-161, ...), so it no longer
  suggests moving within a crowded block (for example 40 to 44), and gives a second choice when 149-161 may not be
  available.
- **3.8.0:** **Wi-Fi channels** on the Mesh tab: scans the Wi-Fi networks around you, recognises your own, and
  suggests the least crowded 2.4 GHz and 5 GHz channel (NetMon never changes the router). Optional automatic scans
  every 30 minutes.
- **3.7.1:** a ping check for extenders without open web ports; one-click **Use this address** for the
  address the router reports; **Snooze 4 h** and **quiet hours** for extender notifications; a **Start NetMon
  when I sign in to Windows** switch in Settings; the Setup checks the installed files (and the signature) after
  installing; a reminder before the signing certificate expires; Build-EXE.bat offers to install Inno Setup
  with winget. Fixes: invalid CPU/memory alert limits are refused instead of silently changed; the high-load
  timer restarts after the PC sleeps; the dashboard file is closed after reading.
- **3.7.0:** extender health monitoring: direct checks of each extender at its confirmed address, response
  time, uptime and drops per day, warnings when an extender keeps dropping or disagrees with the router, Wi-Fi
  signal where the router reports it, and history on the Mesh and Analytics tabs.
  Also: a normal **Setup program** (`NetMon-3.7.0-Setup.exe`, per-user, Start menu, optional desktop and
  startup shortcuts, uninstall from Settings → Apps) and optional **code signing** with a personal
  certificate trusted on your own PC.
- **3.6.1:** security fixes (carried over from the 3.5.2 security work):
  - extender Restart and Open page use only an IP address you confirmed (new **Set address** button on the
    Mesh tab); addresses found by scanning are only suggestions
  - the router address must be a home-network IP address, and changing it or the username asks for the
    password again
  - devices imitating an extender's MAC address are no longer hidden from the device list
  - demo mode never uses the real router password
  - the router CPU and memory chart no longer shows "memory 0%" for routers that report only CPU
- **3.6.0:** router CPU and memory monitoring:
  - live card and history chart (1 h / 24 h / 7 days)
  - averages and peaks on the Analytics tab
  - alerts for sustained high load
  - supported by TP-Link models that report it, ASUS and MikroTik
- **3.5.2:** the installer keeps Windows' default (private) AppData permissions instead of replacing them,
  which fixes "Windows cannot access the specified device, path or file" after installing
- **3.5.1:** installer fixes:
  - no more hang when an older NetMon was still running or folder permissions were wrong
  - permissions are set by account ID, which works for Microsoft and work/school accounts
  - clear copy errors
  - quieter build output
- **3.5.0:** works with any router:
  - a universal network-scan mode that needs no login
  - drivers for TP-Link, ASUS, MikroTik, Huawei 4G/5G and ZTE 4G/5G
  - auto-detection, with automatic fallback to the scan
  - warnings for known-vulnerable router models
  - mesh extenders can be added for any brand
- **3.4.0:** NetMon.exe, a Windows program that doesn't need Python, with a secure build and install
  process:
  - a clean, isolated build environment, with pinned component versions
  - fingerprints for every file, with detection of planted files
  - a component list (SBOM)
  - optional code signing
  - see SECURITY.md
- **3.3.0:** light and dark themes, plus a System option that follows Windows. Built on the 3.2.0 security baseline.
- **3.2.0:** security hardening following OWASP ASVS 5.0:
  - protected install folder, private Python environment and package integrity check
  - session token on every request, strict security headers and input validation
  - optional PIN with app lock and lockout
  - security log, partly hidden MACs in logs, and an uninstaller
  - see SECURITY.md
- **3.1.0:**
  - Restart buttons for the router and extenders, and "Open page" buttons
  - an extender password setting
  - the new NetMon logo and app icon
- **3.0.0:**
  - tabs (Overview, Devices, Analytics, Mesh, Activity)
  - the device details panel and device analytics
  - device makers
  - automatic recovery after sleep and router outages
