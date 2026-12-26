# NetMon security (version 3.17.0)

NetMon was hardened using the **OWASP Application Security Verification Standard (ASVS) 5.0.0** as the
reference. The sections below list the controls under the ASVS chapter they relate to. This is a self-assessment
against the standard, not an independent audit or certification.

## Reporting a security problem

Please report security problems privately, not in a public issue: on NetMon's GitHub page, open the
**Security** tab and choose **Report a vulnerability** (GitHub's *Private vulnerability reporting*). Include the
NetMon version, what you did and what happened. Only the maintainer sees the report until a fix is released.
Fixes go into a new version; NetMon doesn't update itself, so install the latest release from GitHub.

## What NetMon protects, and from whom

**Assets:**
- the router admin password, the optional extender password, and the PIN
- the ability to restart the router and extenders
- your device and usage history, which is private information about your household

**Threats considered:**
- **Malicious websites** you visit while NetMon is running (cross-site requests, DNS rebinding).
- **Other programs or people using the same PC** without your PIN.
- **Other devices on your home network.**
- **Tampered or corrupted downloads,** and files swapped in a folder anyone can write to.
- **Mistakes:** typos in the router address, oversized or malformed input.

**Out of scope:** malware already running under your Windows account. It can read anything you can, including
Windows Credential Manager. No desktop app can fully defend against that; keeping the PC clean is the defence.

## Controls

### Architecture and configuration (ASVS V13, V15)
- The dashboard listens on **127.0.0.1 only**. It isn't reachable from other devices, and no firewall exception is needed.
- The program is installed in `%LOCALAPPDATA%\NetMon\app` as **NetMon.exe**, a self-contained build that doesn't
  depend on any Python installed on the PC. The folder keeps Windows' default
  permissions for `%LOCALAPPDATA%`, which allow only **your account, SYSTEM and Administrators**. The installer checks
  this and resets any changes. (Versions 3.2.0–3.5.1 replaced these permissions explicitly. On some accounts that
  locked the owner out, so 3.5.2 relies on the equivalent Windows default instead.)
- Only **one copy runs at a time**. Starting it again asks the running copy to show its window; the second copy
  never receives access.
- **No developer tools** in the app window, and no browser storage is kept on disk (`private_mode`).

### API and web front-end security (ASVS V3, V4)
- **Session token:**
  - Every `/api` request must carry a **256-bit session token**, generated fresh each time NetMon starts.
  - The token reaches NetMon's own window only, inside the URL `#fragment`, which browsers never send over the
    network. It's never written to disk, and it's compared in constant time.
  - Opening `http://127.0.0.1:8765` in any other way shows only "Open NetMon from its icon".
- **Blocking other websites:**
  - **Host header check:** blocks DNS rebinding.
  - **Origin and `Sec-Fetch-Site` checks:** block cross-site requests.
  - Changes require `Content-Type: application/json`.
- **Strict Content-Security-Policy:**
  - scripts only with a per-page random nonce (no inline or outside scripts)
  - `connect-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`
- **Other security headers:**
  - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`
  - `Cross-Origin-Opener/Resource-Policy: same-origin`
  - a restrictive `Permissions-Policy`
  - `Cache-Control: no-store`
- **Robustness:** stuck connections are dropped after 15 seconds, and the server doesn't reveal its software version.

### Validation and encoding (ASVS V1, V2)
- **Request size and format:**
  - Request bodies are limited to 64 KB.
  - JSON must be an object.
  - Numbers are clamped to sensible ranges.
- **Specific values:**
  - MAC addresses must match the exact format.
  - Device names are stripped of control characters and limited to 60 characters.
- **The router address must be an IP address on your home network** (10.x, 172.16–31.x or 192.168.x), written
  as a number, with no username, password or path embedded. Names such as `tplinkwifi.net` aren't accepted,
  because a name can later point somewhere else. Loopback (127.x) and link-local (169.254.x) addresses are refused.
  This prevents the router password from ever being sent to an internet address. A name kept in `config.json`
  from an older version isn't used for logging in; NetMon asks you to enter the IP address in Settings.
- **Changing the router address or username needs the router password again,** so nobody at an unlocked
  NetMon can redirect the saved password to another address.
- **Extender addresses must be confirmed by you.** Restart (which sends the router or extender password) and
  "Open page" use only an extender IP address you confirmed with **Set address** on the Mesh tab. Addresses
  found by the network scan or the router's client list are shown only as suggestions, because any device on
  your network can pretend to be an extender. Confirming an address needs the PIN (when one is set) and is
  recorded in Activity. It must be a home-network address and can't be the router's or this PC's.
- **"Open page"** only opens the router's own address or an extender's confirmed address.
- **Lookalike devices stay visible.** A device whose MAC address resembles an extender's is hidden from the
  device list only when it has no IP address or sits at the extender's confirmed address, so a device on your
  Wi-Fi can't hide itself by imitating an extender. Since 3.9.1 a device whose MAC is locally administered and has exactly the extender's last four bytes
  (the way TP-Link derives its radio MACs) is named "<extender> radio" and recorded on the Activity tab instead of
  announced as a new device; it is still listed. Looser lookalikes are still announced as new devices.
- **Extender stand-in addresses (3.9.1):** range extenders such as the RE200 show the router a made-up MAC for each
  device behind them. NetMon counts such an entry as the real device only when exactly one known device has the
  same last three bytes (the same IP decides a tie). This affects only who is shown online; no password or
  action is ever sent because of it.
- **The theme preference** (3.3.0) only accepts `system`, `light` or `dark`. It's stored in `config.json`, and
  changing it needs the session token like every other request. It doesn't need the PIN, because it changes
  nothing security-relevant. A locked NetMon doesn't accept it.
- Everything shown on screen is inserted as plain text, never as HTML, so device names or router data can't run code.

### Authentication and session management (ASVS V6, V7)
- **The PIN is optional.**
- **Storage:** the PIN is stored only as a **PBKDF2-HMAC-SHA256 hash with 600,000 iterations and a 16-byte random
  salt** (OWASP Password Storage Cheat Sheet), in Windows Credential Manager. The PIN itself is never stored.
- **Strength:** at least 6 characters.
- **Lockout:** after 5 wrong PINs in a row, PIN entry is blocked for 5 minutes, doubling up to 1 hour.
- **App lock:** the dashboard shows nothing until the PIN is entered. It locks again after 15 minutes without use
  (adjustable), and there's a **Lock** button.

### Authorization (ASVS V8)
- With a PIN set, these **sensitive actions** need the PIN to have been entered within the last 5 minutes:
  - restarting the router or an extender
  - confirming or changing an extender's address
  - adding an extender to the mesh list or removing one, which also deletes its own password (3.16.3)
  - changing settings or security options
  - deleting a device and its history
- Restarts also need an explicit confirmation, and only one restart can run at a time.

### Cryptography and secrets (ASVS V11, V14)
- **Passwords and the PIN hash** are stored in **Windows Credential Manager** (protected with Windows DPAPI for your
  account), never in files.
- **Names:** `router`, `extender` (the password for all extenders), `extender:<MAC>` (one extender's own password,
  3.11.0) and `pin`, under the service `netmon-home`.
- **Removal:** `Uninstall.bat` deletes them, and so does `NetMon.exe --forget-secrets` (every configured extender's
  own password included). Unmarking an extender deletes its own password.
- **Randomness:** tokens and salts come from the operating system's secure random generator (`secrets`, `os.urandom`).

### Data protection (ASVS V14)
- **Location:** history is kept in `%LOCALAPPDATA%\NetMon\data`, which only your account can read.
- **Migration:** when upgrading, data in the old folder (e.g. Downloads) is moved there and the old copy is deleted.
- **Retention:** history is kept for 90 days, then deleted automatically.
- **Deleting:** "Forget this device" deletes that device's history, and the uninstaller can delete everything.
- **Logs** show only part of each MAC address (e.g. `7C-E9-xx-xx-xx-A1`) and never contain passwords.

### Security logging and error handling (ASVS V16)
- **Security events** are recorded in Activity, filed under System:
  - PIN set, changed or removed; unlocks; wrong PINs
  - settings changes, including which password changed but never the password itself
  - app-lock changes
  - restarts and device deletion
  - extender addresses confirmed or cleared
- **Errors:** unexpected errors are logged in detail locally, but the app returns only a generic message.

### Router drivers (3.5.0) (ASVS V12, V14, V15)
- **Router login:** it's only ever sent to the router address in Settings, which must be a home-network
  IP address (see Validation above). Each driver uses the router's own login method, and NetMon logs out after each check
  where the router supports it.
- **Wrong passwords:** if the router rejects the login, NetMon stops retrying (as with TP-Link), so it can't
  lock you out, and switches to the universal scan.
- **Encrypted connections:**
  - **ASUS:** HTTPS is available.
  - **MikroTik:** API-SSL (port 8729) is available. RouterOS uses a self-signed certificate, so NetMon encrypts
    the connection but can't verify the certificate. That protects against eavesdropping on your network, but
    not against a device impersonating the router. The plain API (port 8728) sends the login unencrypted.
  - **Recommendation:** use API-SSL, and create a **separate read-only RouterOS user** for NetMon. Restart
    would then need a user that's allowed to reboot.
- **Universal mode** needs no router login. It sends ARP requests to each address on your home network
  (a /24, never more than 1,022 addresses), and asks each device for its name using reverse DNS (from your
  router) and NetBIOS. Nothing is sent outside your home network.
- **Auto-detection** makes a few anonymous (not logged-in) requests to the router address: the UPnP
  description, the web page title, two well-known API addresses, and a check for the MikroTik API port. It
  sends no credentials.
- **Known-vulnerable models:** NetMon warns if it detects router firmware with a publicly known serious
  vulnerability (currently ZTE ZXHN H188A, CVE-2026-34472, and ZXHN H168N, a public remote code execution
  exploit), and for the Huawei DG8045, whose default admin password is derived from a serial number the router
  reveals without login (Exploit-DB 50701): change the admin password. For such routers, keep NetMon in Universal mode, which never logs in to the router, and ask your
  ISP for updated firmware.
- **Router CPU and memory (3.6.0)** are read during the same logged-in check as the device list. There's no
  extra login, and nothing is changed on the router. MikroTik needs only read access (`/system/resource`).
- **Driver libraries** (asusrouter, librouteros, huawei-lte-api, tplinkrouterc6u) are third-party and listed
  in the component list (SBOM). They're loaded only when their driver is used.

### Huawei DSL router driver (3.9.0) (ASVS V6, V12, V14)
- **Login:** follows the router's own web page: it reads one-time sign-in tokens (`csrf_param`, `csrf_token`)
  from the start page and sends only a SHA-256 hash of the password combined with those tokens; the password
  itself is never sent. The router speaks plain HTTP, so anyone able to watch traffic on your home network could
  capture that hash and the session cookie during a check; they can't recover the password from it directly.
- **One session:** NetMon signs out after every check, including after errors, so your own login to the router's
  web page works between checks. If someone is signed in, NetMon says so and tries again later.
- **Wrong password / lock-out:** a rejected password stops router checks until Settings are saved; when the
  router locks sign-in after too many tries, NetMon waits for the time the router gives (60 seconds if none).
- **No serial number:** the driver never asks for the router's device information (which includes the serial
  number) and stores nothing from the router except the device list and the DSL line figures.
- **DSL line** figures are parsed as numbers, range-checked and shown as text.

### Extender health checks (3.7.0) (ASVS V8, V12, V14)
- **What is sent:** every poll, NetMon opens a TCP connection to each extender's web page (port 80, then
  443) and closes it at once. It sends no request, no login and no password. The check has a 2-second limit.
- **Where:** only to an address you confirmed with **Set address**, and only if it is a home-network
  (RFC 1918) IPv4 address. Addresses found by scanning or seen in the router's client list are never checked.
  Loopback, broadcast, public and malformed addresses are refused, both when choosing what to check and
  inside the check itself.
- **Signal strength** is only shown when the router driver already reports it during its normal read; there's
  no extra login or request for it.
- **New endpoint:** `GET /api/mesh_health` is read-only and needs the session token and an unlocked app
  (regular class, not PIN-protected). It returns extender names, MACs, confirmed addresses and check
  results, never a password.
- **Settings:** `notify_mesh_health` is only turned on by a real `true`; `mesh_drop_alert` must be a whole
  number from 2 to 20, otherwise the request is refused with 400 and nothing is saved.
- **History** (`mesh_checks` table) stays in the local database and is pruned with the rest after
  `history_days`.
- **Demo mode** never contacts any extender: it uses made-up results for made-up addresses, held in memory.

### Extender changes in 3.7.1 (ASVS V5, V8, V12)
- **Ping fallback:** when neither web port answers, NetMon sends **one ICMP echo** (`ping -n 1 -w <ms>`) to the
  same confirmed home-network address. It runs `ping.exe` directly with an argument list (no shell, no window);
  the address has already passed the RFC 1918 check, so nothing from the network reaches the command line. A
  reply counts only if Windows prints a TTL line.
- **Address the router reports:** taken only from the client-list entry whose MAC is exactly the extender's
  configured MAC. Look-alike (derived) MACs never supply it, because any device can claim one. It is shown as a
  suggestion; using it goes through the same PIN-protected `POST /api/mesh_ip` with a confirmation box, so a
  password is never sent to it until you confirm it.
- **Snooze and quiet hours:** `POST /api/mesh_snooze` (regular class: token and unlocked app) accepts only a
  configured extender's MAC and 0 to 24 whole hours; anything else is refused with 400. Snoozes are kept in the
  local `kv` table. `mesh_quiet_start`/`mesh_quiet_end` must be empty or `HH:MM`, or Settings refuses with 400.
  Muting only skips the Windows notification: every warning is still recorded on the Activity tab.
- **Alert limits:** `alert_router_cpu`/`alert_router_mem` must be 0 (off) or a whole number from 50 to 100,
  otherwise the request is refused with 400 and nothing is saved (they used to be silently clamped).

### Block, extender reading and log export (3.10.0) (ASVS V5, V8, V12, V14)
- **Blocking** (`POST /api/block`) is SENSITIVE: it needs the PIN entered in the last 5 minutes when one is set, and
  runs one router action at a time. NetMon refuses to block this PC (its own adapters or IP), the router, a
  configured extender, an extender's radio or a stand-in address, so it can't cut itself or the mesh off. Every
  block and unblock is recorded on the Activity tab (`block`). `GET /api/blocked` only lists them.
- NetMon only adds or removes entries on the router's Access Control list. It never turns Access Control on or
  changes its blacklist/whitelist mode (a wrong mode could block every device); when Access Control is off or in
  whitelist mode it refuses and says so. After each change it reads the list back and reports failure if the
  router didn't store it. Device names sent to the router have control characters removed and are cut to 31
  characters, so a hostname can't add fields to the request. On the Archer VR/MR family the Access Control format
  is experimental until it has been confirmed on a real router.
- Router sessions for reading and for blocking never overlap (one lock), since the router allows one admin session.
- **Extender reading** is off by default. It uses only the saved extender password (never the router's), only at
  an extender's confirmed address, at most every 2 minutes per extender. A rejected password stops reading that
  extender until Settings are saved, so it can't be locked out; the password is removed from any error text
  before it is logged or shown. Devices an extender lists are only added to the list; they get no special trust.
- **Log export** (`POST /api/export_log`) is SENSITIVE and recorded as a security event. It writes only to the
  user's Downloads folder with a fixed file name pattern; the format and range are validated. CSV cells that a
  spreadsheet would run as a formula (starting with `=`, `+`, `-`, `@`, tab or CR) get a leading `'`.

### No forged log lines (3.15.1)

Some log entries include text that came from a device, such as an extender's error reply. Since 3.15.1 every log
line is cleaned before it is written: control characters (carriage returns, escape codes, zero bytes) become spaces,
and any second or later line of an entry (a traceback) starts with `    | `. Only the real first line of an entry
starts with `[date time]`, so a device can't add a fake entry to `netmon.log`. MAC addresses are still shortened.

## Windows tools run by full path (3.15.1)

NetMon runs only four Windows tools: `ping`, `arp`, `netsh` and PowerShell (for the DNS cache). Since 3.15.1 it starts
each one by its **full path** in the Windows system folder (for example `C:\Windows\System32\PING.EXE`), never by a
short name. Windows looks for a short name in the program's own folder and the current folder before System32, so
a fake `ping.exe` placed there could otherwise run instead. The folder comes from Windows itself
(`GetSystemDirectoryW`), not from the `SystemRoot` variable, and any other tool name is refused (`netprobe.sys_exe`).
No shell is ever used, and the arguments are fixed or a checked home-network address.

## Updates and other changes in 3.17.0 (ASVS V4, V5, V6, V8, V12, V14)
- **New-version check:** at most once a day NetMon reads its own latest release from a fixed `https://api.github.com`
  address. GitHub sees your public IP address, as with any website, and nothing about you or your network is sent. Only a plain
  version number is accepted from the answer. The link shown is built by NetMon, and nothing is downloaded or run.
  Turn it off in Settings (`check_updates`).
- **Port:** NetMon listens only on 127.0.0.1. If another program or another Windows user's NetMon holds the port, it uses the next free
  one, still on 127.0.0.1, and never shares a port with another program. It tells your own NetMon apart by the Windows account that runs it.
- **Without WebView2** the dashboard opens in your default browser. The session token is then in that browser's address bar and history; it
  stops working when NetMon closes.
- **Fake-device limit:** at most 5 brand-new devices an hour are accepted from NetMon's own network checks (64 in the first hour
  of a new install), with one `security` event and one notification. Known devices, and devices the router lists, are never limited.
- **Response times** use the same single ping as the extender check, to online devices' home addresses, only while the
  Home speed tab is open. They stop when you're away from home.
- **Local traffic (Map tab).** Every few seconds NetMon lists this PC's own TCP connections (address, port, process id) and reads its network
  adapter's byte counter from Windows. It needs no administrator rights, never reads what is sent, and opens nothing to the network. Only connections to
  devices on the home network are kept: device, purpose guessed from the port, start, end and amount, in NetMon's own database
  (`local_conns`), deleted with the rest of the history. It stops when you're away from home.
- **What devices offer.** While the Map tab is open at home, at most every 5 minutes, NetMon sends the standard discovery
  questions (mDNS to 224.0.0.251:5353, SSDP to 239.255.255.250:1900, one hop). It keeps only known service types from home
  addresses, in memory. It doesn't open a port for others, sign in anywhere or follow a link in a reply. Replies aren't
  authenticated, so a device could claim a service it doesn't have; nothing in NetMon depends on it.
- **Outage report:** `POST /api/export_outages` is SENSITIVE and recorded, writes only to Downloads, and contains times and
  whether the router answered: no device names or addresses. `GET /api/insights`, `/api/outage_report`
  `/api/local_traffic` and `/api/local_speed`, and `POST /api/data_limit` and `/api/update`, are regular class.

## Finding devices the router leaves out (3.16.1)
Read-only. NetMon sends ARP requests (Windows `SendARP`) to known home addresses before each router read, and to the
whole /24 every 5 minutes. No login, no other data, and nothing on any device changes. It runs only on the PC's own
private /24 when the router is on it, only shortly after a poll in which the router guard found the home network, and
never in demo mode. The result only adds devices: it can't replace a router entry, hide a device, or mark an extender
as connected. ARP isn't authenticated, so another device on your network could make an absent device look online;
this affects only what is shown, never where a password is sent. The Devices tab's Refresh button (`POST /api/refresh_devices`, 3.16.2, regular class) runs
the same check and one normal router read, at most once every 10 seconds; it doesn't bypass the pause after a rejected
router password, the back-off after errors, or being away from home.

## Device usage while connected (3.16.0)
Read-only, and nothing new leaves the PC. NetMon stores the packet counts the router already reports (per device,
per poll) in a local `packets` table, pruned with the other history after `history_days`. `GET /api/live_usage`
(token and an unlocked app, no PIN, like the other read-only views) and the `visits` list in `/api/device_detail`
are built from the local `sessions`, `traffic` and `packets` tables only. Device names reach the page as plain text.

**Data per device on TP-Link MR/VR routers (3.17.0):** NetMon now reads the received and sent totals in a list these routers already
returned (same sign-in, one request fewer per check). It stores bytes per device in the local `traffic` table, pruned with the other
history. It never stores which sites a device used, and sends nothing anywhere. Values are accepted only as plain numbers with a valid
address, at most 500 counters are kept, and a gap of over an hour is not counted.

## This PC's Wi-Fi and activity per device (3.15.1) (ASVS V8, V12, V14)
- **This PC's Wi-Fi:** NetMon runs the fixed command `netsh wlan show interfaces` (no shell, no window, stopped after
  15 seconds, through the same `WIFI_RUNNER` hook as the channel scan) and reads only what Windows already reports
  about this PC's own connection: network name, access point, band, channel, signal and link speed. The result is
  kept in memory for 30 seconds and never stored or sent anywhere. `GET /api/pc_wifi` is regular class.
- **Activity per device:** the packet counters the router already returns in its Wi-Fi client list (the same read
  as before, nothing extra is requested) become packets per second in memory. Nothing new is stored and nothing is
  sent to the router.

### Router guard, open ports, this PC's sites and extender export (3.15.0) (ASVS V4, V8, V12, V14)
- **Router guard (`router_guard`, on by default):** after a good read NetMon remembers the router's address and MAC
  (kv `home_router`). Before every login it checks the ARP table: when a **different device** answers at the
  router's address, NetMon doesn't log in, so the router password is never sent to it; it records one `security`
  event and one notification. When this PC is on another network (the router's address doesn't answer and the
  default gateway is elsewhere), NetMon is "away": no router login, no extender sign-in, no extender health check,
  no LAN sweep and no UPnP reading of that network. Entering the router password in Settings forgets the remembered
  router, so a new router is learned on its next good read; the address must still be a home-network literal. If
  ARP has no entry at all, NetMon logs in as before (the login simply fails when nothing is there).
- **Open ports:** NetMon reads the router's UPnP port mappings (`GetGenericPortMappingEntry`, at most 64) from the
  connection service found in the router's UPnP description; that address must pass `upnp_url_ok` (http to a
  home-network IP literal). It only reads: NetMon never adds or removes a mapping. New mappings are `security`
  events. `GET /api/ports` and `POST /api/ports_check` (at most every 10 s) are regular class.
- **This PC's sites:** `GET /api/pc_sites` (regular class) lists this PC's current connections to public internet
  addresses with the program name, and the site name from Windows' DNS cache (`Get-DnsClientCache`, run without a
  window). It runs only when you press Show and nothing is stored. Other devices' traffic is never seen.
- **Extender export:** `POST /api/export_mesh` is SENSITIVE (PIN when one is set), like `/api/export_log`; it
  writes the extender health history to Downloads and records a `security` event. Values in the CSV are escaped
  against spreadsheet formulas (`csv_safe`).
- **Family timeline:** `GET /api/family_timeline` is regular class; it only reads sessions and traffic.

### Family, map, device types, language and mini window (3.14.0) (ASVS V5, V8, V14, V15)
- **New endpoints are regular class:** `GET/POST /api/family` and `GET /api/map` need the session token and an
  unlocked app (423 when locked); they change no router, extender or security setting, so no PIN is asked.
- **Validation:** family names are cleaned text of at most 40 characters, at most 12 people, ids `f<number>`;
  device assignments need a known MAC and a known person. `/api/device` accepts only the listed category keys
  (anything else is 400 and nothing changes). `/api/prefs` accepts only `lang` "en" or "ar" and the known themes.
- **Output:** the map and family view build their SVG and lists with DOM calls and `textContent`; device names
  never become HTML. The Arabic translation only swaps text that exactly matches its dictionary.
- **Mini window:** a second window of the same app with the same per-run token in the URL fragment; its
  "Open NetMon" button uses the existing `/api/show`.
- **Component fingerprints (`--require-hashes`):** after the first build, `build.lock` holds the SHA-256 of every
  component file and pip refuses any file that doesn't match, with `--no-deps` so nothing unlisted is installed.
- **Self-test of the build:** Build-EXE.bat starts the built NetMon.exe with `--selftest`, which only imports
  every module NetMon needs and exits; it starts no server, window or monitor.
- **Smaller build:** unused parts (Tk, test and documentation modules, chardet, Pillow's AVIF/WebP/font/colour
  parts) are left out, which also means less third-party code on the PC.
- **Robust settings file:** a config.json value of the wrong type falls back to its default instead of stopping
  NetMon, the poll interval is clamped to 10–600 s (3.17.0; after failed router reads NetMon still waits at least 30 s,
  and known devices are asked at most every 30 s), and settings are written to a temporary file and swapped in.

### RE450 sign-in (3.13.0) (ASVS V6, V9, V14)
- **What is sent:** for extenders whose home page is TP-Link's "su" interface (RE450), NetMon follows the
  extender's own page: sign-in information (code 7), an RSA key exchange (code 16), sign-in (code 7), one read of
  the connected-clients table (code 2) and sign-out (code 11). It never writes the extender's settings.
- **Password:** never sent in plain text. The sign-in value is TP-Link's own scrambling of the password (the same
  value the RE450's page sends), so it is not strong protection on its own; it travels only on the home network to
  the extender's confirmed address. The read is AES-128-CBC with a random key sent RSA-encrypted.
- **Lockout:** at most two sign-in tries per read (the page's own retry with fresh sign-in information); a refusal
  or a locked sign-in is an auth error, which stops reading that extender until Settings are saved.
- **Parsing:** reply values are URI-decoded and treated as text (names are cleaned and length-limited before display);
  the list is capped at 256 entries.

### VDSL line (3.12.0) (ASVS V12, V14)
- **Read-only:** on the TP-Link MR/VR family NetMon adds two GET requests (`WAN_DSL_INTF_CFG`,
  `WAN_DSL_INTF_STATS_TOTAL`) to its regular router session; it never sends a change. A failure leaves the line out
  and the rest of the router check working.
- **Data:** line readings are kept in the `dsl` history table (pruned with the other history) and shown through
  `/api/dsl` (regular class: token and an unlocked app). Router text (the line status) is cleaned of control
  characters and length-limited, and the dashboard shows it as text only.

### A password for each extender (3.11.0) (ASVS V6, V8, V14)
- **Storage:** each extender's own password is a separate Credential Manager entry, `extender:<MAC>`. Settings only
  ever learns whether one is saved (`extender_passwords`: true/false per extender); the values are never returned,
  logged or written to the activity log.
- **Use:** an extender is read and restarted with its own password, else the password for all extenders; Restart
  then falls back to the router's password as before. Reading never uses the router's password. Passwords go only
  to the extender's confirmed address.
- **Changes:** saving or removing an extender's password needs the PIN when one is set (`/api/settings` is
  SENSITIVE) and is recorded as a security event naming the extender, never the password. Only extenders in the
  mesh list can have a password saved.
- **TP-Link ID:** some extenders (for example an RE200 bound to a TP-Link ID) sign in with the TP-Link ID cloud
  account's password. NetMon sends it only to the extender's confirmed local address, never to TP-Link's cloud.

### Wi-Fi channel scan (3.8.0) (ASVS V5, V12, V14)
- **What runs:** Windows' own `netsh wlan show networks mode=bssid`, a fixed argument list with nothing from the
  user, the config or the network added; no shell, no window, stopped after 15 seconds. It only lists what the PC's
  Wi-Fi adapter already hears: **nothing is sent** to the router, the extenders or the internet, and NetMon never
  changes a router or extender setting (it only suggests a channel).
- **Untrusted text:** network names come from anyone nearby. They are reduced to printable characters, cut to 32,
  stored as data and shown with `textContent` only. Values are read by their shape (MAC, `NN%`, `N GHz`), so a
  translated or odd output can't be mistaken for another field; out-of-range channels and signals are dropped.
- **Endpoints:** `GET /api/wifi` (read-only), `POST /api/wifi_scan` and `POST /api/wifi_mine` are regular class
  (token and unlocked app; no PIN, since they change nothing on the network). A scan runs one at a time and at most
  once every 10 seconds (429 otherwise). `wifi_mine` takes a name of 1-32 printable characters and a real
  `true`/`false`, at most 20 names; anything else is refused with 400. `wifi_auto_scan` is only turned on by a real
  `true`.
- **Location:** Windows 11 may require Location access for Wi-Fi scans. NetMon detects the refusal and explains it;
  it never changes that setting.
- **History:** scan results (`wifi_aps` table: names, radio addresses, channels, signal) stay in the local database
  and are pruned after `history_days`. Demo mode uses a made-up scan and never runs netsh.

### Start with Windows (3.7.1) (ASVS V14)
- **Where:** the per-user Run key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, value `NetMon`, holding
  the quoted path of the running NetMon.exe. No machine-wide key, no administrator rights. The Setup's
  "start with Windows" choice writes the same value (and removes it on uninstall), replacing the Startup-folder
  shortcut of 3.7.0, which NetMon and the Setup delete so NetMon never starts twice.
- **Endpoint:** `POST /api/autostart` takes a real `true`/`false` only (400 otherwise), is **PIN-protected**
  (SENSITIVE) because it makes a program run at sign-in, and each change is logged as a security event. It works
  only in the installed NetMon.exe; running from source or in demo mode never writes the registry.

### Building and distributing NetMon.exe (ASVS V15, V13)
NetMon 3.4.0 ships as a Windows program built with PyInstaller. Security choices in the build:
- **Clean, isolated build:** every build starts from a fresh virtual environment, so nothing from other Python
  projects on the PC gets in. The kit is fingerprint-checked before building.
- **Pinned components:** exact versions and SHA-256 fingerprints are recorded in `build.lock` on the first build;
  later builds install with `pip --require-hashes --no-deps`, so a changed file stops the build. Delete it to
  update deliberately.
- **One-folder build, not a single self-extracting file:** nothing is unpacked to `%TEMP%` at each start, where
  another program could swap files. The installed folder is fixed, permission-restricted and fingerprinted.
- **No UPX compression:** packed executables are harder to inspect and more often flagged by antivirus.
- **Windowed, no console, and no traceback pop-ups,** so internal details aren't shown on screen.
- **File version information** is embedded (Properties → Details), matching the in-app version.
- **Software bill of materials:** `components.txt`, and `sbom.cdx.json` in CycloneDX format when the tool is
  available, list every third-party component inside NetMon.exe, so you can check them against known
  vulnerabilities.
- **Release integrity:**
  - `MANIFEST.sha256` lists a SHA-256 fingerprint for every release file.
  - `Install.bat` checks them with Windows PowerShell, so no Python is needed. It **refuses to install** if any
    file is changed or missing, or if an **extra file** appears in the program folder (e.g. a planted DLL).
  - `NetMon-<version>-win64.sha256.txt` holds the zip's and NetMon.exe's fingerprints, for checking copies on
    other PCs.
- **Code signing (optional, 3.7.0):** Build-EXE.bat signs NetMon.exe, the Setup program and its uninstaller
  with SHA-256 and an RFC 3161 timestamp (`timestamp.digicert.com`; only the file's hash is sent). It uses
  `signtool.exe` from the PATH or the newest Windows SDK, and one of:
  - **Personal certificate (`NETMON_SIGN_THUMBPRINT`):** made by `tools\make_signing_cert.ps1`. The private key
    is created **non-exportable** in your own certificate store (`Cert:\CurrentUser\My`) and never written to a
    file; only the public certificate is saved, in `signing\NetMon-codesign.cer`. The script adds it to your
    account's Trusted Root and Trusted Publishers stores (`CurrentUser` only, never machine-wide); Windows asks
    you to confirm the root certificate, so check its name and thumbprint. Anyone who can run code as you could
    sign with it, which matches the "same-user malware" limit below. The certificate is limited to code
    signing. `tools\remove_signing_cert.ps1` deletes it and the trust entries.
  - **Certificate file (`NETMON_SIGN_PFX` and `NETMON_SIGN_PASSWORD`):** for a certificate from a public
    authority. The password is passed to signtool on its command line, so other programs running as you can see
    it while signing runs.
  The thumbprint must be exactly 40 hex characters or the build stops. A failed signature stops the build.
  Install.bat shows the signature status.
- **What a personal certificate is for:** builds you use on your own PC only. It is self-signed: other PCs don't
  trust it and still warn ("Unknown publisher",
  SmartScreen). SmartScreen checks only downloaded files. Smart App Control, if on, may still block programs
  signed only with it.
- **Code layout (3.14.3):** secrets and settings are handled in `netstore.py`, network checks in `netprobe.py` and
  the HTTP layer (token, PIN, lock, headers) in `webapi.py`. The split changed no behaviour.
- **Files published so far are self-signed only.** The 3.14.1 release and the copies once kept in the repository are
  signed only with the owner's personal, self-signed certificate. Other PCs can't verify that signature, so it says
  nothing about who made the file: check a download against the release's `SHA256SUMS.txt` instead.
- **No trusted signature (3.15.0).** NetMon applied to SignPath Foundation for free trusted signing and was turned
  down, so the SignPath setup is removed. The GitHub Actions workflow builds and tests each `v` tag with the same
  checks as Build-EXE.bat (manifest check, `--require-hashes`, all tests, self-test), with read-only permissions,
  actions pinned to commits and no checkout credentials. It uses no secrets, signs nothing and makes no release.
- **Setup program (3.7.0):** built with Inno Setup 6 or 7 from `installer\NetMon.iss`. It installs per user
  (`PrivilegesRequired=lowest`, no administrator rights) into `%LOCALAPPDATA%\NetMon\app`, deletes the old
  program folder first so no stale or planted files remain, never touches the data folder on install, asks you to
  quit a running NetMon, and on uninstall runs `NetMon.exe --forget-secrets` and keeps history unless you choose
  to delete it (a silent uninstall never deletes it).
- **Setup post-install check (3.7.1):** the build writes `app.sha256` (a SHA-256 for every program file, made
  after signing) into the Setup. After copying, the Setup checks each installed file against it and warns,
  listing up to five, if any differ or are missing (for example damaged by antivirus). A signed Setup also
  checks that NetMon.exe is still signed and unchanged (`Get-AuthenticodeSignature`). This catches damage while
  installing; it can't stop software already running as you.
- **Certificate expiry (3.7.1):** before signing, the build reads the expiry date of the `NETMON_SIGN_THUMBPRINT`
  certificate from `Cert:\CurrentUser\My` (read only). It reminds you within 60 days of expiry and stops if
  the certificate has expired or isn't there.
- **Inno Setup via winget (3.7.1):** only offered when Inno Setup is missing, only installs the
  `JRSoftware.InnoSetup` package by exact ID, and defaults to No after 30 seconds.
- **Smaller attack surface after upgrading:** the old Python environment (`%LOCALAPPDATA%\NetMon\venv`) is
  removed, and the program folder is mirrored exactly from the verified release, so stale files from older
  versions don't stay behind.

### Software supply chain and integrity (ASVS V15)
- **Source kit integrity:** the kit includes `MANIFEST.sha256`, and Build-EXE.bat checks every source file
  against it before building.
- **Release integrity:** each release has its own `MANIFEST.sha256`, checked by Install.bat as described above.
- **What a manifest can and can't catch:** it catches corrupted downloads, incomplete unzips, edited files and
  planted extra files. It can't detect a package that someone rebuilt together with a new manifest. For that,
  compare the zip's SHA-256 with the one you were given, using `certutil -hashfile <file> SHA256`, or sign your
  builds.
- **Component source:** components come from PyPI, preferring pre-built wheels, and are pinned in `build.lock`
  as described above.
- **Router address found automatically (3.14.1):** a new install uses this PC's default gateway, read from the
  Windows route table (`default_gateway`, no packet sent), instead of assuming 192.168.0.1. It is used only if it
  is a home-network address, and only while no router password is saved: once one is, the address never moves on
  its own, so a laptop on another network never sends the password to that network's router. Saving Settings
  fixes the address. A config.json from before 3.14.1 keeps its saved address.
- **Code scans (3.14.1):** bandit 1.9.4 (static analysis of NetMon's Python) and pip-audit 2.10.1 (every
  component in the build against the public vulnerability database) were run. pip-audit found no known
  vulnerabilities. Bandit's one real finding, UPnP addresses from the network, is fixed (see UPnP below). The
  rest are false alarms: the fixed netsh/ping commands, SQL built only from fixed numbers, `0.0.0.0` compared as
  data, `random` used only for demo data, and `Crypto` being the maintained pycryptodome. detect-secrets 1.5.0
  checked the GitHub upload for passwords and keys: its one real finding, fingerprints of personal names and MACs
  in a test, was moved to a local-only file. ESLint 10.16 with eslint-plugin-security 4.2 checked the dashboard's
  JavaScript: no real findings (`innerHTML` is only ever set to "", no eval or generated code).
- **Arabic text (3.14.2):** translations, including the whole-string patterns for text built at run time, only
  replace text that is already set with `textContent` or drawn on a canvas; they never create HTML. Server
  messages shown in the page use `dir="auto"`. The Content Security Policy is unchanged.
- **Downloads at runtime:** the device-maker list is downloaded over HTTPS from the IEEE.

## Known limitations
- **Same-user malware:** see "Out of scope" above.
- **Plain HTTP to the router:** most home routers' admin interfaces use plain HTTP on your home network. TP-Link's
  login protocol encrypts the password in transit; other brands may not. Where available, use the encrypted
  option (ASUS HTTPS, MikroTik API-SSL). This is a router limitation.
- **Extender restart signs in over plain HTTP** to the address you confirmed. Confirm the address from the
  extender's own settings or the router's client list, and give the extender a reserved address in the router
  (Address Reservation) so it doesn't change.
- **Experimental drivers:** the Huawei (4G and DSL) and ZTE drivers follow published interfaces but haven't been
  tested on real devices. The Huawei DSL driver's error handling and Wi-Fi band mapping follow the HG web
  interface's conventions and may differ on some firmware.
- **UPnP:** NetMon reads traffic counters through UPnP, which you must leave enabled on the router. Since 3.14.2,
  NetMon tells you once (then at most weekly; Settings → "Notify me when the router's UPnP is off") when UPnP has
  not answered for 5 minutes, with steps for your router brand. NetMon never turns UPnP on itself. UPnP also lets
  programs on your network open ports on the router. If you prefer it off, NetMon keeps working without
  whole-home speed and usage. Since 3.14.1, NetMon only follows UPnP addresses that are http or https to a
  home-network IP literal (`upnp_url_ok`), for both the address a device announces and the control address in
  its description. A device on your network therefore can't point NetMon at a local file, a website or this
  PC's own dashboard. Since 3.16.3 the same check covers redirects: if a device sends NetMon on to any other
  address, the request stops there. Replies are read up to 1 MB.
- **Unsigned by default:** without a code-signing certificate, NetMon.exe has no trusted publisher, so Windows
  SmartScreen warns on first run. A personal certificate fixes this on your own PC only. Published files are self-signed only, so check downloads against `SHA256SUMS.txt`. Some antivirus tools also flag PyInstaller-built programs by mistake. Check the
  fingerprint, or sign the build.
- **Component fingerprints come from the first build:** `build.lock`'s hashes are taken from the files PyPI served
  on the first build (trust on first use). They stop later changes, not a file that was already bad then.

## Recommended router settings
- **Remote Management:** off (Advanced → System Tools → Administration).
- **WPS:** off.
- **Wi-Fi security:** WPA2-PSK with AES (or WPA3 if available), with a long, unique Wi-Fi password.
- **Admin password:** long and unique, not used anywhere else.
- **Firmware:** keep the router and extenders up to date.
- **Smart devices** (washing machine, cameras, IoT modules) on the **guest network**.
