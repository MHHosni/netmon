# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## What is signed
`NetMon.exe` and `NetMon-<version>-Setup.exe` from this repository's releases. They are built from this public
repository by GitHub Actions (`.github/workflows/release.yml`) on GitHub-hosted Windows machines, with every build
component checked against its SHA-256 fingerprint (`build.lock`), the full test suite and a self-test of the built
program. Only files built that way are submitted for signing, and each signing request is approved by hand.
Third-party files inside the program (Python and its libraries) are not re-signed by this project.

## Team roles
- **Committers and reviewers:** MHosni ([MHHosni](https://github.com/MHHosni))
- **Approvers:** MHosni ([MHHosni](https://github.com/MHHosni))

All team members use multi-factor authentication for GitHub and SignPath.

## Privacy policy
This program will not transfer any information to other networked systems unless specifically requested by the
user or the person installing or operating it, with these exceptions, which it needs to work:

- **Your router and Wi-Fi extenders,** on your home network only, to read connected devices, internet usage and
  health. It signs in to them only with the passwords you enter, which are kept in Windows Credential Manager.
- **An internet check:** every poll it opens a connection to 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) and 9.9.9.9
  (Quad9) and closes it at once, to see whether the internet works and how fast it answers. No data is sent.
- **The IEEE public list of network-card makers,** downloaded over HTTPS from standards-oui.ieee.org to show device
  makers. Nothing about you or your network is sent.

NetMon has no telemetry, no accounts and no cloud service. Its dashboard is only reachable from the PC it runs on.
