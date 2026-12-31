# HopHarbor

[Official website](https://kiyanibehzad.github.io/HopHarbor/)

**macOS 1.5.1 · build 19:** [Download and release notes](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.1) · [Source installation](docs/macos-1.5.1.md).

**Ubuntu and Windows Preview 1.5.0 · build 18:** [Download and release notes](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.0) · [Ubuntu packages](#ubuntu-2604-lts) · [Windows Preview guide](packaging/windows/README.md).

A desktop SSH proxy manager for **macOS** and **Ubuntu 26.04 LTS**, with a **Windows preview**, SOCKS/HTTP forwarding, SSH jump chains and connection pools.

[فارسی: راهنمای نصب و استفاده](README.fa.md) · [Downloads and releases](https://github.com/kiyanibehzad/HopHarbor/releases)

**Code signing policy:** Windows releases remain unsigned Preview builds. [Signing readiness](docs/signing/code-signing-policy.md), [privacy policy](docs/signing/privacy-policy.md) and [experimental unsigned CI](docs/signing/README.md) describe the current preparation; SignPath acceptance is pending.

## What’s new on macOS in 1.5.1

HopHarbor 1.5.1 · build 19 improves macOS SSH recovery after wake or a network change. It preserves working transports where possible and handles SSH askpass closing early without a Broken pipe traceback. If your Mac runs 1.5.0 or earlier, use the [direct 1.5.1 release link](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.1) to upgrade.

## What’s new in 1.5.0

The macOS, Ubuntu and Windows Preview desktop panels include a tabbed SSH Terminal. Choose **Open in Terminal** on a saved Session to start a shell. The shared panel adds Session duplication and an OpenSSH configuration preview alongside portable JSON import and export. Endpoint edits and wake recovery better preserve the state of existing connections. See [the release notes](docs/release-1.5.0.md) and [configuration interchange](docs/configuration-interchange.md).

## Supported systems

| Operating system | Supported hardware | Latest published app | Installation |
| --- | --- | --- | --- |
| **macOS 13 or later** | **Apple Silicon / arm64** | 1.5.1 · build 19 (source) | [Build from source](#macos) |
| **Ubuntu 26.04 LTS Desktop** | **Intel/AMD / amd64** or **ARM64 / arm64** | 1.5.0 · build 18 | [Download a .deb package](#ubuntu-2604-lts) or [install from source](docs/ubuntu.md#install-from-reviewed-source-instead) |
| **Windows Preview** | Windows 11 (x64 or ARM64), Windows 10 22H2 (x64 compatibility target) | 1.5.0 · build 18 | [Setup and ZIP guide](packaging/windows/README.md) |

See the [macOS installation guide](docs/macos-1.5.1.md) and [1.5.0 verification notes](docs/release-1.5.0.md) for platform requirements and validation.

The native panels recover local sign-in after cookie expiry without restarting background connections. Native frame protections reject child-frame access to recovery. Existing releases remain available. [macOS](docs/macos-panel-recovery.md), [Ubuntu](docs/ubuntu-panel-recovery.md) and [Windows](docs/windows-panel-recovery.md) validation records describe the tested scope.

## Windows preview — 1.5.0 · build 18

- **Intel / AMD x64:** [Download Setup](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-windows-x64-setup.exe).
- **Windows 11 ARM64:** [Download Setup](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-windows-arm64-setup.exe).
- [ARM64 portable ZIP](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-windows-arm64-portable.zip) · [x64 portable ZIP](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-windows-x64-portable.zip) · [Windows SHA-256 checksums](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-Windows-1.5.0-SHA256SUMS.txt) · [Installation and validation scope](packaging/windows/README.md).

Run Setup as your ordinary user, then open **HopHarbor** from Start. OpenSSH Client and Microsoft Edge WebView2 Runtime must already be available. Settings and credentials start empty; enter your own Sessions in the panel. The preview is unsigned.

See the [Windows guide](packaging/windows/README.md) and [release verification](docs/release-1.5.0.md) for validation scope. The [earlier ARM64 validation](docs/windows-arm64-validation-1.4.2.md) describes version 1.4.2.

## Install

### Ubuntu 26.04 LTS

Download the package for your Ubuntu computer, then run the matching command from its download folder:

**Intel / AMD (amd64):** [Download hopharbor_1.5.0_amd64.deb](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/hopharbor_1.5.0_amd64.deb)

```sh
sudo apt install ./hopharbor_1.5.0_amd64.deb
```

**ARM64 (arm64):** [Download hopharbor_1.5.0_arm64.deb](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/hopharbor_1.5.0_arm64.deb)

```sh
sudo apt install ./hopharbor_1.5.0_arm64.deb
```

Open **HopHarbor** from Applications. Packages include the verified GOST dependency; APT installs the required desktop libraries. Add your own Sessions and port forwards in the panel.

[Full Ubuntu guide, source installation and upgrades](docs/ubuntu.md) · [SHA-256 checksums](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-Ubuntu-1.5.0-SHA256SUMS.txt)

### macOS

**HopHarbor 1.5.1 · build 19.** [Download the source ZIP and SHA-256 checksum](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.1).

For **macOS 13+ on Apple Silicon**. The current installation method builds the app from source. It requires **Python 3.9+, Git and Xcode Command Line Tools / Swift**. To request Apple's command-line tools if they are missing, run `xcode-select --install` and finish that installation first.

Review the source, then run:

```sh
git clone --branch v1.5.1 https://github.com/kiyanibehzad/HopHarbor.git
cd HopHarbor
python3 install.py
open "$HOME/Applications/HopHarbor.app"
```

The installer builds the native app and Keychain helper, installs a per-user LaunchAgent, and starts the controller. It runs as your ordinary user without `sudo`. An upgrade stops the current macOS service and interrupts its connections, including with `--no-start`. If HopHarbor provides your Internet access, verify an independent connection first. Local source builds are not Apple-notarized releases. A working SSH account with TCP forwarding allowed is required on every server in a connection chain.

[macOS file locations and advanced installation options](#macos-installation-details) · [Create your first Session](#first-session)

## Screenshots — 1.5.0 · build 18

The shared panel and Terminal are shown in a browser fixture with synthetic Sessions, documentation-only addresses and simulated shell output. The gallery follows your light or dark preference.

### Overview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-overview-dark.webp">
  <img src="docs/images/1.5.0-overview-light.webp" alt="Overview with synthetic Session and forwarding activity">
</picture>

### Sessions

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-sessions-dark.webp">
  <img src="docs/images/1.5.0-sessions-light.webp" alt="Session cards with synthetic connection settings and controls">
</picture>

### Port Forwarding

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-forwarding-dark.webp">
  <img src="docs/images/1.5.0-forwarding-light.webp" alt="Synthetic SOCKS, HTTP, and TCP forwarding groups">
</picture>

### Terminal

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-terminal-dark.webp">
  <img src="docs/images/1.5.0-terminal-light.webp" alt="Tabbed SSH Terminal with simulated command output">
</picture>

### Configuration tools

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-tools-dark.webp">
  <img src="docs/images/1.5.0-tools-light.webp" alt="Tools menu showing portable JSON and OpenSSH exchange">
</picture>

### Firewall dependencies

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/1.5.0-firewall-dark.webp">
  <img src="docs/images/1.5.0-firewall-light.webp" alt="Firewall details with synthetic direct and indirect dependencies">
</picture>

## How it runs

HopHarbor keeps SSH connections in a background service separate from its desktop panel. macOS uses its system OpenSSH client, launchd, Keychain and a native Dock/menu bar app. Ubuntu uses OpenSSH, a per-user systemd service, GNOME Keyring / Secret Service, and GTK/WebKitGTK with an application indicator. Closing either panel keeps connections running.

GOST is an additional, checksum-verified dependency for local HTTP proxying and TCP connection distribution on macOS and Ubuntu. The Windows preview uses system OpenSSH, a per-user controller, Windows Credential Manager, a WebView2/tray panel and the project's own Python proxy frontend; it ships no GOST executable. Public packages and source contain no personal Sessions, credentials or keys.

## Sessions and Port Forwarding

The English interface uses familiar connection-manager terminology:

| Term | Meaning in HopHarbor |
| --- | --- |
| **Session** | A saved SSH connection profile: hostname, SSH port, username, identity or credential, and trusted host key. |
| **Firewall** | An upstream **SSH Session** used to reach another Session. This creates an SSH connection chain. It does not mean an arbitrary SOCKS/HTTP upstream proxy or a macOS firewall rule. |
| **Port Forwarding** | A local SOCKS, HTTP, or TCP forward carried through the selected Session. |
| **Connect / Disconnect** | Start or stop the selected port forward and its managed SSH processes. |

Each Session may select another Session as its Firewall. Create the intermediary Session first. Circular routes are rejected. Each hop keeps its own authentication and trusted server identity.

## Features

- SOCKS4/5 dynamic forwarding, local HTTP proxying, HTTPS destinations through HTTP CONNECT, and fixed TCP forwarding.
- Session chains with per-hop credentials and strict SSH host-key checking.
- Start, stop, restart, edit, and test individual port forwards.
- Optional automatic startup and delayed recovery after an SSH process fails.
- One to four SSH sessions per port forward, distributing new connections across ready sessions.
- Passwords and private-key passphrases stored through macOS Keychain, Ubuntu Secret Service or Windows Credential Manager.
- A local English panel with macOS Dock/menu bar access, an Ubuntu GTK window/indicator or a Windows WebView2 window/tray.

**A pool is not connection bonding.** One client connection uses one SSH session. A pool can distribute concurrent connections; it does not combine SSH sessions to accelerate one download. Start with one session and increase the count only when your workload benefits. Resource use depends on traffic, encryption, and pool size.

## macOS installation details

The installer downloads the pinned official GOST 3.3.1 Darwin arm64 release and verifies its SHA-256 checksum before use. It builds the native app and Keychain helper, installs a per-user LaunchAgent, and starts the controller. The public default configuration has no personal Sessions or active forwards.

| Item | Default location |
| --- | --- |
| Native panel | `~/Applications/HopHarbor.app` |
| Private configuration and runtime data | `~/Library/Application Support/HopHarbor` |
| Background job | User LaunchAgent `local.hopharbor.manager` |

To install without starting the background service:

```sh
python3 install.py --no-start
```

To use a custom private data directory:

```sh
python3 install.py --data-dir "$HOME/Library/Application Support/HopHarbor-Test"
```

The installer embeds that absolute data-directory path in the signed app's `HopHarborDataDirectory` property, so the native panel reads the same controller access file. Without that property, the launcher uses the default location. A custom directory changes the one per-user installation; it does not create a second simultaneous application or LaunchAgent.

## First Session

1. Open HopHarbor from Applications, from Start on Windows, or from the Dock or menu bar on macOS.
2. Add a **Session** with a display name, hostname, SSH port, username, and authentication method.
3. Add its verified server public host key in the advanced Session settings.
4. If another SSH server is needed to reach it, create that intermediary Session first and select it as the **Firewall**.
5. Add a **Port Forwarding** entry on an unused local port. Leave automatic startup off until it passes testing.
6. Select **Connect**, run its test, and then configure your client application to use the displayed local address.

### Server identity

HopHarbor uses strict SSH host-key checking. Obtain a server's public host key or expected fingerprint through an independently trusted channel, such as its administrator or a verified server console. A key returned by `ssh-keyscan` is not trusted merely because a server returned it. Verify it independently first.

The host key identifies the server; your private key identifies you to that server. Do not paste a client private key into the host-key field. HopHarbor does not automatically trust new server keys, bypass a changed key, or modify server accounts and authorized keys.

### Authentication

The authentication choices match the Session editor:

| Mode | Credentials used |
| --- | --- |
| **Agent** | A key available in the current user's SSH agent. |
| **PublicKey** | An existing local private-key file; an optional passphrase can be stored if that key is encrypted. |
| **Password** | The SSH account's server password. |
| **PublicKey + Password** | A private-key file plus the server password; an optional key passphrase is also supported. |

Both key modes accept an optional key passphrase. PublicKey + Password additionally makes the account password available when the server's authentication policy requires it. Passwords and passphrases are stored in macOS Keychain, Ubuntu Secret Service, or Windows Credential Manager. Configuration JSON and status responses omit these secrets. The JSON/API values are `agent`, `key`, `password` and `key_password`. Keep private-key files in a private location owned by your operating-system user.

An agent key available in an interactive terminal may not be available immediately after a new login. Test automatic startup with the authentication method you intend to use. Arrange valid access to every Session in a Firewall chain before enabling unattended operation.

## Port Forwarding types

| Type | Result | Client setting |
| --- | --- | --- |
| SOCKS | Dynamic destinations through the selected SSH Session. | SOCKS5 proxy at the displayed local address. |
| HTTP | A local HTTP proxy; HTTPS destinations use CONNECT. | HTTP proxy at the displayed local address. |
| TCP forward | One fixed destination host and port reached from the SSH server. | Connect directly to the displayed local port. |

All client-facing local listeners bind to `127.0.0.1`. They serve applications on the same computer.

An HTTP proxy's local address uses `http://` even for an `https://` destination. The local listener is not a TLS-terminating HTTPS proxy. To keep an HTTP proxy already running on a server, use a TCP forward to its remote address and port; that upstream proxy retains its own protocol and authentication.

For SOCKS clients that support it, request remote DNS resolution:

```sh
curl --proxy socks5h://127.0.0.1:18080 https://example.com/
curl --proxy http://127.0.0.1:18081 https://example.com/
```

Run these commands after creating the corresponding forwards in HopHarbor. Use `curl.exe` in Windows PowerShell.

## Status and recovery

Status distinguishes stopped, starting, connected, degraded, and error states. Connected means the SSH processes and local listener are ready, not that every Internet destination is reachable. Use the test action and your actual client application to check traffic.

For a generic TCP forward, a listener test verifies only that the local port accepts a connection. It cannot establish the health of an arbitrary application beyond that port; the test result states this limitation.

SSH keepalives detect an unresponsive SSH connection. Failed processes normally restart with a 5–60 second delay; authentication and host-key failures wait for correction. The background service checks for sleep/resume every three seconds using the macOS kernel wake timestamp or suspend-aware clocks on Linux and Windows. After a confirmed resume, it signals active SSH transports together and waits against shared termination deadlines, preserving their local ports and the running proxy frontends.

For up to 90 seconds after resume, unsuccessful SSH transports start with a one-second retry delay. Repeated failures increase that delay up to eight seconds. The monitor checks every half-second during recovery. Each transport returns to the normal retry policy when it becomes ready; the monitor returns to its normal interval when recovery completes or the window expires. Stopped forwards remain stopped and credential/host-key blocks remain. A temporarily failed loopback pool member becomes eligible again after one second, so a recovered transport does not remain excluded for ten seconds. Recovery duration is recorded in the existing bounded log. Network availability and authentication still affect recovery time; existing client connections may need to reconnect. This does not prevent system sleep or keep a proxy usable while the computer is asleep.

Errors belong to the process that produced them: a successfully started replacement clears its predecessor's status error, and late output from that predecessor cannot overwrite the new state. Client-request errors from the proxy are recorded in today's bounded **Logs** history, separate from persistent component/startup errors. Recovery does not erase that history.

Disconnect a forward before changing its own settings. Session colors can change while connections are active. For a verified endpoint change, the panel asks before reconnecting the affected active connections. Other changes to SSH connection settings can require disconnecting the affected connections first. Deleting a referenced Session is rejected.

## Moving from another connection manager

Keep the existing working path while you test:

1. Create independent SSH routes on different local test ports.
2. Test every Session, Firewall hop, and authentication method.
3. Confirm the new SSH connections do not depend on proxies supplied by the old application.
4. Move client applications one at a time, retaining a verified fallback.
5. Retire old listeners only after their clients have moved.

If you use a system-wide proxy router, review its rules for SSH processes and their destination servers. Sending a tunnel's own connection back through its proxy can create a loop. HopHarbor does not automatically alter another application's proxy-routing rules.

## Session controls and keepalive

The **Sessions** view shows forwarding status, the count of ready SSH transports, and a separate **Firewall in use** indicator. **Connect**, **Disconnect**, and **Reconnect** control the forwarding entries saved under that Session when forwards are configured. With no forwards, they control a standalone SSH transport without opening a proxy listener or remote shell. They do not stop entries belonging to other Sessions, including entries that use this Session as a Firewall. The Sessions **Disconnect All** action also stops owned standalone transports, including one connected before forwarding was added.

The **Port Forwarding** view groups entries by Session and shows its Firewall route. Search and status filters apply inside those groups.

Each Session has **Keepalive / NO-OP** settings. OpenSSH sends an encrypted server-alive request after the configured interval without receiving traffic. The defaults are 30 seconds and 3 missed replies; interval 0 disables these requests. See the [OpenSSH server-alive settings](https://man.openbsd.org/ssh_config#ServerAliveInterval). This serves the anti-idle and failed-connection detection purpose of SecureCRT's protocol NO-OP, using OpenSSH's own mechanism. Failed SSH processes normally reconnect with a delay of 5–60 seconds, with the bounded faster recovery window after resume described above; authentication or host-key errors wait for correction. Enable automatic startup per forwarding entry if it should reconnect after the background service starts.

On macOS, the installer reuses an unchanged, verified Keychain helper so ordinary interface/controller updates preserve its existing Keychain approval. A changed helper is rebuilt and may require access approval again.

## Background service and removal

On macOS, closing the panel keeps its Dock icon available; click it to reopen the panel. Choosing **Quit** from the Dock, pressing **Command-Q**, or choosing **Keep in Menu Bar** hides the panel and its running Dock icon while keeping the HopHarbor menu bar icon available. The menu bar uses a monochrome version of the HopHarbor H mark that follows macOS light, dark, and selected states. The Dock keeps the full-color app icon. Choose **Open HopHarbor** from that icon to restore the panel and Dock access. The hidden panel releases its web view and stops polling for status.

Choose **Quit Menu Bar App** to exit the interface and remove its menu bar icon. All of these actions leave the background SSH service running. Use **Disconnect** to stop a particular port forward. macOS logout, restart, and shutdown are allowed to terminate the interface normally.

To remove the installed app and user LaunchAgent:

```sh
python3 install.py --uninstall
```

Use the same `--data-dir` value if you installed with a custom location. Uninstall preserves private configuration and Keychain items.

## Logs and retention

The **Logs** view keeps only the current local calendar day's latest **200 events** in memory. Duplicate events are collapsed within **30 seconds**, with an occurrence count shown beside the message. Event messages are limited to **800 characters**.

The two service output files are each capped at **256 KiB** (**512 KiB total**). Before a write would exceed the limit, that file is truncated; no archives are kept. Prior-day content is cleared at startup and after local midnight, with an idle check every **60 seconds**.

These are connection and error diagnostics, not traffic or access logs. Error diagnostics may contain server or destination addresses; review them before sharing.

## Configuration and privacy

`config.example.json` uses documentation-only destinations and inactive examples. It is not ready to connect. The configuration schema uses the internal keys `servers` for Session profiles and `tunnels` for Port Forwarding entries; these are API/storage names rather than UI labels.

The panel and controller communicate over loopback. A per-install bootstrap token is exchanged for an HttpOnly, SameSite session cookie; the service validates the request host and origin. Treat private `control.json` and its token as credentials. There is no remote management endpoint.

Do not commit personal configuration, keys, Keychain exports, tokens, runtime files, logs, or diagnostics. Review logs before sharing them because they may contain hostnames, usernames, or file paths. This public checkout includes only source, synthetic examples, tests, and third-party notices.

## Development and local tests

The controller uses Python's standard library and the shared interface uses local HTML, CSS and JavaScript. Native panels use Swift/AppKit/WebKit on macOS, GTK/WebKitGTK on Ubuntu and WinForms/WebView2 on Windows. OpenSSH handles SSH. GOST provides the macOS/Ubuntu frontend; Windows uses the project's Python frontend.

Run boundary tests from the repository root:

```sh
python3 -m unittest discover -s tests -v
```

Tests that inspect SSH configuration use `ssh -G`, which expands configuration without contacting a remote server.

For the macOS loopback integration test, first fetch the same pinned GOST binary into the ignored source `bin` directory:

```sh
python3 -c 'from pathlib import Path; import install; Path("bin").mkdir(exist_ok=True); install.fetch_gost(Path("bin/gost"))'
python3 tests/local_smoke.py
```

The test creates temporary SSH keys, two SSH servers, a private TLS CA and HTTP origins entirely on loopback. It does not use personal SSH agents, Keychain credentials, installed HopHarbor settings or remote servers. It tests SOCKS, HTTP absolute-URI requests, CONNECT with certificate verification, TCP forwarding, multiple SSH sessions, and recovery after one child exits. Temporary servers and listeners are stopped afterward. Its generated results file is ignored by Git.

A sanitized development run is recorded in [docs/local-smoke-results.json](docs/local-smoke-results.json). A passing local test is evidence for those cases, not a guarantee for every macOS release, remote server or production workload.

## License and third-party components

HopHarbor's original code is MIT-licensed; see [LICENSE](LICENSE). GOST's MIT notice is retained in [vendor/GOST-LICENSE](vendor/GOST-LICENSE). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and [vendor/provenance.json](vendor/provenance.json) for its pinned release details. Apple frameworks, the system OpenSSH client and Python remain separately licensed installed components.

## Concurrent connections

The user service requests a soft open-file limit of up to 8,192, bounded by macOS and the inherited hard limit. This prevents the small default launchd limit from rejecting new proxy connections under concurrent traffic. Existing higher limits are preserved; hard limits are not lowered. Service status exposes the effective limits for diagnostics.

Built by **Behzad Kiyani** with **Codex** · [GitHub](https://github.com/kiyanibehzad/HopHarbor)
