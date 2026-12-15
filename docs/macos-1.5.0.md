# macOS source release — 1.5.0 / build 18

The macOS source in the shared `v1.5.0` release supports **Apple Silicon / arm64, macOS 13 or later**.

[Release notes, downloads and validation scope](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.0)

## Before installing

Use your ordinary macOS account. Python 3.9 or later, Git, and Apple Xcode Command Line Tools with Swift are required. The installer uses `/usr/bin/python3` and `/usr/bin/xcrun`; if needed, complete `xcode-select --install` first. Intel Macs are not supported.

An upgrade replaces `~/Applications/HopHarbor.app` and the per-user background service. The installer stops existing connections; `--no-start` also stops the old service before replacing files. If your Internet access depends on HopHarbor, establish and verify an independent working connection first and preserve a private backup of the old app, runtime payload, LaunchAgent and data. The installer has no automatic rollback. Do not export or publish your credentials or private settings.

## Build from the exact release ref

```sh
git clone --branch v1.5.0 --depth 1 https://github.com/kiyanibehzad/HopHarbor.git HopHarbor-1.5.0
cd HopHarbor-1.5.0
/usr/bin/python3 install.py
open "$HOME/Applications/HopHarbor.app"
```

Review the source before running the installer. It downloads checksum-pinned GOST 3.3.1, builds the native panel and Keychain helper, and installs the per-user controller. Existing local settings and Keychain entries are retained. Fresh installs start with empty settings. The local app is ad-hoc signed; no notarized Mac binary is supplied.

## Or use the checked source archive

Download both files into one empty directory:

- [HopHarbor-1.5.0-macos-source.zip](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-macos-source.zip)
- [HopHarbor-1.5.0-SHA256SUMS.txt](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.0/HopHarbor-1.5.0-SHA256SUMS.txt)

Then verify and extract:

```sh
shasum -a 256 -c HopHarbor-1.5.0-SHA256SUMS.txt
ditto -x -k HopHarbor-1.5.0-macos-source.zip .
cd HopHarbor-1.5.0
/usr/bin/python3 install.py
open "$HOME/Applications/HopHarbor.app"
```

The archive contains only tracked, reviewed public source, tests and project resources. It contains no installed bundle, Preview harness, Sessions, credentials, keys or real-session screenshots. Native compilation needs the complete extracted tree, including the terminal resources and the shared runtime modules; copying only `manager.py` is insufficient.

## Using this version

Search Sessions by name, address, user or Firewall. Filter Sessions by status and role, or Port Forwarding by type, Session and status. Options within a facet combine with OR; different facets and the search query combine with AND. Clearing filters keeps the search query. Bulk actions apply to the whole selected tab, including entries hidden by filters.

Disconnect All asks for confirmation. Port Forwarding stops all forwards; Sessions also stops standalone SSH connections. Deliberately stopped entries remain stopped during automatic retry and wake recovery. Reconnect All preserves deliberately stopped entries.

Click the status icon in Sessions or Port Forwarding to choose the Session color. The frame shows the chosen color, while the icon and its background show connection status. Existing saved and manual colors are retained. Firewall in use opens dependency details; the connection icon continues to show actual connection status.

Imported entries stay disconnected with autostart disabled. Credentials, local key paths and host trust are excluded from imports. Release checking shows notices for newer stable releases.

## SSH terminal workspace

Choose **Terminal** in the sidebar or **Window → Open Terminal**. On a saved Session, the **Open in Terminal** icon opens a tab directly. The macOS panel uses the saved SSH key, agent, or Keychain-backed authentication and the Session's Firewall chain. The terminal requires the saved host key to match.

Each tab has its own SSH process and scrollback. The tab menu provides **Duplicate**, **Connect**, **Disconnect**, and **Reconnect**. Duplicate opens a fresh connection using the same saved Session. Disconnect keeps its tab and scrollback. Drag tabs along the tab strip to reorder them. The arrows and wheel scroll the strip when it overflows. **Command-W** closes the selected tab while the terminal has focus.

Moving to another HopHarbor workspace keeps the tabs open. Closing the app completely ends its terminal tabs. Background forwarding is managed separately. After wake, OpenSSH reports any interrupted terminal connection. Use the tab's **Reconnect** action to start a fresh shell. Terminal output cannot write to the clipboard. Multi-line paste requires confirmation.

Use **Tools → Import configuration…** to preview a HopHarbor JSON or supported OpenSSH configuration before applying it. The Tools menu also exports JSON and OpenSSH configurations. Review the OpenSSH export report for settings that the target format does not represent. See [configuration interchange](configuration-interchange.md) for the supported OpenSSH directives and the portable JSON format.

## Reproduce the local tests

Run the portable suite from the integrated release checkout.

```bash
python3 -m unittest discover -s tests -v
```

On macOS, the native smoke test uses a temporary signed test bundle, two loopback-only OpenSSH listeners, generated keys and a restricted command fixture. It verifies the actual WebKit terminal, SSH through a Firewall, wake notification handling, paste restrictions, reconnect behavior and tab interaction. It needs an ordinary macOS desktop login, Apple Command Line Tools and the system OpenSSH server executable. Use a report path outside the checkout that does not already exist.

```bash
python3 tests/macos_terminal_native_smoke.py --report /tmp/hopharbor-native-terminal-results.json
```

For installer and upgrade checks, point `tests/macos_install_upgrade_smoke.py` at a verified local macOS arm64 GOST archive and a git ref with the previous macOS sources. The test uses temporary application and data roots. It verifies the signed payload and which files are preserved without registering or starting a LaunchAgent.

When reporting a problem, include app version/build and a short description. Remove hosts, usernames, keys, tokens and other personal details from logs or screenshots.
