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

Use **Open in Terminal** on a Session card to open an SSH tab inside the app. Terminal tabs use the Session’s authentication and Firewall route. Closing a terminal tab closes its own shell.

Tools provides configuration import, export and Undo. See [configuration interchange](configuration-interchange.md) for supported OpenSSH directives and the portable JSON format. Imported entries stay disconnected with autostart disabled; credentials, local key paths and host trust are not imported. Release checking only notifies about newer stable releases; it never downloads or installs updates.

When reporting a problem, include app version/build and a short description. Remove hosts, usernames, keys, tokens and other personal details from logs or screenshots.
