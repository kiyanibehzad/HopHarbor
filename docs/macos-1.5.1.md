# macOS source release — 1.5.1 / build 19

HopHarbor 1.5.1 build 19 is a macOS source release for **Apple Silicon / arm64, macOS 13 or later**.

[Release notes, downloads and validation scope](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.1)

If your Mac runs 1.5.0 or earlier, use this direct link to find the update. [Ubuntu and Windows Preview downloads remain at 1.5.0 build 18](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.0).

## Before installing

Use your ordinary macOS account. Python 3.9 or later, Git, and Apple Xcode Command Line Tools with Swift are required. The installer uses `/usr/bin/python3` and `/usr/bin/xcrun`; if needed, complete `xcode-select --install` first. Intel Macs are not supported.

An upgrade replaces `~/Applications/HopHarbor.app` and the per-user background service. The installer stops existing connections; `--no-start` also stops the old service before replacing files. If your Internet access depends on HopHarbor, establish and verify an independent working connection first and preserve a private backup of the old app, runtime payload, LaunchAgent and data. The installer has no automatic rollback. Do not export or publish your credentials or private settings.

## Build from the exact release ref

```sh
git clone --branch v1.5.1 --depth 1 https://github.com/kiyanibehzad/HopHarbor.git HopHarbor-1.5.1
cd HopHarbor-1.5.1
/usr/bin/python3 install.py
open "$HOME/Applications/HopHarbor.app"
```

Review the source before running the installer. It downloads checksum-pinned GOST 3.3.1, builds the native panel and Keychain helper, and installs the per-user controller. Existing local settings and Keychain entries are retained. Fresh installs start with empty settings. The local app is ad-hoc signed; no notarized Mac binary is supplied.

## Or use the checked source archive

Download both files into one empty directory:

- [HopHarbor-1.5.1-macos-source.zip](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.1/HopHarbor-1.5.1-macos-source.zip)
- [HopHarbor-1.5.1-SHA256SUMS.txt](https://github.com/kiyanibehzad/HopHarbor/releases/download/v1.5.1/HopHarbor-1.5.1-SHA256SUMS.txt)

Then verify and extract:

```sh
shasum -a 256 -c HopHarbor-1.5.1-SHA256SUMS.txt
ditto -x -k HopHarbor-1.5.1-macos-source.zip .
cd HopHarbor-1.5.1
/usr/bin/python3 install.py
open "$HOME/Applications/HopHarbor.app"
```

The archive contains only tracked, reviewed public source, tests and project resources. It contains no installed bundle, Preview harness, Sessions, credentials, keys or real-session screenshots. Native compilation needs the complete extracted tree, including the terminal resources and the shared runtime modules; copying only `manager.py` is insufficient.

## Wake recovery

On wake or after a network change, HopHarbor rechecks SSH transports before sending new proxy traffic through them. It waits when the route is unavailable and staggers reconnection attempts. A healthy connection can keep carrying traffic while other pool members reconnect. Supported proxies can briefly wait for a verified connection during recovery. Deliberately stopped entries stay stopped.

This update also handles early closure of OpenSSH's askpass pipe while retaining the existing Keychain helper. Terminal tabs still use their own OpenSSH processes. If a shell was interrupted, use **Reconnect** on that tab.

See the [macOS 1.5.0 guide](macos-1.5.0.md#ssh-terminal-workspace) for the terminal workspace, or the [main guide](../README.md#first-session) for a first Session. Remove hosts, usernames, keys, tokens and other personal details when sharing logs or screenshots.
