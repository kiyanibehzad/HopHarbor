# HopHarbor 1.5.0 · build 18

[Release downloads](https://github.com/kiyanibehzad/HopHarbor/releases/tag/v1.5.0) · [Official website](https://kiyanibehzad.github.io/HopHarbor/)

- On macOS, open a saved Session in the embedded SSH Terminal. Use tabs to keep shell connections separate and rearrange or close them as needed.
- Duplicate a Session from its card to prepare an independent copy. Review its authentication settings before connecting.
- Preview portable JSON and supported OpenSSH configurations before merging them. Review the OpenSSH export report for settings that format cannot represent. See the [interchange guide and examples](configuration-interchange.md).
- HopHarbor checks endpoint edits against the previously trusted host key and asks before reconnecting the affected connections. Wake recovery tracks pending SSH connections and limits repeated listener checks.

| Platform | Release format | Installation |
| --- | --- | --- |
| macOS 13+ on Apple Silicon | Source ZIP | [macOS source guide](macos-1.5.0.md) |
| Ubuntu 26.04 LTS on amd64 or arm64 | DEB | [Ubuntu guide](ubuntu.md) |
| Windows Preview on x64 or ARM64 | Unsigned Setup and portable ZIP | [Windows guide](../packaging/windows/README.md) |

The release page records the exact source commit and validation scope for the published packages. Verify each download against the accompanying SHA-256 checksum file.
