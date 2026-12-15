# Configuration interchange

Open **Tools → Import configuration…** and choose a file. The preview detects the format from its content and shows the filename and detected type before merging. **Export JSON backup…** uses HopHarbor's portable JSON v1, which retains Session names, colors, Firewall references, auth method and identity requirement, and TCP, SOCKS and HTTP forwarding definitions including pools. Credentials, local key paths, host trust, device-wide settings and active processes are excluded. Every new imported entry starts disconnected with auto-connect disabled. Review the preview before applying a merge. **Undo last import** is available if saved settings have not subsequently changed and imported connections are stopped.

- [JSON Schema 2020-12](schema/hopharbor-config-v1.schema.json)
- [Synthetic JSON v1 example](examples/hopharbor-config-v1.example.json)
- [Synthetic OpenSSH example](examples/openssh-config.example.conf)

The JSON schema describes structural validation. The controller additionally enforces unique IDs and local ports, graph references, absence of Firewall cycles, literal host syntax, free local ports and the 256 KiB file limit.

## OpenSSH configuration

**Import configuration…** also accepts a UTF-8 textual OpenSSH configuration, including an extensionless config file. Supported options are:

- One explicit, literal alias per `Host` block, with `HostName`, `User`, `Port`, `ServerAliveInterval` and `ServerAliveCountMax`. If User is omitted, the valid local username is used and reported in the preview. Defaults before a named block or in `Host *` are supported for User, Port, keepalive and recognized omitted options; scalar values use first-value-wins order.
- `ProxyJump` references other declared aliases. A comma-separated chain must agree with the separately declared direct and intermediate Firewall relationships. Inline user/port and undeclared jump endpoints are rejected.
- `LocalForward` maps a TCP forward and `DynamicForward` maps a SOCKS forward. Local listeners must be a bare port, `127.0.0.1:port` or `localhost:port` (mapped to IPv4 loopback). Local ports are 1024–65535. Remote TCP destinations may use literal hostnames, IPv4 or bracketed IPv6.

No local key, agent path, trust database, or authentication credential is imported. Recognized unsupported options are omitted, with their names and counts in the preview. IdentityFile and IdentitiesOnly yes mark a Session as requiring a locally selected identity file. The adapter rejects Include, Match, ProxyCommand, LocalCommand, nonliteral Host patterns, hostname expansion, ambiguous duplicate Host blocks, unsupported directives and listeners outside IPv4 loopback. It never runs ssh, shell commands, expands includes or resolves network names. Existing saved settings are merged by deterministic alias/forward identity, with changed overlapping identities and occupied local ports reported as conflicts. OpenSSH files share an alias namespace to avoid silently duplicating conflicting aliases on reimport.

**Export OpenSSH config…** shows a report before the save dialog. Literal Session names are retained as aliases; complex or duplicate names receive readable stable unique aliases. Explicit HostName, User, Port, keepalive, ProxyJump, LocalForward and DynamicForward are exported. HTTP proxy entries are omitted. Forwarding pools become one SSH connection; the report counts affected pools, and identity paths, auth method, host trust, colors, probe type and auto-connect are omitted. If a TCP forwarding had an HTTP probe, its raw TCP endpoint is represented; the probe metadata is omitted. Review the exported configuration before using it with your own OpenSSH client. HopHarbor does not execute it.

Remote Desktop Manager (RDM), vendor XML, unknown formats and unsupported JSON schema versions are reported as unsupported. There is no RDM adapter or mapping interface.
