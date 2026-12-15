# Known limitations

## Port enumeration

- Only TCP `LISTEN` sockets are enumerated; UDP, established connections and TIME_WAIT are not.
- Under user permissions, other users' PID, process name and user may be invisible; the port is listed with owner `-` (common for system services such as systemd-resolved and sshd on Linux).
- macOS merges the full `LISTEN` set from `/usr/sbin/netstat` because libproc only reads the current user's sockets; root-owned ports are listed but their attribution stays `-` (low root-owned ports such as 22 are listed normally).
- Listeners inside Docker containers, WSL2 or other network namespaces are not enumerated; published container ports appear, usually with `-` attribution.
- Attribution is best effort: PID reuse, short-lived processes and kernel sockets can leave the owner missing.
- Ports are polled every 2 seconds; a target can appear or disappear with up to about 2 seconds of delay.

## Discovery and authorization

- mDNS may be blocked by firewalls, AP client isolation, VPNs or the macOS 15+ "Local Network" permission; fall back to `lanpf grant <ip>[:port]`.
- Interactive `lanpf grant` without a selector needs at least one discovered device; without mDNS, pass the address explicitly.
- Discovered name, UUID and key come from the mDNS TXT record and are unauthenticated until the grant handshake; a forged record can still show an attacker under a chosen name. Manual addresses are trust-on-first-use; verify the printed fingerprint if the LAN is not trusted.
- The target must be online to be granted (it must run `lanpf serve`).
- The grant is one-way; authorize the other direction separately if needed.
- IPv6 link-local addresses need a scope id (`fe80::1%eth0`), and the `%` form is not parsed; prefer IPv4 or global IPv6.
- `lanpf peers` combines running mDNS instances with local trust records: `none` for LAN-only instances, `given` for devices this machine authorized (kept while offline), `received` for devices that authorized this machine (only shown while an authenticated session is active), and `mutual` when both grants exist and a session is active. Session hellos refresh `may_dial` from the peer's authenticated `may_connect`, so a one-sided revoke downgrades `mutual` even if the reverse grant reconnects the session. Discovered entries stay listed until mDNS withdraws them or their cache records expire. Persistent `may_dial` records without a session appear as `none` when the device is still discovered, or are hidden when offline.

## Exposure

- Exposure is machine-wide, not per device.
- The whitelist does not bind a service; a whitelisted port becomes reachable when something listens on it, and a forward can be created before that as `target_gone`.
- In all mode any non-agent target port is accepted for a forwarding rule, even before a service listens; in whitelist mode only ports covered by the configured entries or ranges are accepted.
- The agent port and local forwarding listeners are never exposed or valid forwarding targets.
- There is no public command to browse local ports, remote exposure lists or inbound references; edit `agent.expose_ports` in `config.toml` to change exposure.

## Sessions and forwarding

- TCP only; no UDP, multi-hop, NAT traversal or public relay.
- The target must pass the server's exposure policy. A non-listening target in all mode or a covered whitelist target creates a `target_gone` rule that becomes active when the service starts; actual connections still require a Native listener on the serving side.
- Forwarding listeners are forced to `127.0.0.1`.
- While the peer is offline the listener stays in place but new connections close immediately; they resume when the peer returns. `lanpf forwards` shows such rules as `peer_offline`.
- `PEER` (`<name>@<address>`) is a per-command view built from mDNS, the stored address and the hostname from the last authenticated hello; the UUID is the identity.
- The daemon updates stored addresses from successful dials, mDNS, inbound sessions and `lanpf set-address`, and re-advertises within about 60 seconds of a network change. Re-advertising briefly removes the device from mDNS discovery; sessions and rules are unaffected.
- Selectors accept a full UUID, a unique short prefix, a unique name, the current `name@address`, and a bare address; an ambiguous match exits 2 with the candidates. `lanpf unforward` resolves selectors offline without dialing.
- Rules exist only on the consumer side; the exposing side keeps internal inbound references for lifecycle cleanup.
- A pure consumer always dials; the UUID dialer election applies only when both sides have authorized each other.
- A session carries at most `agent.max_streams` streams (default 256, maximum 511), opens at most `agent.max_new_streams_per_sec` per direction per second (default 100), and closes a stream idle for 30 minutes. When the stream limit is reached, the least recently active stream that has been idle for at least two minutes is closed to make room.
- One rule per `(peer, target_port)`; one rule per local listening port; `:0` as the local port lets the OS pick a free loopback port. `lanpf forwards` includes `active`, `peer_offline`, `target_gone` and `listen_error` rules.
- Both sides must allow inbound traffic on the agent port, or dialing fails in both directions.
- Revoking does not notify the consumer; its known-server record stays and reports offline until a later grant.
- A session is shared by both directions; revoking one direction drops it, and the other recovers on the next dial if still authorized.

## Permissions and low ports

- Linux/macOS: a user process cannot listen on `<1024`; `lanpf forward <peer> 8080:80` exits 7. Windows usually allows it.
- Native low ports can still be exposed and used as forwarding targets.

## Security

- No per-device port ACL, no code-based MITM resistance, Windows named pipes not restricted to the current-user SID alone, no code signing, and no auto-update, telemetry or multi-user support. See the [Security model](security.md) for accepted risks.

## Configuration and operations

- Changed `agent.listen` and `discovery.mdns` settings need a daemon restart; all other settings hot-reload within about 5 seconds.
- macOS autostart is a LaunchAgent; from a plain SSH session it may activate only at the next GUI login.
- Logs rotate once at 5 MiB when the CLI spawns the daemon and do not rotate while running.
- One instance per `LANPF_HOME`/user runtime directory.
- Config, database and identity live under the user directory; backing up the data directory preserves identity, authorizations and rules.

## Platform notes

- Windows: the IPC pipe name includes the runtime directory, so each `LANPF_HOME` gets its own daemon; the HKCU Run entry does not carry `LANPF_HOME` and always uses the default data directory.
- Win32-OpenSSH terminates the process tree on disconnect, so an SSH-spawned daemon does not outlive the session; keep `lanpf serve` open for long remote tests.
- The loopback E2E suite is Unix-only; Windows runs the unit tests only.
