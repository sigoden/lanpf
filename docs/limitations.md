# Known limitations

## Port enumeration

- Only TCP `LISTEN` sockets are enumerated; UDP, established connections and TIME_WAIT are not.
- Under user permissions, other users' PID, process name and user may be invisible; the port is listed with owner `-` (common for system services such as systemd-resolved and sshd on Linux).
- macOS merges the full `LISTEN` set from `/usr/sbin/netstat` because libproc only reads the current user's sockets; root-owned ports are listed but their attribution stays `-`.
- Listeners inside Docker containers, WSL2 or other network namespaces are not enumerated; published container ports appear, usually with `-` attribution.
- Attribution is best effort: PID reuse, short-lived processes and kernel sockets can leave the owner missing.
- Ports are polled every 2 seconds; a target can appear or disappear with up to about 2 seconds of delay.

## Discovery and authorization

- mDNS may be blocked by firewalls, AP client isolation, VPNs or the macOS 15+ "Local Network" permission; fall back to `lanpf grant <ip>[:port]`.
- Interactive `lanpf grant` without a selector needs at least one discovered device; without mDNS, pass the address explicitly.
- Discovered name, UUID and key come from the mDNS TXT record and are unauthenticated until the grant handshake; a forged record can still show an attacker under a chosen name. See the [Security model](security.md#explicitly-accepted-risks).
- The target must be online to be granted (it must run `lanpf serve`).
- IPv6 link-local addresses need a scope id (`fe80::1%eth0`), and the `%` form is not parsed; prefer IPv4 or global IPv6.

## Sessions and forwarding

- TCP only; no UDP, multi-hop, NAT traversal or public relay.
- While the peer is offline the listener stays in place but new connections close immediately; they resume when the peer returns.
- The daemon updates stored addresses from successful dials, mDNS, inbound sessions and `lanpf set-address`, and re-advertises within about 60 seconds of a network change. Re-advertising briefly removes the device from mDNS discovery; sessions and rules are unaffected.

## Permissions and low ports

- Linux/macOS: a user process cannot listen on `<1024`; `lanpf forward <peer> 8080:80` exits 7. Windows usually allows it.
- Low ports can still be exposed and used as forwarding targets.

## Operations and platform notes

- Logs rotate once at 5 MiB when the CLI spawns the daemon and do not rotate while running.
- One instance per `LANPF_HOME`/user runtime directory; on Windows the IPC pipe name includes the runtime directory, so each `LANPF_HOME` gets its own daemon.
- Win32-OpenSSH terminates the process tree on disconnect, so an SSH-spawned daemon does not outlive the session; keep `lanpf serve` open for long remote tests.
