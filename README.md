# lanpf

**Reach a service on another computer in your LAN as if it were running on your own machine.**

`lanpf` forwards TCP ports between computers on the same LAN. Install it on two machines, authorize one to use the other, and `127.0.0.1:3000` on one machine reaches the dev server on the other. No router changes, no public exposure, no SSH tunnel, no root.

## Features

**Forwarding**

- **Local loopback forwarding.** `lanpf forward <peer> 3000` opens `127.0.0.1:3000` on the machine running the command; `3000:8080` picks another local port and `3000:0` picks a free one.
- **Create rules before the service starts.** A forwarding rule can target a port that is not listening yet; it stays `target_gone` and becomes `active` when the service comes up.
- **Zero-config discovery.** `lanpf grant` without a selector finds devices over mDNS, so you do not have to know addresses or ports.
- **Visible state.** `lanpf peers` lists authorization relationships in either direction (`inbound`, `outbound` or `both`) online first and marks offline ones; `lanpf ports` shows every rule as `active`, `peer_offline`, `target_gone` or `listen_error`.

**Access control**

- **One-way authorization.** The machine that exposes a service authorizes the machine that may use it. No pairing code, no waiting screen, and no reciprocal access unless you grant it.
- **Explicit exposure.** Share every listening port by default, or whitelist ports and ranges in `config.toml`. A whitelisted port can be shared before its service starts.
- **Instant revocation.** `lanpf revoke` removes the device from `lanpf peers` in either direction, drops the live session and deletes its forwarding rules.

**Trust and identity**

- **Safe by default.** Forwarded ports bind `127.0.0.1`, the agent port is the only LAN-facing listener, and sessions use TLS 1.3 with pinned Ed25519 keys.
- **Identity survives network changes.** A stable UUID and pinned key follow a device across IP changes, with the hidden `lanpf set-address` when mDNS cannot be used.

**Operations**

- **One binary, no root.** Linux, macOS and Windows; runs as your user with no system service, and login autostart is optional.
- **Scriptable and self-starting.** `--json` with `schema: 2` plus stable exit codes; data commands auto-start the local daemon.

## Install

Download the archive for your platform from [GitHub Releases](https://github.com/sigoden/lanpf/releases/latest), unpack it, and put `lanpf` (`lanpf.exe` on Windows) in your `PATH`.

Unix one-liner:

```sh
curl -fsSL https://raw.githubusercontent.com/sigoden/lanpf/main/install.sh | sh -s -- --to "$HOME/.local/bin"
```

Build from source (Rust 1.84 or newer):

```sh
cargo install --path crates/lanpf --locked
```

## Quick start

`nix` runs a web app on port 3000; open it from `mac-mini`.

**1. Start the daemon on both machines.**

Devices are advertised and reached through the daemon, so it must already be running on the other machine before you grant:

```sh
lanpf daemon start    # background, run on both nix and mac-mini
# lanpf serve         # foreground alternative, logs on stderr
```

`lanpf daemon install` registers the daemon at login. Data commands auto-start it only on the machine you run them on, so starting `lanpf grant` on `nix` does not start anything on `mac-mini`; a device whose daemon is not running cannot be discovered or granted.

**2. On `nix`, authorize `mac-mini`.**

```sh
$ lanpf grant
discovered devices:
  1. 5e6f7a8b   mac-mini@192.168.8.11    unknown
select device [1-1] (q to cancel): 1
granted mac-mini@192.168.8.11 [5e6f7a8b]
key fingerprint: 1a2b...
mac-mini@192.168.8.11 may now connect and forward exposed ports on this machine
```

You can also pass selectors directly: `lanpf grant mac-mini@192.168.8.11`.

If `mac-mini` is not listed, check that its daemon is running (`lanpf daemon status` on that machine) and that mDNS is not blocked; see [If mDNS discovery fails](#if-mdns-discovery-fails). `lanpf grant` also needs the other machine's daemon, because the grant handshake runs against its agent port.

**3. Optionally restrict what it can reach.** Without a whitelist every listening port is exposed. Add one in `config.toml`:

```toml
[agent]
expose_ports = ["3000", "3001", "8000-8100"]
```

The daemon picks up the whitelist within about 5 seconds. A whitelisted port may be defined before its service listens.

**4. On `mac-mini`, forward a port.**

```sh
$ lanpf forward nix 3000
created 3000 -> nix@192.168.8.10:3000 (active)

$ curl http://127.0.0.1:3000

$ lanpf ports
LOCAL  PEER ID   PEER               TARGET  STATE   SINCE    ERROR
3000   5e6f7a8b  nix@192.168.8.10   3000    active  just now -
```

If 3000 is taken locally, `lanpf forward nix 3000:0` picks a free loopback port. You can create several rules at once: `lanpf forward nix 3000 5000:5000 8080:0`. Remove a forward with `lanpf unforward nix 3000` (it works even while `nix` is offline).

### If mDNS discovery fails

Some firewalls, VPNs and Wi-Fi access points block mDNS. On `nix`, authorize `mac-mini` by address instead: `lanpf grant 192.168.8.11` (add `:port` when its agent port is not 47811). If `nix`'s address changes later, update it on `mac-mini` with the hidden advanced command `lanpf set-address nix 192.168.8.23`.

## Documentation

| Document | Covers |
| --- | --- |
| [Installation and operations](docs/install.md) | Downloads, source builds, autostart, firewall, logs, upgrades, uninstall |
| [Usage and command reference](docs/usage.md) | Commands, selectors, exposure, forwarding, JSON, exit codes, configuration |
| [Security model](docs/security.md) | Trust boundaries, authorization, exposure, transport, accepted risks |
| [Known limitations](docs/limitations.md) | Platform behaviour and current gaps |
| [Tests and verification](docs/verification.md) | Automated coverage and current verification status |

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
