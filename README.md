# lanpf

**Reach a service on another computer in your LAN as if it were running on your own machine.**

`lanpf` forwards TCP ports between computers on the same LAN. Install it on two machines, authorize one to use the other, and `127.0.0.1:3000` on one machine reaches the dev server on the other. No router changes, no public exposure, no SSH tunnel, no root.

## Features

- **Use a LAN service as if it were local.** `lanpf forward nix 3000` makes `127.0.0.1:3000` on your machine reach port 3000 on `nix`; `3000:8080` uses another local port and `3000:0` picks a free one.
- **Discover devices automatically.** `lanpf grant` finds other instances on the LAN, and `lanpf peers` shows which devices are available and which are authorized.
- **One-way access, revocable at any time.** Authorize one machine to reach services on another without granting access in return; `lanpf revoke` cuts off existing access immediately.
- **Runs anywhere, no root.** One binary for Linux, macOS and Windows, with optional login autostart.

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

`lanpf daemon install` registers it at login. Data commands only auto-start the daemon on the machine you run them on, so start it on both machines before granting.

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

If `mac-mini` is not listed, check that its daemon is running (`lanpf daemon status` on that machine) and that mDNS is not blocked; see [If mDNS discovery fails](#if-mdns-discovery-fails).

By default, authorized devices can reach every listening port on this machine. To limit that, see [Exposure](docs/usage.md#exposure).

**3. On `mac-mini`, forward a port.**

```sh
$ lanpf forward nix 3000
created 3000 -> nix@192.168.8.10:3000 (active)

$ curl http://127.0.0.1:3000

$ lanpf forwards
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

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
