# Installation and operations

`lanpf` is a single portable binary; there is no installer or system service to set up.

## Pre-built binaries

Download the archive for your platform from [GitHub Releases](https://github.com/sigoden/lanpf/releases/latest), unpack it, and put `lanpf` (`lanpf.exe` on Windows) in a directory on your `PATH`.

| Platform | Target | Archive |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-musl` | `lanpf-v*-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 | `aarch64-unknown-linux-musl` | `lanpf-v*-aarch64-unknown-linux-musl.tar.gz` |
| Linux armv7 | `armv7-unknown-linux-musleabihf` | `lanpf-v*-armv7-unknown-linux-musleabihf.tar.gz` |
| Linux armv6 | `arm-unknown-linux-musleabihf` | `lanpf-v*-arm-unknown-linux-musleabihf.tar.gz` |
| macOS Intel | `x86_64-apple-darwin` | `lanpf-v*-x86_64-apple-darwin.tar.gz` |
| macOS Apple silicon | `aarch64-apple-darwin` | `lanpf-v*-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `x86_64-pc-windows-msvc` | `lanpf-v*-x86_64-pc-windows-msvc.zip` |
| Windows arm64 | `aarch64-pc-windows-msvc` | `lanpf-v*-aarch64-pc-windows-msvc.zip` |

The Linux binaries are statically linked against musl, so they run without matching system libraries.

**Unix installer.** `install.sh` detects the platform, downloads the latest release and installs the binary:

```sh
curl -fsSL https://raw.githubusercontent.com/sigoden/lanpf/main/install.sh | sh -s -- --to "$HOME/.local/bin"
```

| Option | Description |
| --- | --- |
| `--to DIR` | Install directory (default `/usr/local/bin`) |
| `--tag TAG` | Specific release instead of the latest |
| `--target TARGET` | Override platform detection, e.g. `x86_64-unknown-linux-musl` |
| `--force`, `-f` | Overwrite an existing binary |

Needs `curl`, `tar` and `install`. Installing to `/usr/local/bin` usually requires root; `--to "$HOME/.local/bin"` avoids that if the directory is in `PATH`.

## Build from source

Rust 1.84 or newer:

```sh
cargo build --release -p lanpf              # target/release/lanpf
cargo install --path crates/lanpf --locked
```

## First run and autostart

Data commands auto-start the daemon on the local machine; `lanpf daemon start`, `stop` and `status` manage it explicitly, and `lanpf serve` runs it in the foreground with logs on stderr. Discovery and grants need the other machine's daemon running as well; see [Authorization](usage.md#authorization-one-way).

Login autostart is optional: `lanpf daemon install` registers it and `lanpf daemon uninstall` removes it.

| Platform | Mechanism |
|---|---|
| Linux | systemd user unit `~/.config/systemd/user/lanpf.service`; falls back to `~/.config/autostart/lanpf.desktop` without systemd |
| macOS | LaunchAgent `~/Library/LaunchAgents/com.lanpf.serve.plist` |
| Windows | HKCU `...\CurrentVersion\Run\lanpf`, running `serve --hidden` |

On macOS, `daemon install` from a plain SSH session may register the plist but activate it only at the next GUI login; run it from Terminal.app to activate immediately. The Windows Run entry does not carry `LANPF_HOME`, so autostart always uses the default data directory.

## Firewall and ports

- Allow inbound TCP on the agent port (default 47811); mDNS uses UDP 5353.
- If mDNS is blocked, authorize manually with `lanpf grant <ip>[:port]`.
- macOS may prompt to allow incoming connections and, on 15+, for "Local Network" access; Windows Firewall prompts on first listen (allow private networks).
- A daemon started from SSH or login autostart cannot show that prompt. On a Public network profile Windows blocks inbound by default, so add the inbound TCP rule yourself (and UDP 5353 if you rely on discovery), for example from an elevated prompt:

  ```sh
  netsh advfirewall firewall add rule name="lanpf" dir=in action=allow protocol=TCP localport=47811
  ```

- The agent port is `[agent] listen` in `config.toml`, default `0.0.0.0:47811`; restart after changing it. Only this port needs an inbound rule.

## Logs and troubleshooting

```sh
lanpf daemon status
tail -f ~/.local/state/lanpf/lanpf.log
RUST_LOG=debug lanpf serve
```

| Symptom | Action |
|---|---|
| `daemon did not start within 5s` | Check the logs; verify the agent port is not in use |
| `lanpf grant` or `lanpf forward` cannot reach the peer | Check the peer daemon and inbound agent-port firewall rules |
| `lanpf forward` cannot bind locally | Check for an occupied or duplicate port, or a local port `<1024`; see [Forwarding](usage.md#forwarding) |
| Port owner shows `-` | Process not visible to this user; the port still works |

Exit code meanings are in [Exit codes](usage.md#exit-codes).

## Upgrade, backup and uninstall

- Upgrading the binary keeps the identity (`identity.key` is persisted); deleting the data directory or reinstalling the OS creates new keys, so re-authorize with `lanpf grant <peer> --force`.
- Restart a running daemon after upgrading (`lanpf daemon stop`, then `lanpf daemon start`) because the CLI and daemon IPC surface changes together.
- Backing up the data directory preserves identity, authorizations and rules.

```sh
lanpf daemon uninstall
lanpf daemon stop
rm -rf ~/.config/lanpf ~/.local/share/lanpf ~/.local/state/lanpf
```

macOS uses `~/Library/Application Support/lanpf`; Windows uses `%APPDATA%\lanpf` and `%LOCALAPPDATA%\lanpf`.
