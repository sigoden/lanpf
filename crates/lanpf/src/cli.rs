//! Command-line definition.

use clap::{Args, Parser, Subcommand};
use std::fmt;

#[derive(Debug, Parser)]
#[command(name = "lanpf", version, about = "LAN port-forwarding manager")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List devices with an authorization relationship in either direction.
    Peers(JsonArgs),
    /// Authorize one or more devices to access this machine, or pick from a scan.
    Grant(GrantArgs),
    /// Remove one or more known devices, revoking authorization and dropping sessions.
    Revoke(RevokeArgs),
    /// List forwarding rules.
    Ports(JsonArgs),
    /// Create one or more forwarding rules to a peer.
    Forward(ForwardArgs),
    /// Remove one or more forwarding rules.
    Unforward(UnforwardArgs),
    /// Update the address used to reach a known device.
    #[command(hide = true)]
    SetAddress(SetAddressArgs),
    /// Run the daemon in the foreground (debugging).
    Serve(ServeArgs),
    /// Manage the background daemon.
    #[command(subcommand)]
    Daemon(DaemonCmd),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Detach from the console; used by the Windows login autostart entry.
    #[arg(long, hide = true)]
    pub hidden: bool,
}

#[derive(Debug, Args)]
pub struct JsonArgs {
    /// Print machine-readable JSON (`schema: 2`).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GrantArgs {
    /// Peer selectors (`<name>`, `<uuid>`, `<ip>[:port]`). Omit to scan and pick.
    #[arg(value_name = "PEER", num_args = 0..)]
    pub peers: Vec<String>,
    /// Replace a device's key after a reinstall.
    #[arg(long)]
    pub force: bool,
    /// Print JSON instead of text (requires at least one PEER).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// Peer selectors (`<name>`, `<uuid>`, `<ip>[:port]`).
    #[arg(value_name = "PEER", required = true, num_args = 1..)]
    pub peers: Vec<String>,
    /// Print JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ForwardArgs {
    /// Peer selector (`<name>@<address>`, `<uuid>`, or `<ip>[:port]`).
    #[arg(value_name = "PEER")]
    pub peer: String,
    /// Target port, optionally mapped to a local port (`PORT` or `PORT:LOCAL_PORT`).
    #[arg(value_name = "PORT[:LOCAL_PORT]", required = true, num_args = 1..)]
    pub ports: Vec<String>,
    /// Print machine-readable JSON (`schema: 2`).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UnforwardArgs {
    /// Peer selector (`<name>@<address>`, `<uuid>`, or `<ip>[:port]`).
    #[arg(value_name = "PEER")]
    pub peer: String,
    /// Target port, optionally mapped to a local port (`PORT` or `PORT:LOCAL_PORT`).
    #[arg(value_name = "PORT[:LOCAL_PORT]", required = true, num_args = 1..)]
    pub ports: Vec<String>,
    /// Print machine-readable JSON (`schema: 2`).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SetAddressArgs {
    /// Peer selector (`<name>`, `<name>@<address>`, or `<uuid>`).
    #[arg(value_name = "PEER")]
    pub peer: String,
    /// New address as `<ip>[:port]`; the port defaults to 47811.
    #[arg(value_name = "ADDRESS")]
    pub address: String,
    /// Print JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum DaemonCmd {
    /// Start the background daemon.
    Start,
    /// Stop the background daemon.
    Stop,
    /// Show daemon status.
    Status(JsonArgs),
    /// Register login autostart (systemd user unit / LaunchAgent / HKCU Run).
    Install,
    /// Uninstall login autostart.
    Uninstall,
}

/// A forwarding port specification: `<server_port>` or `<server_port>:<local_port>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortSpec {
    /// Port listening on the peer (1..=65535).
    pub server_port: u16,
    /// Explicit local loopback port (`0` picks a free port). `None` means
    /// "use the server port"; `unforward` also treats `None` as a wildcard.
    pub local_port: Option<u16>,
}

impl PortSpec {
    /// Local port used when creating a forwarding rule.
    pub fn listen_port(self) -> u16 {
        self.local_port.unwrap_or(self.server_port)
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.local_port {
            Some(local) => write!(f, "{}:{local}", self.server_port),
            None => write!(f, "{}", self.server_port),
        }
    }
}

/// Parse an ASCII decimal port specification `PORT[:LOCAL_PORT]`.
pub fn parse_port_spec(raw: &str) -> Result<PortSpec, String> {
    let mut parts = raw.split(':');
    let server_raw = parts.next().unwrap_or("");
    let local_raw = parts.next();
    if parts.next().is_some() {
        return Err("expected PORT or PORT:LOCAL_PORT".into());
    }
    let server = parse_decimal(server_raw, "server port")?;
    if server == 0 || server > u16::MAX as u32 {
        return Err("server port must be between 1 and 65535".into());
    }
    let local_port = match local_raw {
        None => None,
        Some(local_raw) => {
            let local = parse_decimal(local_raw, "local port")?;
            if local > u16::MAX as u32 {
                return Err("local port must be between 0 and 65535".into());
            }
            Some(local as u16)
        }
    };
    Ok(PortSpec {
        server_port: server as u16,
        local_port,
    })
}

fn parse_decimal(raw: &str, label: &str) -> Result<u32, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{label} must be ASCII decimal digits"));
    }
    raw.parse::<u32>()
        .map_err(|_| format!("{label} is out of range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> PortSpec {
        parse_port_spec(raw).unwrap_or_else(|e| panic!("`{raw}` should parse: {e}"))
    }

    #[test]
    fn port_spec_accepts_expected_forms() {
        assert_eq!(
            parse("3000"),
            PortSpec {
                server_port: 3000,
                local_port: None
            }
        );
        assert_eq!(parse("3000").listen_port(), 3000);
        assert_eq!(
            parse("5000:5000"),
            PortSpec {
                server_port: 5000,
                local_port: Some(5000)
            }
        );
        assert_eq!(
            parse("8080:0"),
            PortSpec {
                server_port: 8080,
                local_port: Some(0)
            }
        );
        assert_eq!(parse("8080:0").listen_port(), 0);
        assert_eq!(parse("1:65535").listen_port(), 65535);
        assert_eq!(parse("8080:0").to_string(), "8080:0");
        assert_eq!(parse("3000").to_string(), "3000");
    }

    #[test]
    fn port_spec_rejects_invalid_forms() {
        for raw in [
            "0",
            "65536",
            "3000:",
            ":3000",
            "3000:65536",
            "abc",
            "3000:1:2",
            "-1",
            "+1",
            "",
            "3000:-1",
            "3000:abc",
        ] {
            assert!(parse_port_spec(raw).is_err(), "`{raw}` should be rejected");
        }
    }
}
