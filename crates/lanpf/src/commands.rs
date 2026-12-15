//! Implementation of the CLI subcommands (client side).

use crate::cli::{parse_port_spec, Commands, DaemonCmd, PortSpec};
use crate::client::{self, CliError};
use crate::config::Config;
use crate::daemon;
use crate::install;
use crate::output::print_table;
use crate::paths::Paths;
use crate::util::{format_uptime, print_json, relative_time};
use lanpf_core::error::ExitCode;
use lanpf_core::ipc::*;
use lanpf_core::protocol::RuleState;
use lanpf_core::{short_id, short_ids, PROTOCOL_VERSION};
use serde::de::DeserializeOwned;
use std::io::{IsTerminal, Write};

fn decode<T: DeserializeOwned>(value: Option<serde_json::Value>) -> Result<T, CliError> {
    let value = value.unwrap_or(serde_json::Value::Null);
    serde_json::from_value(value).map_err(|e| {
        CliError::new(
            ExitCode::DaemonUnavailable,
            format!("bad daemon response: {e}"),
        )
    })
}

fn paths() -> Result<Paths, CliError> {
    Paths::resolve().map_err(CliError::internal)
}

pub async fn dispatch(command: Commands) -> Result<(), CliError> {
    match command {
        Commands::Grant(args) => grant(args).await,
        Commands::Revoke(args) => revoke(args).await,
        Commands::Peers(args) => peers(args).await,
        Commands::Forward(args) => forward(args).await,
        Commands::Ports(args) => ports(args).await,
        Commands::Unforward(args) => unforward(args).await,
        Commands::SetAddress(args) => set_address(args).await,
        Commands::Serve(args) => serve(args).await,
        Commands::Daemon(cmd) => match cmd {
            DaemonCmd::Start => daemon_start().await,
            DaemonCmd::Stop => daemon_stop().await,
            DaemonCmd::Status(args) => daemon_status(args.json).await,
            DaemonCmd::Install => install_autostart(),
            DaemonCmd::Uninstall => uninstall_autostart(),
        },
    }
}

async fn grant(args: crate::cli::GrantArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let mut selectors = args.peers.clone();
    if selectors.is_empty() {
        if args.json {
            return Err(CliError::new(
                ExitCode::Usage,
                "`lanpf grant --json` requires at least one PEER",
            ));
        }
        if !std::io::stdin().is_terminal() {
            return Err(CliError::new(
                ExitCode::Usage,
                "stdin is not a terminal; pass a PEER: `lanpf grant <name|uuid|ip>`",
            ));
        }
        let Some(selector) = interactive_grant_target(&paths).await? else {
            println!("cancelled");
            return Ok(());
        };
        selectors.push(selector);
    }

    let response = client::call(
        &paths,
        Command::PeerGrant {
            peers: selectors,
            force: args.force,
        },
        true,
    )
    .await?;
    let result: PeerGrantResult = decode(response.data)?;
    if args.json {
        print_json(&result).map_err(CliError::internal)?;
    } else {
        for peer in &result.granted {
            if peer.already_granted {
                println!(
                    "already granted {} [{}] (refreshed)",
                    peer.peer,
                    short_id(peer.id)
                );
            } else {
                println!("granted {} [{}]", peer.peer, short_id(peer.id));
            }
            println!("key fingerprint: {}", peer.fingerprint);
            println!(
                "{} may now connect and forward exposed ports on this machine",
                peer.peer
            );
        }
        for failure in &result.failed {
            eprintln!("failed to grant {}: {}", failure.peer, failure.message);
        }
    }
    if let Some(failure) = result.failed.first() {
        let code = ExitCode::from_code(failure.code).unwrap_or(ExitCode::AuthorizationFailed);
        return Err(CliError::new(code, ""));
    }
    Ok(())
}

async fn interactive_grant_target(paths: &Paths) -> Result<Option<String>, CliError> {
    let response = client::call(paths, Command::Scan { timeout_ms: 0 }, true).await?;
    let result: ScanResult = decode(response.data)?;
    let candidates: Vec<&ScanPeer> = result
        .peers
        .iter()
        .filter(|p| p.version == PROTOCOL_VERSION)
        .collect();
    if candidates.is_empty() {
        let incompatible = result.peers.len();
        let detail = if incompatible > 0 {
            format!(" ({incompatible} incompatible device(s) skipped)")
        } else {
            String::new()
        };
        return Err(CliError::new(
            ExitCode::DeviceNotFound,
            format!("no devices available to authorize{detail}; start `lanpf serve` on the other device or pass an address"),
        ));
    }
    println!("discovered devices:");
    for (index, peer) in candidates.iter().enumerate() {
        println!(
            "  {}. {:<10} {:<32} {}",
            index + 1,
            short_id(peer.id),
            peer.peer,
            if peer.authorized {
                "authorized"
            } else if peer.known {
                "server"
            } else {
                "unknown"
            }
        );
    }
    print!("select device [1-{}] (q to cancel): ", candidates.len());
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::new(ExitCode::Usage, format!("cannot read selection: {e}")))?;
    let line = line.trim();
    if line.eq_ignore_ascii_case("q") {
        return Ok(None);
    }
    let index: usize = line.parse().map_err(|_| {
        CliError::new(
            ExitCode::Usage,
            format!(
                "`{line}` is not a selection between 1 and {}",
                candidates.len()
            ),
        )
    })?;
    let Some(peer) = index.checked_sub(1).and_then(|i| candidates.get(i)) else {
        return Err(CliError::new(
            ExitCode::Usage,
            format!("selection must be between 1 and {}", candidates.len()),
        ));
    };
    Ok(Some(peer.id.to_string()))
}

async fn revoke(args: crate::cli::RevokeArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let response = client::call(&paths, Command::PeerRevoke { peers: args.peers }, true).await?;
    let result: PeerRevokeResult = decode(response.data)?;
    if args.json {
        return print_json(&result).map_err(CliError::internal);
    }
    for peer in &result.revoked {
        println!("revoked {} [{}]", peer.peer, short_id(peer.id));
        if peer.removed_rules > 0 {
            println!("removed {} forwarding rule(s)", peer.removed_rules);
        }
    }
    Ok(())
}

fn peer_rows(peers: &[PeerListEntry]) -> Vec<Vec<String>> {
    let mut sorted: Vec<&PeerListEntry> = peers.iter().collect();
    sorted.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    sorted
        .into_iter()
        .map(|p| {
            vec![
                p.id.to_string(),
                p.name.clone(),
                if p.address.is_empty() {
                    "-".into()
                } else {
                    p.address.clone()
                },
                p.port.to_string(),
                p.direction.to_string(),
                if p.online { "online" } else { "offline" }.to_string(),
                relative_time(p.since),
            ]
        })
        .collect()
}

async fn peers(args: crate::cli::JsonArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let response = client::call(&paths, Command::PeerList, true).await?;
    let result: PeerListResult = decode(response.data)?;
    if args.json {
        return print_json(&result).map_err(CliError::internal);
    }
    if result.peers.is_empty() {
        println!("no devices have an authorization relationship with this machine");
        eprintln!("hint: use `lanpf grant` to authorize a device, or grant this machine from another device");
        return Ok(());
    }
    let rows = peer_rows(&result.peers);
    print_table(
        &[
            "ID",
            "NAME",
            "ADDRESS",
            "PORT",
            "DIRECTION",
            "STATE",
            "SINCE",
        ],
        &rows,
    );
    Ok(())
}

fn rule_state_rank(state: RuleState) -> u8 {
    match state {
        RuleState::Active => 0,
        RuleState::TargetGone => 1,
        RuleState::PeerOffline => 2,
        RuleState::ListenError => 3,
    }
}

fn port_rows(forwards: &[ForwardInfo]) -> Vec<Vec<String>> {
    let mut sorted: Vec<&ForwardInfo> = forwards.iter().collect();
    sorted.sort_by_key(|f| (rule_state_rank(f.state), f.local));
    let ids: Vec<_> = sorted.iter().map(|f| f.peer_id).collect();
    let short = short_ids(&ids);
    sorted
        .into_iter()
        .zip(short)
        .map(|(f, id)| {
            vec![
                f.local.to_string(),
                id,
                f.peer.clone(),
                f.target.to_string(),
                f.state.as_str().to_string(),
                relative_time(f.since),
                f.error.clone().unwrap_or_else(|| "-".into()),
            ]
        })
        .collect()
}

async fn ports(args: crate::cli::JsonArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let response = client::call(&paths, Command::ForwardList, true).await?;
    let result: ForwardListResult = decode(response.data)?;
    if args.json {
        return print_json(&result).map_err(CliError::internal);
    }
    let rows = port_rows(&result.forwards);
    print_table(
        &[
            "LOCAL", "PEER ID", "PEER", "TARGET", "STATE", "SINCE", "ERROR",
        ],
        &rows,
    );
    Ok(())
}

async fn set_address(args: crate::cli::SetAddressArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let response = client::call(
        &paths,
        Command::PeerSetAddress {
            peer: args.peer,
            address: args.address,
        },
        true,
    )
    .await?;
    let result: PeerSetAddressResult = decode(response.data)?;
    if args.json {
        return print_json(&result).map_err(CliError::internal);
    }
    println!("{}", set_address_line(&result));
    Ok(())
}

/// Render `set-address` for the three states a device can be in: online,
/// offline but dialed in the background, and offline and not dialed at all
/// (an authorized device this machine never dials).
fn set_address_line(result: &PeerSetAddressResult) -> String {
    let id = short_id(result.id);
    let peer = &result.peer;
    if result.online {
        format!("updated {peer} [{id}] (online)")
    } else if result.retrying {
        format!("updated {peer} [{id}] (offline; dialing in the background)")
    } else {
        format!("updated {peer} [{id}] (offline; this device does not dial it)")
    }
}

fn parse_specs(raws: &[String]) -> Result<Vec<(String, PortSpec)>, CliError> {
    raws.iter()
        .map(|raw| {
            parse_port_spec(raw)
                .map(|spec| (raw.clone(), spec))
                .map_err(|err| {
                    CliError::new(
                        ExitCode::Usage,
                        format!("invalid port specification `{raw}`: {err}"),
                    )
                })
        })
        .collect()
}

async fn forward(args: crate::cli::ForwardArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let specs = parse_specs(&args.ports)?;
    let mut items = Vec::with_capacity(specs.len());
    let mut first_failure: Option<ExitCode> = None;
    for (raw, spec) in specs {
        let call = client::call(
            &paths,
            Command::ForwardAdd {
                peer: args.peer.clone(),
                target_port: spec.server_port,
                listen: Some(spec.listen_port()),
            },
            true,
        )
        .await;
        match call {
            Ok(response) => {
                let result: ForwardAddResult = decode(response.data)?;
                if !args.json {
                    println!(
                        "created {} -> {}:{} ({})",
                        result.local, result.peer, result.target, result.state
                    );
                }
                items.push(ForwardBatchItem {
                    ok: true,
                    peer: result.peer,
                    target: result.target,
                    local: Some(result.local),
                    state: Some(result.state),
                    code: None,
                    message: None,
                });
            }
            Err(err) => {
                first_failure.get_or_insert(err.code);
                if !args.json {
                    eprintln!("failed to forward {} {}: {}", args.peer, raw, err.message);
                }
                items.push(ForwardBatchItem {
                    ok: false,
                    peer: args.peer.clone(),
                    target: spec.server_port,
                    local: None,
                    state: None,
                    code: Some(err.code.code()),
                    message: Some(err.message),
                });
            }
        }
    }
    if args.json {
        let output = ForwardBatchResult {
            schema: lanpf_core::JSON_SCHEMA,
            results: items,
        };
        print_json(&output).map_err(CliError::internal)?;
    }
    if let Some(code) = first_failure {
        return Err(CliError::new(code, ""));
    }
    Ok(())
}

async fn unforward(args: crate::cli::UnforwardArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let specs = parse_specs(&args.ports)?;
    let mut items = Vec::with_capacity(specs.len());
    let mut first_failure: Option<ExitCode> = None;
    for (raw, spec) in specs {
        let call = client::call(
            &paths,
            Command::ForwardRemoveTarget {
                peer: args.peer.clone(),
                target_port: spec.server_port,
                local_port: spec.local_port,
            },
            true,
        )
        .await;
        match call {
            Ok(response) => {
                let result: ForwardRemoveResult = decode(response.data)?;
                if !args.json {
                    println!(
                        "removed {} ({}:{})",
                        result.removed, args.peer, spec.server_port
                    );
                }
                items.push(UnforwardBatchItem {
                    ok: true,
                    peer: args.peer.clone(),
                    target: spec.server_port,
                    local: Some(result.removed),
                    code: None,
                    message: None,
                });
            }
            Err(err) => {
                first_failure.get_or_insert(err.code);
                if !args.json {
                    eprintln!("failed to unforward {} {}: {}", args.peer, raw, err.message);
                }
                items.push(UnforwardBatchItem {
                    ok: false,
                    peer: args.peer.clone(),
                    target: spec.server_port,
                    local: None,
                    code: Some(err.code.code()),
                    message: Some(err.message),
                });
            }
        }
    }
    if args.json {
        let output = UnforwardBatchResult {
            schema: lanpf_core::JSON_SCHEMA,
            results: items,
        };
        print_json(&output).map_err(CliError::internal)?;
    }
    if let Some(code) = first_failure {
        return Err(CliError::new(code, ""));
    }
    Ok(())
}

async fn serve(args: crate::cli::ServeArgs) -> Result<(), CliError> {
    let paths = paths()?;
    let config = Config::load_or_create(&paths.config_file()).map_err(CliError::internal)?;
    init_tracing();
    daemon::serve(paths, config, args.hidden)
        .await
        .map_err(|e| CliError::new(ExitCode::DaemonUnavailable, format!("{e:#}")))
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn daemon_status(json: bool) -> Result<(), CliError> {
    let paths = paths()?;
    let response = match client::call(&paths, Command::Status, false).await {
        Ok(response) => response,
        Err(err) if err.code == ExitCode::DaemonUnavailable => {
            if json {
                println!("{}", serde_json::json!({"schema": 2, "running": false}));
            } else {
                println!("lanpf is not running");
            }
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let status: StatusInfo = decode(response.data)?;
    if json {
        return print_json(&status).map_err(CliError::internal);
    }
    println!("pid: {}", status.pid);
    println!("uptime: {}", format_uptime(status.uptime_secs));
    println!("device: {}", status.device);
    println!("device id: {}", status.device_id);
    println!("fingerprint: {}", status.fingerprint);
    println!("agent: {}", status.agent_addr);
    println!("ipc: {}", status.ipc_path);
    println!("log: {}", status.log_path);
    println!("allowed: {} device(s)", status.allowed);
    println!("servers: {} device(s)", status.servers);
    println!("online: {}", status.online);
    println!("rules: {}", status.rules);
    Ok(())
}

async fn daemon_start() -> Result<(), CliError> {
    let paths = paths()?;
    let started = client::ensure_running(&paths).await?;
    if started {
        println!("lanpf daemon started");
    } else {
        println!("lanpf daemon is already running");
    }
    daemon_status(false).await
}

async fn daemon_stop() -> Result<(), CliError> {
    let paths = paths()?;
    match client::call(&paths, Command::DaemonStop, false).await {
        Ok(_) => {
            println!("lanpf daemon stopped");
            Ok(())
        }
        Err(err) if err.code == ExitCode::DaemonUnavailable => {
            println!("lanpf is not running");
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn install_autostart() -> Result<(), CliError> {
    let paths = paths()?;
    let outcome = install::install(&paths).map_err(CliError::internal)?;
    println!("installed login autostart: {}", outcome.target);
    if outcome.started {
        println!("the daemon is running; check it with `lanpf daemon status`");
    } else {
        println!(
            "the daemon will start at the next login; run `lanpf daemon start` to start it now"
        );
    }
    Ok(())
}

fn uninstall_autostart() -> Result<(), CliError> {
    let paths = paths()?;
    let target = install::uninstall(&paths).map_err(CliError::internal)?;
    uninstall_result(target)
}

fn uninstall_result(target: Option<String>) -> Result<(), CliError> {
    match target {
        Some(target) => {
            println!("removed login autostart: {target}");
            Ok(())
        }
        None => Err(CliError::new(
            ExitCode::DeviceNotFound,
            "no login autostart entry is installed",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn peer_entry(id: Uuid, name: &str, online: bool) -> PeerListEntry {
        peer_entry_with_direction(id, name, online, PeerDirection::Inbound)
    }

    fn peer_entry_with_direction(
        id: Uuid,
        name: &str,
        online: bool,
        direction: PeerDirection,
    ) -> PeerListEntry {
        PeerListEntry {
            id,
            name: name.into(),
            address: "192.168.8.10".into(),
            port: 47811,
            direction,
            online,
            since: 1,
            fingerprint: "00".repeat(32),
        }
    }

    fn forward_info(local: u16, state: RuleState) -> ForwardInfo {
        ForwardInfo {
            local,
            peer: "nix@192.168.8.10".into(),
            peer_id: Uuid::from_u128(1),
            target: local,
            state,
            since: 1,
            error: (state != RuleState::Active).then(|| format!("why {}", state.as_str())),
        }
    }

    #[test]
    fn peers_table_puts_online_first_and_shows_state() {
        let rows = peer_rows(&[
            peer_entry(Uuid::from_u128(1), "zeta", true),
            peer_entry(Uuid::from_u128(2), "beta", false),
            peer_entry(Uuid::from_u128(3), "alpha", false),
        ]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0][1], "zeta");
        assert_eq!(rows[0][5], "online");
        assert_eq!(rows[1][1], "alpha");
        assert_eq!(rows[1][5], "offline");
        assert_eq!(rows[2][1], "beta");
        assert_eq!(rows[2][5], "offline");
    }

    #[test]
    fn peers_table_shows_direction() {
        let rows = peer_rows(&[
            peer_entry_with_direction(Uuid::from_u128(1), "alpha", true, PeerDirection::Inbound),
            peer_entry_with_direction(Uuid::from_u128(2), "beta", true, PeerDirection::Outbound),
            peer_entry_with_direction(Uuid::from_u128(3), "gamma", true, PeerDirection::Both),
        ]);
        let directions: Vec<&str> = rows.iter().map(|r| r[4].as_str()).collect();
        assert_eq!(directions, vec!["inbound", "outbound", "both"]);
    }

    #[test]
    fn ports_table_sorts_active_first_and_labels_all_states() {
        let rows = port_rows(&[
            forward_info(4000, RuleState::ListenError),
            forward_info(1000, RuleState::PeerOffline),
            forward_info(3000, RuleState::Active),
            forward_info(2000, RuleState::TargetGone),
        ]);
        let states: Vec<&str> = rows.iter().map(|r| r[4].as_str()).collect();
        assert_eq!(
            states,
            vec!["active", "target_gone", "peer_offline", "listen_error"]
        );
        let locals: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(locals, vec!["3000", "2000", "1000", "4000"]);
        assert_eq!(rows[0][6], "-");
        for row in &rows[1..] {
            assert!(row[6].starts_with("why "), "{row:?}");
        }
    }

    #[test]
    fn uninstall_without_an_entry_is_not_found() {
        let err = uninstall_result(None).expect_err("missing autostart entry must fail");
        assert_eq!(err.code, ExitCode::DeviceNotFound);
        assert!(err.message.contains("no login autostart"));
    }

    #[test]
    fn uninstall_with_an_entry_succeeds() {
        uninstall_result(Some("unit".into())).expect("removing an entry succeeds");
    }

    fn set_address_result(online: bool, retrying: bool) -> PeerSetAddressResult {
        PeerSetAddressResult {
            schema: 2,
            peer: "mac-mini@192.168.8.11".into(),
            id: Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap(),
            address: "192.168.8.11:47811".into(),
            online,
            retrying,
        }
    }

    #[test]
    fn set_address_reports_whether_this_device_dials() {
        assert_eq!(
            set_address_line(&set_address_result(true, true)),
            "updated mac-mini@192.168.8.11 [11111111] (online)"
        );
        assert_eq!(
            set_address_line(&set_address_result(false, true)),
            "updated mac-mini@192.168.8.11 [11111111] (offline; dialing in the background)"
        );
        assert_eq!(
            set_address_line(&set_address_result(false, false)),
            "updated mac-mini@192.168.8.11 [11111111] (offline; this device does not dial it)"
        );
    }
}
