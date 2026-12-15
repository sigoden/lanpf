//! Forwarding rules: local loopback listeners, validation and the data plane
//! on the rule-owning side.

use crate::daemon::{internal, ipc_err, low_port_error, Daemon, RuleListener};
use crate::db::RuleRecord;
use crate::session::{peer_exposes_port, proxy_streams};
use crate::util::{human_bytes, now_ts};
use anyhow::Result;
use lanpf_core::error::ExitCode;
use lanpf_core::ipc::*;
use lanpf_core::protocol::{ControlMessage, DataHeader, RuleState};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

impl Daemon {
    /// Bind an OS-assigned loopback port for a port spec with local port 0.
    ///
    /// The OS never assigns a port that another socket currently holds, but a
    /// restored rule whose listener failed to bind can reserve a port in the
    /// in-memory maps without holding a socket. Retry if that happens.
    async fn bind_auto_listener(&self) -> Result<(TcpListener, u16), IpcError> {
        for _ in 0..8 {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|err| {
                ipc_err(
                    ExitCode::ListenConflict,
                    format!("cannot bind an automatic loopback port: {err}"),
                )
            })?;
            let port = listener
                .local_addr()
                .map_err(|err| {
                    ipc_err(
                        ExitCode::ListenConflict,
                        format!("cannot inspect an automatic loopback listener: {err}"),
                    )
                })?
                .port();
            let taken = port == self.agent_port
                || self.forward_ports.read().unwrap().contains(&port)
                || self.rules.read().unwrap().contains_key(&port);
            if !taken {
                return Ok((listener, port));
            }
        }
        Err(ipc_err(
            ExitCode::ListenConflict,
            "cannot find a free automatic loopback port; pass an explicit local port (`PORT:LOCAL_PORT`)",
        ))
    }

    pub async fn forward_add_json(
        self: &Arc<Self>,
        peer_selector: String,
        target_port: u16,
        listen: Option<u16>,
    ) -> Result<serde_json::Value, IpcError> {
        if target_port == 0 {
            return Err(ipc_err(ExitCode::Usage, "target port must not be 0"));
        }
        let peer = self.resolve_dialable_or_learn(&peer_selector).await?;
        let handle = self.ensure_online(&peer).await?;
        if target_port == handle.peer_agent_port {
            return Err(ipc_err(
                ExitCode::TargetNotExposed,
                format!(
                    "port {target_port} is the agent port of {} [{}]; it is never exposed",
                    self.display_peer(&peer),
                    lanpf_core::short_id(peer.device_id)
                ),
            ));
        }
        if !peer_exposes_port(&handle, target_port) {
            return Err(ipc_err(
                ExitCode::TargetNotExposed,
                format!(
                    "port {target_port} is not exposed by {} [{}]; check agent.expose_ports on that device",
                    self.display_peer(&peer),
                    lanpf_core::short_id(peer.device_id)
                ),
            ));
        }
        if let Some(existing) = self
            .rules
            .read()
            .unwrap()
            .values()
            .find(|rule| rule.peer_id == peer.device_id && rule.target_port == target_port)
            .cloned()
        {
            return Err(ipc_err(
                ExitCode::ListenConflict,
                format!(
                    "a forwarding rule for {} [{}] target port {target_port} already exists on local port {}",
                    self.display_peer(&peer),
                    lanpf_core::short_id(peer.device_id),
                    existing.listen_port
                ),
            ));
        }
        let listening = handle
            .exposure()
            .ports
            .iter()
            .any(|p| p.port == target_port && p.listening);
        let requested_port = listen.unwrap_or(target_port);
        let (listener, listen_port) = if requested_port == 0 {
            self.bind_auto_listener().await?
        } else {
            if let Some(err) = low_port_error(requested_port) {
                return Err(err);
            }
            if requested_port == self.agent_port {
                return Err(ipc_err(
                    ExitCode::ListenConflict,
                    format!(
                        "127.0.0.1:{requested_port} is lanpf's own agent port; choose another local port"
                    ),
                ));
            }
            if self.forward_ports.read().unwrap().contains(&requested_port)
                || self.rules.read().unwrap().contains_key(&requested_port)
            {
                return Err(ipc_err(
                    ExitCode::ListenConflict,
                    format!("a forwarding rule already exists on local port {requested_port}"),
                ));
            }

            let listener = match TcpListener::bind(("127.0.0.1", requested_port)).await {
                Ok(listener) => listener,
                Err(err) => {
                    return Err(map_bind_error(self, requested_port, &err).await);
                }
            };
            (listener, requested_port)
        };

        let now = now_ts();
        let rule = RuleRecord {
            peer_id: peer.device_id,
            rule_id: Uuid::new_v4(),
            target_port,
            listen_port,
            enabled: true,
            state: if listening {
                RuleState::Active
            } else {
                RuleState::TargetGone
            },
            last_error: if listening {
                None
            } else {
                Some(format!(
                    "target port {target_port} is not listening on the peer"
                ))
            },
            created_at: now,
            updated_at: now,
        };
        if let Err(err) = self.db.insert_rule(&rule) {
            return Err(internal(err));
        }
        self.rules
            .write()
            .unwrap()
            .insert(listen_port, rule.clone());
        self.forward_ports.write().unwrap().insert(listen_port);
        spawn_rule_listener(self, listen_port, listener);

        handle
            .send(ControlMessage::RuleUpsert {
                rule_id: rule.rule_id,
                target_port: rule.target_port,
                listen_port: rule.listen_port,
                state: rule.state,
            })
            .await;

        serde_json::to_value(ForwardAddResult {
            schema: lanpf_core::JSON_SCHEMA,
            local: listen_port,
            peer: self.display_peer(&peer),
            target: target_port,
            state: rule.state,
        })
        .map_err(internal)
    }

    pub fn forward_list_json(&self) -> Result<serde_json::Value, IpcError> {
        let peers = self.db.list_trust().map_err(internal)?;
        let mut rules: Vec<RuleRecord> = self.rules.read().unwrap().values().cloned().collect();
        rules.sort_by_key(|r| r.listen_port);
        let forwards: Vec<ForwardInfo> = rules
            .iter()
            .map(|rule| {
                let peer = peers
                    .iter()
                    .find(|p| p.device_id == rule.peer_id)
                    .map(|p| self.display_peer(p))
                    .unwrap_or_else(|| rule.peer_id.to_string());
                ForwardInfo {
                    local: rule.listen_port,
                    peer,
                    peer_id: rule.peer_id,
                    target: rule.target_port,
                    state: rule.state,
                    since: rule.created_at,
                    error: rule.last_error.clone(),
                }
            })
            .collect();
        serde_json::to_value(ForwardListResult {
            schema: lanpf_core::JSON_SCHEMA,
            forwards,
        })
        .map_err(internal)
    }

    pub async fn forward_remove_target_json(
        self: &Arc<Self>,
        peer_selector: String,
        target_port: u16,
        local_port: Option<u16>,
    ) -> Result<serde_json::Value, IpcError> {
        if target_port == 0 {
            return Err(ipc_err(ExitCode::Usage, "target port must not be 0"));
        }
        let matches = self.dialable_matches(&peer_selector)?;
        let peer = match matches.len() {
            1 => matches.into_iter().next().expect("one match"),
            n if n > 1 => return Err(self.ambiguous_error(&peer_selector, &matches)),
            _ => {
                return Err(ipc_err(
                    ExitCode::DeviceNotFound,
                    format!("no known server matches `{peer_selector}`"),
                ))
            }
        };
        let rule = self
            .rules
            .read()
            .unwrap()
            .values()
            .find(|rule| {
                rule.peer_id == peer.device_id
                    && rule.target_port == target_port
                    && local_port.is_none_or(|local| rule.listen_port == local)
            })
            .cloned();
        let Some(rule) = rule else {
            let display = self.display_peer(&peer);
            let message = match local_port {
                Some(local) => format!(
                    "no forwarding rule matches {display} target port {target_port} and local port {local}"
                ),
                None => format!(
                    "no forwarding rule matches {display} target port {target_port}"
                ),
            };
            return Err(ipc_err(ExitCode::DeviceNotFound, message));
        };
        self.forward_remove_json(rule.listen_port).await
    }

    pub async fn forward_remove_json(
        self: &Arc<Self>,
        local_port: u16,
    ) -> Result<serde_json::Value, IpcError> {
        let rule = self.remove_rule_internal(local_port).await?;
        serde_json::to_value(ForwardRemoveResult {
            schema: lanpf_core::JSON_SCHEMA,
            removed: rule.listen_port,
        })
        .map_err(internal)
    }

    pub(crate) async fn remove_rule_internal(
        self: &Arc<Self>,
        local_port: u16,
    ) -> Result<RuleRecord, IpcError> {
        let rule = self
            .rules
            .read()
            .unwrap()
            .get(&local_port)
            .cloned()
            .or_else(|| self.db.get_rule(local_port).ok().flatten());
        let Some(rule) = rule else {
            return Err(ipc_err(
                ExitCode::DeviceNotFound,
                format!("no forwarding rule on local port {local_port}"),
            ));
        };

        if let Some(listener) = self.listeners.lock().unwrap().remove(&local_port) {
            listener.cancel.cancel();
            listener.task.abort();
            let conns = listener.connections.lock().unwrap();
            for conn in conns.iter() {
                conn.abort();
            }
        }
        self.rules.write().unwrap().remove(&local_port);
        self.forward_ports.write().unwrap().remove(&local_port);
        if let Err(err) = self.db.delete_rule(local_port) {
            return Err(internal(err));
        }
        if let Some(handle) = self.sessions.get(rule.peer_id) {
            handle
                .send_and_flush(ControlMessage::RuleRemove {
                    rule_id: rule.rule_id,
                })
                .await;
        }
        tracing::info!(
            "removed forwarding rule {local_port} -> {}",
            rule.target_port
        );
        Ok(rule)
    }
}

async fn map_bind_error(daemon: &Daemon, port: u16, err: &std::io::Error) -> IpcError {
    // Windows returns WSAEACCES for a port that another socket reserves, not
    // only for privileged ports, so only suggest a high port when one is needed.
    if err.kind() == std::io::ErrorKind::PermissionDenied && port < 1024 {
        return ipc_err(
            ExitCode::Permission,
            format!("permission denied binding 127.0.0.1:{port}; use a port >= 1024"),
        );
    }
    // The cache may lag behind a listener that just appeared; refresh it so
    // the conflict report can name the process holding the port.
    let _ = daemon.inventory.refresh().await;
    let occupant = daemon
        .inventory
        .all()
        .into_iter()
        .find(|e| e.port == port)
        .map(|e| {
            let bind = e
                .bind
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(",");
            format!(
                " by {} (pid {}) on {}",
                e.process.as_deref().unwrap_or("-"),
                e.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                bind
            )
        })
        .unwrap_or_default();
    ipc_err(
        ExitCode::ListenConflict,
        format!("cannot listen on 127.0.0.1:{port}: {err}{occupant}"),
    )
}

fn spawn_rule_listener(daemon: &Arc<Daemon>, port: u16, listener: TcpListener) {
    let cancel = CancellationToken::new();
    let connections = Arc::new(Mutex::new(Vec::new()));
    let task_daemon = daemon.clone();
    let task_cancel = cancel.clone();
    let task_connections = connections.clone();
    let task = tokio::spawn(async move {
        rule_accept_loop(task_daemon, port, listener, task_cancel, task_connections).await;
    });
    daemon.listeners.lock().unwrap().insert(
        port,
        RuleListener {
            cancel,
            task,
            connections,
        },
    );
}

async fn rule_accept_loop(
    daemon: Arc<Daemon>,
    port: u16,
    listener: TcpListener,
    cancel: CancellationToken,
    connections: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
) {
    tracing::info!("listening on 127.0.0.1:{port} for forwarding");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => {
                    stream.set_nodelay(true).ok();
                    let daemon = daemon.clone();
                    let child = cancel.child_token();
                    let handle = tokio::spawn(async move {
                        daemon.handle_forward_connection(stream, port, child).await;
                    });
                    let mut conns = connections.lock().unwrap();
                    conns.retain(|h| !h.is_finished());
                    conns.push(handle);
                }
                Err(err) => {
                    tracing::warn!("accept on 127.0.0.1:{port} failed: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    tracing::info!("stopped listening on 127.0.0.1:{port}");
}

impl Daemon {
    async fn handle_forward_connection(
        self: Arc<Self>,
        stream: TcpStream,
        listen_port: u16,
        cancel: CancellationToken,
    ) {
        let rule = self.rules.read().unwrap().get(&listen_port).cloned();
        let Some(rule) = rule else {
            return;
        };
        if !rule.enabled || rule.state != RuleState::Active {
            tracing::debug!(
                "rejecting connection on {listen_port}: rule is {}",
                rule.state
            );
            return;
        }
        let Some(handle) = self.sessions.get(rule.peer_id) else {
            tracing::debug!("rejecting connection on {listen_port}: peer offline");
            return;
        };
        let (yamux_stream, permit) = match handle.open_stream(&cancel).await {
            Ok(value) => value,
            Err(err) => {
                tracing::warn!("cannot open data stream for rule {listen_port}: {err:#}");
                return;
            }
        };
        let mut yamux_stream = yamux_stream.compat();
        let header = DataHeader::new(4, rule.target_port, rule.rule_id).encode();
        if let Err(err) = yamux_stream.write_all(&header).await {
            tracing::warn!("cannot write data stream header: {err}");
            return;
        }
        let (up, down) = proxy_streams(
            stream,
            yamux_stream,
            self.config().idle_timeout(),
            permit.cancel_token(),
            Some(permit.last_activity()),
        )
        .await;
        tracing::debug!(
            "forwarded connection on {listen_port} finished ({} sent, {} received)",
            human_bytes(up),
            human_bytes(down)
        );
        drop(permit);
    }
}

/// Restore rules from the database and bind their listeners.
pub async fn start_restored_rules(daemon: &Arc<Daemon>) {
    let rules = match daemon.db.list_rules() {
        Ok(rules) => rules,
        Err(err) => {
            tracing::error!("cannot load forwarding rules: {err:#}");
            return;
        }
    };
    for mut rule in rules {
        rule.state = RuleState::PeerOffline;
        rule.last_error = None;
        let _ = daemon
            .db
            .update_rule_state(rule.listen_port, rule.state, None, now_ts());
        daemon
            .rules
            .write()
            .unwrap()
            .insert(rule.listen_port, rule.clone());
        match TcpListener::bind(("127.0.0.1", rule.listen_port)).await {
            Ok(listener) => {
                spawn_rule_listener(daemon, rule.listen_port, listener);
            }
            Err(err) => {
                let message = format!(
                    "cannot restore listener 127.0.0.1:{}: {err}",
                    rule.listen_port
                );
                tracing::warn!("{message}");
                rule.state = RuleState::ListenError;
                rule.last_error = Some(message.clone());
                let _ = daemon.db.update_rule_state(
                    rule.listen_port,
                    rule.state,
                    Some(&message),
                    now_ts(),
                );
                daemon.rules.write().unwrap().insert(rule.listen_port, rule);
            }
        }
    }
}

use tokio::io::AsyncWriteExt;
