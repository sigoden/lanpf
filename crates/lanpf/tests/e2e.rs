//! Loopback end-to-end tests: two daemons, authorization, sessions, forwarding and
//! the CLI surface.
#![cfg(unix)]

use lanpf_core::frame::{read_json, write_json};
use lanpf_core::ipc::*;
use lanpf_core::protocol::RuleState;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::UnixStream;
use uuid::Uuid;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lanpf"))
}

fn run_cli(args: &[&str]) -> std::process::Output {
    StdCommand::new(bin())
        .args(args)
        .output()
        .expect("run lanpf cli")
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

struct Node {
    home: TempDir,
    port: u16,
    child: Child,
}

impl Node {
    async fn start() -> Node {
        Self::start_with_expose_ports(&[]).await
    }

    /// Start with `agent.expose_ports` (the exposure whitelist) preset to
    /// `entries` before the daemon boots.
    async fn start_with_expose_ports(entries: &[String]) -> Node {
        let home = TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join("config")).unwrap();
        let whitelist = entries
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");
        // `listen = 0` lets the OS pick the agent port. Reserving one with
        // `free_port` first can race the other daemons of the suite, which
        // turns an unrelated test into a bind failure.
        let config = format!(
            "[agent]\nlisten = \"127.0.0.1:0\"\nexpose_ports = [{whitelist}]\n\n[discovery]\nmdns = false\n\n[inventory]\ninterval_ms = 200\n"
        );
        std::fs::write(home.path().join("config/config.toml"), config).unwrap();
        let log = std::fs::File::create(home.path().join("serve.log")).unwrap();
        let child = StdCommand::new(bin())
            .arg("serve")
            .env("LANPF_HOME", home.path())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn lanpf serve");
        let mut node = Node {
            home,
            port: 0,
            child,
        };
        node.wait_ipc().await;
        node.port = node
            .status()
            .await
            .agent_addr
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse().ok())
            .expect("agent port in `daemon status`");
        node
    }

    fn socket(&self) -> PathBuf {
        self.home.path().join("run/ctl.sock")
    }

    fn db_path(&self) -> PathBuf {
        self.home.path().join("data/lanpf.db")
    }

    /// Every daemon log this node has written, for failure messages.
    fn logs(&self) -> String {
        let mut names = std::fs::read_dir(self.home.path())
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.starts_with("serve") && name.ends_with(".log"))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        names.sort();
        let mut out = String::new();
        for name in names {
            let text = std::fs::read_to_string(self.home.path().join(&name)).unwrap_or_default();
            out.push_str(&format!("--- {name} ---\n{text}\n"));
        }
        out
    }

    async fn wait_ipc(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if UnixStream::connect(self.socket()).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("daemon did not start; logs:\n{}", self.logs());
    }

    async fn call(&self, command: Command) -> Response {
        let mut stream = UnixStream::connect(self.socket())
            .await
            .expect("connect ipc");
        let request = Request {
            id: 42,
            cmd: command,
        };
        write_json(&mut stream, &request).await.unwrap();
        read_json(&mut stream).await.unwrap()
    }

    async fn call_ok<T: serde::de::DeserializeOwned>(&self, command: Command) -> T {
        let response = self.call(command).await;
        assert!(response.ok, "command failed: {:?}", response.error);
        serde_json::from_value(response.data.unwrap()).unwrap()
    }

    async fn call_err(&self, command: Command) -> IpcError {
        let response = self.call(command).await;
        assert!(!response.ok, "command unexpectedly succeeded");
        response.error.unwrap()
    }

    async fn status(&self) -> StatusInfo {
        self.call_ok(Command::Status).await
    }

    async fn device_id(&self) -> Uuid {
        self.status().await.device_id
    }

    async fn wait_online(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = self.status().await;
            if status.online >= count {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {count} online session(s): {status:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_offline(&self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = self.status().await;
            if status.online == 0 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for sessions to drop: {status:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_rule_state(&self, local_port: u16, expected: RuleState) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let forwards: ForwardListResult = self.call_ok(Command::ForwardList).await;
            let rule = forwards.forwards.iter().find(|r| r.local == local_port);
            if rule.is_some_and(|rule| rule.state == expected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "rule on local port {local_port} did not become {expected}: {rule:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_rule_error_contains(&self, local_port: u16, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let forwards: ForwardListResult = self.call_ok(Command::ForwardList).await;
            let rule = forwards.forwards.iter().find(|r| r.local == local_port);
            if rule.is_some_and(|rule| {
                rule.error
                    .as_deref()
                    .is_some_and(|error| error.contains(needle))
            }) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "rule on local port {local_port} error did not contain `{needle}`: {rule:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_inbound(&self, target_port: u16, listen_port: u16, present: bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let rows = inbound_rows(self);
            let found = rows
                .iter()
                .any(|(_, target, listen)| *target == target_port && *listen == listen_port);
            if found == present {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "inbound target {target_port} local {listen_port} present={present} not reached: {rows:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_inbound_empty(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let rows = inbound_rows(self);
            if rows.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "inbound references were not cleaned up: {rows:?}\n{}",
                self.logs(),
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        StdCommand::new(bin())
            .args(args)
            .env("LANPF_HOME", self.home.path())
            .output()
            .expect("run lanpf cli")
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read server-side inbound references straight from the daemon database.
fn inbound_rows(node: &Node) -> Vec<(String, u16, u16)> {
    let conn = rusqlite::Connection::open(node.db_path()).expect("open daemon db");
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    let mut stmt = conn
        .prepare("SELECT peer_id, target_port, peer_listen_port FROM inbound_ref")
        .unwrap();
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u16>(1)?,
                row.get::<_, u16>(2)?,
            ))
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    rows
}

fn stored_peer_addr(node: &Node, id: Uuid) -> Option<String> {
    let conn = rusqlite::Connection::open(node.db_path()).expect("open daemon db");
    conn.busy_timeout(Duration::from_secs(5)).unwrap();
    conn.query_row(
        "SELECT last_addr FROM peer WHERE device_id = ?1",
        [id.to_string()],
        |row| row.get::<_, Option<String>>(0),
    )
    .unwrap()
}

/// Grant the first node access on the second node, then return the second
/// node's selector as seen by the consumer. The first argument is the
/// consumer (rule owner); the second is the exposing host.
async fn pair(consumer: &Node, host: &Node) -> String {
    let result: PeerGrantResult = host
        .call_ok(Command::PeerGrant {
            peers: vec![format!("127.0.0.1:{}", consumer.port)],
            force: false,
        })
        .await;
    assert!(
        result.failed.is_empty(),
        "grant failed: {:?}",
        result.failed
    );
    consumer.wait_online(1).await;
    format!("127.0.0.1:{}", host.port)
}

/// A tiny blocking echo server used as the forwarding target.
fn start_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn_echo_listener(listener);
    port
}

fn start_echo_server_on(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    spawn_echo_listener(listener);
}

fn spawn_echo_listener(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            spawn_echo_stream(stream);
        }
    });
}

fn spawn_echo_stream(mut stream: TcpStream) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

struct EchoHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for EchoHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Echo server that can be stopped, to exercise target_gone transitions.
fn start_stoppable_echo_on(port: u16) -> EchoHandle {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let thread = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    stream.set_nodelay(true).ok();
                    spawn_echo_stream(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    EchoHandle {
        stop,
        thread: Some(thread),
    }
}

fn echo_roundtrip(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect forwarded port");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(payload).unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).unwrap();
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_forward_and_remove() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;

    let echo_port = start_echo_server();
    // Give the peer's inventory poller time to see the echo listener.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let listen_port = free_port();
    let add: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(listen_port),
        })
        .await;
    assert_eq!(add.local, listen_port);
    assert_eq!(add.target, echo_port);
    assert_eq!(add.state, RuleState::Active);

    assert_eq!(
        echo_roundtrip(listen_port, b"hello lanpf"),
        b"hello lanpf".to_vec()
    );

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    let rule = list
        .forwards
        .iter()
        .find(|r| r.local == listen_port)
        .expect("rule listed");
    assert_eq!(rule.peer_id, b.device_id().await);
    assert_eq!(rule.target, echo_port);

    // The serving side sees the inbound reference.
    b.wait_inbound(echo_port, listen_port, true).await;

    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer: peer.clone(),
            target_port: echo_port,
            local_port: None,
        })
        .await;
    assert_eq!(removed.removed, listen_port);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        TcpStream::connect(("127.0.0.1", listen_port)).is_err(),
        "listener should be closed after removal"
    );

    b.wait_inbound(echo_port, listen_port, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_add_auto_listen_port() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_one = start_echo_server();
    let echo_two = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Exercise clap, IPC and the daemon's automatic bind through the CLI.
    let spec = format!("{echo_one}:0");
    let output = a.cli(&["forward", &peer, &spec, "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let batch: ForwardBatchResult = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(batch.schema, 2);
    assert_eq!(batch.results.len(), 1);
    let first = &batch.results[0];
    assert!(first.ok);
    let first_local = first.local.expect("local port");
    assert_ne!(first_local, 0);
    assert_ne!(first_local, a.port);
    assert!(first_local >= 1024, "unexpected port {first_local}");
    assert_eq!(first.target, echo_one);
    assert_eq!(first.state, Some(RuleState::Active));
    assert_eq!(
        echo_roundtrip(first_local, b"auto one"),
        b"auto one".to_vec()
    );

    // A second automatic rule for another target gets a different port and
    // serves traffic too.
    let second: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_two,
            listen: Some(0),
        })
        .await;
    assert_ne!(second.local, first_local);
    assert_ne!(second.local, 0);
    assert_eq!(
        echo_roundtrip(second.local, b"auto two"),
        b"auto two".to_vec()
    );
    assert_eq!(
        echo_roundtrip(first_local, b"still one"),
        b"still one".to_vec()
    );

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    for (port, target) in [(first_local, echo_one), (second.local, echo_two)] {
        let rule = list
            .forwards
            .iter()
            .find(|f| f.local == port)
            .unwrap_or_else(|| panic!("missing rule for auto port {port}"));
        assert_eq!(rule.target, target);
    }

    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer,
            target_port: echo_one,
            local_port: None,
        })
        .await;
    assert_eq!(removed.removed, first_local);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        TcpStream::connect(("127.0.0.1", first_local)).is_err(),
        "auto listener should be closed after removal"
    );
    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert!(list.forwards.iter().all(|f| f.local != first_local));
    assert!(list.forwards.iter().any(|f| f.local == second.local));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_allows_non_listening_target_and_tracks_states() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;

    let target = free_port();
    let local = free_port();
    let add: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: target,
            listen: Some(local),
        })
        .await;
    assert_eq!(add.state, RuleState::TargetGone);

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    let rule = list.forwards.iter().find(|f| f.local == local).unwrap();
    assert_eq!(rule.state, RuleState::TargetGone);
    assert!(rule
        .error
        .as_deref()
        .is_some_and(|e| e.contains("not listening")));

    let text = a.cli(&["forwards"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("target_gone"), "{stdout}");
    assert!(stdout.contains("listening on the peer"), "{stdout}");

    // Start the target: the pre-created rule becomes active.
    let echo = start_stoppable_echo_on(target);
    a.wait_rule_state(local, RuleState::Active).await;
    assert_eq!(
        echo_roundtrip(local, b"started later"),
        b"started later".to_vec()
    );

    // Stop the target: active -> target_gone.
    drop(echo);
    a.wait_rule_state(local, RuleState::TargetGone).await;

    // Stop the peer: target_gone -> peer_offline.
    drop(b);
    a.wait_offline().await;
    a.wait_rule_state(local, RuleState::PeerOffline).await;

    let json = a.cli(&["forwards", "--json"]);
    assert!(json.status.success(), "{json:?}");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["schema"], 2);
    assert_eq!(value["forwards"][0]["state"], "peer_offline");
    assert_eq!(value["forwards"][0]["local"], local);

    let text = a.cli(&["forwards"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("peer_offline"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_rejects_duplicate_peer_target() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let local_one = free_port();
    let local_two = free_port();
    let add: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(local_one),
        })
        .await;
    assert_eq!(add.local, local_one);

    // The same target mapped to another local port is rejected, naming the
    // existing local listener.
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(local_two),
        })
        .await;
    assert_eq!(err.code, 5, "{err:?}");
    assert!(err.message.contains(&local_one.to_string()), "{err:?}");

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert_eq!(list.forwards.len(), 1);
    assert_eq!(list.forwards[0].local, local_one);

    // An explicit local port that does not match the rule is not found.
    let err = a
        .call_err(Command::ForwardRemoveTarget {
            peer: peer.clone(),
            target_port: echo_port,
            local_port: Some(local_two),
        })
        .await;
    assert_eq!(err.code, 3, "{err:?}");
    assert!(err.message.contains(&local_two.to_string()), "{err:?}");

    // Matching the explicit local port removes the rule.
    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer,
            target_port: echo_port,
            local_port: Some(local_one),
        })
        .await;
    assert_eq!(removed.removed, local_one);
    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert!(list.forwards.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_batch_reports_item_results_and_first_failure() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_one = start_echo_server();
    let echo_two = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Text mode: first item fails on a local bind conflict, second still
    // succeeds, and the exit code is the first failure's code.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let local_ok = free_port();
    let bad_spec = format!("{echo_one}:{occupied_port}");
    let ok_spec = format!("{echo_two}:{local_ok}");
    let output = a.cli(&["forward", &peer, &bad_spec, &ok_spec]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains(&format!("created {local_ok} ->")),
        "{stdout}"
    );
    assert!(stderr.contains("failed to forward"), "{stderr}");
    assert!(stderr.contains(&bad_spec), "{stderr}");
    drop(occupied);

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert_eq!(list.forwards.len(), 1);
    assert_eq!(list.forwards[0].local, local_ok);
    assert_eq!(list.forwards[0].target, echo_two);

    // JSON mode: an agent-port rejection does not stop a later item, and the
    // output carries per-item results.
    let local_two = free_port();
    let agent_spec = format!("{}:{}", b.port, free_port());
    let ok_spec_two = format!("{echo_one}:{local_two}");
    let output = a.cli(&["forward", &peer, &agent_spec, &ok_spec_two, "--json"]);
    assert_eq!(output.status.code(), Some(8), "{output:?}");
    let batch: ForwardBatchResult = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(batch.schema, 2);
    assert_eq!(batch.results.len(), 2);
    assert!(!batch.results[0].ok);
    assert_eq!(batch.results[0].code, Some(8));
    assert_eq!(batch.results[0].target, b.port);
    assert!(batch.results[0].local.is_none());
    assert!(batch.results[0]
        .message
        .as_deref()
        .is_some_and(|m| m.contains("agent port")));
    assert!(batch.results[1].ok);
    assert_eq!(batch.results[1].target, echo_one);
    assert_eq!(batch.results[1].local, Some(local_two));
    assert_eq!(batch.results[1].state, Some(RuleState::Active));
    assert!(batch.results[1].code.is_none());
    assert!(batch.results[1].message.is_none());

    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert_eq!(list.forwards.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_transfer_half_close_and_concurrency() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let listen_port = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer,
            target_port: echo_port,
            listen: Some(listen_port),
        })
        .await;

    // 100 MiB round trip. The echo service cannot drain its socket while we
    // block on writing the whole payload, so read concurrently.
    let payload: Vec<u8> = (0..100 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    let expected_len = payload.len();
    let reader_handle = std::thread::spawn(move || {
        let mut buf = vec![0u8; expected_len];
        reader.read_exact(&mut buf).unwrap();
        buf
    });
    stream.write_all(&payload).unwrap();
    let received = reader_handle.join().unwrap();
    assert_eq!(received, payload);

    // Half-close: shutdown write, then read the echo until EOF.
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    drop(stream);

    // 100 concurrent connections (wait for a fresh per-second stream window).
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut handles = Vec::new();
    for i in 0..100 {
        handles.push(std::thread::spawn(move || {
            let msg = format!("concurrent-{i}").into_bytes();
            echo_roundtrip(listen_port, &msg) == msg
        }));
    }
    for handle in handles {
        assert!(handle.join().unwrap());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaired_tls_client_is_rejected() {
    lanpf_crypto::install_crypto_provider();
    let node = Node::start().await;
    let cert = std::fs::read(node.home.path().join("data/identity.crt")).unwrap();
    let server_key = lanpf_crypto::tls::ed25519_pubkey_from_cert(&cert).unwrap();
    let rogue = lanpf_crypto::Identity::generate().unwrap();
    let config = lanpf_crypto::client_config(&rogue, server_key).unwrap();
    let connector = tokio_rustls::TlsConnector::from(config);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", node.port))
        .await
        .unwrap();
    let server_name =
        tokio_rustls::rustls::pki_types::ServerName::try_from("lanpf.invalid").unwrap();
    match connector.connect(server_name, tcp).await {
        Err(_) => {}
        Ok(mut tls) => {
            // In TLS 1.3 the client can finish its side before the server's
            // client-certificate rejection arrives; probe the connection.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = tls.write_all(b"hello").await;
            let mut buf = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf)).await;
            assert!(
                matches!(read, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
                "server kept the connection open for an unpaired device"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_socket_is_private() {
    let node = Node::start().await;
    let socket = node.socket();
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "IPC socket must be 0600");
    let runtime_mode = std::fs::metadata(node.home.path().join("run"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(runtime_mode, 0o700, "runtime directory must be 0700");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_reports_documented_exit_codes() {
    let a = Node::start().await;
    let b = Node::start().await;

    // The old pairing commands are gone.
    assert_eq!(a.cli(&["peer", "add"]).status.code(), Some(2));
    assert_eq!(a.cli(&["peer", "wait"]).status.code(), Some(2));

    // A malformed selector is a usage error, not "device not found".
    assert_eq!(a.cli(&["forward", "", "3000"]).status.code(), Some(2));

    // A consumer that has not been granted access is rejected.
    let not_granted = a
        .call_err(Command::ForwardAdd {
            peer: format!("127.0.0.1:{}", b.port),
            target_port: 3000,
            listen: Some(0),
        })
        .await;
    assert_eq!(not_granted.code, 4, "{not_granted:?}");

    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Port 0 is rejected for the target port (only a local port may be 0).
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: 0,
            listen: Some(0),
        })
        .await;
    assert_eq!(err.code, 2);

    // Unreachable peer.
    let err = a
        .call_err(Command::ForwardAdd {
            peer: "10.99.99.99".into(),
            target_port: echo_port,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 4);

    // The peer's agent port is never exposed, even in all mode.
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: b.port,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 8, "{err:?}");
    assert!(err.message.contains("agent port"), "{err:?}");

    // Listen conflict: occupy a local port first.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(occupied_port),
        })
        .await;
    assert_eq!(err.code, 5);
    drop(occupied);

    // Privileged port (tests run unprivileged).
    if unsafe { libc::geteuid() } != 0 {
        let err = a
            .call_err(Command::ForwardAdd {
                peer: peer.clone(),
                target_port: echo_port,
                listen: Some(80),
            })
            .await;
        assert_eq!(err.code, 7);
    }

    // A forward to an offline peer exits 4 with the current command hints.
    let b_socket = b.socket();
    drop(b);
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&b_socket).await.is_ok() {
        assert!(Instant::now() < deadline, "peer daemon did not stop");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    a.wait_offline().await;
    let offline = a.cli(&["forward", &peer, &format!("{echo_port}:{}", free_port())]);
    assert!(!offline.status.success(), "{offline:?}");
    let stderr = String::from_utf8_lossy(&offline.stderr);
    assert!(stderr.contains("lanpf grant"), "{stderr}");
    assert!(!stderr.contains("lanpf peer grant"), "{stderr}");
    assert!(!stderr.contains("lanpf remote"), "{stderr}");
    assert!(!stderr.contains("`lanpf scan`"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_outputs_and_single_instance() {
    let a = Node::start().await;

    let peers = a.cli(&["peers", "--json"]);
    assert!(peers.status.success());
    let value: serde_json::Value = serde_json::from_slice(&peers.stdout).expect("valid json");
    assert_eq!(value["schema"], 2);
    assert!(value["peers"].is_array());

    let ports = a.cli(&["forwards", "--json"]);
    assert!(ports.status.success());
    let value: serde_json::Value = serde_json::from_slice(&ports.stdout).unwrap();
    assert_eq!(value["schema"], 2);
    assert!(value["forwards"].is_array());

    let status = a.cli(&["daemon", "status", "--json"]);
    assert!(status.status.success());
    let value: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(value["schema"], 2);
    assert!(value["pid"].is_number());

    // A second `serve` must detect the running instance and exit 0.
    let second = a.cli(&["serve"]);
    assert!(second.status.success(), "{second:?}");
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("already running"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_survive_daemon_restart() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let listen_port = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer,
            target_port: echo_port,
            listen: Some(listen_port),
        })
        .await;
    assert_eq!(echo_roundtrip(listen_port, b"before"), b"before".to_vec());

    // Stop and restart the rule-owning daemon through the CLI. `daemon stop`
    // returns before the process has exited, so the replacement can be spawned
    // while the old one still holds its lock and agent port.
    let stop = a.cli(&["daemon", "stop"]);
    assert!(stop.status.success(), "{stop:?}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(a.socket()).await.is_ok() {
        assert!(Instant::now() < deadline, "daemon did not stop");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Replace the stopped child with a fresh `serve` process.
    let log = std::fs::File::create(a.home.path().join("serve2.log")).unwrap();
    let child = StdCommand::new(bin())
        .arg("serve")
        .env("LANPF_HOME", a.home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    // SAFETY: the test owns the node and replaces the process handle.
    let mut a = a;
    a.child = child;
    a.wait_ipc().await;
    a.wait_online(1).await;

    let forwards: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert_eq!(forwards.forwards.len(), 1);
    assert_eq!(forwards.forwards[0].local, listen_port);
    a.wait_rule_state(listen_port, RuleState::Active).await;
    assert_eq!(
        echo_roundtrip(listen_port, b"after restart"),
        b"after restart".to_vec()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_set_address_updates_the_record() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let b_status = b.status().await;
    let b_id = b_status.device_id;
    let peer_name = b_status
        .device
        .split('@')
        .next()
        .expect("device name")
        .to_string();

    // Repoint the server at a port that is not listening and check the CLI
    // reports the stored address while the current session stays up.
    let wrong_port = free_port();
    let wrong = format!("127.0.0.1:{wrong_port}");
    let output = a.cli(&["set-address", &peer, &wrong, "--json"]);
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(value["schema"], 2);
    assert_eq!(value["address"], wrong);
    assert_eq!(value["online"], true);
    assert_eq!(stored_peer_addr(&a, b_id).as_deref(), Some(wrong.as_str()));

    // Put the real address back using the device name.
    let good = format!("127.0.0.1:{}", b.port);
    let output = a.cli(&["set-address", &peer_name, &good]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stored_peer_addr(&a, b_id).as_deref(), Some(good.as_str()));

    // Names are not addresses, and an unknown peer is exit code 3.
    let bad = a.cli(&["set-address", &peer_name, "lanpf.local"]);
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let missing = a.cli(&["set-address", "nobody", "127.0.0.1"]);
    assert_eq!(missing.status.code(), Some(3), "{missing:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_list_and_selector_forms() {
    let a = Node::start().await;
    let b = Node::start().await;

    let empty = a.cli(&["peers"]);
    assert!(empty.status.success(), "{empty:?}");
    let stderr = String::from_utf8_lossy(&empty.stderr);
    assert!(stderr.contains("lanpf grant"), "{stderr}");
    assert!(!stderr.contains("lanpf peer grant"), "{stderr}");

    let _ = pair(&a, &b).await;
    a.wait_online(1).await;

    // Authorization is one-way: the host marks the device `given`, and the
    // consumer sees it as `received` only while it is online.
    let allowed: PeerListResult = b.call_ok(Command::PeerList).await;
    assert_eq!(allowed.peers.len(), 1);
    assert_eq!(allowed.peers[0].port, a.port);
    assert_eq!(allowed.peers[0].grant, PeerGrant::Given);
    assert!(allowed.peers[0].online);
    let consumer: PeerListResult = a.call_ok(Command::PeerList).await;
    assert_eq!(consumer.peers.len(), 1);
    assert_eq!(consumer.peers[0].id, b.device_id().await);
    assert_eq!(consumer.peers[0].grant, PeerGrant::Received);

    let text = b.cli(&["peers"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("ID"), "{stdout}");
    assert!(stdout.contains("GRANT"), "{stdout}");
    assert!(!stdout.contains("DIRECTION"), "{stdout}");
    assert!(
        stdout.contains(&a.device_id().await.to_string()),
        "{stdout}"
    );
    assert!(stdout.contains("given"), "{stdout}");
    assert!(stdout.contains("online"), "{stdout}");

    let consumer_text = a.cli(&["peers"]);
    assert!(consumer_text.status.success(), "{consumer_text:?}");
    let consumer_stdout = String::from_utf8_lossy(&consumer_text.stdout);
    assert!(consumer_stdout.contains("received"), "{consumer_stdout}");

    let consumer_json = a.cli(&["peers", "--json"]);
    assert!(consumer_json.status.success(), "{consumer_json:?}");
    let consumer_value: serde_json::Value =
        serde_json::from_slice(&consumer_json.stdout).expect("valid json");
    assert_eq!(consumer_value["peers"][0]["grant"], "received");
    assert!(consumer_value["peers"][0].get("relation").is_none());
    assert!(consumer_value["peers"][0].get("direction").is_none());

    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let b_status = b.status().await;
    let full = b_status.device_id;
    let name = b_status
        .device
        .split('@')
        .next()
        .expect("device name")
        .to_string();
    let simple = full.simple().to_string();
    let short = lanpf_core::short_id(full);
    let selectors = vec![
        full.to_string(),
        simple.clone(),
        short,
        name.clone(),
        format!("{name}@127.0.0.1:{}", b.port),
        format!("127.0.0.1:{}", b.port),
        simple[..4].to_string(),
    ];
    for selector in selectors {
        let local = free_port();
        let add: ForwardAddResult = a
            .call_ok(Command::ForwardAdd {
                peer: selector.clone(),
                target_port: echo_port,
                listen: Some(local),
            })
            .await;
        assert_eq!(add.local, local, "selector `{selector}`");
        assert_eq!(add.state, RuleState::Active, "selector `{selector}`");
        let removed: ForwardRemoveResult = a
            .call_ok(Command::ForwardRemoveTarget {
                peer: selector.clone(),
                target_port: echo_port,
                local_port: None,
            })
            .await;
        assert_eq!(removed.removed, local, "selector `{selector}`");
    }

    let err = a
        .call_err(Command::ForwardAdd {
            peer: "nobody".into(),
            target_port: echo_port,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 3, "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_names_are_ambiguous() {
    let a = Node::start().await;
    let b = Node::start().await;
    let c = Node::start().await;
    let _ = pair(&a, &b).await;
    let _ = pair(&a, &c).await;
    a.wait_online(2).await;

    let b_status = b.status().await;
    let c_status = c.status().await;
    let name = b_status
        .device
        .split('@')
        .next()
        .expect("device name")
        .to_string();
    assert_eq!(
        name,
        c_status.device.split('@').next().expect("device name")
    );
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let local_b = free_port();
    let add_b: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: lanpf_core::short_id(b_status.device_id),
            target_port: echo_port,
            listen: Some(local_b),
        })
        .await;
    assert_eq!(add_b.local, local_b);
    let local_c = free_port();
    let add_c: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: format!("127.0.0.1:{}", c.port),
            target_port: echo_port,
            listen: Some(local_c),
        })
        .await;
    assert_eq!(add_c.local, local_c);

    // Ambiguous unforward by a shared name lists both candidates and the new
    // disambiguation hint.
    let err = a
        .call_err(Command::ForwardRemoveTarget {
            peer: name,
            target_port: echo_port,
            local_port: None,
        })
        .await;
    assert_eq!(err.code, 2, "{err:?}");
    assert!(err.message.contains("matches 2 devices"), "{err:?}");
    for id in [b_status.device_id, c_status.device_id] {
        assert!(err.message.contains(&lanpf_core::short_id(id)), "{err:?}");
    }
    assert!(err.message.contains("lanpf peers"), "{err:?}");
    assert!(err.message.contains("lanpf forwards"), "{err:?}");
    assert!(!err.message.contains("lanpf remote"), "{err:?}");
    assert!(!err.message.contains("lanpf peer list"), "{err:?}");

    // The stable ID and the full address disambiguate.
    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer: lanpf_core::short_id(b_status.device_id),
            target_port: echo_port,
            local_port: None,
        })
        .await;
    assert_eq!(removed.removed, local_b);
    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer: format!("127.0.0.1:{}", c.port),
            target_port: echo_port,
            local_port: None,
        })
        .await;
    assert_eq!(removed.removed, local_c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_is_one_way() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;

    let host_view: PeerListResult = b.call_ok(Command::PeerList).await;
    assert_eq!(host_view.peers.len(), 1);
    assert_eq!(host_view.peers[0].port, a.port);
    assert_eq!(host_view.peers[0].grant, PeerGrant::Given);
    let consumer_view: PeerListResult = a.call_ok(Command::PeerList).await;
    assert_eq!(consumer_view.peers.len(), 1);
    assert_eq!(consumer_view.peers[0].port, b.port);
    assert_eq!(consumer_view.peers[0].grant, PeerGrant::Received);

    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let local = free_port();
    let added: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(local),
        })
        .await;
    assert_eq!(added.state, RuleState::Active);
    assert_eq!(
        echo_roundtrip(local, b"consumer to host"),
        b"consumer to host".to_vec()
    );

    // Authorizing the reverse direction collapses into one `mutual` row per side.
    let _ = pair(&b, &a).await;
    b.wait_online(1).await;
    let host_view: PeerListResult = b.call_ok(Command::PeerList).await;
    assert_eq!(host_view.peers.len(), 1);
    assert_eq!(host_view.peers[0].grant, PeerGrant::Mutual);
    let consumer_view: PeerListResult = a.call_ok(Command::PeerList).await;
    assert_eq!(consumer_view.peers.len(), 1);
    assert_eq!(consumer_view.peers[0].grant, PeerGrant::Mutual);
    let text = a.cli(&["peers"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("mutual"), "{stdout}");
    assert!(!stdout.contains("received"), "{stdout}");
    let json = a.cli(&["peers", "--json"]);
    assert!(json.status.success(), "{json:?}");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["peers"][0]["grant"], "mutual");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_one_side_of_mutual_grant_downgrades_relation() {
    let a = Node::start().await;
    let b = Node::start().await;
    let _ = pair(&a, &b).await;
    a.wait_online(1).await;
    let _ = pair(&b, &a).await;
    b.wait_online(1).await;

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let a_view: PeerListResult = a.call_ok(Command::PeerList).await;
        let b_view: PeerListResult = b.call_ok(Command::PeerList).await;
        if a_view
            .peers
            .first()
            .is_some_and(|p| p.grant == PeerGrant::Mutual)
            && b_view
                .peers
                .first()
                .is_some_and(|p| p.grant == PeerGrant::Mutual)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "mutual grant not visible: a={a_view:?} b={b_view:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // B revokes A's access to B; A still authorizes B, so the session
    // reconnects through the reverse grant. B's hello must clear A's stale
    // may_dial instead of leaving it as `mutual`.
    let revoked: PeerRevokeResult = b
        .call_ok(Command::PeerRevoke {
            peers: vec![format!("127.0.0.1:{}", a.port)],
        })
        .await;
    assert_eq!(revoked.revoked.len(), 1);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let a_view: PeerListResult = a.call_ok(Command::PeerList).await;
        let b_view: PeerListResult = b.call_ok(Command::PeerList).await;
        if a_view
            .peers
            .first()
            .is_some_and(|p| p.grant == PeerGrant::Given)
            && b_view
                .peers
                .first()
                .is_some_and(|p| p.grant == PeerGrant::Received)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "mutual grant did not downgrade: a={a_view:?} b={b_view:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_grant_names_the_granted_device() {
    let consumer = Node::start().await;
    let host = Node::start().await;
    let output = host.cli(&["grant", &format!("127.0.0.1:{}", consumer.port)]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("may now connect and forward exposed ports on this machine"),
        "{stdout}"
    );
    assert!(!stdout.contains("this device may now connect"), "{stdout}");
    consumer.wait_online(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_whitelist_from_config_and_non_listening() {
    // Ports must exist before the daemon boots: the whitelist is config-owned.
    let p1 = start_echo_server();
    let p3 = start_echo_server();
    let p2 = free_port(); // a whitelist port that is not listening yet
    let a = Node::start().await;
    let b = Node::start_with_expose_ports(&[p1.to_string(), p2.to_string()]).await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The whitelist may contain a port before it listens.
    let listen_port = free_port();
    let added: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: p2,
            listen: Some(listen_port),
        })
        .await;
    assert_eq!(added.state, RuleState::TargetGone);

    // The text table must show why the rule is not active.
    let listed = a.cli(&["forwards"]);
    assert!(listed.status.success(), "{listed:?}");
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("target_gone"), "{stdout}");
    assert!(stdout.contains("ERROR"), "{stdout}");
    assert!(stdout.contains("listening on the peer"), "{stdout}");

    // A listening but unexposed port is rejected.
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: p3,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 8, "{err:?}");

    // A listening whitelisted port is allowed and active.
    let listen_p1 = free_port();
    let added: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: p1,
            listen: Some(listen_p1),
        })
        .await;
    assert_eq!(added.state, RuleState::Active);
    assert_eq!(
        echo_roundtrip(listen_p1, b"whitelisted"),
        b"whitelisted".to_vec()
    );

    // Start the target; the pre-created rule becomes active and its inbound
    // reference appears on the serving side.
    start_echo_server_on(p2);
    a.wait_rule_state(listen_port, RuleState::Active).await;
    b.wait_inbound(p2, listen_port, true).await;
    assert_eq!(
        echo_roundtrip(listen_port, b"became active"),
        b"became active".to_vec()
    );

    // Removing the rule cleans up the serving side reference.
    let removed: ForwardRemoveResult = a
        .call_ok(Command::ForwardRemoveTarget {
            peer,
            target_port: p2,
            local_port: None,
        })
        .await;
    assert_eq!(removed.removed, listen_port);
    b.wait_inbound(p2, listen_port, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_range_covers_non_listening_ports() {
    let mut lo = free_port();
    while lo <= 1024 || lo >= 60_000 {
        lo = free_port();
    }
    let hi = lo + 100;
    let inside_listening = lo + 10;
    let inside_not_listening = lo + 50;
    let outside = loop {
        let port = free_port();
        if !(lo..=hi).contains(&port) {
            break port;
        }
    };
    start_echo_server_on(inside_listening);
    start_echo_server_on(outside);
    let a = Node::start().await;
    let b = Node::start_with_expose_ports(&[format!("{lo}-{hi}")]).await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The direct rule starts active and forwards end to end.
    let listen_direct = free_port();
    let added: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: inside_listening,
            listen: Some(listen_direct),
        })
        .await;
    assert_eq!(added.state, RuleState::Active);
    assert_eq!(
        echo_roundtrip(listen_direct, b"range roundtrip"),
        b"range roundtrip".to_vec()
    );

    // A target inside the range may be pre-created before it listens.
    let listen_future = free_port();
    let added: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: inside_not_listening,
            listen: Some(listen_future),
        })
        .await;
    assert_eq!(added.state, RuleState::TargetGone);

    // A listening target outside the whitelist is rejected.
    let err = a
        .call_err(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: outside,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 8, "{err:?}");

    // Start it: the rule recovers and forwarding works.
    start_echo_server_on(inside_not_listening);
    a.wait_rule_state(listen_future, RuleState::Active).await;
    assert_eq!(
        echo_roundtrip(listen_future, b"recovered"),
        b"recovered".to_vec()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_rejects_the_agent_port_inside_a_whitelist_range() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;

    // The range covers the host's agent port, so the exposure check alone
    // would accept it; the agent port itself must still be rejected.
    let lo = b.port.saturating_sub(1);
    let hi = b.port.saturating_add(1);
    let probe_port = loop {
        let port = start_echo_server();
        if port < lo || port > hi {
            break port;
        }
    };
    let config = format!(
        "[agent]\nlisten = \"127.0.0.1:{}\"\nexpose_ports = [\"{lo}-{hi}\"]\n\n[discovery]\nmdns = false\n\n[inventory]\ninterval_ms = 200\n",
        b.port
    );
    std::fs::write(b.home.path().join("config/config.toml"), config).unwrap();

    // Probe without creating a rule: an occupied local port yields 5 while the
    // target is exposed (all mode) and 8 once the whitelist reloads.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let err = a
            .call_err(Command::ForwardAdd {
                peer: peer.clone(),
                target_port: probe_port,
                listen: Some(occupied_port),
            })
            .await;
        if err.code == 8 {
            break;
        }
        assert_eq!(err.code, 5, "{err:?}");
        assert!(
            Instant::now() < deadline,
            "whitelist did not reach the consumer in time"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(occupied);

    let err = a
        .call_err(Command::ForwardAdd {
            peer,
            target_port: b.port,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 8, "{err:?}");
    assert!(err.message.contains("agent port"), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ports_hot_reload_updates_policy() {
    let p1 = start_echo_server();
    let p2 = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Empty whitelist: blanket mode allows both listening targets.
    let local_one = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: p1,
            listen: Some(local_one),
        })
        .await;
    let local_two = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: p2,
            listen: Some(local_two),
        })
        .await;
    a.wait_rule_state(local_one, RuleState::Active).await;
    a.wait_rule_state(local_two, RuleState::Active).await;

    // Rewrite the config with a whitelist; the watcher applies it live.
    let config = format!(
        "[agent]\nlisten = \"127.0.0.1:{}\"\nexpose_ports = [\"{}\"]\n\n[discovery]\nmdns = false\n\n[inventory]\ninterval_ms = 200\n",
        b.port, p1
    );
    std::fs::write(b.home.path().join("config/config.toml"), config).unwrap();

    // Before reload the duplicate-target check rejects with 5; once the
    // whitelist arrives, the now-unexposed target is rejected with 8.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let err = a
            .call_err(Command::ForwardAdd {
                peer: peer.clone(),
                target_port: p2,
                listen: Some(free_port()),
            })
            .await;
        if err.code == 8 {
            break;
        }
        assert_eq!(err.code, 5, "{err:?}");
        assert!(
            Instant::now() < deadline,
            "hot reload did not reach the consumer in time"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The existing rule for the no-longer-exposed target is rejected and its
    // inbound reference is cleaned up on the serving side.
    a.wait_rule_state(local_two, RuleState::TargetGone).await;
    a.wait_rule_error_contains(local_two, "not exposed").await;
    b.wait_inbound(p2, local_two, false).await;
    assert!(inbound_rows(&b)
        .iter()
        .any(|(_, target, listen)| *target == p1 && *listen == local_one));

    // The whitelisted rule stays active and works.
    a.wait_rule_state(local_one, RuleState::Active).await;
    assert_eq!(
        echo_roundtrip(local_one, b"still exposed"),
        b"still exposed".to_vec()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_drops_session_and_cleans_inbound() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let echo_port = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let listen_port = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_port,
            listen: Some(listen_port),
        })
        .await;
    b.wait_inbound(echo_port, listen_port, true).await;
    assert_eq!(
        echo_roundtrip(listen_port, b"before revoke"),
        b"before revoke".to_vec()
    );
    let consumer_view: PeerListResult = a.call_ok(Command::PeerList).await;
    assert_eq!(consumer_view.peers.len(), 1);
    assert_eq!(consumer_view.peers[0].grant, PeerGrant::Received);

    let revoked: PeerRevokeResult = b
        .call_ok(Command::PeerRevoke {
            peers: vec![format!("127.0.0.1:{}", a.port)],
        })
        .await;
    assert_eq!(revoked.revoked.len(), 1);

    a.wait_offline().await;
    b.wait_inbound_empty().await;
    a.wait_rule_state(listen_port, RuleState::PeerOffline).await;
    let consumer_view: PeerListResult = a.call_ok(Command::PeerList).await;
    assert!(
        consumer_view
            .peers
            .iter()
            .all(|peer| peer.grant != PeerGrant::Received),
        "{consumer_view:?}"
    );

    let err = a
        .call_err(Command::ForwardAdd {
            peer,
            target_port: echo_port,
            listen: Some(free_port()),
        })
        .await;
    assert_eq!(err.code, 4, "{err:?}");
    assert!(err.message.contains("lanpf grant"), "{err:?}");
    assert!(!err.message.contains("lanpf peer grant"), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_and_ports_include_offline_devices() {
    let a = Node::start().await;
    let b = Node::start().await;
    let _ = pair(&a, &b).await;
    b.wait_online(1).await;

    let online: PeerListResult = b.call_ok(Command::PeerList).await;
    assert_eq!(online.peers.len(), 1);
    assert!(online.peers[0].online);
    assert_eq!(online.peers[0].grant, PeerGrant::Given);
    let a_id = a.device_id().await;
    let text = b.cli(&["peers"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains(&a_id.to_string()), "{stdout}");
    assert!(stdout.contains("online"), "{stdout}");

    drop(a);
    b.wait_offline().await;
    let offline: PeerListResult = b.call_ok(Command::PeerList).await;
    assert_eq!(offline.peers.len(), 1);
    assert!(!offline.peers[0].online);
    assert_eq!(offline.peers[0].id, a_id);

    let text = b.cli(&["peers"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains(&a_id.to_string()), "{stdout}");
    assert!(stdout.contains("offline"), "{stdout}");

    let json = b.cli(&["peers", "--json"]);
    assert!(json.status.success(), "{json:?}");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["schema"], 2);
    assert_eq!(value["peers"][0]["online"], false);
    assert_eq!(value["peers"][0]["id"], a_id.to_string());
    assert_eq!(value["peers"][0]["grant"], "given");
    assert!(value["peers"][0].get("relation").is_none());
    assert!(value["peers"][0].get("direction").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_hide_offline_may_dial_records() {
    let consumer = Node::start().await;
    let host = Node::start().await;
    let _ = pair(&consumer, &host).await;
    consumer.wait_online(1).await;

    // The active session proves the host is running even with mDNS disabled.
    let running: PeerListResult = consumer.call_ok(Command::PeerList).await;
    assert_eq!(running.peers.len(), 1);
    assert_eq!(running.peers[0].grant, PeerGrant::Received);
    assert!(running.peers[0].online);

    let host_id = host.device_id().await;
    drop(host);
    consumer.wait_offline().await;

    // The stale may_dial record is ignored once the device is offline.
    let offline: PeerListResult = consumer.call_ok(Command::PeerList).await;
    assert!(offline.peers.is_empty(), "{offline:?}");
    let text = consumer.cli(&["peers"]);
    assert!(text.status.success(), "{text:?}");
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("no running lanpf instances"), "{stdout}");
    assert!(!stdout.contains(&host_id.to_string()), "{stdout}");
    let json = consumer.cli(&["peers", "--json"]);
    assert!(json.status.success(), "{json:?}");
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["peers"].as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unforward_works_offline_and_batches() {
    let a = Node::start().await;
    let b = Node::start().await;
    let peer = pair(&a, &b).await;
    a.wait_online(1).await;
    let b_status = b.status().await;
    let b_name = b_status
        .device
        .split('@')
        .next()
        .expect("device name")
        .to_string();

    let echo_one = start_echo_server();
    let echo_two = start_echo_server();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let local_one = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_one,
            listen: Some(local_one),
        })
        .await;
    let local_two = free_port();
    let _: ForwardAddResult = a
        .call_ok(Command::ForwardAdd {
            peer: peer.clone(),
            target_port: echo_two,
            listen: Some(local_two),
        })
        .await;

    // Take the peer offline; both rules stay but become peer_offline.
    let b_socket = b.socket();
    drop(b);
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&b_socket).await.is_ok() {
        assert!(Instant::now() < deadline, "peer daemon did not stop");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    a.wait_offline().await;
    a.wait_rule_state(local_one, RuleState::PeerOffline).await;
    a.wait_rule_state(local_two, RuleState::PeerOffline).await;

    // Offline by name still removes the local rule and closes its listener.
    let output = a.cli(&["unforward", &b_name, &echo_one.to_string()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&format!("removed {local_one}")), "{stdout}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(TcpStream::connect(("127.0.0.1", local_one)).is_err());
    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert_eq!(list.forwards.len(), 1);
    assert_eq!(list.forwards[0].local, local_two);

    // An explicit but non-matching local port is not found.
    let wrong_local = free_port();
    let output = a.cli(&["unforward", &peer, &format!("{echo_two}:{wrong_local}")]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&wrong_local.to_string()), "{stderr}");

    // Batch: a missing target fails but the following existing target is
    // still removed; the exit code is the first failure.
    let missing = loop {
        let port = free_port();
        if port != echo_one && port != echo_two {
            break port;
        }
    };
    let output = a.cli(&[
        "unforward",
        &peer,
        &missing.to_string(),
        &echo_two.to_string(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let batch: UnforwardBatchResult = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(batch.schema, 2);
    assert_eq!(batch.results.len(), 2);
    assert!(!batch.results[0].ok);
    assert_eq!(batch.results[0].target, missing);
    assert_eq!(batch.results[0].code, Some(3));
    assert!(batch.results[0]
        .message
        .as_deref()
        .is_some_and(|m| m.contains(&missing.to_string())));
    assert!(batch.results[1].ok);
    assert_eq!(batch.results[1].target, echo_two);
    assert_eq!(batch.results[1].local, Some(local_two));
    assert!(batch.results[1].code.is_none());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(TcpStream::connect(("127.0.0.1", local_two)).is_err());
    let list: ForwardListResult = a.call_ok(Command::ForwardList).await;
    assert!(list.forwards.is_empty());
}

#[test]
fn cli_surface_matches_redesign() {
    let help = run_cli(&["--help"]);
    assert!(help.status.success(), "{help:?}");
    let text = String::from_utf8_lossy(&help.stdout);
    for command in [
        "grant",
        "revoke",
        "peers",
        "forward",
        "forwards",
        "unforward",
        "serve",
        "daemon",
    ] {
        assert!(
            text.contains(&format!("\n  {command} ")),
            "missing `{command}` in top-level help:\n{text}"
        );
    }
    let position = |command: &str| text.find(&format!("\n  {command} ")).unwrap();
    assert!(position("peers") < position("grant"), "{text}");
    assert!(position("forwards") < position("forward"), "{text}");
    for removed in ["scan", "local", "remote", "inbound", "peer", "set-address"] {
        assert!(
            !text.contains(&format!("\n  {removed} ")),
            "`{removed}` must not be public:\n{text}"
        );
    }
    assert!(!text.contains("\n  pair "), "{text}");

    let grant = run_cli(&["grant", "--help"]);
    assert!(grant.status.success(), "{grant:?}");
    let text = String::from_utf8_lossy(&grant.stdout);
    for option in ["PEER", "--force", "--json"] {
        assert!(text.contains(option), "{text}");
    }

    let forward = run_cli(&["forward", "--help"]);
    assert!(forward.status.success(), "{forward:?}");
    let text = String::from_utf8_lossy(&forward.stdout);
    for item in ["PEER", "PORT[:LOCAL_PORT]", "--json"] {
        assert!(text.contains(item), "{text}");
    }

    let unforward = run_cli(&["unforward", "--help"]);
    assert!(unforward.status.success(), "{unforward:?}");
    let text = String::from_utf8_lossy(&unforward.stdout);
    for item in ["PEER", "PORT[:LOCAL_PORT]", "--json"] {
        assert!(text.contains(item), "{text}");
    }

    // Hidden advanced command remains usable.
    let set_address = run_cli(&["set-address", "--help"]);
    assert!(set_address.status.success(), "{set_address:?}");
    let text = String::from_utf8_lossy(&set_address.stdout);
    for item in ["PEER", "ADDRESS"] {
        assert!(text.contains(item), "{text}");
    }

    // Removed commands fail instead of silently mapping to new ones.
    for args in [
        vec!["scan"],
        vec!["local"],
        vec!["remote"],
        vec!["inbound"],
        vec!["peer", "list"],
        vec!["peer", "grant", "x"],
        vec!["forward", "add", "x", "3000"],
        vec!["forward", "list"],
        vec!["forward", "remove", "3000"],
    ] {
        let output = run_cli(&args);
        assert!(
            !output.status.success(),
            "`lanpf {}` should fail: {output:?}",
            args.join(" ")
        );
    }

    // Port syntax errors are usage errors.
    assert_eq!(
        run_cli(&["forward", "127.0.0.1:1", "0"]).status.code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["unforward", "127.0.0.1:1", "3000:"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(run_cli(&["grant", "--json"]).status.code(), Some(2));

    // The old commands are gone; the whitelist moved to `agent.expose_ports`.
    assert_eq!(run_cli(&["pair", "127.0.0.1:1"]).status.code(), Some(2));
    assert_eq!(run_cli(&["expose"]).status.code(), Some(2));
    assert_eq!(run_cli(&["expose", "list"]).status.code(), Some(2));
    assert_eq!(run_cli(&["expose", "add", "3000"]).status.code(), Some(2));
    assert_eq!(run_cli(&["peer", "add"]).status.code(), Some(2));
    assert_eq!(run_cli(&["peer", "wait"]).status.code(), Some(2));
}
