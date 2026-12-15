//! Local IPC between the short-lived CLI and the background daemon.
//!
//! Frames are `u32 BE length + JSON` (see [`crate::frame`]). Every request
//! carries an `id` which is echoed in the response.

use crate::error::ExitCode;
use crate::protocol::RuleState;
use crate::JSON_SCHEMA;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub type RequestId = u64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: RequestId,
    pub cmd: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Liveness probe used by the auto-spawn logic.
    Ping,
    Status,
    Scan {
        timeout_ms: u64,
    },
    ForwardAdd {
        peer: String,
        target_port: u16,
        listen: Option<u16>,
    },
    ForwardList,
    /// Remove the rule matching `peer` and `target_port`, optionally also
    /// requiring the local listen port to equal `local_port`.
    ForwardRemoveTarget {
        peer: String,
        target_port: u16,
        local_port: Option<u16>,
    },
    /// Authorize one or more devices to connect to this machine. The grant
    /// handshake also lets the grantee learn this machine as a server.
    PeerGrant {
        peers: Vec<String>,
        force: bool,
    },
    /// Revoke the authorization of one or more devices.
    PeerRevoke {
        peers: Vec<String>,
    },
    /// List devices with an authorization relationship in either direction.
    PeerList,
    /// Override the address used to reach a known device.
    PeerSetAddress {
        peer: String,
        address: String,
    },
    DaemonStop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: i32,
    pub message: String,
}

impl IpcError {
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code: code.code(),
            message: message.into(),
        }
    }

    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from_code(self.code).unwrap_or(ExitCode::DaemonUnavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: RequestId,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl Response {
    pub fn ok<T: Serialize>(id: RequestId, data: &T) -> Self {
        Self {
            id,
            ok: true,
            data: Some(serde_json::to_value(data).unwrap_or(Value::Null)),
            error: None,
        }
    }

    pub fn raw_ok(id: RequestId, data: Value) -> Self {
        Self {
            id,
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(id: RequestId, code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(IpcError::new(code, message)),
        }
    }
}

// ---------------------------------------------------------------------------
// Response payloads (also the shape of `--json` output, with `schema: 2`).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusInfo {
    pub schema: u32,
    pub pid: u32,
    pub uptime_secs: u64,
    pub agent_addr: String,
    pub ipc_path: String,
    pub log_path: String,
    pub device: String,
    /// Stable UUID of this device.
    pub device_id: Uuid,
    /// SHA-256 of the device public key, hex encoded.
    pub fingerprint: String,
    pub version: String,
    /// Devices this machine authorized to connect.
    pub allowed: usize,
    /// Devices this machine may dial (servers that authorized it).
    pub servers: usize,
    pub online: usize,
    pub rules: usize,
}

impl StatusInfo {
    pub const SCHEMA: u32 = JSON_SCHEMA;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPeer {
    /// `<name>@<address>` selector.
    pub peer: String,
    /// Stable device UUID reported over mDNS (unverified until grant).
    pub id: Uuid,
    pub name: String,
    pub address: String,
    pub port: u16,
    /// Protocol version reported over mDNS.
    pub version: u16,
    /// This machine authorized the device to connect.
    pub authorized: bool,
    /// This machine knows the device as a server it may dial.
    pub known: bool,
    pub online: bool,
    /// SHA-256 of the mDNS public key, when advertised.
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub schema: u32,
    pub peers: Vec<ScanPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardInfo {
    pub local: u16,
    pub peer: String,
    /// Stable UUID of the peer this rule belongs to.
    pub peer_id: Uuid,
    pub target: u16,
    pub state: RuleState,
    pub since: i64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardListResult {
    pub schema: u32,
    pub forwards: Vec<ForwardInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardAddResult {
    pub schema: u32,
    pub local: u16,
    pub peer: String,
    pub target: u16,
    pub state: RuleState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardRemoveResult {
    pub schema: u32,
    pub removed: u16,
}

/// One item in a batch `forward --json` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardBatchItem {
    pub ok: bool,
    pub peer: String,
    pub target: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<RuleState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardBatchResult {
    pub schema: u32,
    pub results: Vec<ForwardBatchItem>,
}

/// One item in a batch `unforward --json` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnforwardBatchItem {
    pub ok: bool,
    pub peer: String,
    pub target: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnforwardBatchResult {
    pub schema: u32,
    pub results: Vec<UnforwardBatchItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantedPeer {
    /// `<name>@<address>` of the authorized device.
    pub peer: String,
    pub id: Uuid,
    pub name: String,
    pub address: String,
    pub fingerprint: String,
    /// The device was already authorized with the same key.
    pub already_granted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerGrantFailure {
    /// The selector as supplied by the caller.
    pub peer: String,
    pub code: i32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerGrantResult {
    pub schema: u32,
    pub granted: Vec<GrantedPeer>,
    #[serde(default)]
    pub failed: Vec<PeerGrantFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedPeer {
    /// `<name>@<address>` of the revoked device.
    pub peer: String,
    pub id: Uuid,
    /// Local forwarding rules removed together with the peer record.
    #[serde(default)]
    pub removed_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRevokeResult {
    pub schema: u32,
    pub revoked: Vec<RevokedPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSetAddressResult {
    pub schema: u32,
    /// `<name>@<new address>` of the updated device.
    pub peer: String,
    /// Stable UUID of the updated device.
    pub id: Uuid,
    /// New `ip:port` used for future dials.
    pub address: String,
    pub online: bool,
    /// Whether this device dials the peer in the background. False for a
    /// device this machine only authorized (`may_connect`), which never
    /// dials back.
    #[serde(default)]
    pub retrying: bool,
}

/// Which authorization direction a `lanpf peers` entry describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerDirection {
    /// This machine authorized the device to access this machine (`may_connect`).
    #[default]
    Inbound,
    /// The device authorized this machine to access it (`may_dial`).
    Outbound,
    /// Both machines authorized each other.
    Both,
}

impl PeerDirection {
    pub fn from_flags(may_connect: bool, may_dial: bool) -> Option<Self> {
        match (may_connect, may_dial) {
            (true, true) => Some(Self::Both),
            (true, false) => Some(Self::Inbound),
            (false, true) => Some(Self::Outbound),
            (false, false) => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Both => "both",
        }
    }
}

impl std::fmt::Display for PeerDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerListEntry {
    /// Full device UUID.
    pub id: Uuid,
    pub name: String,
    pub address: String,
    pub port: u16,
    /// Direction of the authorization relationship.
    #[serde(default)]
    pub direction: PeerDirection,
    pub online: bool,
    pub since: i64,
    /// SHA-256 of the device public key, hex encoded.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerListResult {
    pub schema: u32,
    pub peers: Vec<PeerListEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let cmds = vec![
            Command::Ping,
            Command::Status,
            Command::Scan { timeout_ms: 3000 },
            Command::ForwardAdd {
                peer: "a@1.2.3.4".into(),
                target_port: 3000,
                listen: Some(3001),
            },
            Command::ForwardList,
            Command::ForwardRemoveTarget {
                peer: "a@1.2.3.4".into(),
                target_port: 3000,
                local_port: None,
            },
            Command::ForwardRemoveTarget {
                peer: "a@1.2.3.4".into(),
                target_port: 3000,
                local_port: Some(3001),
            },
            Command::PeerGrant {
                peers: vec!["a@1.2.3.4".into()],
                force: false,
            },
            Command::PeerRevoke {
                peers: vec!["a@1.2.3.4".into()],
            },
            Command::PeerList,
            Command::PeerSetAddress {
                peer: "a@1.2.3.4".into(),
                address: "10.0.0.2:47811".into(),
            },
            Command::DaemonStop,
        ];
        for cmd in cmds {
            let req = Request { id: 7, cmd };
            let json = serde_json::to_string(&req).unwrap();
            let back: Request = serde_json::from_str(&json).unwrap();
            assert_eq!(req, back);
        }
    }

    #[test]
    fn response_round_trip() {
        let resp = Response::ok(
            1,
            &ScanResult {
                schema: JSON_SCHEMA,
                peers: vec![ScanPeer {
                    peer: "mac-mini@192.168.8.10".into(),
                    id: Uuid::nil(),
                    name: "mac-mini".into(),
                    address: "192.168.8.10".into(),
                    port: 47811,
                    version: 2,
                    authorized: true,
                    known: false,
                    online: true,
                    fingerprint: Some("00".repeat(32)),
                }],
            },
        );
        let json = serde_json::to_string(&resp).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);

        let err = Response::err(2, ExitCode::DeviceNotFound, "no such device");
        let json = serde_json::to_string(&err).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back.error.unwrap().exit_code(), ExitCode::DeviceNotFound);
    }

    #[test]
    fn grant_result_round_trip() {
        let result = PeerGrantResult {
            schema: JSON_SCHEMA,
            granted: vec![GrantedPeer {
                peer: "laptop@192.168.1.5".into(),
                id: Uuid::nil(),
                name: "laptop".into(),
                address: "192.168.1.5:47811".into(),
                fingerprint: "00".repeat(32),
                already_granted: false,
            }],
            failed: vec![PeerGrantFailure {
                peer: "missing".into(),
                code: 3,
                message: "not found".into(),
            }],
        };
        let json = serde_json::to_string(&result).unwrap();
        let back: PeerGrantResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.granted.len(), 1);
        assert_eq!(back.failed.len(), 1);
    }
}
