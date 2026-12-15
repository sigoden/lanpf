# Usage and command reference

`lanpf` is one binary. `lanpf serve` runs in the foreground; data commands are short-lived clients that reach the daemon over local IPC and auto-start it when needed. The default output is a table; every data command supports `--json` (`schema: 2`). CLI text and JSON fields are English.

## Commands

| Command | Description |
|---|---|
| `lanpf peers [--json]` | Running LAN instances and granted devices, including offline authorized ones |
| `lanpf grant [PEER]... [--force] [--json]` | Authorize devices; without PEER, pick from an mDNS scan (text only) |
| `lanpf revoke <PEER>... [--json]` | Revoke authorization and drop sessions |
| `lanpf forwards [--json]` | Local forwarding rules, including offline and broken states |
| `lanpf forward <PEER> <PORT>[:<LOCAL_PORT>]... [--json]` | Create one or more forwarding rules |
| `lanpf unforward <PEER> <PORT>[:<LOCAL_PORT>]... [--json]` | Remove one or more forwarding rules and close their listeners |
| `lanpf set-address <PEER> <ip[:port]> [--json]` | Hidden advanced command: update a known device's stored address |
| `lanpf serve` | Run the daemon in the foreground (debugging; `RUST_LOG=debug`) |
| `lanpf daemon start\|stop\|status` | Manage the background instance |
| `lanpf daemon install\|uninstall` | Register/remove login autostart |

## Authorization (one-way)

The machine that exposes a service is the **host**; the machine that uses it is the **consumer**. Both machines must be running the daemon (`lanpf daemon start`, `lanpf serve`, or login autostart): discovery and the grant handshake talk to the other machine's daemon, and data commands auto-start the daemon only on the machine where you run them.

1. On the host, run `lanpf grant` without a selector to scan the LAN with mDNS and pick a device, or pass one or more selectors:

   ```sh
   $ lanpf grant mac-mini@192.168.8.11
   granted mac-mini@192.168.8.11 [5e6f7a8b]
   key fingerprint: 1a2b...
   mac-mini@192.168.8.11 may now connect and forward exposed ports on this machine
   ```

2. On the consumer, create a forward with `lanpf forward <host> <target_port>`; the consumer learns the host as a pinned server when it is granted or when you dial its address directly.

- The grant uses a one-way `FPG1` handshake on the agent port: the host stores `may_connect`, the consumer stores the host as a known server (`may_dial`) for pinning and dialing. The consumer is not authorized to be accessed by the host.
- `lanpf peers` merges the background mDNS discovery cache with local trust records, so it returns immediately without waiting for a scan timeout (only a freshly started daemon waits up to 1 second for the first mDNS responses before an empty cache is reported). Discovered entries stay listed until mDNS withdraws them or their cache records expire. `GRANT` is `none` for a running LAN instance with no grant relationship, `given` when this machine authorized the device (`may_connect`), `received` when the device authorized this machine (`may_dial`) **and an authenticated session is active**, and `mutual` when both grants exist and a session is active. Each session `Hello` exchanges the peer's current `may_connect` decision and updates the local `may_dial` flag, so a one-sided revoke clears stale mutual state even when the reverse grant reconnects the session. A stale `may_dial` record without a session is shown as `none` if the device is still discovered on the LAN, or hidden if it is offline. Offline `given` devices remain listed and can be revoked. If a `mutual` session drops but this machine still has `may_connect`, the entry is shown as `given`. The `STATE` column is `online` or `offline`; online devices are listed first. With mDNS disabled or blocked, only `given` devices are shown unless a session is active.
- `--force` replaces a stored key after a device reinstall; without it a key change exits 9.
- `lanpf revoke` clears `may_connect`, removes the key from the TLS allow-list, drops the session and deletes inbound references. It works for offline devices by ID or name. The consumer's `may_dial` record stays locally, but without an active session it is no longer shown as `received` or `mutual`.
- `lanpf grant --json` requires at least one PEER and returns `{schema, granted, failed}`; any failed item makes the command exit non-zero.

## Exposure

Exposure is machine-wide, configured by `agent.expose_ports` in `config.toml` (single ports and inclusive ranges). **all** (default, empty list) exposes every Native listening port and accepts forwarding rules for any target port except the agent port; **whitelist** (entries) exposes only covered ports:

```toml
[agent]
expose_ports = ["80", "443", "3000-4000", "8000-8100"]
```

- The daemon applies `agent.expose_ports` changes within about 5 seconds and re-advertises the policy; an invalid entry fails startup or is ignored on hot reload.
- Whitelisted ports need not be listening: a rule can be created in advance and starts as `target_gone` until a service binds the port. Ranges cover any port inside them whether or not it is listening. The agent port is never exposed, even inside a range; `lanpf forward` rejects it with exit 8. Forwarding listeners are never valid targets either.
- The serving side still enforces exposure on `RuleUpsert` and on every data stream; a target outside the whitelist is rejected with exit 8 and existing inbound references are cleaned up when the whitelist shrinks.
- When a rule targets a port that is not a Native listener, the data plane rejects connections until the service starts; new rules and existing rules then become active on the next inventory refresh.

## Peer identifiers and selectors

- Identity is the UUID; tables show the first 8 lowercase hex as `PEER ID`, lengthened on collision. `--json` carries the full UUID. Moving the data directory moves the identity.
- `PEER` is a view (`<name>@<current address>`), formatted per command and refreshed from mDNS and authenticated session hellos. Use the ID in scripts.

| Form | Example | Rule |
|---|---|---|
| Full UUID | `5e6f7a8b-1c2d-4e3f-8a9b-0c1d2e3f4a5b` | exact |
| Short ID prefix | `5e6f7a8b` | at least 4 hex chars, unique |
| Device name | `mac-mini` | case-insensitive, unique |
| `name@IP` | `mac-mini@192.168.8.23` | name and current address; port checked only when written |
| Bare IP | `192.168.8.23`, `192.168.8.23:5000` | current address, unique |

- Ambiguous matches exit 2 and list the candidates; use the full device ID shown by `lanpf peers` or `lanpf forwards` to disambiguate.
- `lanpf grant` with a bare address is a manual target and must be an IP; hostnames must come from an interactive scan or a trust record.
- Names come from the remote hostname, refreshed on session establishment and authenticated by the pinned key; `@` and whitespace become `-` at registration.
- A rule ID is its local listening port; listeners are always `127.0.0.1`, so the address is omitted.

## Forwarding

### Port specs

`lanpf forward` and `lanpf unforward` take one or more `PORT[:LOCAL_PORT]` specs:

- `<server_port>` listens on the same port locally;
- `<server_port>:<local_port>` maps to an explicit local port;
- `<server_port>:0` asks the OS for a free loopback port;
- server ports are `1..=65535`, local ports are `0..=65535`; invalid syntax exits 2.

### Creating rules

```sh
$ lanpf forward nix 3000
created 3000 -> nix@192.168.8.10:3000 (active)
$ lanpf forward nix 5000:0 8080:8080
created 52714 -> nix@192.168.8.10:5000 (active)
created 8080 -> nix@192.168.8.10:8080 (active)
```

- The target must be allowed by the peer's exposure policy: all mode accepts any non-agent port; whitelist mode accepts only covered ports. A target does not have to be listening when the rule is created: it starts as `target_gone` and becomes `active` once the service starts listening.
- The same `(peer, target_port)` may have only one rule. A duplicate is rejected with exit 5 and names the existing local listen port.
- Each spec is an independent item. A failure does not stop later specs; text mode prints successes to stdout and failures to stderr, and the command exits with the first failure's exit code. `--json` returns `{schema, results}` where each item has `ok`, success fields (`local`, `peer`, `target`, `state`) or failure fields (`code`, `message`).
- The listen port is the rule ID. It is stored with the rule, so a restart rebinds the same port.

### Listing rules

`lanpf forwards` lists every local rule, including unavailable ones:

```sh
$ lanpf forwards
LOCAL  PEER ID   PEER                   TARGET  STATE          SINCE  ERROR
3000   5e6f7a8b  nix@192.168.8.10       3000    active         2m ago  -
52714  5e6f7a8b  nix@192.168.8.10       5000    target_gone    1m ago  target port 5000 is no longer listening on the peer
```

`STATE` is one of:

- `active`: peer online and target port listening;
- `peer_offline`: peer offline, local listener kept but unusable;
- `target_gone`: peer online but target port not listening (including pre-created rules);
- `listen_error`: local loopback listener failed to bind.

Default text order puts `active` rules first, then non-active states by priority, then local port. `--json` keeps the `ForwardInfo` fields (`local`, `peer`, `peer_id`, `target`, `state`, `since`, `error`) sorted by local port for existing scripts.

### Removing rules

`lanpf unforward <PEER> <PORT>[:<LOCAL_PORT>]...` matches rules by `peer_id + target_port`; when an explicit `LOCAL_PORT` is given, `listen_port` must match too.

- The peer does not need to be online: selectors are resolved from the local database and known records without dialing. If an address changed, use a PEER ID/name or run the hidden `lanpf set-address` first.
- No matching rule exits 3 with the unmatched target/local ports.
- Removal closes the listener, aborts its active connections, deletes the database row, and sends `RuleRemove` when the peer is online.
- Batch semantics mirror `forward`: every spec is attempted, failures are reported per item, `--json` returns `{schema, results}`, and the exit code is the first failure's.

### Updating an address

`lanpf set-address <PEER> <ADDRESS>` is a hidden advanced command for updating a known device's stored address when mDNS is unavailable (for example after a DHCP change). It accepts any known device, including a server learned by forwarding to its address, and prints whether the device is online.

## JSON output

Every data command's `--json` prints one object with `schema: 2`; errors go to stderr.

```json
{
  "schema": 2,
  "peers": [{"id": "5e6f7a8b-1c2d-4e3f-8a9b-0c1d2e3f4a5b", "name": "nix", "address": "192.168.8.10", "port": 47811, "grant": "given", "online": true, "since": 1762300000, "fingerprint": "..."}]
}
```

- `lanpf peers --json` includes offline `given` devices with `online: false` and `grant` (`none`, `given`, `received` or `mutual`). LAN-only entries have `since: 0` and an empty `fingerprint` when the mDNS record omits the key.
- `lanpf forwards --json` preserves each rule's `state` enum and `error` field.
- `lanpf forward --json` and `lanpf unforward --json` return per-item results: success items include `ok: true` and the resulting rule (`local`, `peer`, `target`, `state`; `unforward` returns the removed `local`), failure items include `ok: false`, `code`, and `message`.
- `lanpf grant --json` returns `{schema, granted, failed}` and exits non-zero when `failed` is non-empty.
- Peer-scoped entries carry `id` (full UUID; `ForwardInfo` calls it `peer_id`); `daemon status` carries this machine's `device_id` and `fingerprint`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Invalid arguments (including `agent.expose_ports`) or ambiguous peer selector |
| 3 | Device, rule or autostart entry not found |
| 4 | Not authorized, not a known server, or offline |
| 5 | Listen port in use / bind failure, or duplicate `(peer, target)` rule |
| 7 | Privileged port (`<1024`) |
| 8 | Target not exposed by the peer (agent port or outside whitelist) |
| 9 | Authorization failed / key changed / protocol mismatch |
| 10 | Daemon failed to start or IPC unreachable |

## Configuration

Paths: Linux `~/.config/lanpf/config.toml`, macOS `~/Library/Application Support/lanpf/config.toml`, Windows `%APPDATA%\lanpf\config.toml`. The file is generated on first start:

```toml
[agent]
listen = "0.0.0.0:47811"
max_streams = 256
max_new_streams_per_sec = 100
idle_timeout_secs = 1800
# Exposure whitelist: single ports and inclusive ranges ("3000-4000").
# An empty list exposes every Native listening port.
expose_ports = []

[discovery]
mdns = true
scan_timeout_secs = 2

[inventory]
interval_ms = 2000
```

`agent.max_streams` accepts 1-511: one yamux stream slot is reserved for the control stream. `agent.max_new_streams_per_sec` limits how many new streams a session opens per direction and defaults to 100. Both are read when a session is established.
