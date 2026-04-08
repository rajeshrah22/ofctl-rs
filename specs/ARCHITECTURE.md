# ofctl-rs Architecture

Minimum viable Rust CLI that connects to a local OVS bridge and dumps its
OpenFlow 1.0 flow table, equivalent to `ovs-ofctl dump-flows <bridge>`.

## 1. Design Goals

- **Minimal**: only implement what is needed for `dump-flows` via OF 1.0.
- **No C dependencies**: pure Rust, no FFI to libopenvswitch.
- **Single binary**: `ofctl-rs dump-flows <bridge>`.
- **Correct byte-level protocol**: hand-rolled serialization matching the
  OpenFlow 1.0 wire format (see `PROTOCOL.md`).

## 2. Module Layout

```
ofctl-rs/
├── Cargo.toml
├── specs/
│   ├── PROTOCOL.md        ← Wire protocol spec
│   ├── ARCHITECTURE.md    ← This file
│   └── IMPLEMENTATION.md  ← Step-by-step build plan
└── src/
    ├── main.rs            ← CLI entry point (clap)
    ├── ofp/
    │   ├── mod.rs          ← re-exports
    │   ├── header.rs       ← OfpHeader, serialize/deserialize
    │   ├── hello.rs        ← Hello message construction
    │   ├── stats.rs        ← Stats request/reply wrapper (ofp10_stats_msg)
    │   ├── flow.rs         ← Flow stats request body, flow stats entry parsing
    │   └── match_fields.rs ← ofp10_match struct and wildcard constants
    └── connection.rs       ← Unix socket connect + handshake + transact
```

## 3. Module Responsibilities

### 3.1 `main.rs`

- Parse CLI args: `ofctl-rs dump-flows <bridge>`
- Resolve socket path: `/var/run/openvswitch/<bridge>.mgmt`
  (fall back to `/usr/local/var/run/openvswitch/`)
- Call `connection::dump_flows(socket_path)` and print results

### 3.2 `connection.rs`

Maps to OVS `vconn.c` + `vconn-stream.c` functionality.

| Function | OVS Equivalent | Purpose |
|----------|---------------|---------|
| `connect(path)` | `vconn_open("unix:<path>")` | Open Unix socket |
| `handshake(stream)` | `VCS_SEND_HELLO` → `VCS_RECV_HELLO` | Exchange HELLO messages |
| `send_msg(stream, msg)` | `vconn_send_block()` | Write a complete OF message |
| `recv_msg(stream)` | `vconn_recv_block()` | Read a complete OF message (header first, then body) |
| `transact_multipart(stream, request)` | `dump_transaction()` | Send request, collect all multipart reply parts |
| `dump_flows(path)` | `ofctl_dump_flows()` | Full flow: connect → handshake → request → parse → print |

### 3.3 `ofp/header.rs`

The 8-byte OpenFlow header.

```rust
pub struct OfpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub xid: u32,
}
```

Methods: `to_bytes() -> [u8; 8]`, `from_bytes(&[u8; 8]) -> Self`

### 3.4 `ofp/hello.rs`

Builds an `OFPT_HELLO` message (header-only, 8 bytes, type=0).

### 3.5 `ofp/stats.rs`

The 12-byte stats request/reply wrapper (`struct ofp10_stats_msg`).

```rust
pub struct Ofp10StatsMsg {
    pub header: OfpHeader,     // type = 16 (request) or 17 (reply)
    pub stat_type: u16,        // OFPST_FLOW = 1
    pub flags: u16,            // OFPSF_REPLY_MORE = 0x0001
}
```

### 3.6 `ofp/match_fields.rs`

The 40-byte `ofp10_match` structure.

```rust
pub struct Ofp10Match {
    pub wildcards: u32,
    pub in_port: u16,
    pub dl_src: [u8; 6],
    pub dl_dst: [u8; 6],
    pub dl_vlan: u16,
    pub dl_vlan_pcp: u8,
    pub dl_type: u16,
    pub nw_tos: u8,
    pub nw_proto: u8,
    pub nw_src: u32,
    pub nw_dst: u32,
    pub tp_src: u16,
    pub tp_dst: u16,
}
```

Provides `Ofp10Match::match_all()` (wildcards = `0x003FFFFF`, all zeros).

### 3.7 `ofp/flow.rs`

**Request**: the 44-byte `ofp10_flow_stats_request` body.

```rust
pub struct FlowStatsRequest {
    pub match_fields: Ofp10Match,  // 40 bytes
    pub table_id: u8,              // 0xFF = all tables
    pub out_port: u16,             // 0xFFFF = OFPP_NONE
}
```

**Reply entry**: the variable-length `ofp10_flow_stats` (min 88 bytes).

```rust
pub struct FlowStatsEntry {
    pub length: u16,
    pub table_id: u8,
    pub match_fields: Ofp10Match,
    pub duration_sec: u32,
    pub duration_nsec: u32,
    pub priority: u16,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub cookie: u64,
    pub packet_count: u64,
    pub byte_count: u64,
    pub actions_raw: Vec<u8>,      // unparsed for MVP
}
```

## 4. Data Flow

```
main
 └─ connection::dump_flows(socket_path)
     ├─ connect to Unix socket
     ├─ handshake()
     │   ├─ send HELLO
     │   └─ recv HELLO
     ├─ build FlowStatsRequest (match-all)
     ├─ wrap in Ofp10StatsMsg (stat_type=1)
     ├─ wrap in OfpHeader (type=16)
     ├─ send_msg()
     ├─ loop: recv_msg()
     │   ├─ parse OfpHeader
     │   ├─ parse Ofp10StatsMsg (check stat_type, flags)
     │   ├─ parse body into Vec<FlowStatsEntry>
     │   └─ if !(flags & MORE): break
     └─ return Vec<FlowStatsEntry>
```

## 5. Output Format

Match `ovs-ofctl dump-flows` output format:

```
 cookie=0x0, duration=12.345s, table=0, n_packets=100, n_bytes=8000, priority=100,in_port=1 actions=output:2
 cookie=0x0, duration=12.345s, table=0, n_packets=50, n_bytes=4000, priority=0 actions=NORMAL
```

For MVP, actions can be rendered as hex if full parsing is deferred.

## 6. Dependencies

| Crate | Purpose |
|-------|---------|
| `clap` | CLI argument parsing |
| `byteorder` | Big-endian read/write (or use `u16::from_be_bytes()` from std) |

Prefer using `std` only (no `byteorder` needed with Rust's built-in
`from_be_bytes` / `to_be_bytes`).  `clap` is the only external dep.

## 7. OVS Source Mapping

| ofctl-rs module | OVS source file(s) |
|----------------|---------------------|
| `connection.rs` | `lib/vconn.c`, `lib/vconn-stream.c` |
| `ofp/header.rs` | `include/openflow/openflow-common.h` (struct ofp_header) |
| `ofp/stats.rs` | `lib/ofp-msgs.c` (struct ofp10_stats_msg) |
| `ofp/match_fields.rs` | `include/openflow/openflow-1.0.h` (struct ofp10_match) |
| `ofp/flow.rs` | `include/openflow/openflow-1.0.h` (ofp10_flow_stats_request, ofp10_flow_stats) |
| `ofp/flow.rs` (encoding) | `lib/ofp-flow.c` (ofputil_encode_flow_stats_request) |
| `main.rs` (socket path) | `utilities/ovs-ofctl.c:580-633` (open_vconn__), `lib/dirs.h` |
