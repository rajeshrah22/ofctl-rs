# ofctl-rs Architecture (OpenFlow 1.3)

Minimum viable Rust CLI that connects to a local OVS bridge and dumps its
OpenFlow 1.3 flow table, equivalent to `ovs-ofctl -O OpenFlow13 dump-flows <bridge>`.

For the OpenFlow 1.0 architecture, see `ARCHITECTURE.md`.

## 1. Design Goals

- **Minimal**: only implement what is needed for `dump-flows` via OF 1.3.
- **No C dependencies**: pure Rust, no FFI to libopenvswitch.
- **Single binary**: `ofctl-rs dump-flows <bridge>`.
- **Correct byte-level protocol**: hand-rolled serialization matching the
  OpenFlow 1.3 wire format (see `PROTOCOL_OF13.md`).

## 2. Module Layout

```
ofctl-rs/
├── Cargo.toml
├── specs/
│   ├── PROTOCOL.md            ← Wire protocol spec (OF 1.0)
│   ├── PROTOCOL_OF13.md       ← Wire protocol spec (OF 1.3)
│   ├── ARCHITECTURE.md        ← Module design (OF 1.0)
│   ├── ARCHITECTURE_OF13.md   ← This file (OF 1.3)
│   ├── IMPLEMENTATION.md      ← Build plan (OF 1.0)
│   └── IMPLEMENTATION_OF13.md ← Build plan (OF 1.3)
└── src/
    ├── main.rs            ← CLI entry point (clap)
    ├── ofp/
    │   ├── mod.rs          ← re-exports
    │   ├── header.rs       ← OfpHeader, serialize/deserialize
    │   ├── hello.rs        ← Hello message with version bitmap
    │   ├── stats.rs        ← Multipart request/reply wrapper (ofp11_stats_msg)
    │   ├── flow.rs         ← Flow stats request body, flow entry parsing
    │   ├── oxm.rs          ← OXM match: header, TLV parsing, field display
    │   └── instruction.rs  ← OF1.3 instruction + action parsing
    └── connection.rs       ← Unix socket connect + handshake + transact
```

## 3. What Changes from the OF1.0 Architecture

| OF1.0 module | OF1.3 change |
|-------------|-------------|
| `ofp/hello.rs` | Must build HELLO with version bitmap element (16 bytes instead of 8) |
| `ofp/stats.rs` | Uses `ofp11_stats_msg` (16 bytes with pad) instead of `ofp10_stats_msg` (12 bytes) |
| `ofp/match_fields.rs` | **Replaced** by `ofp/oxm.rs` — variable-length OXM TLVs instead of fixed `ofp10_match` |
| `ofp/flow.rs` | Request body is `ofp11_flow_stats_request` (32 bytes) instead of `ofp10_flow_stats_request` (44 bytes); reply entries are `ofp11_flow_stats` (48-byte header) instead of `ofp10_flow_stats` (88-byte header) |
| *(new)* `ofp/instruction.rs` | OF1.3 wraps actions in instructions; OF1.0 had bare actions |

## 4. Module Responsibilities

### 4.1 `main.rs`

Same as OF1.0:
- Parse CLI args: `ofctl-rs dump-flows <bridge>`
- Resolve socket path: `/var/run/openvswitch/<bridge>.mgmt`
- Call `connection::dump_flows(socket_path)` and print results

### 4.2 `connection.rs`

Same interface as OF1.0, but version constant changes.

| Function | OVS Equivalent | Purpose |
|----------|---------------|---------|
| `connect(path)` | `vconn_open("unix:<path>")` | Open Unix socket |
| `handshake(stream)` | `VCS_SEND_HELLO` → `VCS_RECV_HELLO` | Exchange HELLO with version bitmap |
| `send_msg(stream, msg)` | `vconn_send_block()` | Write a complete OF message |
| `recv_msg(stream)` | `vconn_recv_block()` | Read a complete OF message |
| `transact_multipart(stream, request)` | `dump_transaction()` | Send request, collect all multipart reply parts |
| `dump_flows(path)` | `ofctl_dump_flows()` | Full connect → handshake → request → parse → print |

### 4.3 `ofp/header.rs`

Same struct as OF1.0, different constants:

```rust
pub const OFP13_VERSION: u8 = 0x04;   // was OFP10_VERSION = 0x01
pub const OFPT_HELLO: u8 = 0;
pub const OFPT_ERROR: u8 = 1;
pub const OFPT11_STATS_REQUEST: u8 = 18;   // was OFPT10_STATS_REQUEST = 16
pub const OFPT11_STATS_REPLY: u8 = 19;     // was OFPT10_STATS_REPLY = 17

pub struct OfpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub xid: u32,
}
```

### 4.4 `ofp/hello.rs`

**New for OF1.3**: HELLO includes a version bitmap element.

```rust
pub const OFPHET_VERSIONBITMAP: u16 = 1;

pub fn build_hello(xid: u32) -> Vec<u8> {
    // 8-byte header + 4-byte element header + 4-byte bitmap = 16 bytes
    // bitmap = 0x00000010 (bit 4 = OF1.3)
}

pub fn parse_hello(msg: &[u8]) -> Result<u8, Error> {
    // Parse peer hello, check for version bitmap, verify OF1.3 support
}
```

### 4.5 `ofp/stats.rs`

**Changed for OF1.3**: 16-byte wrapper (was 12).

```rust
pub struct Ofp11StatsMsg {
    pub header: OfpHeader,      // type = 18 (request) or 19 (reply)
    pub stat_type: u16,         // OFPMP_FLOW = 1
    pub flags: u16,             // OFPSF_REPLY_MORE = 0x0001
    pub pad: [u8; 4],           // zeros (new in OF1.1+)
}
```

### 4.6 `ofp/oxm.rs` (replaces `match_fields.rs`)

**New for OF1.2+**: Variable-length OXM match.

```rust
pub const OFPMT_OXM: u16 = 1;
pub const OFPXMC_OPENFLOW_BASIC: u16 = 0x8000;

pub struct OxmMatchHeader {
    pub match_type: u16,    // OFPMT_OXM = 1
    pub length: u16,        // Including this 4-byte header
}

pub struct OxmTlv {
    pub class: u16,         // 0x8000 for OFPXMC_OPENFLOW_BASIC
    pub field: u8,          // OXM field number (7 bits)
    pub has_mask: bool,     // 1 bit
    pub length: u8,         // Payload length
    pub value: Vec<u8>,
    pub mask: Option<Vec<u8>>,
}
```

Provides:
- `oxm_match_all() -> [u8; 8]` — empty OXM match
- `parse_oxm_match(data) -> (Vec<OxmTlv>, padded_len)`
- `format_oxm_tlv(tlv) -> String`

### 4.7 `ofp/flow.rs`

**Changed for OF1.3**:

Request body uses `ofp11_flow_stats_request` (32 bytes, with 32-bit ports):

```rust
pub struct FlowStatsRequest {
    pub table_id: u8,           // 0xFF = all tables
    pub out_port: u32,          // 0xFFFFFFFF = OFPP_ANY  (was u16 OFPP_NONE)
    pub out_group: u32,         // 0xFFFFFFFF = OFPG_ANY  (new)
    pub cookie: u64,            // 0 = no restriction     (new)
    pub cookie_mask: u64,       // 0 = no restriction     (new)
}
```

Reply entries use `ofp11_flow_stats` (48-byte header + OXM + instructions):

```rust
pub struct FlowStatsEntry {
    pub length: u16,
    pub table_id: u8,
    pub duration_sec: u32,
    pub duration_nsec: u32,
    pub priority: u16,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub flags: u16,              // new in OF1.3
    pub cookie: u64,
    pub packet_count: u64,
    pub byte_count: u64,
    pub oxm_fields: Vec<OxmTlv>,       // replaces Ofp10Match
    pub instructions_raw: Vec<u8>,      // replaces actions_raw
}
```

### 4.8 `ofp/instruction.rs` (new)

**New for OF1.1+**: OF1.0 had bare actions; OF1.3 wraps them in instructions.

```rust
pub struct Instruction {
    pub inst_type: u16,
    pub length: u16,
    pub body: InstructionBody,
}

pub enum InstructionBody {
    GotoTable(u8),
    WriteMetadata { metadata: u64, mask: u64 },
    WriteActions(Vec<Action>),
    ApplyActions(Vec<Action>),
    ClearActions,
    Meter(u32),
    Unknown(Vec<u8>),
}

pub struct Action {
    pub action_type: u16,
    pub length: u16,
    pub body: ActionBody,
}

pub enum ActionBody {
    Output { port: u32, max_len: u16 },   // port is u32 (was u16)
    SetField(OxmTlv),                     // new action type
    Group(u32),                            // new action type
    Unknown(Vec<u8>),
}
```

## 5. Data Flow

```
main
 └─ connection::dump_flows(socket_path)
     ├─ connect to Unix socket
     ├─ handshake()
     │   ├─ send HELLO (version=0x04, with version bitmap)
     │   └─ recv HELLO (verify OF1.3 support)
     ├─ build FlowStatsRequest (match-all)
     ├─ build OXM empty match (8 bytes)
     ├─ wrap in Ofp11StatsMsg (stat_type=1, 16-byte header)
     ├─ send_msg()
     ├─ loop: recv_msg()
     │   ├─ parse OfpHeader
     │   ├─ parse Ofp11StatsMsg (check stat_type, flags)
     │   ├─ parse body into Vec<FlowStatsEntry>
     │   │   ├─ parse 48-byte fixed header
     │   │   ├─ parse OXM match (variable length)
     │   │   └─ parse instructions (variable length)
     │   └─ if !(flags & MORE): break
     └─ return Vec<FlowStatsEntry>
```

## 6. Output Format

Match `ovs-ofctl -O OpenFlow13 dump-flows` output:

```
 cookie=0x0, duration=12.345s, table=0, n_packets=100, n_bytes=8000, priority=100,in_port=1 actions=output:2
 cookie=0x0, duration=12.345s, table=0, n_packets=50, n_bytes=4000, priority=0 actions=NORMAL
```

## 7. Dependencies

| Crate | Purpose |
|-------|---------|
| `clap` | CLI argument parsing |

All serialization uses `std` (`u16::to_be_bytes()`, etc.).

## 8. OVS Source Mapping

| ofctl-rs module | OVS source file(s) |
|----------------|---------------------|
| `connection.rs` | `lib/vconn.c`, `lib/vconn-stream.c` |
| `ofp/header.rs` | `include/openflow/openflow-common.h` (struct ofp_header) |
| `ofp/hello.rs` | `include/openflow/openflow-common.h` (OFPHET_VERSIONBITMAP) |
| `ofp/stats.rs` | `lib/ofp-msgs.c` (struct ofp11_stats_msg) |
| `ofp/oxm.rs` | `lib/nx-match.c` (oxm_put_match), `include/openflow/openflow-common.h` (OFPMT_OXM) |
| `ofp/flow.rs` | `include/openflow/openflow-1.1.h` (ofp11_flow_stats_request, ofp11_flow_stats) |
| `ofp/flow.rs` (encoding) | `lib/ofp-flow.c:744-769` (OF1.3 branch) |
| `ofp/instruction.rs` | `include/openflow/openflow-1.1.h` (ofp11_instruction*) |
| `main.rs` (socket path) | `utilities/ovs-ofctl.c:580-633`, `lib/dirs.h` |
