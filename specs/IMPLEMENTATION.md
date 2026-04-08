# Implementation Plan for ofctl-rs

Step-by-step guide to build `ofctl-rs dump-flows <bridge>` from scratch.

## Phase 1: Project Skeleton

### Step 1.1 — Cargo.toml

```toml
[package]
name = "ofctl-rs"
version = "0.1.0"
edition = "2021"

[dependencies]
clap = { version = "4", features = ["derive"] }
```

### Step 1.2 — CLI skeleton (`main.rs`)

```rust
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "ofctl-rs")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    DumpFlows { bridge: String },
}
```

Resolve socket path logic:
1. Try `/var/run/openvswitch/<bridge>.mgmt`
2. Fall back to `/usr/local/var/run/openvswitch/<bridge>.mgmt`
3. Allow an explicit `unix:<path>` argument

OVS ref: `utilities/ovs-ofctl.c:580-595` — `open_vconn__()` constructs
`<rundir>/<bridge>.mgmt`.

---

## Phase 2: OpenFlow Header & HELLO

### Step 2.1 — `src/ofp/header.rs`

Implement `OfpHeader` with `to_bytes()` and `from_bytes()`.

All fields are big-endian.  Use `u16::to_be_bytes()` / `u32::to_be_bytes()`.

```rust
pub const OFP10_VERSION: u8 = 0x01;
pub const OFPT_HELLO: u8 = 0;
pub const OFPT_ERROR: u8 = 1;
pub const OFPT10_STATS_REQUEST: u8 = 16;
pub const OFPT10_STATS_REPLY: u8 = 17;
```

### Step 2.2 — `src/ofp/hello.rs`

Build an 8-byte HELLO message:

```rust
pub fn build_hello(xid: u32) -> [u8; 8] {
    OfpHeader {
        version: OFP10_VERSION,
        msg_type: OFPT_HELLO,
        length: 8,
        xid,
    }.to_bytes()
}
```

### Step 2.3 — `src/connection.rs` (connect + handshake)

```rust
use std::os::unix::net::UnixStream;
use std::io::{Read, Write};

pub fn connect_and_handshake(path: &str) -> Result<UnixStream, Error> {
    let mut stream = UnixStream::connect(path)?;

    // Send HELLO
    stream.write_all(&build_hello(1))?;

    // Recv HELLO
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf)?;
    let header = OfpHeader::from_bytes(&buf);
    assert_eq!(header.msg_type, OFPT_HELLO);

    // Consume any HELLO body (length - 8 bytes)
    if header.length > 8 {
        let mut body = vec![0u8; (header.length - 8) as usize];
        stream.read_exact(&mut body)?;
    }

    Ok(stream)
}
```

OVS ref: `lib/vconn.c:396-540` — `vcs_connecting`, `vcs_send_hello`,
`vcs_recv_hello` states.

**Testing checkpoint**: Connect to a running bridge and exchange HELLOs
without errors.

---

## Phase 3: Flow Stats Request

### Step 3.1 — `src/ofp/match_fields.rs`

```rust
pub const OFPFW10_ALL: u32 = 0x003FFFFF;

pub struct Ofp10Match { /* 40 bytes, see ARCHITECTURE.md */ }

impl Ofp10Match {
    pub fn match_all() -> Self { /* wildcards = OFPFW10_ALL, rest zeros */ }
    pub fn to_bytes(&self) -> [u8; 40] { /* serialize big-endian */ }
    pub fn from_bytes(data: &[u8]) -> Self { /* deserialize */ }
}
```

OVS ref: `include/openflow/openflow-1.0.h:268-286`

### Step 3.2 — `src/ofp/flow.rs` (request)

```rust
pub const OFPST_FLOW: u16 = 1;
pub const OFPTT_ALL: u8 = 0xFF;
pub const OFPP_NONE: u16 = 0xFFFF;

pub fn build_flow_stats_request(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(56);

    // ofp_header (8 bytes)
    buf.extend_from_slice(&OfpHeader {
        version: OFP10_VERSION,
        msg_type: OFPT10_STATS_REQUEST,
        length: 56,
        xid,
    }.to_bytes());

    // ofp10_stats_msg fields (4 bytes)
    buf.extend_from_slice(&OFPST_FLOW.to_be_bytes());  // stat_type
    buf.extend_from_slice(&0u16.to_be_bytes());         // flags

    // ofp10_flow_stats_request body (44 bytes)
    buf.extend_from_slice(&Ofp10Match::match_all().to_bytes());
    buf.push(OFPTT_ALL);                                // table_id
    buf.push(0);                                        // pad
    buf.extend_from_slice(&OFPP_NONE.to_be_bytes());    // out_port

    assert_eq!(buf.len(), 56);
    buf
}
```

OVS ref: `lib/ofp-flow.c:772-785` — OF1.0 branch of
`ofputil_encode_flow_stats_request()`.

---

## Phase 4: Receive & Parse Flow Stats Reply

### Step 4.1 — `src/connection.rs` (recv_msg)

```rust
pub fn recv_msg(stream: &mut UnixStream) -> Result<Vec<u8>, Error> {
    // Read 8-byte header
    let mut hdr_buf = [0u8; 8];
    stream.read_exact(&mut hdr_buf)?;
    let header = OfpHeader::from_bytes(&hdr_buf);

    // Read remaining body
    let body_len = header.length as usize - 8;
    let mut msg = Vec::with_capacity(header.length as usize);
    msg.extend_from_slice(&hdr_buf);
    if body_len > 0 {
        msg.resize(header.length as usize, 0);
        stream.read_exact(&mut msg[8..])?;
    }

    Ok(msg)
}
```

### Step 4.2 — `src/connection.rs` (multipart collection)

```rust
pub const OFPSF_REPLY_MORE: u16 = 0x0001;

pub fn transact_multipart(stream: &mut UnixStream, request: &[u8])
    -> Result<Vec<Vec<u8>>, Error>
{
    let req_xid = OfpHeader::from_bytes(&request[..8]).xid;
    stream.write_all(request)?;

    let mut parts = Vec::new();
    loop {
        let msg = recv_msg(stream)?;
        let hdr = OfpHeader::from_bytes(&msg[..8]);

        if hdr.xid != req_xid {
            continue;   // ignore unrelated messages (echo, etc.)
        }
        if hdr.msg_type == OFPT_ERROR {
            return Err(/* parse error */);
        }

        // Extract flags from stats reply (bytes 10-11)
        let flags = u16::from_be_bytes([msg[10], msg[11]]);
        parts.push(msg);

        if flags & OFPSF_REPLY_MORE == 0 {
            break;
        }
    }
    Ok(parts)
}
```

OVS ref: `utilities/ovs-ofctl.c:648-706` — `dump_transaction()` loop.
OVS ref: `lib/vconn.c:1058-1088` — `vconn_dump_flows()`.

### Step 4.3 — `src/ofp/flow.rs` (parse reply entries)

```rust
pub struct FlowStatsEntry {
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
    pub actions_raw: Vec<u8>,
}

pub fn parse_flow_stats_reply(parts: &[Vec<u8>]) -> Vec<FlowStatsEntry> {
    let mut entries = Vec::new();
    for part in parts {
        let body = &part[12..];   // skip 12-byte stats header
        let mut offset = 0;
        while offset + 88 <= body.len() {
            let length = u16::from_be_bytes([body[offset], body[offset+1]]) as usize;
            if length < 88 || offset + length > body.len() {
                break;
            }
            let entry_data = &body[offset..offset+length];
            entries.push(FlowStatsEntry::from_bytes(entry_data));
            offset += length;
        }
    }
    entries
}
```

OVS ref: `lib/ofp-flow.c:1016-1050` — OF1.0 branch of
`ofputil_decode_flow_stats_reply()`.

---

## Phase 5: Display

### Step 5.1 — Format output

For each `FlowStatsEntry`, print a line matching `ovs-ofctl` output:

```
 cookie=0x{cookie:x}, duration={duration_sec}.{duration_nsec:09}s, \
 table={table_id}, n_packets={packet_count}, n_bytes={byte_count}, \
 {priority_and_match} actions={actions_display}
```

Match fields display rules:
- If a field's wildcard bit is set in `match.wildcards`, omit it
- Otherwise, print `field=value`
- Priority is shown only if != 32768 (OFP_DEFAULT_PRIORITY) or if there
  are non-wildcarded match fields

For MVP, actions can be displayed as hex bytes.

### Step 5.2 — Match field formatting

Map `ofp10_match` fields to their display names:

| Field | Display | Example |
|-------|---------|---------|
| in_port | `in_port=N` | `in_port=1` |
| dl_src | `dl_src=AA:BB:CC:DD:EE:FF` | |
| dl_dst | `dl_dst=AA:BB:CC:DD:EE:FF` | |
| dl_type | `dl_type=0xNNNN` | `dl_type=0x0800` |
| dl_vlan | `dl_vlan=N` | |
| nw_proto | `nw_proto=N` | |
| nw_src | `nw_src=A.B.C.D` | |
| nw_dst | `nw_dst=A.B.C.D` | |
| tp_src | `tp_src=N` | |
| tp_dst | `tp_dst=N` | |

### Step 5.3 — Action formatting (OF 1.0 basics)

| Action Type | Display |
|-------------|---------|
| 0 (OUTPUT) | `output:PORT` |
| 0 with port 0xFFFA | `NORMAL` |
| 0 with port 0xFFFB | `FLOOD` |
| 0 with port 0xFFFC | `ALL` |
| 0 with port 0xFFFD | `CONTROLLER:MAX_LEN` |
| 0 with port 0xFFFE | `LOCAL` |
| Other | `action_type=N` |

---

## Phase 6: Testing

### Step 6.1 — Unit tests

- `OfpHeader` round-trip serialization
- `Ofp10Match::match_all()` produces correct 40 bytes
- `build_flow_stats_request()` produces exact 56 bytes matching expected hex
- `FlowStatsEntry::from_bytes()` parses a known reply correctly

### Step 6.2 — Integration test (requires running OVS)

```bash
# Set up a test bridge
sudo ovs-vsctl add-br testbr0
sudo ovs-ofctl add-flow testbr0 "priority=100,in_port=1,actions=output:2"

# Test ofctl-rs
sudo ./target/debug/ofctl-rs dump-flows testbr0

# Compare with ovs-ofctl
sudo ovs-ofctl dump-flows testbr0

# Cleanup
sudo ovs-vsctl del-br testbr0
```

---

## Appendix: Complete Byte Layout Reference

### HELLO message (8 bytes)
```
01 00 00 08 00 00 00 01
│  │  │     │
│  │  │     └─ xid = 1
│  │  └─ length = 8
│  └─ type = OFPT_HELLO (0)
└─ version = OF1.0 (1)
```

### Flow Stats Request (56 bytes)
```
01 10 00 38 00 00 00 02   ← header: version=1, type=16, len=56, xid=2
00 01 00 00               ← stats: type=FLOW(1), flags=0
3F FF FF FF               ← wildcards = OFPFW10_ALL
00 00                     ← in_port = 0
00 00 00 00 00 00         ← dl_src = 00:00:00:00:00:00
00 00 00 00 00 00         ← dl_dst = 00:00:00:00:00:00
00 00                     ← dl_vlan = 0
00                        ← dl_vlan_pcp = 0
00                        ← pad1
00 00                     ← dl_type = 0
00                        ← nw_tos = 0
00                        ← nw_proto = 0
00 00                     ← pad2
00 00 00 00               ← nw_src = 0
00 00 00 00               ← nw_dst = 0
00 00                     ← tp_src = 0
00 00                     ← tp_dst = 0
FF                        ← table_id = 0xFF (ALL)
00                        ← pad
FF FF                     ← out_port = 0xFFFF (NONE)
```

**Note on wildcards**: OVS `OFPFW10_ALL` is `(1 << 22) - 1 = 0x003FFFFF`.
However, OVS code in `ofputil_match_to_ofp10_match()` for a match-all sets
`nw_src` wildcard bits = 32 and `nw_dst` wildcard bits = 32 which yields
`0x3FFFFF`.  The correct encoding for a full wildcard match where all
nw_src and nw_dst bits are wildcarded is indeed `0x003FFFFF`.
