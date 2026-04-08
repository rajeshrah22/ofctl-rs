# Implementation Plan for ofctl-rs (OpenFlow 1.3)

Step-by-step guide to build `ofctl-rs dump-flows <bridge>` using OF 1.3.

For the OpenFlow 1.0 implementation plan, see `IMPLEMENTATION.md`.

## Phase 1: Project Skeleton

Same as OF1.0 — see `IMPLEMENTATION.md` Phase 1.

---

## Phase 2: OpenFlow Header & HELLO

### Step 2.1 — `src/ofp/header.rs`

Same struct as OF1.0 but with different constants:

```rust
pub const OFP13_VERSION: u8 = 0x04;
pub const OFPT_HELLO: u8 = 0;
pub const OFPT_ERROR: u8 = 1;
pub const OFPT_ECHO_REQUEST: u8 = 2;
pub const OFPT_ECHO_REPLY: u8 = 3;
pub const OFPT11_STATS_REQUEST: u8 = 18;
pub const OFPT11_STATS_REPLY: u8 = 19;
```

### Step 2.2 — `src/ofp/hello.rs`

**Differs from OF1.0**: Build a 16-byte HELLO with version bitmap (OF1.0
was 8 bytes, header-only):

```rust
pub const OFPHET_VERSIONBITMAP: u16 = 1;

pub fn build_hello(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);

    buf.extend_from_slice(&OfpHeader {
        version: OFP13_VERSION,
        msg_type: OFPT_HELLO,
        length: 16,
        xid,
    }.to_bytes());

    // OFPHET_VERSIONBITMAP element
    buf.extend_from_slice(&OFPHET_VERSIONBITMAP.to_be_bytes()); // type
    buf.extend_from_slice(&8u16.to_be_bytes());                 // length
    buf.extend_from_slice(&0x00000010u32.to_be_bytes());        // bitmap: bit 4 = OF1.3

    assert_eq!(buf.len(), 16);
    buf
}
```

Parse peer HELLO to verify OF1.3 support:

```rust
pub fn parse_hello(msg: &[u8]) -> Result<u8, Error> {
    let header = OfpHeader::from_bytes(&msg[..8]);

    if header.length > 8 {
        let body = &msg[8..header.length as usize];
        let mut offset = 0;
        while offset + 4 <= body.len() {
            let elem_type = u16::from_be_bytes([body[offset], body[offset+1]]);
            let elem_len = u16::from_be_bytes([body[offset+2], body[offset+3]]) as usize;
            if elem_type == OFPHET_VERSIONBITMAP && elem_len >= 8 {
                let bitmap = u32::from_be_bytes(
                    body[offset+4..offset+8].try_into().unwrap()
                );
                if bitmap & (1 << 4) == 0 {
                    return Err("peer does not support OF1.3");
                }
                return Ok(OFP13_VERSION);
            }
            offset += elem_len.max(4);
        }
    }

    if header.version >= OFP13_VERSION {
        Ok(OFP13_VERSION)
    } else {
        Err("peer version too low for OF1.3")
    }
}
```

OVS ref: `lib/vconn.c:396-540`

### Step 2.3 — `src/connection.rs` (connect + handshake)

```rust
use std::os::unix::net::UnixStream;
use std::io::{Read, Write};

pub fn connect_and_handshake(path: &str) -> Result<UnixStream, Error> {
    let mut stream = UnixStream::connect(path)?;

    stream.write_all(&build_hello(1))?;

    let msg = recv_msg(&mut stream)?;
    let _negotiated = parse_hello(&msg)?;

    Ok(stream)
}
```

**Testing checkpoint**: Connect to a running bridge and exchange OF1.3 HELLOs.

---

## Phase 3: Flow Stats Request

### Step 3.1 — `src/ofp/oxm.rs` (match-all)

**New for OF1.3** (replaces OF1.0's `match_fields.rs`):

```rust
pub const OFPMT_OXM: u16 = 1;

pub fn oxm_match_all() -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&OFPMT_OXM.to_be_bytes());  // type = OXM
    buf[2..4].copy_from_slice(&4u16.to_be_bytes());        // length = 4
    // buf[4..8] = padding zeros
    buf
}
```

OVS ref: `lib/nx-match.c:1337-1355`

### Step 3.2 — `src/ofp/flow.rs` (request)

**Differs from OF1.0**: Uses `ofp11_stats_msg` (16-byte wrapper) +
`ofp11_flow_stats_request` (32 bytes) + OXM match (8 bytes).

```rust
pub const OFPMP_FLOW: u16 = 1;
pub const OFPTT_ALL: u8 = 0xFF;
pub const OFPP_ANY: u32 = 0xFFFFFFFF;
pub const OFPG_ANY: u32 = 0xFFFFFFFF;

pub fn build_flow_stats_request(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(56);

    // ofp_header (8 bytes)
    buf.extend_from_slice(&OfpHeader {
        version: OFP13_VERSION,
        msg_type: OFPT11_STATS_REQUEST,  // 18
        length: 56,
        xid,
    }.to_bytes());

    // ofp11_stats_msg extra fields (8 bytes) — was 4 bytes in OF1.0
    buf.extend_from_slice(&OFPMP_FLOW.to_be_bytes());   // stat_type
    buf.extend_from_slice(&0u16.to_be_bytes());          // flags
    buf.extend_from_slice(&[0u8; 4]);                    // pad (new in OF1.1+)

    // ofp11_flow_stats_request (32 bytes) — was ofp10_flow_stats_request (44 bytes)
    buf.push(OFPTT_ALL);                                 // table_id
    buf.extend_from_slice(&[0u8; 3]);                    // pad
    buf.extend_from_slice(&OFPP_ANY.to_be_bytes());      // out_port (u32, was u16)
    buf.extend_from_slice(&OFPG_ANY.to_be_bytes());      // out_group (new)
    buf.extend_from_slice(&[0u8; 4]);                    // pad2
    buf.extend_from_slice(&0u64.to_be_bytes());          // cookie (new)
    buf.extend_from_slice(&0u64.to_be_bytes());          // cookie_mask (new)

    // OXM match-all (8 bytes) — was ofp10_match (40 bytes embedded in body)
    buf.extend_from_slice(&oxm_match_all());

    assert_eq!(buf.len(), 56);
    buf
}
```

OVS ref: `lib/ofp-flow.c:744-769`

---

## Phase 4: Receive & Parse Flow Stats Reply

### Step 4.1 — `src/connection.rs` (recv_msg)

Same as OF1.0:

```rust
pub fn recv_msg(stream: &mut UnixStream) -> Result<Vec<u8>, Error> {
    let mut hdr_buf = [0u8; 8];
    stream.read_exact(&mut hdr_buf)?;
    let header = OfpHeader::from_bytes(&hdr_buf);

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

Same logic as OF1.0 but reply body starts at byte 16 (was 12):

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

        if hdr.xid != req_xid { continue; }
        if hdr.msg_type == OFPT_ERROR {
            return Err(/* parse error */);
        }

        // flags at bytes 10-11 (same offset as OF1.0)
        let flags = u16::from_be_bytes([msg[10], msg[11]]);
        parts.push(msg);

        if flags & OFPSF_REPLY_MORE == 0 { break; }
    }
    Ok(parts)
}
```

### Step 4.3 — `src/ofp/oxm.rs` (parse OXM TLVs)

**New for OF1.3**:

```rust
pub struct OxmTlv {
    pub class: u16,
    pub field: u8,
    pub has_mask: bool,
    pub value: Vec<u8>,
    pub mask: Option<Vec<u8>>,
}

pub fn parse_oxm_match(data: &[u8]) -> Result<(Vec<OxmTlv>, usize), Error> {
    let match_type = u16::from_be_bytes([data[0], data[1]]);
    let match_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let padded_len = (match_len + 7) / 8 * 8;

    assert_eq!(match_type, OFPMT_OXM);

    let mut tlvs = Vec::new();
    let mut offset = 4;
    while offset < match_len {
        if offset + 4 > data.len() { break; }

        let class = u16::from_be_bytes([data[offset], data[offset+1]]);
        let field_and_mask = data[offset+2];
        let field = field_and_mask >> 1;
        let has_mask = field_and_mask & 1 != 0;
        let payload_len = data[offset+3] as usize;

        let value_len = if has_mask { payload_len / 2 } else { payload_len };
        let value = data[offset+4..offset+4+value_len].to_vec();
        let mask = if has_mask {
            Some(data[offset+4+value_len..offset+4+payload_len].to_vec())
        } else {
            None
        };

        tlvs.push(OxmTlv { class, field, has_mask, value, mask });
        offset += 4 + payload_len;
    }

    Ok((tlvs, padded_len))
}
```

### Step 4.4 — `src/ofp/flow.rs` (parse reply entries)

**Differs from OF1.0**: Body starts at byte 16 (was 12).  Fixed header is
48 bytes (was 88).  After the header comes OXM match then instructions.

```rust
pub fn parse_flow_stats_reply(parts: &[Vec<u8>]) -> Vec<FlowStatsEntry> {
    let mut entries = Vec::new();
    for part in parts {
        let body = &part[16..];   // skip 16-byte stats header (was 12)
        let mut offset = 0;
        while offset + 48 <= body.len() {  // min 48 bytes (was 88)
            let length = u16::from_be_bytes([
                body[offset], body[offset+1]
            ]) as usize;
            if length < 48 || offset + length > body.len() {
                break;
            }

            let entry_data = &body[offset..offset+length];

            // Parse 48-byte fixed header
            let table_id = entry_data[2];
            let duration_sec = u32::from_be_bytes(entry_data[4..8].try_into().unwrap());
            let duration_nsec = u32::from_be_bytes(entry_data[8..12].try_into().unwrap());
            let priority = u16::from_be_bytes(entry_data[12..14].try_into().unwrap());
            let idle_timeout = u16::from_be_bytes(entry_data[14..16].try_into().unwrap());
            let hard_timeout = u16::from_be_bytes(entry_data[16..18].try_into().unwrap());
            let flags = u16::from_be_bytes(entry_data[18..20].try_into().unwrap());
            let cookie = u64::from_be_bytes(entry_data[24..32].try_into().unwrap());
            let packet_count = u64::from_be_bytes(entry_data[32..40].try_into().unwrap());
            let byte_count = u64::from_be_bytes(entry_data[40..48].try_into().unwrap());

            // Parse OXM match (variable, starts at byte 48)
            let (oxm_fields, match_padded_len) =
                parse_oxm_match(&entry_data[48..]).unwrap();

            // Remaining bytes are instructions (was bare actions in OF1.0)
            let instr_start = 48 + match_padded_len;
            let instructions_raw = entry_data[instr_start..length].to_vec();

            entries.push(FlowStatsEntry {
                length: length as u16,
                table_id,
                duration_sec,
                duration_nsec,
                priority,
                idle_timeout,
                hard_timeout,
                flags,
                cookie,
                packet_count,
                byte_count,
                oxm_fields,
                instructions_raw,
            });

            offset += length;
        }
    }
    entries
}
```

OVS ref: `lib/ofp-flow.c:962-1000`

---

## Phase 5: Display

### Step 5.1 — Format output

Same format as OF1.0:

```
 cookie=0x{cookie:x}, duration={duration_sec}.{duration_nsec:09}s, \
 table={table_id}, n_packets={packet_count}, n_bytes={byte_count}, \
 {priority_and_match} actions={actions_display}
```

### Step 5.2 — OXM field formatting (replaces OF1.0 match field formatting)

Map OXM field IDs (class 0x8000) to display names:

| Field # | Display name | Format |
|---------|-------------|--------|
| 0  | `in_port` | decimal |
| 3  | `dl_dst` | `AA:BB:CC:DD:EE:FF` |
| 4  | `dl_src` | `AA:BB:CC:DD:EE:FF` |
| 5  | `eth_type` | `0xNNNN` |
| 6  | `vlan_vid` | decimal |
| 7  | `vlan_pcp` | decimal |
| 8  | `ip_dscp` | decimal |
| 10 | `nw_proto` | decimal |
| 11 | `nw_src` | `A.B.C.D` or `A.B.C.D/mask` |
| 12 | `nw_dst` | `A.B.C.D` or `A.B.C.D/mask` |
| 13 | `tp_src` | decimal |
| 14 | `tp_dst` | decimal |
| 15 | `udp_src` | decimal |
| 16 | `udp_dst` | decimal |
| 26 | `ipv6_src` | IPv6 notation |
| 27 | `ipv6_dst` | IPv6 notation |

### Step 5.3 — Instruction/Action formatting (new for OF1.3)

Parse instructions to extract actions:

1. Find `OFPIT_APPLY_ACTIONS` (type=4) instruction
2. Skip 8-byte instruction header (4-byte type/len + 4-byte pad)
3. Parse contained OF1.1+ actions

Action display (port numbers are now 32-bit):

| Action Type | Port/Body | Display |
|-------------|-----------|---------|
| 0 (OUTPUT)  | port < 0xFFFFFF00 | `output:PORT` |
| 0 (OUTPUT)  | OFPP_NORMAL (0xFFFFFFFA) | `NORMAL` |
| 0 (OUTPUT)  | OFPP_FLOOD (0xFFFFFFFB) | `FLOOD` |
| 0 (OUTPUT)  | OFPP_ALL (0xFFFFFFFC) | `ALL` |
| 0 (OUTPUT)  | OFPP_CONTROLLER (0xFFFFFFFD) | `CONTROLLER:MAX_LEN` |
| 0 (OUTPUT)  | OFPP_LOCAL (0xFFFFFFFE) | `LOCAL` |
| 0 (OUTPUT)  | OFPP_IN_PORT (0xFFFFFFF8) | `IN_PORT` |
| 26 (GROUP)  | group_id | `group:ID` |
| 17 (SET_FIELD) | OXM TLV | `set_field:VALUE->FIELD` |

---

## Phase 6: Testing

### Step 6.1 — Unit tests

- `OfpHeader` round-trip serialization
- `build_hello()` produces correct 16 bytes with version bitmap
- `oxm_match_all()` produces `00 01 00 04 00 00 00 00`
- `build_flow_stats_request()` produces exact 56 bytes matching expected hex
- `parse_oxm_match()` round-trips known OXM TLVs
- `parse_flow_stats_reply()` parses a known OF1.3 reply

### Step 6.2 — Integration test (requires running OVS)

```bash
# Set up a test bridge
sudo ovs-vsctl add-br testbr0
sudo ovs-ofctl -O OpenFlow13 add-flow testbr0 "priority=100,in_port=1,actions=output:2"

# Test ofctl-rs
sudo ./target/debug/ofctl-rs dump-flows testbr0

# Compare with ovs-ofctl
sudo ovs-ofctl -O OpenFlow13 dump-flows testbr0

# Cleanup
sudo ovs-vsctl del-br testbr0
```

---

## Appendix A: Complete Byte Layout Reference

### HELLO with version bitmap (16 bytes)

```
04 00 00 10 00 00 00 01   ← header: version=4, type=0, len=16, xid=1
00 01 00 08               ← element: type=VERSIONBITMAP, len=8
00 00 00 10               ← bitmap: bit 4 set (OF1.3)
```

### Flow Stats Request (56 bytes)

```
04 12 00 38 00 00 00 02   ← header: version=4, type=18, len=56, xid=2
00 01 00 00 00 00 00 00   ← stats: type=FLOW(1), flags=0, pad=0

FF 00 00 00               ← table_id=0xFF, pad
FF FF FF FF               ← out_port=OFPP_ANY
FF FF FF FF               ← out_group=OFPG_ANY
00 00 00 00               ← pad2
00 00 00 00 00 00 00 00   ← cookie=0
00 00 00 00 00 00 00 00   ← cookie_mask=0

00 01 00 04 00 00 00 00   ← OXM match: type=OXM, len=4, pad
```

## Appendix B: OXM TLV Encoding Examples

**IN_PORT = 1**:
```
80 00       ← class = OFPXMC_OPENFLOW_BASIC (0x8000)
00          ← field=0 (IN_PORT), has_mask=0
04          ← length = 4
00 00 00 01 ← value = 1
```
Total: 8 bytes

**ETH_DST = 01:02:03:04:05:06**:
```
80 00       ← class = 0x8000
06          ← field=3 (ETH_DST), has_mask=0
06          ← length = 6
01 02 03 04 05 06  ← value
```
Total: 10 bytes

**IPV4_SRC = 10.0.0.0/24 (with mask)**:
```
80 00       ← class = 0x8000
17          ← field=11 (IPV4_SRC), has_mask=1
08          ← length = 8 (4 value + 4 mask)
0A 00 00 00 ← value = 10.0.0.0
FF FF FF 00 ← mask = 255.255.255.0
```
Total: 12 bytes
