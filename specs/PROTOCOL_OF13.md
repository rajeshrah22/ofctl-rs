# OpenFlow 1.3 Wire Protocol for `dump-flows`

This document describes the OpenFlow 1.3 (version 0x04) wire protocol required
to implement `ofctl-rs dump-flows <bridge>`.  All byte layouts are derived from
the OVS headers in `ovs/include/openflow/` and `ovs/lib/ofp-msgs.c`.

For the OpenFlow 1.0 version, see `PROTOCOL.md`.

## 1. Transport

Same as OF1.0 — Unix domain stream socket at:

```
/var/run/openvswitch/<bridge>.mgmt
```

## 2. OpenFlow Header (8 bytes)

Same layout as OF1.0, but version field changes:

```
Offset  Size  Field       Notes
──────  ────  ─────       ─────
0       1     version     0x04 for OpenFlow 1.3
1       1     type        Message type (see §3)
2       2     length      Total message length, including this header (big-endian)
4       4     xid         Transaction ID, echoed in replies (big-endian)
```

Ref: `struct ofp_header` in `ovs/include/openflow/openflow-common.h:142`

## 3. Message Types Used

| Constant                | type value | Direction           | Purpose               |
|-------------------------|------------|---------------------|-----------------------|
| `OFPT_HELLO`            | 0          | Both                | Version negotiation   |
| `OFPT_ERROR`            | 1          | Switch → Controller | Error response        |
| `OFPT_ECHO_REQUEST`     | 2          | Both                | Keep-alive            |
| `OFPT_ECHO_REPLY`       | 3          | Both                | Keep-alive response   |
| `OFPT_FEATURES_REQUEST` | 5          | Controller → Switch | (Optional)            |
| `OFPT11_STATS_REQUEST`  | 18         | Controller → Switch | Multipart request     |
| `OFPT11_STATS_REPLY`    | 19         | Switch → Controller | Multipart reply       |

**Difference from OF1.0**: Stats message types changed from 16/17 to 18/19.
OF1.1+ renamed "stats" to "multipart" but the wire format is similar.

## 4. Connection Handshake

### 4.1 Send HELLO

OF1.3 supports an optional Version Bitmap element in the HELLO body to
advertise supported versions.

**Simple HELLO (header only, 8 bytes)**:

```
Offset  Size  Value
──────  ────  ─────
0       1     0x04        version = OFP13
1       1     0x00        type = OFPT_HELLO
2       2     0x0008      length = 8
4       4     <xid>       e.g. 0x00000001
```

**HELLO with Version Bitmap (16 bytes)** — recommended:

```
Offset  Size  Value       Notes
──────  ────  ─────       ─────
0       1     0x04        version = OFP13
1       1     0x00        type = OFPT_HELLO
2       2     0x0010      length = 16
4       4     <xid>       e.g. 0x00000001
-- Hello element --
8       2     0x0001      type = OFPHET_VERSIONBITMAP
10      2     0x0008      length = 8 (header + 4 bytes bitmap)
12      4     0x00000010  bitmap: bit 4 set = OF1.3 supported
```

The bitmap is a set of uint32 words.  Bit N set means version N is supported.
OF1.3 = version 0x04, so bit 4 (= `1 << 4 = 0x10`).

Ref: `enum ofp_hello_elem_type` and `struct ofp_hello_elem_header` in
`ovs/include/openflow/openflow-common.h:430-439`

### 4.2 Receive HELLO

Read the 8-byte header.  If `length > 8`, read the body.  The peer may
include a version bitmap element.  The negotiated version is:

- If both sides sent version bitmaps: highest version in the intersection.
- Otherwise: `min(our_version, peer_version)`.

For our client (OF1.3-only), we expect the peer to support 0x04.

### 4.3 State Machine

Same states as OF1.0:

```
VCS_CONNECTING → VCS_SEND_HELLO → VCS_RECV_HELLO → VCS_CONNECTED
```

OVS ref: `lib/vconn.c:52-62`

## 5. Flow Stats Request (dump-flows)

### 5.1 OF1.1+ Multipart Request Wrapper (16 bytes)

**Difference from OF1.0**: The wrapper is 16 bytes (was 12), adding a 4-byte
pad for 64-bit alignment.  Type numbers are 18/19 (was 16/17).

```
Offset  Size  Field       Value / Notes
──────  ────  ─────       ─────────────
0       1     version     0x04
1       1     type        18 (OFPT11_STATS_REQUEST)
2       2     length      <total message length>
4       4     xid         <transaction id>
8       2     stat_type   0x0001 (OFPMP_FLOW = 1)
10      2     flags       0x0000
12      4     pad         0x00000000
```

Ref: `struct ofp11_stats_msg` in `ovs/lib/ofp-msgs.c:76-83`

### 5.2 Flow Stats Request Body — `ofp11_flow_stats_request` (32 bytes)

**Difference from OF1.0**: Replaces the 44-byte body (which embedded a fixed
`ofp10_match`).  Uses 32-bit port/group numbers, cookie filtering, and a
separate OXM match appended after.

```
Offset  Size  Field         Value (dump ALL flows)
──────  ────  ─────         ──────────────────────
16      1     table_id      0xFF (OFPTT_ALL)
17      3     pad           0x000000
20      4     out_port      0xFFFFFFFF (OFPP_ANY)
24      4     out_group     0xFFFFFFFF (OFPG_ANY)
28      4     pad2          0x00000000
32      8     cookie        0x0000000000000000
40      8     cookie_mask   0x0000000000000000
```

Ref: `struct ofp11_flow_stats_request` in
`ovs/include/openflow/openflow-1.1.h:388-406`

### 5.3 OXM Match for "match-all" (8 bytes)

**New in OF1.2+**: Replaces the fixed 40-byte `ofp10_match`.  OXM (OpenFlow
Extensible Match) is TLV-based and variable-length.  Starts with a 4-byte
header, followed by OXM TLV entries, padded to 8-byte boundary.

For a **match-all** (no constraints), there are zero OXM TLVs:

```
Offset  Size  Field         Value
──────  ────  ─────         ─────
48      2     type          0x0001 (OFPMT_OXM)
50      2     length        0x0004 (4 bytes = header only, no TLVs)
52      4     pad           0x00000000 (pad to 8-byte boundary)
```

Total OXM match for match-all: **8 bytes** (4 header + 4 padding)

Ref: `oxm_put_match()` in `ovs/lib/nx-match.c:1337-1355`
Ref: `enum ofp_match_type` in `ovs/include/openflow/openflow-common.h:406-410`

### 5.4 Total Request Size

```
16 (ofp11_stats_msg) + 32 (ofp11_flow_stats_request) + 8 (OXM match-all)
= 56 bytes
```

(Coincidentally the same total as the OF1.0 request, but structured differently.)

## 6. Flow Stats Reply

### 6.1 Reply Wrapper (16 bytes)

```
Offset  Size  Field       Notes
──────  ────  ─────       ─────
0       1     version     0x04
1       1     type        19 (OFPT11_STATS_REPLY)
2       2     length      Total length (big-endian)
4       4     xid         Matches request xid
8       2     stat_type   0x0001 (OFPMP_FLOW)
10      2     flags       bit 0: OFPSF_REPLY_MORE (1 = more parts)
12      4     pad         0x00000000
```

### 6.2 Multipart Handling

Same rules as OF1.0: all parts share the same `xid`.  Intermediate parts
have `flags & 0x0001` set.  Final part has `flags == 0`.

### 6.3 Per-Flow Entry — `ofp11_flow_stats` (variable length)

**Difference from OF1.0**: The fixed header is 48 bytes (was 88).  The
entry is followed by a variable-length OXM match, then variable-length
instructions (instead of bare actions).

The OF1.3 reply uses `OFPRAW_OFPST13_FLOW_REPLY`.

**Fixed header (48 bytes)**:

```
Offset  Size  Field          Notes
──────  ────  ─────          ─────
0       2     length         Total length of this entry
2       1     table_id       Table the flow belongs to
3       1     pad
4       4     duration_sec   Seconds flow has been alive
8       4     duration_nsec  Nanoseconds beyond duration_sec
12      2     priority       Flow priority
14      2     idle_timeout   Seconds idle before expiration (0 = permanent)
16      2     hard_timeout   Seconds before expiration (0 = permanent)
18      2     flags          OFPFF13_* flags (OF1.3 addition)
20      2     importance     Eviction precedence (OF1.4+, zero in OF1.3)
22      2     pad2           zeros
24      8     cookie         Opaque controller-issued identifier
32      8     packet_count   Number of packets matched
40      8     byte_count     Number of bytes matched
```

Ref: `struct ofp11_flow_stats` in `ovs/include/openflow/openflow-1.1.h:409-429`

**Followed by**:

- **OXM match**: variable-length, starts with `ofp11_match_header` (4 bytes),
  padded to 8-byte boundary
- **Instructions**: variable-length, fills remaining bytes up to `length`

### 6.4 Parsing the OXM Match in Reply Entries

The OXM match in each flow entry starts with:

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       2     type      OFPMT_OXM (1)
2       2     length    Length including this header
```

The padded match length is `ROUND_UP(length, 8)`.  After the match header,
there are `length - 4` bytes of OXM TLVs, then padding to 8-byte boundary.

**OXM TLV format** (each TLV):

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       2     class     OFPXMC12_OPENFLOW_BASIC (0x8000) for standard fields
2       1     field+hm  bits 7-1: field number, bit 0: has_mask
3       1     length    Payload length in bytes (doubled if has_mask)
4       var   value     Field value
4+N     var   mask      Field mask (only if has_mask=1)
```

Common OXM field IDs (class 0x8000):

| Field # | Name              | Value size | Example          |
|---------|-------------------|------------|------------------|
| 0       | OXM_OF_IN_PORT    | 4          | Port number      |
| 3       | OXM_OF_ETH_DST    | 6          | MAC address      |
| 4       | OXM_OF_ETH_SRC    | 6          | MAC address      |
| 5       | OXM_OF_ETH_TYPE   | 2          | Ethertype        |
| 6       | OXM_OF_VLAN_VID   | 2          | VLAN ID          |
| 8       | OXM_OF_IP_DSCP    | 1          | DSCP             |
| 10      | OXM_OF_IP_PROTO   | 1          | IP protocol      |
| 11      | OXM_OF_IPV4_SRC   | 4          | IPv4 source      |
| 12      | OXM_OF_IPV4_DST   | 4          | IPv4 destination |
| 13      | OXM_OF_TCP_SRC    | 2          | TCP source port  |
| 14      | OXM_OF_TCP_DST    | 2          | TCP dest port    |
| 15      | OXM_OF_UDP_SRC    | 2          | UDP source port  |
| 16      | OXM_OF_UDP_DST    | 2          | UDP dest port    |
| 26      | OXM_OF_IPV6_SRC   | 16         | IPv6 source      |
| 27      | OXM_OF_IPV6_DST   | 16         | IPv6 destination |

### 6.5 Parsing Instructions (OF1.3)

**New in OF1.1+**: OF1.0 had bare actions after the flow entry header.
OF1.3 uses *instructions* wrapping *actions*.  Instructions follow the OXM
match.

**Instruction header**:

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       2     type      Instruction type
2       2     len       Length including this header (multiple of 8)
4       var   body      Instruction-specific data
```

Common instruction types:

| Type | Name                       | Body                                |
|------|----------------------------|-------------------------------------|
| 1    | OFPIT_GOTO_TABLE           | 1-byte table_id + 3-byte pad        |
| 2    | OFPIT_WRITE_METADATA       | 4-byte pad + 8-byte metadata + 8-byte mask |
| 3    | OFPIT_WRITE_ACTIONS        | 4-byte pad + actions[]               |
| 4    | OFPIT_APPLY_ACTIONS        | 4-byte pad + actions[]               |
| 5    | OFPIT_CLEAR_ACTIONS        | 4-byte pad                           |
| 6    | OFPIT_METER (OF1.3)        | 4-byte meter_id                      |

Ref: `ovs/include/openflow/openflow-1.1.h:249-260, 264-310`

For `OFPIT_APPLY_ACTIONS` (type=4) and `OFPIT_WRITE_ACTIONS` (type=3), the
body is a 4-byte pad followed by a sequence of OF1.1+ actions.

**OF1.1+ action header**:

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       2     type      Action type
2       2     len       Length including this header (multiple of 8)
4       var   body      Action-specific data
```

Common OF1.1+ action types:

| Type | Name                 | Body                              |
|------|----------------------|-----------------------------------|
| 0    | OFPAT_OUTPUT         | 4-byte port + 2-byte max_len + 6-byte pad (16 bytes total) |
| 17   | OFPAT_SET_FIELD      | OXM TLV + padding                 |
| 22   | OFPAT_SET_NW_TTL     | 1-byte ttl + 3-byte pad           |
| 23   | OFPAT_DEC_NW_TTL     | 4-byte pad                        |
| 25   | OFPAT_SET_QUEUE      | 4-byte queue_id                   |
| 26   | OFPAT_GROUP          | 4-byte group_id                   |

Note: In OF1.1+, `OFPAT_OUTPUT` uses a **4-byte** port number (not 2-byte
like OF1.0), and the port constants are 32-bit:

| Port constant  | Value        |
|---------------|--------------|
| OFPP_IN_PORT  | 0xFFFFFFF8   |
| OFPP_TABLE    | 0xFFFFFFF9   |
| OFPP_NORMAL   | 0xFFFFFFFA   |
| OFPP_FLOOD    | 0xFFFFFFFB   |
| OFPP_ALL      | 0xFFFFFFFC   |
| OFPP_CONTROLLER | 0xFFFFFFFD |
| OFPP_LOCAL    | 0xFFFFFFFE   |
| OFPP_ANY      | 0xFFFFFFFF   |

## 7. Byte Order

All multi-byte fields are **big-endian** (network byte order).

## 8. Error Handling

Same as OF1.0: `OFPT_ERROR` (type=1) reply with err_type + err_code + data.

## 9. Summary: Complete dump-flows Sequence

```
 Client (ofctl-rs)                    ovs-vswitchd
       |                                    |
       |--- connect(unix socket) ---------->|
       |--- OFPT_HELLO (version=0x04) ----->|
       |    [with version bitmap element]   |
       |<-- OFPT_HELLO (version=0x04) ------|
       |                                    |
       |--- OFPT11_STATS_REQUEST ---------->|
       |    type=18, stat_type=1 (FLOW)     |
       |    body: table=0xFF, out_port=ANY  |
       |    match: OXM empty (match-all)    |
       |                                    |
       |<-- OFPT11_STATS_REPLY (part 1) ----|
       |    type=19, flags=0x0001 (MORE)    |
       |<-- OFPT11_STATS_REPLY (final) -----|
       |    type=19, flags=0x0000           |
       |                                    |
       |--- close connection -------------->|
```

## 10. Key Differences from OpenFlow 1.0

| Aspect               | OF 1.0 (PROTOCOL.md)    | OF 1.3 (this file)             |
|----------------------|-------------------------|--------------------------------|
| Version byte         | 0x01                    | 0x04                           |
| Stats request type   | 16                      | 18                             |
| Stats reply type     | 17                      | 19                             |
| Stats header size    | 12 bytes                | 16 bytes (4-byte pad added)    |
| Match format         | Fixed `ofp10_match` (40 bytes) | OXM TLV (variable, min 8 bytes) |
| Match-all request body | 44 bytes              | 32 bytes + 8 bytes OXM         |
| Flow entry header    | 88 bytes fixed          | 48 bytes + variable OXM + instructions |
| Actions              | Bare OF1.0 actions      | Instructions wrapping OF1.1+ actions |
| Port numbers         | 16-bit                  | 32-bit                         |
| OUTPUT action size   | 8 bytes                 | 16 bytes                       |
| Hello                | Header only             | May include version bitmap     |
| Total request size   | 56 bytes                | 56 bytes (coincidentally same) |
