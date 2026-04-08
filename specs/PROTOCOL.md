# OpenFlow Wire Protocol for `dump-flows`

This document describes the exact OpenFlow 1.0 wire protocol required to
implement `ofctl-rs dump-flows <bridge>`.  All byte layouts are derived from
the OVS headers in `ovs/include/openflow/` and `ovs/lib/ofp-msgs.c`.

## 1. Transport

`ovs-vswitchd` exposes a per-bridge Unix domain stream socket at:

```
/var/run/openvswitch/<bridge>.mgmt
```

(The directory is `ovs_rundir()` — typically `/var/run/openvswitch` on
distro-packaged installs or `/usr/local/var/run/openvswitch` for
source-built OVS.)

Connection type: **`SOCK_STREAM`** (TCP-style, not datagram).

OVS also accepts `unix:<path>` as an explicit socket path.

## 2. OpenFlow Header (8 bytes)

Every OpenFlow message starts with this header.

```
Offset  Size  Field       Notes
──────  ────  ─────       ─────
0       1     version     0x01 for OpenFlow 1.0
1       1     type        Message type (see §3)
2       2     length      Total message length, including this header (big-endian)
4       4     xid         Transaction ID, echoed in replies (big-endian)
```

Ref: `struct ofp_header` in `ovs/include/openflow/openflow-common.h:142`

## 3. Message Types Used

| Constant              | type value | Direction           | Purpose               |
|-----------------------|------------|---------------------|-----------------------|
| `OFPT_HELLO`          | 0          | Both                | Version negotiation   |
| `OFPT_ERROR`          | 1          | Switch → Controller | Error response        |
| `OFPT_ECHO_REQUEST`   | 2          | Both                | Keep-alive            |
| `OFPT_ECHO_REPLY`     | 3          | Both                | Keep-alive response   |
| `OFPT_FEATURES_REQUEST` | 5       | Controller → Switch | (Optional) get datapath ID |
| `OFPT10_STATS_REQUEST`| 16         | Controller → Switch | Statistics request     |
| `OFPT10_STATS_REPLY`  | 17         | Switch → Controller | Statistics reply       |

## 4. Connection Handshake

The handshake is a mutual exchange of `OFPT_HELLO` messages.

### 4.1 Send HELLO

```
Offset  Size  Value
──────  ────  ─────
0       1     0x01        version = OFP10
1       1     0x00        type = OFPT_HELLO
2       2     0x0008      length = 8 (header only, no body)
4       4     <xid>       any value (e.g., 0x00000001)
```

### 4.2 Receive HELLO

Read 8 bytes.  Verify `version >= 0x01`.  The negotiated version is
`min(our_version, peer_version)`.  For our purposes we only support 0x01
(OF 1.0).  If the peer sends a higher version, we still use 0x01 since we
only advertise 0x01.

### 4.3 Version Negotiation (Simplified)

OVS `vconn` (`ovs/lib/vconn.c:52-62`) uses states:

```
VCS_CONNECTING → VCS_SEND_HELLO → VCS_RECV_HELLO → VCS_CONNECTED
```

For a Unix socket, `VCS_CONNECTING` completes immediately (the socket is
already connected).  We just need to:

1. Send our HELLO
2. Receive peer HELLO
3. Compute `negotiated_version = min(our_version, peer_version)`

## 5. Flow Stats Request (dump-flows)

This is an OpenFlow 1.0 Stats Request with type `OFPST_FLOW` (= 1).

### 5.1 OpenFlow 1.0 Stats Request Wrapper

```
Offset  Size  Field       Value / Notes
──────  ────  ─────       ─────────────
0       1     version     0x01
1       1     type        16 (OFPT10_STATS_REQUEST)
2       2     length      56 (= 12 + 44)
4       4     xid         <transaction id>
8       2     stat_type   0x0001 (OFPST_FLOW)
10      2     flags       0x0000
```

Total wrapper: 12 bytes (`struct ofp10_stats_msg` in `ovs/lib/ofp-msgs.c:57-63`)

### 5.2 Flow Stats Request Body (44 bytes)

```
Offset  Size  Field         Value (dump ALL flows)
──────  ────  ─────         ──────────────────────
12      4     wildcards     0x003FFFFF  (OFPFW10_ALL — wildcard everything)
16      2     in_port       0x0000
18      6     dl_src        00:00:00:00:00:00
24      6     dl_dst        00:00:00:00:00:00
30      2     dl_vlan       0x0000
32      1     dl_vlan_pcp   0x00
33      1     pad1          0x00
34      2     dl_type       0x0000
36      1     nw_tos        0x00
37      1     nw_proto      0x00
38      2     pad2          0x0000
40      4     nw_src        0x00000000
44      4     nw_dst        0x00000000
48      2     tp_src        0x0000
50      2     tp_dst        0x0000
52      1     table_id      0xFF (OFPTT_ALL — all tables)
53      1     pad           0x00
54      2     out_port      0xFFFF (OFPP_NONE — no restriction)
```

Total message: 12 (stats header) + 44 (body) = **56 bytes**

Ref: `struct ofp10_flow_stats_request` in `ovs/include/openflow/openflow-1.0.h:335-344`
Ref: `struct ofp10_match` in `ovs/include/openflow/openflow-1.0.h:268-286`

## 6. Flow Stats Reply

### 6.1 Reply Wrapper

```
Offset  Size  Field       Notes
──────  ────  ─────       ─────
0       1     version     0x01
1       1     type        17 (OFPT10_STATS_REPLY)
2       2     length      Total length (big-endian)
4       4     xid         Matches request xid
8       2     stat_type   0x0001 (OFPST_FLOW)
10      2     flags       bit 0: OFPSF_REPLY_MORE (1 = more parts coming)
```

### 6.2 Multipart Handling

Individual OpenFlow messages are limited to 64 KiB.  If there are many flows,
the switch splits the reply into multiple messages:

- All messages share the same `xid`
- All intermediate messages have `flags & 0x0001` (OFPSF_REPLY_MORE) set
- The final message has `flags == 0`

Keep reading messages with the same `xid` until you get one with
`flags & 0x0001 == 0`.

Ref: `ovs/include/openvswitch/ofp-msgs.h:804-819`

### 6.3 Per-Flow Entry (variable length, minimum 88 bytes)

Each reply body contains zero or more concatenated `ofp10_flow_stats` entries:

```
Offset  Size  Field          Notes
──────  ────  ─────          ─────
0       2     length         Total length of this entry
2       1     table_id       Table the flow belongs to
3       1     pad
4       40    match          struct ofp10_match (same layout as request §5.2)
44      4     duration_sec   Seconds flow has been alive
48      4     duration_nsec  Nanoseconds beyond duration_sec
52      2     priority       Flow priority (higher = matched first)
54      2     idle_timeout   Seconds idle before expiration (0 = permanent)
56      2     hard_timeout   Seconds before expiration (0 = permanent)
58      6     pad2           zeros
64      8     cookie         Opaque controller-issued identifier
72      8     packet_count   Number of packets matched
80      8     byte_count     Number of bytes matched
88      var   actions        OpenFlow 1.0 actions (length - 88 bytes)
```

Ref: `struct ofp10_flow_stats` in `ovs/include/openflow/openflow-1.0.h:347-365`

### 6.4 Parsing Actions (Minimal)

For `dump-flows` display, we can initially represent actions as raw bytes or
skip parsing them.  The action length is `entry.length - 88`.

For basic display (like `ovs-ofctl`), the common OF1.0 action is
`OFPAT_OUTPUT` (type=0, length=8):

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       2     type      Action type
2       2     len       Action length (including this header)
4       var   body      Action-specific data
```

## 7. Match Field Wildcards (ofp10_flow_wildcards)

```
Bit(s)    Constant            Field
─────     ────────            ─────
0         OFPFW10_IN_PORT     Switch input port
1         OFPFW10_DL_VLAN     VLAN id
2         OFPFW10_DL_SRC      Ethernet source
3         OFPFW10_DL_DST      Ethernet destination
4         OFPFW10_DL_TYPE     Ethernet frame type
5         OFPFW10_NW_PROTO    IP protocol
6         OFPFW10_TP_SRC      TCP/UDP source port
7         OFPFW10_TP_DST      TCP/UDP destination port
8-13      OFPFW10_NW_SRC      IP source wildcard bit count (0=exact, 32=all)
14-19     OFPFW10_NW_DST      IP dest wildcard bit count (0=exact, 32=all)
20        OFPFW10_DL_VLAN_PCP VLAN priority
21        OFPFW10_NW_TOS      IP ToS
```

`OFPFW10_ALL = 0x003FFFFF` (bits 0-21 all set = match everything)

## 8. Byte Order

All multi-byte fields in OpenFlow are **big-endian** (network byte order).

## 9. Error Handling

If the switch rejects a request, it sends an `OFPT_ERROR` (type=1) reply:

```
Offset  Size  Field     Notes
──────  ────  ─────     ─────
0       8     header    ofp_header with type=1
8       2     err_type  Error category
10      2     err_code  Specific error code
12      var   data      Copy of the failed request (up to 64 bytes)
```

## 10. Summary: Complete dump-flows Sequence

```
 Client (ofctl-rs)                    ovs-vswitchd
       |                                    |
       |--- connect(unix socket) ---------->|
       |--- OFPT_HELLO (version=0x01) ----->|
       |<-- OFPT_HELLO (version=0x01) ------|
       |                                    |
       |--- OFPT10_STATS_REQUEST ---------->|
       |    type=16, stat_type=1 (FLOW)     |
       |    body: match-all, table=0xFF     |
       |                                    |
       |<-- OFPT10_STATS_REPLY (part 1) ----|
       |    flags=0x0001 (MORE)             |
       |<-- OFPT10_STATS_REPLY (part 2) ----|
       |    flags=0x0001 (MORE)             |
       |<-- OFPT10_STATS_REPLY (final) -----|
       |    flags=0x0000                    |
       |                                    |
       |--- close connection -------------->|
```
