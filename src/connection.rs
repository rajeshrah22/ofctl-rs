use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::ofp::flow::{
    FlowStatsEntry, OFPSF_REPLY_MORE, OFPST_FLOW, build_flow_stats_request, parse_flow_stats_reply,
};
use crate::ofp::header::{
    OFP10_VERSION, OFPT_ECHO_REPLY, OFPT_ECHO_REQUEST, OFPT_ERROR, OFPT_HELLO, OFPT10_STATS_REPLY,
    OfpHeader,
};
use crate::ofp::hello::build_hello;

const HELLO_XID: u32 = 1;
const DUMP_XID: u32 = 2;

pub fn dump_flows(socket_path: &Path) -> Result<Vec<FlowStatsEntry>, String> {
    let mut stream = connect_and_handshake(socket_path)?;
    let request = build_flow_stats_request(DUMP_XID);
    let parts = transact_multipart(&mut stream, &request)?;
    parse_flow_stats_reply(&parts, DUMP_XID)
}

fn connect_and_handshake(socket_path: &Path) -> Result<UnixStream, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed to connect to {}: {e}", socket_path.display()))?;

    stream
        .write_all(&build_hello(HELLO_XID))
        .map_err(|e| format!("failed to send OpenFlow HELLO: {e}"))?;

    loop {
        let msg = recv_msg(&mut stream)?;
        let header = OfpHeader::from_slice(&msg[..8])?;

        if header.msg_type == OFPT_HELLO {
            if header.version < OFP10_VERSION {
                return Err(format!(
                    "unsupported OpenFlow peer version {}; expected at least {}",
                    header.version, OFP10_VERSION
                ));
            }
            return Ok(stream);
        }

        if header.msg_type == OFPT_ECHO_REQUEST {
            send_echo_reply(&mut stream, &msg)?;
            continue;
        }

        if header.msg_type == OFPT_ERROR {
            return Err(parse_error_message(&msg));
        }
    }
}

fn send_echo_reply(stream: &mut UnixStream, request: &[u8]) -> Result<(), String> {
    let request_header = OfpHeader::from_slice(&request[..8])?;
    let mut reply = Vec::with_capacity(request.len());
    reply.extend_from_slice(
        &OfpHeader {
            version: request_header.version,
            msg_type: OFPT_ECHO_REPLY,
            length: request_header.length,
            xid: request_header.xid,
        }
        .to_bytes(),
    );
    reply.extend_from_slice(&request[8..]);
    stream
        .write_all(&reply)
        .map_err(|e| format!("failed to send ECHO_REPLY: {e}"))
}

fn recv_msg(stream: &mut UnixStream) -> Result<Vec<u8>, String> {
    let mut header_buf = [0u8; 8];
    stream
        .read_exact(&mut header_buf)
        .map_err(|e| format!("failed to read OpenFlow header: {e}"))?;
    let header = OfpHeader::from_slice(&header_buf)?;

    if header.length < 8 {
        return Err(format!(
            "invalid OpenFlow message length {}; must be >= 8",
            header.length
        ));
    }

    let total_len = header.length as usize;
    let mut msg = vec![0u8; total_len];
    msg[..8].copy_from_slice(&header_buf);
    if total_len > 8 {
        stream
            .read_exact(&mut msg[8..])
            .map_err(|e| format!("failed to read OpenFlow body: {e}"))?;
    }
    Ok(msg)
}

fn transact_multipart(stream: &mut UnixStream, request: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if request.len() < 8 {
        return Err("request too short for OpenFlow header".to_string());
    }
    let req_header = OfpHeader::from_slice(&request[..8])?;
    let expected_xid = req_header.xid;

    stream
        .write_all(request)
        .map_err(|e| format!("failed to send stats request: {e}"))?;

    let mut parts = Vec::new();
    loop {
        let msg = recv_msg(stream)?;
        let header = OfpHeader::from_slice(&msg[..8])?;

        if header.msg_type == OFPT_ECHO_REQUEST {
            send_echo_reply(stream, &msg)?;
            continue;
        }
        if header.xid != expected_xid {
            continue;
        }
        if header.msg_type == OFPT_ERROR {
            return Err(parse_error_message(&msg));
        }
        if header.msg_type != OFPT10_STATS_REPLY {
            continue;
        }
        if msg.len() < 12 {
            return Err("short stats reply".to_string());
        }

        let stat_type = u16::from_be_bytes([msg[8], msg[9]]);
        if stat_type != OFPST_FLOW {
            return Err(format!(
                "unexpected stats reply type {stat_type}, expected FLOW(1)"
            ));
        }
        let flags = u16::from_be_bytes([msg[10], msg[11]]);
        parts.push(msg);
        if flags & OFPSF_REPLY_MORE == 0 {
            break;
        }
    }

    Ok(parts)
}

fn parse_error_message(msg: &[u8]) -> String {
    if msg.len() < 12 {
        return "received OFPT_ERROR with truncated payload".to_string();
    }

    let err_type = u16::from_be_bytes([msg[8], msg[9]]);
    let err_code = u16::from_be_bytes([msg[10], msg[11]]);
    format!("received OFPT_ERROR type={err_type} code={err_code}")
}
