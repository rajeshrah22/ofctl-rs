use crate::ofp::header::{OFP13_VERSION, OFPT11_STATS_REQUEST, OfpHeader};
use crate::ofp::oxm::{OxmTlv, format_oxm_tlv, oxm_match_all, parse_oxm_match};

pub const OFPMP_FLOW: u16 = 1;
pub const OFPTT_ALL: u8 = 0xFF;
pub const OFPP_ANY: u32 = 0xFFFF_FFFF;
pub const OFPG_ANY: u32 = 0xFFFF_FFFF;
pub const OFPSF_REPLY_MORE: u16 = 0x0001;
pub const OFPIT_WRITE_ACTIONS: u16 = 3;
pub const OFPIT_APPLY_ACTIONS: u16 = 4;
pub const OFPAT_OUTPUT: u16 = 0;
pub const OFPAT_GROUP: u16 = 22;
pub const OFPP_IN_PORT: u32 = 0xFFFF_FFF8;
pub const OFPP_NORMAL: u32 = 0xFFFF_FFFA;
pub const OFPP_FLOOD: u32 = 0xFFFF_FFFB;
pub const OFPP_ALL: u32 = 0xFFFF_FFFC;
pub const OFPP_CONTROLLER: u32 = 0xFFFF_FFFD;
pub const OFPP_LOCAL: u32 = 0xFFFF_FFFE;

#[derive(Debug, Clone)]
pub struct FlowStatsEntry {
    pub table_id: u8,
    pub duration_sec: u32,
    pub duration_nsec: u32,
    pub priority: u16,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub cookie: u64,
    pub packet_count: u64,
    pub byte_count: u64,
    pub oxm_fields: Vec<OxmTlv>,
    pub instructions_raw: Vec<u8>,
}

impl FlowStatsEntry {
    pub fn from_slice(data: &[u8]) -> Result<Self, String> {
        if data.len() < 48 {
            return Err(format!(
                "flow stats entry too short: expected at least 48 bytes, got {}",
                data.len()
            ));
        }

        let length = u16::from_be_bytes([data[0], data[1]]) as usize;
        if length < 48 {
            return Err(format!("invalid flow stats entry length: {length}"));
        }
        if data.len() < length {
            return Err(format!(
                "flow stats entry truncated: declared {length} bytes, got {}",
                data.len()
            ));
        }

        let entry = &data[..length];
        let (oxm_fields, match_padded_len) = parse_oxm_match(&entry[48..])?;
        let instr_start = 48 + match_padded_len;
        if instr_start > length {
            return Err(format!(
                "invalid match length in flow entry: match end {} exceeds entry length {}",
                instr_start, length
            ));
        }
        let _flags = u16::from_be_bytes([entry[18], entry[19]]);

        Ok(Self {
            table_id: entry[2],
            duration_sec: u32::from_be_bytes([entry[4], entry[5], entry[6], entry[7]]),
            duration_nsec: u32::from_be_bytes([entry[8], entry[9], entry[10], entry[11]]),
            priority: u16::from_be_bytes([entry[12], entry[13]]),
            idle_timeout: u16::from_be_bytes([entry[14], entry[15]]),
            hard_timeout: u16::from_be_bytes([entry[16], entry[17]]),
            cookie: u64::from_be_bytes([
                entry[24], entry[25], entry[26], entry[27], entry[28], entry[29], entry[30],
                entry[31],
            ]),
            packet_count: u64::from_be_bytes([
                entry[32], entry[33], entry[34], entry[35], entry[36], entry[37], entry[38],
                entry[39],
            ]),
            byte_count: u64::from_be_bytes([
                entry[40], entry[41], entry[42], entry[43], entry[44], entry[45], entry[46],
                entry[47],
            ]),
            oxm_fields,
            instructions_raw: entry[instr_start..length].to_vec(),
        })
    }

    pub fn display_line(&self) -> String {
        let mut match_tokens: Vec<String> = vec![format!("priority={}", self.priority)];
        match_tokens.extend(self.oxm_fields.iter().map(format_oxm_tlv));

        let mut match_str = match_tokens.join(",");
        if self.idle_timeout != 0 {
            if !match_str.is_empty() {
                match_str.push(',');
            }
            match_str.push_str(&format!("idle_timeout={}", self.idle_timeout));
        }
        if self.hard_timeout != 0 {
            if !match_str.is_empty() {
                match_str.push(',');
            }
            match_str.push_str(&format!("hard_timeout={}", self.hard_timeout));
        }

        format!(
            " cookie=0x{:x}, duration={}.{:09}s, table={}, n_packets={}, n_bytes={}, {} actions={}",
            self.cookie,
            self.duration_sec,
            self.duration_nsec,
            self.table_id,
            self.packet_count,
            self.byte_count,
            match_str,
            format_instructions_actions(&self.instructions_raw)
        )
    }
}

pub fn build_flow_stats_request(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(56);
    buf.extend_from_slice(
        &OfpHeader {
            version: OFP13_VERSION,
            msg_type: OFPT11_STATS_REQUEST,
            length: 56,
            xid,
        }
        .to_bytes(),
    );
    buf.extend_from_slice(&OFPMP_FLOW.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    buf.push(OFPTT_ALL);
    buf.extend_from_slice(&[0u8; 3]);
    buf.extend_from_slice(&OFPP_ANY.to_be_bytes());
    buf.extend_from_slice(&OFPG_ANY.to_be_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0u64.to_be_bytes());
    buf.extend_from_slice(&0u64.to_be_bytes());
    buf.extend_from_slice(&oxm_match_all());
    buf
}

pub fn parse_flow_stats_reply(
    parts: &[Vec<u8>],
    expected_xid: u32,
) -> Result<Vec<FlowStatsEntry>, String> {
    let mut out = Vec::new();

    for part in parts {
        if part.len() < 8 {
            return Err("stats reply part too short for OpenFlow header".to_string());
        }
        let hdr = OfpHeader::from_slice(&part[..8])?;
        if hdr.xid != expected_xid {
            return Err(format!(
                "xid mismatch in stats reply: expected {expected_xid}, got {}",
                hdr.xid
            ));
        }

        if part.len() < 16 {
            return Err("stats reply part too short for ofp11_stats_msg".to_string());
        }
        let stat_type = u16::from_be_bytes([part[8], part[9]]);
        if stat_type != OFPMP_FLOW {
            return Err(format!("unexpected stats reply type: {stat_type}"));
        }

        let body = &part[16..];
        let mut offset = 0usize;
        while offset < body.len() {
            if body.len() - offset < 48 {
                return Err(format!(
                    "trailing bytes in flow stats body: remaining {}",
                    body.len() - offset
                ));
            }
            let entry_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
            if entry_len < 48 || offset + entry_len > body.len() {
                return Err(format!(
                    "invalid flow entry length {} at offset {} (body len {})",
                    entry_len,
                    offset,
                    body.len()
                ));
            }
            out.push(FlowStatsEntry::from_slice(
                &body[offset..offset + entry_len],
            )?);
            offset += entry_len;
        }
    }

    Ok(out)
}

fn format_instructions_actions(instructions: &[u8]) -> String {
    if instructions.is_empty() {
        return "drop".to_string();
    }

    let mut tokens = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= instructions.len() {
        let inst_type = u16::from_be_bytes([instructions[offset], instructions[offset + 1]]);
        let inst_len = u16::from_be_bytes([instructions[offset + 2], instructions[offset + 3]]) as usize;
        if inst_len < 8 || offset + inst_len > instructions.len() {
            return format!("hex:{}", hex(instructions));
        }

        let inst = &instructions[offset..offset + inst_len];
        if inst_type == OFPIT_APPLY_ACTIONS || inst_type == OFPIT_WRITE_ACTIONS {
            if inst_len < 8 {
                return format!("hex:{}", hex(instructions));
            }
            let actions = &inst[8..inst_len];
            let parsed = format_actions(actions);
            if !parsed.is_empty() {
                tokens.push(parsed);
            }
        }

        offset += inst_len;
    }

    if offset != instructions.len() {
        return format!("hex:{}", hex(instructions));
    }
    if tokens.is_empty() {
        "drop".to_string()
    } else {
        tokens.join(",")
    }
}

fn format_actions(actions: &[u8]) -> String {
    if actions.is_empty() {
        return String::new();
    }

    let mut tokens = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= actions.len() {
        let action_type = u16::from_be_bytes([actions[offset], actions[offset + 1]]);
        let action_len = u16::from_be_bytes([actions[offset + 2], actions[offset + 3]]) as usize;
        if action_len < 8 || offset + action_len > actions.len() {
            return format!("hex:{}", hex(actions));
        }

        let action = &actions[offset..offset + action_len];
        match action_type {
            OFPAT_OUTPUT if action_len >= 16 => {
                let port = u32::from_be_bytes([action[4], action[5], action[6], action[7]]);
                let max_len = u16::from_be_bytes([action[8], action[9]]);
                tokens.push(format_output_action(port, max_len));
            }
            OFPAT_GROUP if action_len >= 8 => {
                let group_id = u32::from_be_bytes([action[4], action[5], action[6], action[7]]);
                tokens.push(format!("group:{group_id}"));
            }
            _ => tokens.push(format!("action_type={action_type}")),
        }

        offset += action_len;
    }

    if offset != actions.len() {
        return format!("hex:{}", hex(actions));
    }
    tokens.join(",")
}

fn format_output_action(port: u32, max_len: u16) -> String {
    match port {
        OFPP_IN_PORT => "IN_PORT".to_string(),
        OFPP_NORMAL => "NORMAL".to_string(),
        OFPP_FLOOD => "FLOOD".to_string(),
        OFPP_ALL => "ALL".to_string(),
        OFPP_CONTROLLER => format!("CONTROLLER:{max_len}"),
        OFPP_LOCAL => "LOCAL".to_string(),
        _ => format!("output:{port}"),
    }
}

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{FlowStatsEntry, build_flow_stats_request};

    #[test]
    fn flow_stats_request_has_expected_wire_bytes() {
        let msg = build_flow_stats_request(2);
        let expected: [u8; 56] = [
            0x04, 0x12, 0x00, 0x38, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(msg, expected);
    }

    #[test]
    fn parse_minimal_flow_entry() {
        let mut entry = vec![0u8; 56];
        entry[0..2].copy_from_slice(&(56u16).to_be_bytes());
        entry[2] = 1;
        entry[4..8].copy_from_slice(&11u32.to_be_bytes());
        entry[8..12].copy_from_slice(&22u32.to_be_bytes());
        entry[12..14].copy_from_slice(&123u16.to_be_bytes());
        entry[24..32].copy_from_slice(&0xAABBCCDDu64.to_be_bytes());
        entry[32..40].copy_from_slice(&9u64.to_be_bytes());
        entry[40..48].copy_from_slice(&99u64.to_be_bytes());
        entry[48..56].copy_from_slice(&[0x00, 0x01, 0x00, 0x04, 0, 0, 0, 0]);

        let parsed = FlowStatsEntry::from_slice(&entry).expect("entry should parse");
        assert_eq!(parsed.table_id, 1);
        assert_eq!(parsed.duration_sec, 11);
        assert_eq!(parsed.duration_nsec, 22);
        assert_eq!(parsed.priority, 123);
        assert_eq!(parsed.cookie, 0xAABBCCDD);
        assert_eq!(parsed.packet_count, 9);
        assert_eq!(parsed.byte_count, 99);
        assert!(parsed.oxm_fields.is_empty());
    }
}
