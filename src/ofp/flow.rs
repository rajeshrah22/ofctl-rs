use crate::ofp::header::{OFP10_VERSION, OFPT10_STATS_REQUEST, OfpHeader};
use crate::ofp::match_fields::Ofp10Match;

pub const OFPST_FLOW: u16 = 1;
pub const OFPTT_ALL: u8 = 0xFF;
pub const OFPP_NONE: u16 = 0xFFFF;
pub const OFPSF_REPLY_MORE: u16 = 0x0001;
pub const OFP_DEFAULT_PRIORITY: u16 = 32768;

#[derive(Debug, Clone)]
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

impl FlowStatsEntry {
    pub fn from_slice(data: &[u8]) -> Result<Self, String> {
        if data.len() < 88 {
            return Err(format!(
                "flow stats entry too short: expected at least 88 bytes, got {}",
                data.len()
            ));
        }

        let length = u16::from_be_bytes([data[0], data[1]]) as usize;
        if length < 88 {
            return Err(format!("invalid flow stats entry length: {length}"));
        }
        if data.len() < length {
            return Err(format!(
                "flow stats entry truncated: declared {length} bytes, got {}",
                data.len()
            ));
        }

        let entry = &data[..length];
        Ok(Self {
            table_id: entry[2],
            match_fields: Ofp10Match::from_slice(&entry[4..44])?,
            duration_sec: u32::from_be_bytes([entry[44], entry[45], entry[46], entry[47]]),
            duration_nsec: u32::from_be_bytes([entry[48], entry[49], entry[50], entry[51]]),
            priority: u16::from_be_bytes([entry[52], entry[53]]),
            idle_timeout: u16::from_be_bytes([entry[54], entry[55]]),
            hard_timeout: u16::from_be_bytes([entry[56], entry[57]]),
            cookie: u64::from_be_bytes([
                entry[64], entry[65], entry[66], entry[67], entry[68], entry[69], entry[70],
                entry[71],
            ]),
            packet_count: u64::from_be_bytes([
                entry[72], entry[73], entry[74], entry[75], entry[76], entry[77], entry[78],
                entry[79],
            ]),
            byte_count: u64::from_be_bytes([
                entry[80], entry[81], entry[82], entry[83], entry[84], entry[85], entry[86],
                entry[87],
            ]),
            actions_raw: entry[88..length].to_vec(),
        })
    }

    pub fn display_line(&self) -> String {
        let mut match_tokens = self.match_fields.display_fields();
        if self.priority != OFP_DEFAULT_PRIORITY || !match_tokens.is_empty() {
            match_tokens.insert(0, format!("priority={}", self.priority));
        }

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
            format_actions(&self.actions_raw)
        )
    }
}

pub fn build_flow_stats_request(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(56);
    buf.extend_from_slice(
        &OfpHeader {
            version: OFP10_VERSION,
            msg_type: OFPT10_STATS_REQUEST,
            length: 56,
            xid,
        }
        .to_bytes(),
    );
    buf.extend_from_slice(&OFPST_FLOW.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&Ofp10Match::match_all().to_bytes());
    buf.push(OFPTT_ALL);
    buf.push(0);
    buf.extend_from_slice(&OFPP_NONE.to_be_bytes());
    buf
}

pub fn parse_flow_stats_reply(
    parts: &[Vec<u8>],
    expected_xid: u32,
) -> Result<Vec<FlowStatsEntry>, String> {
    let mut out = Vec::new();

    for part in parts {
        if part.len() < 12 {
            return Err("stats reply part too short for ofp10_stats_msg".to_string());
        }
        let hdr = OfpHeader::from_slice(&part[..8])?;
        if hdr.xid != expected_xid {
            return Err(format!(
                "xid mismatch in stats reply: expected {expected_xid}, got {}",
                hdr.xid
            ));
        }

        let stat_type = u16::from_be_bytes([part[8], part[9]]);
        if stat_type != OFPST_FLOW {
            return Err(format!("unexpected stats reply type: {stat_type}"));
        }

        let body = &part[12..];
        let mut offset = 0usize;
        while offset < body.len() {
            if body.len() - offset < 88 {
                return Err(format!(
                    "trailing bytes in flow stats body: remaining {}",
                    body.len() - offset
                ));
            }
            let entry_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
            if entry_len < 88 || offset + entry_len > body.len() {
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

fn format_actions(actions: &[u8]) -> String {
    if actions.is_empty() {
        return "drop".to_string();
    }

    let mut tokens = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= actions.len() {
        let action_type = u16::from_be_bytes([actions[offset], actions[offset + 1]]);
        let length = u16::from_be_bytes([actions[offset + 2], actions[offset + 3]]) as usize;
        if length < 4 || offset + length > actions.len() {
            return format!("hex:{}", hex(actions));
        }

        let action = &actions[offset..offset + length];
        if action_type == 0 && length >= 8 {
            let port = u16::from_be_bytes([action[4], action[5]]);
            let max_len = u16::from_be_bytes([action[6], action[7]]);
            tokens.push(format_output_action(port, max_len));
        } else {
            tokens.push(format!("action_type={action_type}"));
        }

        offset += length;
    }

    if offset != actions.len() {
        return format!("hex:{}", hex(actions));
    }
    tokens.join(",")
}

fn format_output_action(port: u16, max_len: u16) -> String {
    match port {
        0xFFFA => "NORMAL".to_string(),
        0xFFFB => "FLOOD".to_string(),
        0xFFFC => "ALL".to_string(),
        0xFFFD => format!("CONTROLLER:{max_len}"),
        0xFFFE => "LOCAL".to_string(),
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
            0x01, 0x10, 0x00, 0x38, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3F,
            0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0xFF,
        ];
        assert_eq!(msg, expected);
    }

    #[test]
    fn parse_minimal_flow_entry() {
        let mut entry = vec![0u8; 88];
        entry[0..2].copy_from_slice(&(88u16).to_be_bytes());
        entry[2] = 1;
        entry[4..8].copy_from_slice(&0x003F_FFFFu32.to_be_bytes());
        entry[44..48].copy_from_slice(&11u32.to_be_bytes());
        entry[48..52].copy_from_slice(&22u32.to_be_bytes());
        entry[52..54].copy_from_slice(&123u16.to_be_bytes());
        entry[64..72].copy_from_slice(&0xAABBCCDDu64.to_be_bytes());
        entry[72..80].copy_from_slice(&9u64.to_be_bytes());
        entry[80..88].copy_from_slice(&99u64.to_be_bytes());

        let parsed = FlowStatsEntry::from_slice(&entry).expect("entry should parse");
        assert_eq!(parsed.table_id, 1);
        assert_eq!(parsed.duration_sec, 11);
        assert_eq!(parsed.duration_nsec, 22);
        assert_eq!(parsed.priority, 123);
        assert_eq!(parsed.cookie, 0xAABBCCDD);
        assert_eq!(parsed.packet_count, 9);
        assert_eq!(parsed.byte_count, 99);
    }
}
