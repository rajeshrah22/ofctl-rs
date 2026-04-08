use std::net::{Ipv4Addr, Ipv6Addr};

pub const OFPMT_OXM: u16 = 1;
pub const OFPXMC_OPENFLOW_BASIC: u16 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OxmTlv {
    pub class: u16,
    pub field: u8,
    pub has_mask: bool,
    pub value: Vec<u8>,
    pub mask: Option<Vec<u8>>,
}

pub fn oxm_match_all() -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&OFPMT_OXM.to_be_bytes());
    buf[2..4].copy_from_slice(&4u16.to_be_bytes());
    buf
}

pub fn parse_oxm_match(data: &[u8]) -> Result<(Vec<OxmTlv>, usize), String> {
    if data.len() < 4 {
        return Err("oxm match too short for header".to_string());
    }

    let match_type = u16::from_be_bytes([data[0], data[1]]);
    if match_type != OFPMT_OXM {
        return Err(format!("unsupported match type {match_type}, expected OFPMT_OXM"));
    }

    let match_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if match_len < 4 {
        return Err(format!("invalid oxm match length {match_len}"));
    }
    if data.len() < match_len {
        return Err(format!(
            "oxm match truncated: declared {match_len} bytes, got {}",
            data.len()
        ));
    }

    let padded_len = round_up_8(match_len);
    if data.len() < padded_len {
        return Err(format!(
            "oxm match padded length {padded_len} exceeds available {}",
            data.len()
        ));
    }

    let mut tlvs = Vec::new();
    let mut offset = 4usize;
    while offset < match_len {
        if offset + 4 > match_len {
            return Err("truncated oxm tlv header".to_string());
        }

        let class = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let field_and_mask = data[offset + 2];
        let field = field_and_mask >> 1;
        let has_mask = (field_and_mask & 1) != 0;
        let payload_len = data[offset + 3] as usize;
        let tlv_len = 4 + payload_len;

        if offset + tlv_len > match_len {
            return Err("truncated oxm tlv payload".to_string());
        }

        let payload = &data[offset + 4..offset + tlv_len];
        let (value, mask) = if has_mask {
            if !payload_len.is_multiple_of(2) {
                return Err("masked oxm payload length must be even".to_string());
            }
            let half = payload_len / 2;
            (payload[..half].to_vec(), Some(payload[half..].to_vec()))
        } else {
            (payload.to_vec(), None)
        };

        tlvs.push(OxmTlv {
            class,
            field,
            has_mask,
            value,
            mask,
        });

        offset += tlv_len;
    }

    Ok((tlvs, padded_len))
}

pub fn format_oxm_tlv(tlv: &OxmTlv) -> String {
    if tlv.class != OFPXMC_OPENFLOW_BASIC {
        return format!("oxm_class=0x{:04x}/field={}", tlv.class, tlv.field);
    }

    match tlv.field {
        0 => format_u32_field("in_port", &tlv.value),
        3 => format_mac_field("dl_dst", &tlv.value),
        4 => format_mac_field("dl_src", &tlv.value),
        5 => format_u16_hex_field("eth_type", &tlv.value),
        6 => format_u16_field("vlan_vid", &tlv.value),
        7 => format_u8_field("vlan_pcp", &tlv.value),
        8 => format_u8_field("ip_dscp", &tlv.value),
        10 => format_u8_field("nw_proto", &tlv.value),
        11 => format_ipv4_field("nw_src", &tlv.value, tlv.mask.as_deref()),
        12 => format_ipv4_field("nw_dst", &tlv.value, tlv.mask.as_deref()),
        13 => format_u16_field("tp_src", &tlv.value),
        14 => format_u16_field("tp_dst", &tlv.value),
        15 => format_u16_field("udp_src", &tlv.value),
        16 => format_u16_field("udp_dst", &tlv.value),
        26 => format_ipv6_field("ipv6_src", &tlv.value, tlv.mask.as_deref()),
        27 => format_ipv6_field("ipv6_dst", &tlv.value, tlv.mask.as_deref()),
        _ => format!("oxm_field_{}=0x{}", tlv.field, hex(&tlv.value)),
    }
}

fn format_u8_field(name: &str, value: &[u8]) -> String {
    if value.len() != 1 {
        return format!("{name}=0x{}", hex(value));
    }
    format!("{name}={}", value[0])
}

fn format_u16_field(name: &str, value: &[u8]) -> String {
    if value.len() != 2 {
        return format!("{name}=0x{}", hex(value));
    }
    format!("{name}={}", u16::from_be_bytes([value[0], value[1]]))
}

fn format_u16_hex_field(name: &str, value: &[u8]) -> String {
    if value.len() != 2 {
        return format!("{name}=0x{}", hex(value));
    }
    format!("{name}=0x{:04x}", u16::from_be_bytes([value[0], value[1]]))
}

fn format_u32_field(name: &str, value: &[u8]) -> String {
    if value.len() != 4 {
        return format!("{name}=0x{}", hex(value));
    }
    format!(
        "{name}={}",
        u32::from_be_bytes([value[0], value[1], value[2], value[3]])
    )
}

fn format_mac_field(name: &str, value: &[u8]) -> String {
    if value.len() != 6 {
        return format!("{name}=0x{}", hex(value));
    }
    format!(
        "{name}={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        value[0], value[1], value[2], value[3], value[4], value[5]
    )
}

fn format_ipv4_field(name: &str, value: &[u8], mask: Option<&[u8]>) -> String {
    if value.len() != 4 {
        return format!("{name}=0x{}", hex(value));
    }
    let addr = Ipv4Addr::new(value[0], value[1], value[2], value[3]);
    if let Some(mask) = mask {
        if mask.len() == 4 {
            let prefix = mask.iter().map(|b| b.count_ones()).sum::<u32>();
            return format!("{name}={addr}/{prefix}");
        }
    }
    format!("{name}={addr}")
}

fn format_ipv6_field(name: &str, value: &[u8], mask: Option<&[u8]>) -> String {
    if value.len() != 16 {
        return format!("{name}=0x{}", hex(value));
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(value);
    let addr = Ipv6Addr::from(bytes);
    if let Some(mask) = mask {
        if mask.len() == 16 {
            let prefix = mask.iter().map(|b| b.count_ones()).sum::<u32>();
            return format!("{name}={addr}/{prefix}");
        }
    }
    format!("{name}={addr}")
}

fn round_up_8(len: usize) -> usize {
    (len + 7) & !7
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
    use super::{OFPXMC_OPENFLOW_BASIC, OxmTlv, oxm_match_all, parse_oxm_match};

    #[test]
    fn match_all_wire_is_expected() {
        assert_eq!(oxm_match_all(), [0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn parse_single_oxm_tlv() {
        let data = [
            0x00, 0x01, 0x00, 0x0C, // match header
            0x80, 0x00, 0x00, 0x04, // in_port
            0x00, 0x00, 0x00, 0x01, // value
            0x00, 0x00, 0x00, 0x00, // pad
        ];
        let (tlvs, padded_len) = parse_oxm_match(&data).expect("must parse");
        assert_eq!(padded_len, 16);
        assert_eq!(
            tlvs,
            vec![OxmTlv {
                class: OFPXMC_OPENFLOW_BASIC,
                field: 0,
                has_mask: false,
                value: vec![0, 0, 0, 1],
                mask: None,
            }]
        );
    }
}
