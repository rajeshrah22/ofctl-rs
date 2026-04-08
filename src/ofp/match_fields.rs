use std::net::Ipv4Addr;

pub const OFPFW10_IN_PORT: u32 = 1 << 0;
pub const OFPFW10_DL_VLAN: u32 = 1 << 1;
pub const OFPFW10_DL_SRC: u32 = 1 << 2;
pub const OFPFW10_DL_DST: u32 = 1 << 3;
pub const OFPFW10_DL_TYPE: u32 = 1 << 4;
pub const OFPFW10_NW_PROTO: u32 = 1 << 5;
pub const OFPFW10_TP_SRC: u32 = 1 << 6;
pub const OFPFW10_TP_DST: u32 = 1 << 7;
pub const OFPFW10_NW_SRC_SHIFT: u32 = 8;
pub const OFPFW10_NW_SRC_MASK: u32 = 0x3F << OFPFW10_NW_SRC_SHIFT;
pub const OFPFW10_NW_DST_SHIFT: u32 = 14;
pub const OFPFW10_NW_DST_MASK: u32 = 0x3F << OFPFW10_NW_DST_SHIFT;
pub const OFPFW10_DL_VLAN_PCP: u32 = 1 << 20;
pub const OFPFW10_NW_TOS: u32 = 1 << 21;
pub const OFPFW10_ALL: u32 = 0x003F_FFFF;

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl Ofp10Match {
    pub fn match_all() -> Self {
        Self {
            wildcards: OFPFW10_ALL,
            in_port: 0,
            dl_src: [0; 6],
            dl_dst: [0; 6],
            dl_vlan: 0,
            dl_vlan_pcp: 0,
            dl_type: 0,
            nw_tos: 0,
            nw_proto: 0,
            nw_src: 0,
            nw_dst: 0,
            tp_src: 0,
            tp_dst: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..4].copy_from_slice(&self.wildcards.to_be_bytes());
        out[4..6].copy_from_slice(&self.in_port.to_be_bytes());
        out[6..12].copy_from_slice(&self.dl_src);
        out[12..18].copy_from_slice(&self.dl_dst);
        out[18..20].copy_from_slice(&self.dl_vlan.to_be_bytes());
        out[20] = self.dl_vlan_pcp;
        out[21] = 0;
        out[22..24].copy_from_slice(&self.dl_type.to_be_bytes());
        out[24] = self.nw_tos;
        out[25] = self.nw_proto;
        out[26..28].copy_from_slice(&[0, 0]);
        out[28..32].copy_from_slice(&self.nw_src.to_be_bytes());
        out[32..36].copy_from_slice(&self.nw_dst.to_be_bytes());
        out[36..38].copy_from_slice(&self.tp_src.to_be_bytes());
        out[38..40].copy_from_slice(&self.tp_dst.to_be_bytes());
        out
    }

    pub fn from_slice(data: &[u8]) -> Result<Self, String> {
        if data.len() < 40 {
            return Err(format!(
                "ofp10_match too short: expected 40 bytes, got {}",
                data.len()
            ));
        }
        Ok(Self {
            wildcards: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
            in_port: u16::from_be_bytes([data[4], data[5]]),
            dl_src: [data[6], data[7], data[8], data[9], data[10], data[11]],
            dl_dst: [data[12], data[13], data[14], data[15], data[16], data[17]],
            dl_vlan: u16::from_be_bytes([data[18], data[19]]),
            dl_vlan_pcp: data[20],
            dl_type: u16::from_be_bytes([data[22], data[23]]),
            nw_tos: data[24],
            nw_proto: data[25],
            nw_src: u32::from_be_bytes([data[28], data[29], data[30], data[31]]),
            nw_dst: u32::from_be_bytes([data[32], data[33], data[34], data[35]]),
            tp_src: u16::from_be_bytes([data[36], data[37]]),
            tp_dst: u16::from_be_bytes([data[38], data[39]]),
        })
    }

    pub fn display_fields(&self) -> Vec<String> {
        let mut fields = Vec::new();
        if self.wildcards & OFPFW10_IN_PORT == 0 {
            fields.push(format!("in_port={}", self.in_port));
        }
        if self.wildcards & OFPFW10_DL_SRC == 0 {
            fields.push(format!("dl_src={}", format_mac(&self.dl_src)));
        }
        if self.wildcards & OFPFW10_DL_DST == 0 {
            fields.push(format!("dl_dst={}", format_mac(&self.dl_dst)));
        }
        if self.wildcards & OFPFW10_DL_TYPE == 0 {
            fields.push(format!("dl_type=0x{:04x}", self.dl_type));
        }
        if self.wildcards & OFPFW10_DL_VLAN == 0 {
            fields.push(format!("dl_vlan={}", self.dl_vlan));
        }
        if self.wildcards & OFPFW10_DL_VLAN_PCP == 0 {
            fields.push(format!("dl_vlan_pcp={}", self.dl_vlan_pcp));
        }
        if self.wildcards & OFPFW10_NW_TOS == 0 {
            fields.push(format!("nw_tos={}", self.nw_tos));
        }
        if self.wildcards & OFPFW10_NW_PROTO == 0 {
            fields.push(format!("nw_proto={}", self.nw_proto));
        }

        let nw_src_wc = (self.wildcards & OFPFW10_NW_SRC_MASK) >> OFPFW10_NW_SRC_SHIFT;
        if nw_src_wc < 32 {
            fields.push(format_ip_with_prefix(
                "nw_src",
                self.nw_src,
                nw_src_wc as u8,
            ));
        }

        let nw_dst_wc = (self.wildcards & OFPFW10_NW_DST_MASK) >> OFPFW10_NW_DST_SHIFT;
        if nw_dst_wc < 32 {
            fields.push(format_ip_with_prefix(
                "nw_dst",
                self.nw_dst,
                nw_dst_wc as u8,
            ));
        }

        if self.wildcards & OFPFW10_TP_SRC == 0 {
            fields.push(format!("tp_src={}", self.tp_src));
        }
        if self.wildcards & OFPFW10_TP_DST == 0 {
            fields.push(format!("tp_dst={}", self.tp_dst));
        }
        fields
    }
}

fn format_ip_with_prefix(field: &str, ip: u32, wildcard_bits: u8) -> String {
    let prefix = 32u8.saturating_sub(wildcard_bits);
    let addr = Ipv4Addr::from(ip);
    if prefix == 32 {
        format!("{field}={addr}")
    } else {
        format!("{field}={addr}/{prefix}")
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod tests {
    use super::{OFPFW10_ALL, Ofp10Match};

    #[test]
    fn match_all_encoding_is_expected() {
        let bytes = Ofp10Match::match_all().to_bytes();
        assert_eq!(&bytes[0..4], &OFPFW10_ALL.to_be_bytes());
        assert_eq!(bytes.len(), 40);
        assert!(bytes[4..].iter().all(|b| *b == 0));
    }
}
