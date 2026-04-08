pub const OFP13_VERSION: u8 = 0x04;

pub const OFPT_HELLO: u8 = 0;
pub const OFPT_ERROR: u8 = 1;
pub const OFPT_ECHO_REQUEST: u8 = 2;
pub const OFPT_ECHO_REPLY: u8 = 3;
pub const OFPT11_STATS_REQUEST: u8 = 18;
pub const OFPT11_STATS_REPLY: u8 = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub xid: u32,
}

impl OfpHeader {
    pub fn to_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.version;
        out[1] = self.msg_type;
        out[2..4].copy_from_slice(&self.length.to_be_bytes());
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out
    }

    pub fn from_slice(data: &[u8]) -> Result<Self, String> {
        if data.len() < 8 {
            return Err(format!(
                "OpenFlow header too short: expected 8 bytes, got {}",
                data.len()
            ));
        }
        Ok(Self {
            version: data[0],
            msg_type: data[1],
            length: u16::from_be_bytes([data[2], data[3]]),
            xid: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::OfpHeader;

    #[test]
    fn header_round_trip() {
        let header = OfpHeader {
            version: 1,
            msg_type: 16,
            length: 56,
            xid: 0xDEADBEEF,
        };
        let encoded = header.to_bytes();
        let decoded = OfpHeader::from_slice(&encoded).expect("decode must succeed");
        assert_eq!(decoded, header);
    }
}
