use crate::ofp::header::{OFP13_VERSION, OFPT_HELLO, OfpHeader};

pub const OFPHET_VERSIONBITMAP: u16 = 1;
pub const OF13_VERSION_BITMAP: u32 = 1 << 4;

pub fn build_hello(xid: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(
        &OfpHeader {
            version: OFP13_VERSION,
            msg_type: OFPT_HELLO,
            length: 16,
            xid,
        }
        .to_bytes(),
    );
    buf.extend_from_slice(&OFPHET_VERSIONBITMAP.to_be_bytes());
    buf.extend_from_slice(&8u16.to_be_bytes());
    buf.extend_from_slice(&OF13_VERSION_BITMAP.to_be_bytes());
    buf
}

pub fn parse_hello(msg: &[u8]) -> Result<u8, String> {
    let header = OfpHeader::from_slice(msg)?;
    if header.msg_type != OFPT_HELLO {
        return Err(format!(
            "unexpected message type {} while waiting for HELLO",
            header.msg_type
        ));
    }

    let msg_len = header.length as usize;
    if msg_len < 8 {
        return Err(format!("invalid hello length {}; must be >= 8", msg_len));
    }
    if msg.len() < msg_len {
        return Err(format!(
            "truncated hello: declared {msg_len} bytes, got {}",
            msg.len()
        ));
    }

    if msg_len > 8 {
        let body = &msg[8..msg_len];
        let mut offset = 0usize;
        while offset + 4 <= body.len() {
            let elem_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let elem_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            if elem_len < 4 || offset + elem_len > body.len() {
                return Err("invalid hello element length".to_string());
            }

            if elem_type == OFPHET_VERSIONBITMAP && elem_len >= 8 {
                let bitmap = u32::from_be_bytes([
                    body[offset + 4],
                    body[offset + 5],
                    body[offset + 6],
                    body[offset + 7],
                ]);
                if bitmap & OF13_VERSION_BITMAP == 0 {
                    return Err("peer does not advertise OpenFlow 1.3 support".to_string());
                }
                return Ok(OFP13_VERSION);
            }

            offset += elem_len;
        }
    }

    if header.version >= OFP13_VERSION {
        Ok(OFP13_VERSION)
    } else {
        Err(format!(
            "peer OpenFlow version {} is below required {}",
            header.version, OFP13_VERSION
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{OF13_VERSION_BITMAP, OFPHET_VERSIONBITMAP, build_hello};

    #[test]
    fn hello_with_version_bitmap_is_expected() {
        let msg = build_hello(1);
        let expected: [u8; 16] = [
            0x04, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00,
            0x00, 0x10,
        ];
        assert_eq!(msg, expected);
        assert_eq!(OF13_VERSION_BITMAP, 0x10);
        assert_eq!(OFPHET_VERSIONBITMAP, 1);
    }
}
