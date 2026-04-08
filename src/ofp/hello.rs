use crate::ofp::header::{OFP10_VERSION, OFPT_HELLO, OfpHeader};

pub fn build_hello(xid: u32) -> [u8; 8] {
    OfpHeader {
        version: OFP10_VERSION,
        msg_type: OFPT_HELLO,
        length: 8,
        xid,
    }
    .to_bytes()
}
