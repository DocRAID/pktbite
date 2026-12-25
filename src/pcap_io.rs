//! Streaming pcap and pcapng I/O. On disk, link types are LINKTYPE values,
//! never the platform-specific DLT numbers exposed by capture drivers.
mod reader;
mod replay;
mod writer;

pub use reader::CaptureReader;
pub(crate) use reader::ReadStep;
pub(crate) use replay::{Playback, Position};
pub use writer::{create_new, Recording};

use std::io;

// Bound allocations independently of the untrusted snap length. Unknown
// blocks and options are skipped in chunks, never allocated as a whole.
const MAX_PACKET: u32 = 16 * 1024 * 1024;
const MAX_INTERFACES: usize = 65_536;
const MAX_NAME_BYTES: usize = 8 * 1024 * 1024;
const SECOND: u64 = 1_000_000_000;
const PCAP_MICRO: u32 = 0xa1b2c3d4;
const PCAP_NANO: u32 = 0xa1b23c4d;
const SECTION: u32 = 0x0a0d0d0a;
const ORDER_MAGIC: u32 = 0x1a2b3c4d;
const INTERFACE: u32 = 1;
const OBSOLETE: u32 = 2;
const SIMPLE: u32 = 3;
const ENHANCED: u32 = 6;
// The standard flags only encode inbound/outbound. Preserve the additional
// local direction in a packet comment, leaving the reserved flag bits clear.
const LOCAL_COMMENT: &[u8] = b"pktbite:direction=local";

fn aligned(len: u32) -> u32 {
    // Only called for bounded packet lengths or 16-bit option lengths.
    (len + 3) & !3
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check_lengths(captured: u32, original: u32, snap: u32) -> io::Result<()> {
    if captured > MAX_PACKET {
        return Err(invalid("captured packet exceeds the 16 MiB safety limit"));
    }
    if captured > original || (snap != 0 && captured > snap) {
        return Err(invalid(
            "captured length exceeds wire length or snapshot length",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
