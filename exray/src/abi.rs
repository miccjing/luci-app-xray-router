//! ABI v1. Addresses and ports retain wire byte order; counters are native endian.
pub const ABI_VERSION: u32 = 2;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowKey {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub source_port: u16,
    pub destination_port: u16,
    pub mac: [u8; 6],
    pub protocol: u8,
    pub family: u8,
    pub interface: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowValue {
    pub action: u32,
    pub version: u32,
    pub state: u32,
    pub reserved: u32,
    pub packets: u64,
    pub bytes: u64,
    pub seen_ns: u64,
}
