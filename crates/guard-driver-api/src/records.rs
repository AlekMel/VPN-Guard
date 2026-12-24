// SPDX-License-Identifier: GPL-3.0-only
//! Full policy snapshot records (apps/links/endpoints). The fixed VG-SNAP-1
//! header carries counts; these records carry the identities the deny-set and
//! the D/V/L proofs are evaluated against. Canonical little-endian, no padding.
extern crate alloc;
use super::sha256;

/// Class of a permitted flow: Direct (verified browser), Vpn-only, Link maintenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowClass {
    Direct = 1,
    VpnOnly = 2,
    Link = 3,
}

/// A permitted application identity: image hash + user SID + class + autonomy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppRecord {
    pub image_hash: [u8; 32],
    pub sid_hash: [u8; 32],
    pub class: FlowClass,
    /// Keep direct access during a VPN outage only while every proof holds.
    pub autonomy: bool,
}
impl AppRecord {
    pub const LEN: usize = 66;
    pub fn canonical(&self) -> [u8; 66] {
        let mut b = [0u8; 66];
        b[..32].copy_from_slice(&self.image_hash);
        b[32..64].copy_from_slice(&self.sid_hash);
        b[64] = self.class as u8;
        b[65] = u8::from(self.autonomy);
        b
    }
}

/// A permitted network link: interface GUID + address family + priority order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkRecord {
    pub interface_guid: [u8; 16],
    pub family: u8,
    pub priority: u8,
}
impl LinkRecord {
    pub const LEN: usize = 18;
    pub fn canonical(&self) -> [u8; 18] {
        let mut b = [0u8; 18];
        b[..16].copy_from_slice(&self.interface_guid);
        b[16] = self.family;
        b[17] = self.priority;
        b
    }
}

/// A permitted endpoint: address (v4-in-v6 mapped) + port + protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointRecord {
    pub address: [u8; 16],
    pub port: u16,
    pub protocol: u8,
    pub family: u8,
}
impl EndpointRecord {
    pub const LEN: usize = 20;
    pub fn canonical(&self) -> [u8; 20] {
        let mut b = [0u8; 20];
        b[..16].copy_from_slice(&self.address);
        b[16..18].copy_from_slice(&self.port.to_le_bytes());
        b[18] = self.protocol;
        b[19] = self.family;
        b
    }
}

/// Digest over an ordered record section (apps, then links, then endpoints).
pub fn section_digest(
    apps: &[AppRecord],
    links: &[LinkRecord],
    endpoints: &[EndpointRecord],
) -> [u8; 32] {
    let mut data = alloc::vec::Vec::new();
    for a in apps {
        data.extend_from_slice(&a.canonical());
    }
    for l in links {
        data.extend_from_slice(&l.canonical());
    }
    for e in endpoints {
        data.extend_from_slice(&e.canonical());
    }
    sha256(&data)
}
