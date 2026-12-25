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

/// Owned record section: the Prepare payload tail or the trusted catalog copy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    pub apps: alloc::vec::Vec<AppRecord>,
    pub links: alloc::vec::Vec<LinkRecord>,
    pub endpoints: alloc::vec::Vec<EndpointRecord>,
}
impl Records {
    pub fn digest(&self) -> [u8; 32] {
        section_digest(&self.apps, &self.links, &self.endpoints)
    }
    pub fn section_len(&self) -> usize {
        self.apps.len() * AppRecord::LEN
            + self.links.len() * LinkRecord::LEN
            + self.endpoints.len() * EndpointRecord::LEN
    }
}

/// Parse the record section of a Prepare frame (canonical bytes start at 104).
pub fn decode_records(
    b: &[u8],
    apps: usize,
    links: usize,
    endpoints: usize,
) -> super::Result<Records> {
    use super::{Error, bytes};
    let mut rec = Records::default();
    let mut i = 104;
    for _ in 0..apps {
        let class = match *b.get(i + 64).ok_or(Error::Length)? {
            1 => FlowClass::Direct,
            2 => FlowClass::VpnOnly,
            3 => FlowClass::Link,
            _ => return Err(Error::Payload),
        };
        let autonomy = *b.get(i + 65).ok_or(Error::Length)?;
        if autonomy > 1 {
            return Err(Error::Payload);
        }
        rec.apps.push(AppRecord {
            image_hash: bytes(b, i)?,
            sid_hash: bytes(b, i + 32)?,
            class,
            autonomy: autonomy == 1,
        });
        i += AppRecord::LEN;
    }
    for _ in 0..links {
        let family = *b.get(i + 16).ok_or(Error::Length)?;
        let priority = *b.get(i + 17).ok_or(Error::Length)?;
        if ![4, 6].contains(&family) || priority as usize >= links {
            return Err(Error::Payload);
        }
        if rec.links.iter().any(|l| l.priority == priority) {
            return Err(Error::Payload);
        }
        rec.links.push(LinkRecord {
            interface_guid: bytes(b, i)?,
            family,
            priority,
        });
        i += LinkRecord::LEN;
    }
    for _ in 0..endpoints {
        let port = u16::from_le_bytes(bytes(b, i + 16)?);
        let protocol = *b.get(i + 18).ok_or(Error::Length)?;
        let family = *b.get(i + 19).ok_or(Error::Length)?;
        if port == 0 || ![6, 17].contains(&protocol) || ![4, 6].contains(&family) {
            return Err(Error::Payload);
        }
        rec.endpoints.push(EndpointRecord {
            address: bytes(b, i)?,
            port,
            protocol,
            family,
        });
        i += EndpointRecord::LEN;
    }
    Ok(rec)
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
